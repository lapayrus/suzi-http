//! Tag and name selection with dependency expansion.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::describe::{mutation_reason, request_provides, request_requires};
use super::discovery::{collect_http_files_with, normalize_display_path};
use super::options::{INLINE_FILE_NAME, RunOptions};
use super::results::RunFailure;
use crate::parser::{Request, RequestFile};

/// Exact 1-based request identity within a parsed `.http` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTarget {
    pub file: String,
    pub index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedRequest {
    pub file: String,
    pub name: String,
    pub method: String,
    pub url: String,
    pub tags: Vec<String>,
}

/// A request matches when it satisfies every supplied filter; within each filter list, any match works.
pub fn selection_matches(request: &Request, tags: &[String], request_names: &[String]) -> bool {
    let tag_ok = tags.is_empty() || request.tags.iter().any(|tag| tags.contains(tag));
    let name_ok = request_names.is_empty() || request_names.contains(&request.name);
    tag_ok && name_ok
}

fn selection_description(
    tags: &[String],
    request_names: &[String],
    request_targets: &[RequestTarget],
) -> String {
    let mut parts: Vec<String> = tags.iter().map(|tag| format!("--tag `{tag}`")).collect();
    parts.extend(
        request_names
            .iter()
            .map(|name| format!("--request `{name}`")),
    );
    parts.extend(
        request_targets
            .iter()
            .map(|target| format!("target `{}#{}`", target.file, target.index)),
    );
    parts.join(", ")
}

/// Suggest values for each filter that nothing matches.
fn selection_hint(
    parsed_files: &[RequestFile],
    options: &RunOptions,
    env_file: &BTreeMap<String, String>,
) -> Option<String> {
    let redactor = crate::hints::redactor(&options.root, env_file)?;
    let requests = || parsed_files.iter().flat_map(|file| &file.requests);
    let tags: BTreeSet<&str> = requests()
        .flat_map(|request| request.tags.iter().map(String::as_str))
        .collect();
    let names: BTreeSet<&str> = requests().map(|request| request.name.as_str()).collect();
    let mut hints = Vec::new();
    let mut all_known = true;
    for (kind, typed, known) in [
        ("tag", &options.tags, &tags),
        ("request", &options.request_names, &names),
    ] {
        let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
        if typed.is_empty() || typed.iter().any(|value| known.contains(value)) {
            continue;
        }
        all_known = false;
        hints.extend(crate::hints::suggest(kind, &typed, known, &redactor));
    }
    if all_known && options.request_targets.is_empty() {
        return Some("each filter matches a request, but no request matches both".to_string());
    }
    (!hints.is_empty()).then(|| hints.join("; "))
}

fn expand_file_dependencies(
    parsed_files: &[RequestFile],
    file_idx: usize,
    selected: &BTreeSet<usize>,
    columns: &BTreeSet<String>,
) -> Result<BTreeSet<usize>, String> {
    let file = &parsed_files[file_idx];
    let mut needed = selected.clone();
    let mut processed = BTreeSet::new();
    let mut queue: std::collections::VecDeque<usize> = selected.iter().copied().collect();
    while let Some(index) = queue.pop_front() {
        if !processed.insert(index) {
            continue;
        }
        let request = &file.requests[index - 1];
        for name in request_requires(request, &file.file_vars) {
            if columns.contains(&name) {
                continue;
            }
            let providers: Vec<usize> = file
                .requests
                .iter()
                .enumerate()
                .filter_map(|(offset, candidate)| {
                    request_provides(candidate)
                        .contains(&name)
                        .then_some(offset + 1)
                })
                .collect();
            if let Some(&earlier) = providers.iter().filter(|provider| **provider < index).max() {
                if needed.insert(earlier) {
                    queue.push_back(earlier);
                }
                continue;
            }
            if providers.contains(&index) {
                return Err(format!(
                    "cannot resolve dependency `{{{{{name}}}}}` for request `{}` (#{index}) in `{}`: a request cannot consume a capture it produces itself (cycle); fix the dependency",
                    request.name, file.path
                ));
            }
            if let Some(&later) = providers.first() {
                let producer = &file.requests[later - 1];
                return Err(format!(
                    "cannot resolve dependency `{{{{{name}}}}}` for request `{}` (#{index}) in `{}`: capture producer `{}` (#{later}) only occurs later in the file (dependency ordering conflict or cycle); --with-deps only prepends earlier requests — reorder the requests so the producer runs first",
                    request.name, file.path, producer.name
                ));
            }
            for (other_idx, other) in parsed_files.iter().enumerate() {
                if other_idx == file_idx {
                    continue;
                }
                for (offset, candidate) in other.requests.iter().enumerate() {
                    if request_provides(candidate).contains(&name) {
                        return Err(format!(
                            "cannot resolve dependency `{{{{{name}}}}}` for request `{}` (#{index}) in `{}`: it is captured by `{}` (#{}) in another file `{}`; dependency captures do not cross file boundaries and --with-deps only pulls earlier requests from the same file — run the producing request explicitly or move it before this request in the same file",
                            request.name,
                            file.path,
                            candidate.name,
                            offset + 1,
                            other.path
                        ));
                    }
                }
            }
            // No capture producer anywhere: treat it as an external environment/config variable.
        }
    }
    Ok(needed)
}

/// Keep only the selected requests. `columns` are `--data` columns, which like file variables are not
/// dependencies.
pub(crate) fn select_requests(
    parsed_files: &mut [RequestFile],
    options: &RunOptions,
    env_file: &BTreeMap<String, String>,
    columns: &BTreeSet<String>,
) -> Result<Vec<String>, RunFailure> {
    let filters_active = !options.tags.is_empty()
        || !options.request_names.is_empty()
        || !options.request_targets.is_empty();
    if !filters_active {
        return Ok(Vec::new());
    }
    let selected: Vec<BTreeSet<usize>> = parsed_files
        .iter()
        .map(|file| {
            file.requests
                .iter()
                .enumerate()
                .filter_map(|(offset, request)| {
                    let index = offset + 1;
                    let target_ok = options.request_targets.is_empty()
                        || options
                            .request_targets
                            .iter()
                            .any(|target| target.file == file.path && target.index == index);
                    (target_ok && selection_matches(request, &options.tags, &options.request_names))
                        .then_some(index)
                })
                .collect()
        })
        .collect();
    let total: usize = selected.iter().map(BTreeSet::len).sum();
    if total == 0 {
        let message = format!(
            "no requests match selection: {}",
            selection_description(
                &options.tags,
                &options.request_names,
                &options.request_targets
            )
        );
        let hint = selection_hint(parsed_files, options, env_file);
        return Err(RunFailure::config(message, hint));
    }
    let mut expanded = selected.clone();
    let mut warnings = Vec::new();
    if options.with_deps {
        for file_idx in 0..parsed_files.len() {
            expanded[file_idx] =
                expand_file_dependencies(parsed_files, file_idx, &selected[file_idx], columns)
                    .map_err(RunFailure::Config)?;
        }
        for (file_idx, file) in parsed_files.iter().enumerate() {
            for index in expanded[file_idx].difference(&selected[file_idx]) {
                let request = &file.requests[index - 1];
                if let Some(reason) = mutation_reason(request) {
                    warnings.push(format!(
                        "dependency expansion added potentially mutating request `{}` ({reason}) in `{}`",
                        request.name, file.path
                    ));
                }
            }
        }
    }
    for (file_idx, file) in parsed_files.iter_mut().enumerate() {
        let needed = &expanded[file_idx];
        let mut index = 0;
        file.requests.retain(|_| {
            index += 1;
            needed.contains(&index)
        });
    }
    Ok(warnings)
}

pub(crate) fn visit_selected(
    path: &Path,
    tags: &[String],
    request_names: &[String],
    no_ignore: bool,
    mut visit: impl FnMut(&str, usize, &BTreeMap<String, String>, &Request),
) -> Result<(), RunFailure> {
    let sources = if path == Path::new("-") {
        vec![(INLINE_FILE_NAME.to_string(), None)]
    } else {
        collect_http_files_with(path, no_ignore)?
            .into_iter()
            .map(|path| (normalize_display_path(&path), Some(path)))
            .collect()
    };
    for (display, path) in sources {
        let content = match path {
            Some(path) => fs::read_to_string(&path),
            None => std::io::read_to_string(std::io::stdin().lock()),
        }
        .map_err(|e| RunFailure::Config(format!("failed to read `{display}`: {e}")))?;
        let file = crate::parser::parse_str(&display, &content)?;
        for (offset, request) in file.requests.iter().enumerate() {
            if selection_matches(request, tags, request_names) {
                visit(&display, offset + 1, &file.file_vars, request);
            }
        }
    }
    Ok(())
}
