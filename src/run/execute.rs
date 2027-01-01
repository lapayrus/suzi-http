//! Run entry points, per-request execution, and dry runs.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use super::assertions::{evaluate_response, resolve_assertions};
use super::body::{BodyMode, resolve_request};
use super::charset::decode_body;
use super::client::{
    ClientIdentity, build_client, load_cacerts, load_client_identity, resolve_client_identity_paths,
};
use super::data::{self, Row};
use super::describe::{for_each_request_template, request_provides, request_requires};
use super::discovery::{collect_http_files_with, confine_path_to_root, normalize_display_path};
use super::download::{download_destination, resolved_path_key};
use super::fixtures::{
    Fixture, Recording, ensure_fixture_dir, raw_fixtures, recording_from_result, replay_response,
    scrubbed_fixtures, validate_fixture_keys, validate_replay_dir, write_fixtures,
};
use super::grpc::Channel;
use super::oauth::{
    CachedOAuthGrant, CachedOAuthToken, apply_oauth, cached_grant_from_session,
    session_grant_from_cached,
};
use super::options::{INLINE_FILE_NAME, RunOptions};
use super::queue::run_queue;
use super::results::{
    DryRunRequest, RecordedResponse, RequestResult, RunFailure, RunOutput, ShownStep, StreamSink,
    Summary,
};
use super::select::select_requests;
use super::snapshot;
use super::stream::StreamMode;
use super::timing::HttpClient;
use super::transport::run_live_resolved;
use super::websocket;
use crate::coverage::Contract;
use crate::output::BodyLimit;
use crate::parser::{FormPart, GRPC, OAuthGrant, Request, RequestFile, Step};
use crate::redact::Findings;
use crate::secrets;
use crate::vars::Vars;

/// Run `.http` source held in `options.inline_source`; relative file directives resolve from the root.
pub fn run_inline(
    options: &RunOptions,
    is_cancelled: impl Fn() -> bool + Sync,
) -> Result<RunOutput, RunFailure> {
    let path = options.root.join(INLINE_FILE_NAME);
    run_file_groups_with_cancel(
        vec![(INLINE_FILE_NAME.to_string(), path)],
        options,
        is_cancelled,
    )
}

/// Run a file or directory path.
pub fn run_path(path: &Path, options: &RunOptions) -> Result<RunOutput, RunFailure> {
    let paths = collect_http_files_with(path, options.no_ignore)?;
    let files: Vec<(String, PathBuf)> = paths
        .into_iter()
        .map(|p| {
            let display = normalize_display_path(&p);
            (display, p)
        })
        .collect();
    run_file_groups(files, options)
}

fn vars_for<'a>(
    store: &'a BTreeMap<String, String>,
    config_vars: &'a BTreeMap<String, String>,
    env_file: &'a BTreeMap<String, String>,
    keyring_root: Option<&'a Path>,
    command_backend: Option<secrets::CommandBackend<'a>>,
    captures: &'a BTreeMap<String, String>,
    file_vars: &'a BTreeMap<String, String>,
) -> Vars<'a> {
    let vars = Vars::new(captures, file_vars, store)
        .with_config_vars(config_vars)
        .with_env_file(env_file);
    let vars = match keyring_root {
        Some(root) => vars.with_keyring_root(root),
        None => vars,
    };
    match command_backend {
        Some(backend) => vars.with_command_backend(backend),
        None => vars,
    }
}

struct ExecutionContext<'a> {
    options: &'a RunOptions,
    store: &'a BTreeMap<String, String>,
    config_vars: &'a BTreeMap<String, String>,
    policy: &'a crate::policy::Policy,
    env_file: &'a BTreeMap<String, String>,
    keyring_root: Option<&'a Path>,
    secret_commands: Option<&'a BTreeMap<String, Vec<String>>>,
    command_cache: &'a secrets::CommandSecretCache,
    timeout_secs: u64,
    cacerts: &'a [reqwest::Certificate],
    client_identity: Option<&'a ClientIdentity>,
    record_fixtures: bool,
    replay_dir: Option<&'a Path>,
    contract: Option<&'a Contract>,
    confine: bool,
    stream_sink: Option<&'a StreamSink>,
    body_limit: BodyLimit,
    is_cancelled: &'a (dyn Fn() -> bool + Sync),
}

impl ExecutionContext<'_> {
    fn command_backend(&self) -> Option<secrets::CommandBackend<'_>> {
        self.secret_commands
            .map(|commands| secrets::CommandBackend {
                commands,
                cache: self.command_cache,
            })
    }
}

struct RequestState {
    captures: BTreeMap<String, String>,
    known_values: Findings,
    sensitive_literals: BTreeSet<String>,
    token_cache: BTreeMap<String, CachedOAuthToken>,
    cookie_jar: Arc<crate::session::SessionCookieJar>,
    client: Option<HttpClient>,
}

impl RequestState {
    fn isolated(known_values: Findings) -> Self {
        Self {
            captures: BTreeMap::new(),
            known_values,
            sensitive_literals: BTreeSet::new(),
            token_cache: BTreeMap::new(),
            cookie_jar: Arc::new(crate::session::SessionCookieJar::new()),
            client: None,
        }
    }

    /// Forget everything the previous request learned, keeping only its open connections.
    fn reset(&mut self, known_values: Findings) {
        self.captures.clear();
        self.token_cache.clear();
        self.cookie_jar.clear();
        self.known_values = known_values;
    }

    /// State for the next `--data` row: nothing carries over but open connections and, for
    /// redaction, known values. `reuse` is false when a request got no response: reqwest may still
    /// be finishing it, and a late `Set-Cookie` would land in the next row's jar.
    fn next_row(mut self, reuse: bool) -> Self {
        let known_values = std::mem::take(&mut self.known_values);
        if !reuse {
            return Self::isolated(known_values);
        }
        self.reset(known_values);
        self
    }
}

/// What a finished request hands to the requests that depend on it in a parallel run.
struct Handoff {
    captures: BTreeMap<String, String>,
    cookies: Vec<crate::session::ReceivedCookie>,
    known_values: Findings,
    sensitive_literals: BTreeSet<String>,
}

/// Warnings for assertions with variables that will not replay like the live response. They are
/// resolved and evaluated as a replay does: with captures taken from the scrubbed fixtures.
fn template_replay_warnings<'a>(
    ctx: &ExecutionContext<'_>,
    replays: impl Iterator<Item = (&'a RequestFile, &'a Request, &'a RequestResult, &'a Fixture)>,
) -> Result<Vec<String>, RunFailure> {
    let mut captures = BTreeMap::new();
    let mut warnings = Vec::new();
    for (file, request, live, fixture) in replays {
        let resolved = {
            let vars = vars_for(
                ctx.store,
                ctx.config_vars,
                ctx.env_file,
                ctx.keyring_root,
                ctx.command_backend(),
                &captures,
                &file.file_vars,
            );
            // Left unresolved, for example without a capture, they fail, as the request then does.
            let mut sent_secrets = BTreeSet::new();
            resolve_assertions(request, &vars, &mut Findings::new(), &mut sent_secrets)
                .unwrap_or(Cow::Borrowed(request))
        };
        let replayed = if let Some(exchange) = &fixture.websocket {
            let mut headers = fixture.headers.clone();
            let (_, replayed, _) = websocket::replay(
                exchange,
                fixture.status,
                &mut headers,
                &resolved,
                &mut captures,
                &mut Findings::new(),
            );
            // Results of the steps come before those of the assertions.
            let steps = replayed
                .len()
                .saturating_sub(request.directives.assertions.len());
            replayed.into_iter().skip(steps).collect()
        } else {
            let raw = fixture.raw_body().map_err(RunFailure::Config)?;
            let (replayed, _) = evaluate_response(
                fixture.status,
                &decode_body(&raw, &fixture.headers, []),
                &fixture.headers,
                // A replay has no real duration, which says nothing about placeholders.
                live.duration_ms,
                &resolved.directives,
                &mut captures,
                &mut Findings::new(),
            );
            replayed
        };
        let live_steps = live
            .assertions
            .len()
            .saturating_sub(request.directives.assertions.len());
        let changed: Vec<String> = request
            .directives
            .assertions
            .iter()
            .zip(live.assertions.iter().skip(live_steps).zip(&replayed))
            .filter(|(assertion, (live, replayed))| {
                assertion.template().is_some() && live.passed != replayed.passed
            })
            .map(|(assertion, _)| format!("`@assert {}`", assertion.expr))
            .collect();
        if !changed.is_empty() {
            warnings.push(format!(
                "fixture for `{}` will replay differently, because it has placeholders for secrets and captured values: {}; `--record-raw` keeps the real values",
                request.name,
                changed.join(", ")
            ));
        }
    }
    Ok(warnings)
}

/// For each request, every earlier request it depends on, directly or through another one.
///
/// A request depends on all earlier producers of a name it uses, not just the nearest: when the
/// nearest fails to capture, a sequential run still uses the older value. Names that are also file
/// variables count, because captures take precedence over them.
///
/// `tasks` holds one pass over the selection, repeated for each of `rows` rows; rows never depend on
/// each other.
fn capture_dependencies(tasks: &[(&RequestFile, &Request)], rows: usize) -> Vec<BTreeSet<usize>> {
    let no_file_vars = BTreeMap::new();
    let mut producers: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut needs: Vec<BTreeSet<usize>> = Vec::with_capacity(tasks.len());
    for (index, (_, request)) in tasks.iter().enumerate() {
        let mut own = BTreeSet::new();
        for name in request_requires(request, &no_file_vars) {
            for &producer in producers.get(&name).into_iter().flatten() {
                if own.insert(producer) {
                    own.extend(&needs[producer]);
                }
            }
        }
        needs.push(own);
        for name in request_provides(request) {
            producers.entry(name).or_default().push(index);
        }
    }
    (0..rows)
        .flat_map(|row| {
            let first = row * tasks.len();
            needs
                .iter()
                .map(move |own| own.iter().map(|need| first + need).collect())
        })
        .collect()
}

fn ensure_client(
    client: &mut Option<HttpClient>,
    timeout_secs: u64,
    cacerts: &[reqwest::Certificate],
    client_identity: Option<&ClientIdentity>,
    cookie_jar: &Arc<crate::session::SessionCookieJar>,
) -> Result<(), RunFailure> {
    if client.is_none() {
        *client = Some(build_client(
            timeout_secs,
            cacerts,
            client_identity,
            cookie_jar,
        )?);
    }
    Ok(())
}

type ExecutedRequest = (RequestResult, Option<RecordedResponse>, Vec<String>);

/// Flag a response nobody asserted on, and fail it on 4xx/5xx when the caller opted in.
fn mark_unasserted(result: &mut RequestResult, request: &Request, options: &RunOptions) {
    let Some(response) = &result.response else {
        return;
    };
    let no_assertions = request.has_no_assertions();
    let snapshot = request.directives.snapshot.is_some();
    result.unasserted = no_assertions && !snapshot;
    // Updating a snapshot accepts any response, so it does not judge the status either.
    let unjudged = no_assertions && (!snapshot || options.update_snapshots);
    let (failed, status) = if request.method == GRPC {
        let shown = crate::grpc::shown_status(response.status);
        (response.status != crate::grpc::OK, shown)
    } else {
        (response.status >= 400, response.status.to_string())
    };
    if options.fail_on_status && unjudged && result.error.is_none() && failed {
        result.error = Some(format!(
            "unexpected status {status} (fail-on-status is set and the request has no assertions)"
        ));
    }
}

fn execute_request(
    ctx: &ExecutionContext<'_>,
    file: &RequestFile,
    request: &Request,
    row: Option<&Row>,
    state: &mut RequestState,
) -> Result<ExecutedRequest, RunFailure> {
    let base = state.known_values.rules().clone();
    if !request.directives.redactions.is_empty() {
        let active = Arc::new(
            base.with_directives(&request.directives.redactions)
                .map_err(|problem| {
                    RunFailure::Config(format!("request `{}`: {problem}", request.name))
                })?,
        );
        state.known_values.set_rules(active);
    }
    let result = execute_request_inner(ctx, file, request, row, state);
    state.known_values.set_rules(base);
    result
}

#[allow(clippy::too_many_arguments)]
fn execute_request_inner(
    ctx: &ExecutionContext<'_>,
    file: &RequestFile,
    request: &Request,
    row: Option<&Row>,
    state: &mut RequestState,
) -> Result<ExecutedRequest, RunFailure> {
    let options = ctx.options;
    let scoped = row.map(|row| row.scope(file, &options.var_overrides));
    let file = scoped.as_ref().unwrap_or(file);
    let row = row.map(|row| row.number);
    let row_sink = row.and_then(|row| Some(ctx.stream_sink?.for_row(row)));
    let mut recorded_auth_values: Vec<String> = Vec::new();
    let (mut result, raw_body) = if let Some(replay_dir) = ctx.replay_dir {
        let (resolved, fatal) = {
            let vars = vars_for(
                ctx.store,
                ctx.config_vars,
                ctx.env_file,
                ctx.keyring_root,
                ctx.command_backend(),
                &state.captures,
                &file.file_vars,
            );
            let resolved = resolve_request(
                request,
                &file.base_dir,
                &vars,
                &mut state.known_values,
                BodyMode::Replay,
            );
            (resolved, vars.fatal_error())
        };
        if let Some(message) = fatal {
            return Err(RunFailure::Config(message));
        }
        match resolved {
            Ok((resolved, request)) => (
                replay_response(
                    file,
                    &request,
                    resolved,
                    replay_dir,
                    &mut state.captures,
                    &mut state.known_values,
                ),
                None,
            ),
            Err((err, url)) => (failure_result(&file.path, request, url, err), None),
        }
    } else if options.dry_run {
        let (result, fatal) = {
            let vars = vars_for(
                ctx.store,
                ctx.config_vars,
                ctx.env_file,
                ctx.keyring_root,
                ctx.command_backend(),
                &state.captures,
                &file.file_vars,
            );
            let result = run_dry(
                file,
                request,
                &vars,
                &mut state.known_values,
                &mut state.sensitive_literals,
                ctx.policy,
            );
            (result, vars.fatal_error())
        };
        if let Some(message) = fatal {
            return Err(RunFailure::Config(message));
        }
        (result, None)
    } else {
        let (prepared, fatal) = {
            let vars = vars_for(
                ctx.store,
                ctx.config_vars,
                ctx.env_file,
                ctx.keyring_root,
                ctx.command_backend(),
                &state.captures,
                &file.file_vars,
            );
            let prepared = match resolve_request(
                request,
                &file.base_dir,
                &vars,
                &mut state.known_values,
                BodyMode::Live,
            ) {
                Ok((mut resolved, request)) => {
                    state
                        .sensitive_literals
                        .extend(resolved.sensitive_literals.iter().cloned());
                    if let Some(directive) = request.directives.token_directive.as_ref()
                        && !resolved
                            .headers
                            .iter()
                            .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                    {
                        super::oauth::collect_directive_credentials(
                            directive,
                            &vars,
                            &mut state.known_values,
                            &mut state.sensitive_literals,
                        );
                    }
                    if let Err(err) =
                        ctx.policy
                            .check(&resolved.url, &request.method, &resolved.secrets)
                    {
                        Err((err, resolved.url))
                    } else {
                        ensure_client(
                            &mut state.client,
                            ctx.timeout_secs,
                            ctx.cacerts,
                            ctx.client_identity,
                            &state.cookie_jar,
                        )?;
                        let oauth_client = state.client.as_ref().expect("client built");
                        let session_result = match request.directives.token_directive.as_ref() {
                            Some(directive) => apply_oauth(
                                directive,
                                &mut resolved,
                                &vars,
                                oauth_client,
                                &state.cookie_jar,
                                Duration::from_secs(
                                    request.directives.timeout.unwrap_or(ctx.timeout_secs),
                                ),
                                &mut state.token_cache,
                                &mut state.known_values,
                                &mut state.sensitive_literals,
                                options.no_browser,
                                options.oauth_login_timeout_secs,
                                ctx.policy,
                                ctx.client_identity.is_some(),
                            ),
                            None => Ok(None),
                        };
                        match session_result {
                            Ok(session) => {
                                resolved.sensitive |= session.is_some();
                                resolved.other_sensitive |= session.is_some();
                                Ok((resolved, session, request))
                            }
                            Err(err) => Err((err, resolved.url)),
                        }
                    }
                }
                Err(err) => Err(err),
            };
            (prepared, vars.fatal_error())
        };
        if let Some(message) = fatal {
            return Err(RunFailure::Config(message));
        }
        match prepared {
            Ok((resolved, _, request)) if request.steps.is_some() => {
                recorded_auth_values = resolved.auth_values.clone();
                let connect = websocket::ConnectOptions {
                    timeout_secs: ctx.timeout_secs,
                    cacerts: ctx.cacerts,
                    identity: ctx.client_identity,
                    cookie_jar: &state.cookie_jar,
                    is_cancelled: ctx.is_cancelled,
                };
                let (result, complete, recorded) = websocket::run_live(
                    file,
                    &request,
                    resolved,
                    &connect,
                    &mut state.captures,
                    &mut state.known_values,
                )?;
                (
                    result,
                    (complete && ctx.record_fixtures).then_some(recorded),
                )
            }
            Ok((mut resolved, session, request)) => {
                recorded_auth_values = resolved.auth_values.clone();
                // Transport-level credentials are sensitive even when the request template has
                // no explicit secret: reqwest may attach a client identity.
                if ctx.client_identity.is_some() {
                    resolved.sensitive = true;
                    resolved.other_sensitive = true;
                }
                let session_sensitive = session.is_some();
                ensure_client(
                    &mut state.client,
                    ctx.timeout_secs,
                    ctx.cacerts,
                    ctx.client_identity,
                    &state.cookie_jar,
                )?;
                let target_client = state.client.as_ref().expect("client built");
                let session_client = session_sensitive.then_some(&**target_client);
                let stream_mode = if request.directives.download.is_some() {
                    StreamMode::Off
                } else if request.directives.stream {
                    StreamMode::Required
                } else if options.stream {
                    StreamMode::Auto
                } else {
                    StreamMode::Off
                };
                let channel = if request.method == GRPC {
                    Some(Channel::new(
                        ctx.timeout_secs,
                        ctx.cacerts,
                        ctx.client_identity,
                        ctx.is_cancelled,
                    )?)
                } else {
                    None
                };
                run_live_resolved(
                    file,
                    &request,
                    resolved,
                    target_client,
                    session_client,
                    session,
                    &state.cookie_jar,
                    &mut state.token_cache,
                    &mut state.captures,
                    &mut state.known_values,
                    &state.sensitive_literals,
                    ctx.policy,
                    ctx.timeout_secs,
                    &options.root,
                    ctx.record_fixtures,
                    ctx.confine,
                    channel.as_ref(),
                    stream_mode,
                    row_sink.as_ref().or(ctx.stream_sink),
                    ctx.is_cancelled,
                )?
            }
            Err((err, url)) => (failure_result(&file.path, request, url, err), None),
        }
    };
    result.row = row;
    mark_unasserted(&mut result, request, options);
    if let Some(contract) = ctx.contract {
        contract.check(file, request, &mut result);
    }
    // A snapshot compares the whole body at the end of the run.
    if request.directives.snapshot.is_none()
        && let Some(response) = &mut result.response
    {
        response.cut_body(ctx.body_limit);
    }
    Ok((result, raw_body, recorded_auth_values))
}

/// Run explicit `(display_path, filesystem_path)` groups. Parses every file before any send.
pub fn run_file_groups(
    files: Vec<(String, PathBuf)>,
    options: &RunOptions,
) -> Result<RunOutput, RunFailure> {
    run_file_groups_with_cancel(files, options, || false)
}

/// Like [`run_file_groups`], checking `is_cancelled` before each live/dry/replay request.
pub fn run_file_groups_with_cancel(
    files: Vec<(String, PathBuf)>,
    options: &RunOptions,
    is_cancelled: impl Fn() -> bool + Sync,
) -> Result<RunOutput, RunFailure> {
    let confine = options.confine_paths_to_root;
    let confine_option = |path: &Path, label: &str| -> Result<PathBuf, RunFailure> {
        if confine {
            confine_path_to_root(&options.root, path, label).map_err(RunFailure::Config)
        } else {
            Ok(path.to_path_buf())
        }
    };
    let config_path = match options.config.as_deref() {
        Some(path) => Some(confine_option(path, "--config")?),
        None => None,
    };
    let config = crate::config::load_with_discovery(
        config_path.as_deref(),
        &options.root,
        options.env.as_deref(),
        options.discover_config,
        confine,
    )
    .map_err(|message| {
        let hint = crate::config::environment_hint(
            &message,
            config_path.as_deref(),
            &options.root,
            options.env.as_deref(),
            options.discover_config,
            confine,
        );
        RunFailure::config(message, hint)
    })?;
    let record = match options.record.as_deref() {
        Some(dir) => Some(confine_option(dir, "--record")?),
        None => None,
    };
    let replay = match options.replay.as_deref() {
        Some(dir) => Some(confine_option(dir, "--replay")?),
        None => None,
    };
    let contract = match options.spec.as_deref() {
        Some(path) => Some(
            Contract::load(&confine_option(path, "--spec")?)
                .map_err(|err| RunFailure::Config(err.message))?,
        ),
        None => None,
    };
    let data = match options.data.as_deref() {
        Some(path) => {
            Some(data::load(&confine_option(path, "--data")?).map_err(RunFailure::Config)?)
        }
        None => None,
    };
    let secret_backend = config.secret_backend;
    let command_cache = secrets::CommandSecretCache::new(BTreeMap::new());
    let mut redaction_rules = config.redaction.clone();
    if let Some(extra) = options.extra_redaction.as_ref() {
        redaction_rules = redaction_rules
            .with_raw(extra, false)
            .map_err(|problem| RunFailure::Config(format!("invalid redact rules: {problem}")))?;
    }
    let body_limit = options
        .body_limit_override
        .or(config.body_limit)
        .unwrap_or_default();
    let timeout_secs = options
        .timeout_override
        .or(config.timeout_secs)
        .unwrap_or(options.timeout_secs);
    if timeout_secs == 0 {
        return Err(RunFailure::Config(
            "timeout must be greater than 0 seconds".to_string(),
        ));
    }
    if std::time::Instant::now()
        .checked_add(Duration::from_secs(timeout_secs))
        .is_none()
    {
        return Err(RunFailure::Config("timeout is too large".to_string()));
    }
    let session_name = options.session_override.clone().or(config.session.clone());
    if let Some(name) = session_name.as_deref()
        && !crate::session::is_valid_name(name)
    {
        return Err(RunFailure::Config(crate::session::invalid_name_message(
            name,
        )));
    }
    if data.is_some() {
        let conflict = if session_name.is_some() {
            Some(
                "sessions (`--session` or `[defaults] session`): cookies must not pass between rows",
            )
        } else if record.is_some() {
            Some("--record: rows would overwrite each other's fixtures")
        } else if replay.is_some() {
            Some("--replay: fixtures do not belong to a row")
        } else {
            None
        };
        if let Some(conflict) = conflict {
            return Err(RunFailure::Config(format!(
                "--data cannot be combined with {conflict}"
            )));
        }
    }
    let live_session = !options.dry_run && replay.is_none();
    let client_identity_paths = resolve_client_identity_paths(options, &config)?;
    let client_identity_paths = match client_identity_paths {
        Some((cert, key)) => Some((
            confine_option(&cert, "--client-cert")?,
            confine_option(&key, "--client-key")?,
        )),
        None => None,
    };
    let policy = config.policy;
    if record.is_some() && replay.is_some() {
        return Err(RunFailure::Config(
            "--record and --replay cannot be combined".to_string(),
        ));
    }
    if replay.is_some() && options.dry_run {
        return Err(RunFailure::Config(
            "--replay and --dry-run cannot be combined".to_string(),
        ));
    }
    if options.update_snapshots {
        if options.dry_run {
            return Err(RunFailure::Config(
                "--update-snapshots and --dry-run cannot be combined".to_string(),
            ));
        }
        if let Some(environment) = policy.read_only_environment.as_deref() {
            return Err(RunFailure::Config(format!(
                "update_snapshots writes files and is blocked: environment `{environment}` is read-only ([policy.environments.{environment}] read_only = true); select another environment or omit --update-snapshots"
            )));
        }
        if options.mutation_guard {
            return Err(RunFailure::Config(
                "update_snapshots writes files and is blocked; pass allow_mutating=true"
                    .to_string(),
            ));
        }
    }
    if let Some(dir) = &replay {
        validate_replay_dir(dir)?;
    }
    let env_file_path = options
        .env_file_override
        .clone()
        .or(config.env_file)
        .or_else(|| options.env_file.clone());
    let env_file = match env_file_path {
        Some(path) => {
            let path = confine_option(&path, "--env-file")?;
            let display = normalize_display_path(&path);
            let content = fs::read_to_string(&path).map_err(|e| {
                RunFailure::Config(format!("failed to read env file `{display}`: {e}"))
            })?;
            crate::vars::parse_env_file(&display, &content).map_err(RunFailure::Config)?
        }
        None => BTreeMap::new(),
    };
    let cacert_path = options
        .cacert_override
        .clone()
        .or(config.cacert)
        .or_else(|| options.cacert.clone());
    let cacert_path = match cacert_path {
        Some(path) => Some(confine_option(&path, "--cacert")?),
        None => None,
    };
    let cacerts = if replay.is_some() {
        Vec::new()
    } else {
        match &cacert_path {
            Some(path) => load_cacerts(path)?,
            None => Vec::new(),
        }
    };
    let client_identity = if replay.is_some() {
        None
    } else {
        match client_identity_paths.as_ref() {
            Some((cert_path, key_path)) => Some(load_client_identity(cert_path, key_path)?),
            None => None,
        }
    };
    let config_vars = config.env_vars;
    let secret_commands = match secret_backend {
        crate::config::SecretBackend::Command => Some(config.secret_commands),
        _ => None,
    };

    // Read and parse all files up front so parse errors abort before any request is sent.
    let mut parsed_files = Vec::with_capacity(files.len());
    for (display, path) in files {
        let content = match &options.inline_source {
            Some(source) => source.clone(),
            None => fs::read_to_string(&path)
                .map_err(|e| RunFailure::Config(format!("failed to read `{display}`: {e}")))?,
        };
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let mut file = crate::parser::parse_str_at(&display, &base_dir, &content)?;
        file.file_vars.extend(options.var_overrides.clone());
        parsed_files.push(file);
    }

    for file in &parsed_files {
        for request in &file.requests {
            if request.directives.stream && request.directives.download.is_some() {
                return Err(RunFailure::Config(format!(
                    "request `{}` cannot combine @stream with @download",
                    request.name
                )));
            }
        }
    }

    let no_columns = BTreeSet::new();
    let columns = data.as_ref().map_or(&no_columns, |data| &data.columns);
    let mut warnings = select_requests(&mut parsed_files, options, &env_file, columns)?;
    // One pass over the selection per row; without `--data`, a single pass that belongs to no row.
    let rows: Vec<Option<&Row>> = match &data {
        Some(data) => data.rows.iter().map(Some).collect(),
        None => vec![None],
    };
    if data.is_some()
        && let Some(request) = parsed_files
            .iter()
            .flat_map(|file| &file.requests)
            .find(|request| request.directives.download.is_some())
    {
        return Err(RunFailure::Config(format!(
            "--data cannot run request `{}` with @download: every row would write the same file",
            request.name
        )));
    }

    if options.jobs == 0 {
        return Err(RunFailure::Config(
            "jobs must be greater than 0".to_string(),
        ));
    }
    let parallel = options.jobs > 1 && !options.fail_fast;
    if parallel {
        if session_name.is_some() {
            return Err(RunFailure::Config(
                "--jobs greater than 1 cannot be combined with sessions (`--session` or `[defaults] session`); run sequentially"
                    .to_string(),
            ));
        }
        let mut downloads: Vec<(PathBuf, String, &str, &str)> = Vec::new();
        let mut file_reads: Vec<(PathBuf, &str, &str, &str)> = Vec::new();
        for file in &parsed_files {
            for request in &file.requests {
                if request.directives.token_directive.is_some() {
                    return Err(RunFailure::Config(
                        "--jobs greater than 1 cannot run requests with `@oauth`; run sequentially"
                            .to_string(),
                    ));
                }
                for (raw_path, label) in request
                    .directives
                    .body_file
                    .as_deref()
                    .map(|path| (path, "@body-file"))
                    .into_iter()
                    .chain(
                        request
                            .directives
                            .form
                            .iter()
                            .filter_map(|part| match part {
                                FormPart::File { path, .. } => Some((path.as_str(), "@form-file")),
                                FormPart::Field { .. } => None,
                            }),
                    )
                {
                    let candidate = file.base_dir.join(raw_path);
                    let key = resolved_path_key(&candidate)
                        .map_err(|err| {
                            RunFailure::Config(format!(
                                "--jobs greater than 1: failed to resolve {label} `{raw_path}` in `{}`: {err}",
                                file.path
                            ))
                        })?;
                    file_reads.push((key, raw_path, file.path.as_str(), request.name.as_str()));
                }
                if let Some(raw_path) = request.directives.download.as_deref() {
                    let destination = download_destination(
                        &options.root,
                        raw_path,
                        options.confine_paths_to_root,
                    )
                    .map_err(|err| RunFailure::Config(format!("--jobs greater than 1: {err}")))?;
                    let display = normalize_display_path(&destination);
                    let key = resolved_path_key(&destination).map_err(|err| {
                        RunFailure::Config(format!(
                            "--jobs greater than 1: failed to resolve download destination `{display}`: {err}"
                        ))
                    })?;
                    for (previous_key, previous_display, previous_file, previous_name) in &downloads
                    {
                        if key == *previous_key {
                            return Err(RunFailure::Config(format!(
                                "--jobs greater than 1 cannot run requests with duplicate @download destination `{display}` (`{previous_name}` in `{previous_file}` and `{}` in `{}`); run sequentially",
                                request.name, file.path
                            )));
                        }
                        if key.starts_with(previous_key) || previous_key.starts_with(&key) {
                            return Err(RunFailure::Config(format!(
                                "--jobs greater than 1 cannot run requests with overlapping @download destinations `{previous_display}` (`{previous_name}` in `{previous_file}`) and `{display}` (`{}` in `{}`); run sequentially",
                                request.name, file.path
                            )));
                        }
                    }
                    downloads.push((key, display, file.path.as_str(), request.name.as_str()));
                }
            }
        }
        for (download_key, download_display, download_file, download_name) in &downloads {
            for (read_key, read_path, read_file, read_name) in &file_reads {
                if download_key.starts_with(read_key) || read_key.starts_with(download_key) {
                    return Err(RunFailure::Config(format!(
                        "--jobs greater than 1 cannot run @download destination `{download_display}` (`{download_name}` in `{download_file}`) concurrently with file input `{read_path}` (`{read_name}` in `{read_file}`); run sequentially"
                    )));
                }
            }
        }
    }

    if !options.dry_run && replay.is_none() {
        let read_only = policy.read_only_environment.as_deref();
        for file in &parsed_files {
            for request in &file.requests {
                let mutating = !request.method.eq_ignore_ascii_case("GET")
                    || request.directives.download.is_some();
                if mutating && (read_only.is_some() || options.mutation_guard) {
                    if let Some(environment) = read_only {
                        let message = if request.method.eq_ignore_ascii_case("GET") {
                            format!(
                                "live request with @download `{}` is blocked: environment `{environment}` is read-only ([policy.environments.{environment}] read_only = true); use --dry-run or select another environment",
                                request.name
                            )
                        } else {
                            format!(
                                "live non-GET request `{}` ({}) is blocked: environment `{environment}` is read-only ([policy.environments.{environment}] read_only = true); use --dry-run or select another environment",
                                request.name, request.method
                            )
                        };
                        return Err(RunFailure::Config(message));
                    }
                    let message = if request.method.eq_ignore_ascii_case("GET") {
                        format!(
                            "live request with @download `{}` is blocked; pass allow_mutating=true or use dry_run=true",
                            request.name
                        )
                    } else {
                        format!(
                            "live non-GET request `{}` ({}) is blocked; pass allow_mutating=true or use dry_run=true",
                            request.name, request.method
                        )
                    };
                    return Err(RunFailure::Config(message));
                }
                let has_auth = request
                    .headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("authorization"));
                if let Some(environment) = read_only
                    && !has_auth
                    && request.directives.auth.is_none()
                    && request
                        .directives
                        .token_directive
                        .as_ref()
                        .is_some_and(|directive| {
                            matches!(&directive.grant, OAuthGrant::Browser { .. })
                        })
                {
                    return Err(RunFailure::Config(format!(
                        "live request with OAuth token exchange `{}` is blocked: environment `{environment}` is read-only ([policy.environments.{environment}] read_only = true); use --dry-run or select another environment",
                        request.name
                    )));
                }
                if !options.allow_interactive_oauth
                    && !has_auth
                    && request.directives.auth.is_none()
                    && request
                        .directives
                        .token_directive
                        .as_ref()
                        .is_some_and(|directive| {
                            matches!(&directive.grant, OAuthGrant::Browser { .. })
                        })
                {
                    return Err(RunFailure::Config(
                        "interactive browser OAuth is disabled; pass no_browser=false to allow it"
                            .to_string(),
                    ));
                }
                if options.mutation_guard
                    && !has_auth
                    && request.directives.auth.is_none()
                    && request.directives.token_directive.is_some()
                {
                    return Err(RunFailure::Config(format!(
                        "live request with OAuth token exchange `{}` is blocked; pass allow_mutating=true or use dry_run=true",
                        request.name
                    )));
                }
            }
        }
    }

    if record.is_some() || replay.is_some() {
        validate_fixture_keys(&parsed_files)?;
    }
    if let Some(dir) = &record
        && !options.dry_run
    {
        ensure_fixture_dir(dir)?;
    }

    let file_store = match secret_backend {
        crate::config::SecretBackend::File => {
            let store_dir_absent = matches!(
                fs::symlink_metadata(options.root.join(secrets::STORE_DIR)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            );
            if options.dry_run && store_dir_absent {
                Some(BTreeMap::new())
            } else {
                Some(secrets::load_store(&options.root).map_err(RunFailure::Config)?)
            }
        }
        crate::config::SecretBackend::Keyring | crate::config::SecretBackend::Command => None,
    };
    let empty_store = BTreeMap::new();
    let store = file_store.as_ref().unwrap_or(&empty_store);
    let keyring_root =
        (secret_backend == crate::config::SecretBackend::Keyring).then_some(options.root.as_path());
    let command_backend = secret_commands
        .as_ref()
        .map(|commands| secrets::CommandBackend {
            commands,
            cache: &command_cache,
        });
    let replay_dir = replay.as_deref();
    let session_lock = match (&session_name, live_session) {
        (Some(name), true) => {
            Some(crate::session::lock(&options.root, name).map_err(RunFailure::Config)?)
        }
        _ => None,
    };
    let loaded_session = match (&session_name, live_session) {
        (Some(name), true) => {
            Some(crate::session::load(&options.root, name).map_err(RunFailure::Config)?)
        }
        _ => None,
    };
    let cookie_jar = Arc::new(match &loaded_session {
        Some(state) => crate::session::SessionCookieJar::from_cookies(state.cookies.clone()),
        None => crate::session::SessionCookieJar::new(),
    });
    let client: Option<HttpClient> = None;
    if options.dry_run && client_identity.is_some() {
        build_client(
            timeout_secs,
            &cacerts,
            client_identity.as_ref(),
            &cookie_jar,
        )?;
    }

    let captures: BTreeMap<String, String> = BTreeMap::new();
    let mut known_values = Findings::with_rules(Arc::new(redaction_rules.clone()));
    let mut token_cache: BTreeMap<String, CachedOAuthToken> = BTreeMap::new();
    if let Some(state) = &loaded_session {
        cookie_jar.add_known_values(&mut known_values);
        for (key, entry) in &state.oauth {
            if !entry.access_token.is_empty() {
                known_values.insert(entry.access_token.clone());
            }
            if let Some(refresh_token) = &entry.refresh_token
                && !refresh_token.is_empty()
            {
                known_values.insert(refresh_token.clone());
            }
            let grant = cached_grant_from_session(&entry.grant);
            match &grant {
                CachedOAuthGrant::ClientCredentials { client_secret, .. } => {
                    if !client_secret.is_empty() {
                        known_values.insert(client_secret.clone());
                    }
                }
                CachedOAuthGrant::Refreshable {
                    client_secret: Some(client_secret),
                    ..
                } => {
                    if !client_secret.is_empty() {
                        known_values.insert(client_secret.clone());
                    }
                }
                CachedOAuthGrant::Refreshable {
                    client_secret: None,
                    ..
                } => {}
            }
            token_cache.insert(
                key.clone(),
                CachedOAuthToken {
                    access_token: entry.access_token.clone(),
                    expires_at: entry.expires_at,
                    refresh_token: entry.refresh_token.clone(),
                    server_refresh_token: entry.refresh_token.is_some(),
                    token_url: entry.token_url.clone(),
                    grant,
                },
            );
        }
    }
    let suppress_incremental_stream = parsed_files
        .iter()
        .flat_map(|file| &file.requests)
        .any(|request| !request.directives.captures.is_empty());
    let stream_sink = (!suppress_incremental_stream)
        .then_some(options.stream_sink.as_ref())
        .flatten();
    let scrub_record = record.is_some() && !options.record_raw;
    let mut secret_values = Findings::with_rules(Arc::new(redaction_rules.clone()));
    if (scrub_record
        || options.stream
        || parsed_files
            .iter()
            .flat_map(|file| &file.requests)
            .any(|request| request.directives.stream))
        && !options.dry_run
        && replay_dir.is_none()
    {
        // Preload secrets referenced anywhere in the selected requests so an early
        // stream event cannot print a value that a later request resolves, and a fixture has
        // no secret of a request that `--fail-fast` skipped.
        let empty_captures: BTreeMap<String, String> = BTreeMap::new();
        let passes = rows
            .iter()
            .flat_map(|row| parsed_files.iter().map(move |file| (row, file)));
        for (row, file) in passes {
            let scoped = row.map(|row| row.scope(file, &options.var_overrides));
            let file_vars = &scoped.as_ref().unwrap_or(file).file_vars;
            let vars = vars_for(
                store,
                &config_vars,
                &env_file,
                keyring_root,
                command_backend,
                &empty_captures,
                file_vars,
            );
            for request in &file.requests {
                for_each_request_template(request, |input| {
                    for (start, end) in crate::parser::template_ranges(input) {
                        let expr = &input[start..end];
                        let refs = crate::vars::template_refs(expr);
                        if !refs.iter().any(|(name, secret)| {
                            *secret || (!*secret && redaction_rules.redacts_variable(name))
                        }) {
                            continue;
                        }
                        let _ = vars.resolve(expr, &mut secret_values);
                        for (name, secret) in refs {
                            if secret {
                                let _ = secrets::resolve_secret_with_backends(
                                    &name,
                                    store,
                                    Some(&env_file),
                                    keyring_root,
                                    command_backend,
                                    &mut secret_values,
                                );
                            }
                        }
                    }
                });
            }
        }
        known_values.merge(&secret_values);
    }
    let mut state = RequestState {
        captures,
        known_values,
        sensitive_literals: BTreeSet::new(),
        token_cache,
        cookie_jar,
        client,
    };
    let ctx = ExecutionContext {
        options,
        store,
        config_vars: &config_vars,
        policy: &policy,
        env_file: &env_file,
        keyring_root,
        secret_commands: secret_commands.as_ref(),
        command_cache: &command_cache,
        timeout_secs,
        cacerts: &cacerts,
        client_identity: client_identity.as_ref(),
        record_fixtures: record.is_some() && !options.dry_run && replay_dir.is_none(),
        replay_dir,
        contract: contract.as_ref(),
        confine,
        stream_sink,
        body_limit,
        is_cancelled: &is_cancelled,
    };
    let mut results: Vec<RequestResult> = Vec::new();
    let mut recordings: Vec<Recording<'_>> = Vec::new();
    // Position in the run of each recording.
    let mut recorded: Vec<usize> = Vec::new();
    let mut stopped = false;

    if parallel {
        let jobs = usize::try_from(options.jobs).unwrap_or(usize::MAX);
        let tasks: Vec<(&RequestFile, &Request)> = parsed_files
            .iter()
            .flat_map(|file| file.requests.iter().map(move |request| (file, request)))
            .collect();
        let known_seed = state.known_values.clone();
        let needs = capture_dependencies(&tasks, rows.len());
        let handoffs: Vec<OnceLock<Handoff>> = needs.iter().map(|_| OnceLock::new()).collect();
        // Each worker keeps its clients, and so its connections, between requests; everything else
        // is reset, then filled with the captures and cookies of the requests this one depends on.
        // Applying them in run order makes the result independent of worker timing.
        let outcomes = run_queue(
            &needs,
            jobs,
            &is_cancelled,
            |reuse: &mut Option<RequestState>, index| {
                let (file, request) = tasks[index % tasks.len()];
                let row = rows[index / tasks.len()];
                let mut state = match reuse.take() {
                    Some(mut state) => {
                        state.reset(known_seed.clone());
                        state
                    }
                    None => RequestState::isolated(known_seed.clone()),
                };
                for handoff in needs[index].iter().filter_map(|need| handoffs[*need].get()) {
                    state.captures.extend(handoff.captures.clone());
                    state.cookie_jar.inherit(&handoff.cookies);
                    state.known_values.merge(&handoff.known_values);
                    state
                        .sensitive_literals
                        .extend(handoff.sensitive_literals.iter().cloned());
                }
                // An inherited value this request replaces but does not use may be out of date, and
                // must not be handed on as its own if its capture fails.
                let provides = request_provides(request);
                let requires = request_requires(request, &BTreeMap::new());
                state
                    .captures
                    .retain(|name, _| requires.contains(name) || !provides.contains(name));
                let (result, record_data, auth_values) =
                    execute_request(&ctx, file, request, row, &mut state)?;
                let recording =
                    recording_from_result(request, &result, record_data.as_ref(), auth_values);
                let mut captures = std::mem::take(&mut state.captures);
                captures.retain(|name, _| provides.contains(name));
                let cookies = state.cookie_jar.take_received();
                let known = std::mem::take(&mut state.known_values);
                let sensitive_literals = std::mem::take(&mut state.sensitive_literals);
                let _ = handoffs[index].set(Handoff {
                    captures,
                    cookies,
                    known_values: known.clone(),
                    sensitive_literals: sensitive_literals.clone(),
                });
                // reqwest may still be finishing a timed-out request in the background, where a late
                // Set-Cookie would land in the next request's jar, so only reuse after a response.
                if result.response.is_some() {
                    *reuse = Some(state);
                }
                Ok((result, recording, known, sensitive_literals))
            },
        )?;
        for (result, recording, known, sensitive_literals) in outcomes {
            state.known_values.merge(&known);
            state.sensitive_literals.extend(sensitive_literals);
            if let Some(recording) = recording {
                recorded.push(results.len());
                recordings.push(recording);
            }
            results.push(result);
        }
    } else {
        let mut row_answered = true;
        for (index, row) in rows.iter().enumerate() {
            if index > 0 {
                state = state.next_row(row_answered);
                row_answered = true;
            }
            for (file, request) in parsed_files
                .iter()
                .flat_map(|file| file.requests.iter().map(move |request| (file, request)))
            {
                if is_cancelled() {
                    return Err(RunFailure::Config("run cancelled".to_string()));
                }
                let (result, record_data, auth_values) =
                    execute_request(&ctx, file, request, *row, &mut state)?;
                row_answered &= result.response.is_some();
                if let Some(recording) =
                    recording_from_result(request, &result, record_data.as_ref(), auth_values)
                {
                    recorded.push(results.len());
                    recordings.push(recording);
                }
                let failed = !result.passed()
                    || (options.fail_fast && snapshot::fails(options, file, request, &result));
                results.push(result);
                if options.fail_fast && failed {
                    stopped = true;
                    break;
                }
            }
            if stopped {
                break;
            }
        }
    }

    if options.dry_run {
        let tasks: Vec<&Request> = parsed_files
            .iter()
            .flat_map(|file| &file.requests)
            .collect();
        explain_uncaptured(&mut results, &tasks);
    }

    for result in &mut results {
        if let Some(error) = &mut result.error {
            if error.starts_with("blocked redirect to `") {
                *error = super::redirect::redact_blocked_error_message(
                    error,
                    &state.known_values,
                    &state.sensitive_literals,
                );
            } else if error.starts_with("refused ") {
                *error = super::redirect::redact_refused_error_message(
                    error,
                    &state.known_values,
                    &state.sensitive_literals,
                );
            }
        }
    }

    if let (Some(name), true) = (&session_name, live_session) {
        let token_sessions = state
            .token_cache
            .iter()
            .map(|(key, entry)| {
                (
                    key.clone(),
                    crate::session::SessionOAuthEntry {
                        access_token: entry.access_token.clone(),
                        expires_at: entry.expires_at,
                        refresh_token: entry.refresh_token.clone(),
                        token_url: entry.token_url.clone(),
                        grant: session_grant_from_cached(&entry.grant),
                    },
                )
            })
            .collect();
        let session_state = crate::session::SessionState {
            oauth: token_sessions,
            cookies: state.cookie_jar.snapshot(),
        };
        crate::session::save(&options.root, name, &session_state).map_err(RunFailure::Config)?;
    }
    drop(session_lock);
    if let (Some(dir), false) = (&record, options.dry_run) {
        let fixtures = if scrub_record {
            let (fixtures, changed) =
                scrubbed_fixtures(recordings, &state.known_values, secret_values)?;
            warnings.extend(changed);
            // A recording run has one pass, so positions in the run are positions in the files.
            let requests: Vec<_> = parsed_files
                .iter()
                .flat_map(|file| file.requests.iter().map(move |request| (file, request)))
                .collect();
            let replays = recorded.iter().zip(&fixtures).map(|(index, fixture)| {
                let (file, request) = requests[*index];
                (file, request, &results[*index], fixture)
            });
            warnings.extend(template_replay_warnings(&ctx, replays)?);
            fixtures
        } else {
            raw_fixtures(recordings)?
        };
        write_fixtures(dir, &fixtures)?;
    }

    warnings.extend(snapshot::finish(
        options,
        &parsed_files,
        &state.known_values,
        &mut results,
    ));
    warnings.extend(contract.into_iter().flat_map(Contract::into_warnings));
    let total = results.len();
    let passed = results.iter().filter(|r| r.passed()).count();
    let summary = Summary {
        total,
        passed,
        failed: total - passed,
    };

    Ok(RunOutput {
        results,
        summary,
        findings: state.known_values,
        dry_run: options.dry_run,
        body_limit,
        warnings,
    })
}

/// Name the earlier request that captures the variable a dry run is missing. `results` follow the
/// order of `tasks`, repeated for each `--data` row.
fn explain_uncaptured(results: &mut [RequestResult], tasks: &[&Request]) {
    if tasks.is_empty() {
        return;
    }
    for (index, result) in results.iter_mut().enumerate() {
        let Some(error) = &mut result.error else {
            continue;
        };
        // The nearest producer comes first, and its value is the one a live run uses.
        for producer in tasks[..index % tasks.len()].iter().rev() {
            for name in request_provides(producer) {
                *error = crate::vars::explain_dry_run_capture(error, &name, &producer.name);
            }
        }
    }
}

pub(super) fn failure_result(
    file: &str,
    request: &Request,
    url: String,
    error: String,
) -> RequestResult {
    RequestResult {
        file: file.to_string(),
        name: request.name.clone(),
        row: None,
        method: request.method.clone(),
        url,
        status: None,
        duration_ms: 0,
        timing: None,
        assertions: Vec::new(),
        error: Some(error),
        response: None,
        unasserted: false,
        dry_run_request: None,
    }
}

fn run_dry(
    file: &crate::parser::RequestFile,
    request: &Request,
    vars: &Vars<'_>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    policy: &crate::policy::Policy,
) -> RequestResult {
    match resolve_request(request, &file.base_dir, vars, known, BodyMode::DryRun) {
        Ok((resolved, request)) => {
            let explicit_auth = resolved
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("authorization"));
            let mut policy_secrets = resolved.secrets.clone();
            if !explicit_auth && let Some(auth) = &request.directives.auth {
                for raw in [auth.user.as_str(), auth.password.as_str()] {
                    for (name, secret) in crate::vars::template_refs(raw) {
                        if secret {
                            policy_secrets.insert(name);
                        }
                    }
                }
            }
            literals.extend(resolved.sensitive_literals.iter().cloned());
            let mut scratch = known.same_rules();
            for step in request.steps.iter().flatten() {
                if let Step::Send(text) = step {
                    crate::redact::collect_request_credentials("", &[], Some(text), known);
                    let _ = crate::redact::request_has_credentials(
                        "",
                        &[],
                        Some(text),
                        &mut scratch,
                        literals,
                    );
                }
            }
            crate::redact::collect_request_credentials(
                &resolved.url,
                &resolved.headers,
                resolved.dry_body.as_deref(),
                known,
            );
            let _ = crate::redact::request_has_credentials(
                &resolved.url,
                &resolved.headers,
                resolved.dry_body.as_deref(),
                &mut scratch,
                literals,
            );
            if !explicit_auth && let Some(auth) = &request.directives.auth {
                super::body::scan_auth_credentials(auth, vars, known, literals);
            }
            if !explicit_auth
                && request.directives.auth.is_none()
                && let Some(directive) = &request.directives.token_directive
            {
                super::oauth::collect_directive_credentials(directive, vars, known, literals);
            }
            if let Err(err) = policy.check_dry_run(&resolved.url, &request.method, &policy_secrets)
            {
                return failure_result(&file.path, &request, resolved.url, err);
            }
            if !explicit_auth
                && request.directives.auth.is_none()
                && let Some(directive) = &request.directives.token_directive
                && let Err(err) =
                    super::oauth::check_directive_hosts(directive, vars, known, literals, policy)
            {
                return failure_result(&file.path, &request, resolved.url, err);
            }
            RequestResult {
                file: file.path.clone(),
                name: request.name.clone(),
                row: None,
                method: request.method.clone(),
                url: resolved.url,
                status: None,
                duration_ms: 0,
                timing: None,
                assertions: Vec::new(),
                error: None,
                response: None,
                unasserted: false,
                dry_run_request: Some(DryRunRequest {
                    headers: resolved.headers,
                    body: resolved.dry_body,
                    steps: request
                        .steps
                        .as_ref()
                        .map(|steps| steps.iter().map(ShownStep::new).collect()),
                }),
            }
        }
        Err((err, url)) => failure_result(&file.path, request, url, err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_backend_is_lazy_and_unavailable_is_a_config_error() {
        use crate::secrets::keyring_test_support::{self, TestFailure};
        let _guard = keyring_test_support::install();
        let root =
            std::env::temp_dir().join(format!("suzi-run-keyring-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("suzi.toml"), "[secrets]\nbackend = \"keyring\"\n").unwrap();
        keyring_test_support::set_failure(TestFailure::BuildPlatform);
        let mut options = RunOptions::new(root.clone());
        options.dry_run = true;

        // No secret references: keyring availability is not required and no plaintext store is created.
        fs::write(root.join("plain.http"), "GET https://x/plain\n").unwrap();
        let out = run_path(&root.join("plain.http"), &options).unwrap();
        assert_eq!(out.summary.total, 1);
        assert!(out.results[0].error.is_none(), "{:?}", out.results[0].error);
        assert!(!root.join(".suzi").exists());

        // Env-satisfied secret reference: keyring is never consulted.
        unsafe { std::env::set_var("SUZI_SECRET_KEYRING_LAZY_ENV", "env-value-778") };
        fs::write(
            root.join("env.http"),
            "GET https://x/env?t={{secret:keyring_lazy_env}}\n",
        )
        .unwrap();
        let out = run_path(&root.join("env.http"), &options).unwrap();
        assert!(out.results[0].error.is_none(), "{:?}", out.results[0].error);
        assert!(out.findings.contains("env-value-778"));
        unsafe { std::env::remove_var("SUZI_SECRET_KEYRING_LAZY_ENV") };

        // Keyring lookup resolves when env/env-file do not supply the secret.
        keyring_test_support::set_failure(TestFailure::None);
        secrets::keyring_set_secret(&root, "keyring_live", "keyring-value-991").unwrap();
        fs::write(
            root.join("kr.http"),
            "GET https://x/kr?t={{secret:keyring_live}}\n",
        )
        .unwrap();
        let out = run_path(&root.join("kr.http"), &options).unwrap();
        assert!(out.results[0].error.is_none(), "{:?}", out.results[0].error);
        assert!(out.results[0].url.contains("keyring-value-991"));
        assert!(out.findings.contains("keyring-value-991"));

        // Missing keyring entry stays an ordinary per-request failure.
        fs::write(
            root.join("missing.http"),
            "GET https://x/m?t={{secret:keyring_absent_name}}\n",
        )
        .unwrap();
        let out = run_path(&root.join("missing.http"), &options).unwrap();
        assert_eq!(out.summary.failed, 1);
        let err = out.results[0].error.as_deref().unwrap();
        assert!(
            err.contains("missing secret `keyring_absent_name`"),
            "{err}"
        );

        // Unavailable keyring surfaces as a config error with a redacted message.
        keyring_test_support::set_failure(TestFailure::BuildPlatform);
        fs::write(
            root.join("unavailable.http"),
            "GET https://x/u?t={{secret:keyring_live}}\n",
        )
        .unwrap();
        let err = run_path(&root.join("unavailable.http"), &options).unwrap_err();
        match err {
            RunFailure::Config(message) => {
                assert!(
                    message.contains("failed to access keyring secret store for project"),
                    "{message}"
                );
                assert!(!message.contains("keyring-value-991"), "{message}");
            }
            other => panic!("expected config error, got {other:?}"),
        }
        assert!(!root.join(".suzi/secrets.local.toml").exists());
        assert!(!root.join(".suzi").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
