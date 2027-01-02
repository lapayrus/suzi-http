use std::io::{BufRead, IsTerminal, Write};

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};

use crate::errors::{ErrorCode, ErrorContext, SuziError};
use crate::install::{self, Scope};
use crate::output::BodyLimit;
use crate::run::{self, RunOptions};
use crate::secrets;
use crate::session;
use crate::skill;

#[derive(Debug, Parser)]
#[command(
    name = "suzi",
    version,
    about = "Single-binary HTTP client for .http files with secret redaction"
)]
pub struct Cli {
    /// Print structured error envelopes as JSON on stderr
    #[arg(long = "error-json", global = true, alias = "json-errors")]
    pub error_json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// Run requests from an .http file or directory
    Run {
        /// File or directory to run, or `-` to read .http source from stdin (default: current directory)
        #[arg(default_value = ".")]
        path: String,
        /// Set a plain variable, overriding file and environment values (repeatable; not for secrets)
        #[arg(long = "var", value_name = "NAME=VALUE", value_parser = run::parse_var_override)]
        vars: Vec<(String, String)>,
        /// Run once per row of a .csv (with a header row), .json (array of objects), or .ndjson file; columns become variables
        #[arg(long, value_name = "FILE")]
        data: Option<std::path::PathBuf>,
        /// Re-run whenever a .http file, suzi.toml, the --env-file, the --spec, or the --data file changes, until interrupted
        #[arg(long)]
        watch: bool,
        /// Also run .http files in hidden folders, node_modules, target, and .gitignore matches
        #[arg(long)]
        no_ignore: bool,
        /// Resolve variables and print requests without sending HTTP calls
        #[arg(long)]
        dry_run: bool,
        /// Print results as a single JSON document
        #[arg(long)]
        json: bool,
        /// With --json, shorten passing requests to status, duration, and an assertion count; failures keep full detail
        #[arg(long, requires = "json")]
        compact: bool,
        /// Stop after the first failed request
        #[arg(long)]
        fail_fast: bool,
        /// Fail requests that have no assertions when the response status is 4xx or 5xx
        #[arg(long)]
        fail_on_status: bool,
        /// Maximum concurrent requests (default 1; requests wait for the captures they use; >1 rejects OAuth, sessions)
        #[arg(long, value_name = "N", value_parser = parse_jobs)]
        jobs: Option<u64>,
        /// Print a timing breakdown and indented response status, headers, and body (human output; ignored with --json)
        #[arg(long)]
        verbose: bool,
        /// Stream SSE and NDJSON responses as redacted events as they arrive
        #[arg(long)]
        stream: bool,
        /// Maximum response body bytes: non-negative integer or `full` (default: 4096)
        #[arg(long, value_name = "BYTES|full", value_parser = parse_body_limit)]
        body_limit: Option<BodyLimit>,
        /// HTTP timeout in seconds (default: 30)
        #[arg(long, value_parser = parse_timeout)]
        timeout: Option<u64>,
        /// PEM CA certificate bundle to trust for HTTPS requests
        #[arg(long, value_name = "PATH")]
        cacert: Option<std::path::PathBuf>,
        /// PEM client certificate chain for mutual TLS (requires --client-key)
        #[arg(long, value_name = "PEM")]
        client_cert: Option<std::path::PathBuf>,
        /// PEM client private key for mutual TLS (requires --client-cert)
        #[arg(long, value_name = "PEM")]
        client_key: Option<std::path::PathBuf>,
        /// Write a JUnit XML report to PATH after the run
        #[arg(long, value_name = "PATH")]
        junit: Option<std::path::PathBuf>,
        /// Load plain variables and SUZI_SECRET_* values from PATH for this run
        #[arg(long, value_name = "PATH")]
        env_file: Option<std::path::PathBuf>,
        /// Save completed HTTP responses as JSON fixtures under DIR after a live run
        #[arg(long, value_name = "DIR", conflicts_with = "replay")]
        record: Option<std::path::PathBuf>,
        /// With --record, keep secrets and captured values instead of saving placeholders
        #[arg(long, requires = "record")]
        record_raw: bool,
        /// Replay saved response fixtures from DIR without network calls
        #[arg(long, value_name = "DIR", conflicts_with_all = ["record", "dry_run"])]
        replay: Option<std::path::PathBuf>,
        /// Save responses of requests with `# @snapshot` as their new snapshots instead of comparing
        #[arg(long, conflicts_with = "dry_run")]
        update_snapshots: bool,
        /// Check each response against this OpenAPI document (YAML or JSON)
        #[arg(long, value_name = "FILE")]
        spec: Option<std::path::PathBuf>,
        /// Load project config from PATH instead of ./suzi.toml
        #[arg(long, value_name = "PATH")]
        config: Option<std::path::PathBuf>,
        /// Search parent directories for suzi.toml when --config is not set
        #[arg(long)]
        discover_config: bool,
        /// Select [environments.<NAME>] from the project config
        #[arg(long, value_name = "NAME")]
        env: Option<String>,
        /// Only run requests matching any of these tags (repeatable)
        #[arg(long, value_name = "TAG")]
        tag: Vec<String>,
        /// Only run requests matching any of these names (repeatable)
        #[arg(long, value_name = "NAME")]
        request: Vec<String>,
        /// Include earlier same-file capture dependencies of selected requests (transitively)
        #[arg(long)]
        with_deps: bool,
        /// Print OAuth authorization URLs without opening a browser
        #[arg(long)]
        no_browser: bool,
        /// Seconds to wait for the OAuth browser callback (default: 300)
        #[arg(long, value_name = "SECS", value_parser = parse_oauth_login_timeout)]
        oauth_login_timeout: Option<u64>,
        /// Persist cookies and OAuth tokens in session NAME across live runs
        #[arg(long, value_name = "NAME")]
        session: Option<String>,
    },
    /// List matching requests without resolving variables or sending HTTP
    List {
        /// File or directory to list, or `-` to read .http source from stdin (default: current directory)
        #[arg(default_value = ".")]
        path: String,
        /// Also list .http files in hidden folders, node_modules, target, and .gitignore matches
        #[arg(long)]
        no_ignore: bool,
        /// Only list requests matching any of these tags (repeatable)
        #[arg(long, value_name = "TAG")]
        tag: Vec<String>,
        /// Only list requests matching any of these names (repeatable)
        #[arg(long, value_name = "NAME")]
        request: Vec<String>,
        /// Print matching requests as a JSON array
        #[arg(long)]
        json: bool,
        /// Print masked structured request metadata (requires --json)
        #[arg(long, requires = "json")]
        detailed: bool,
    },
    /// Report every parse error and likely mistake at once, without sending HTTP
    Check {
        /// File or directory to check, or `-` to read .http source from stdin (default: current directory)
        #[arg(default_value = ".")]
        path: String,
        /// Also check .http files in hidden folders, node_modules, target, and .gitignore matches
        #[arg(long)]
        no_ignore: bool,
        /// Data file you will pass to `suzi run --data`: check it, and count its columns as defined variables
        #[arg(long, value_name = "FILE")]
        data: Option<std::path::PathBuf>,
        /// Print the report as a single JSON document
        #[arg(long)]
        json: bool,
    },
    /// Redact secrets and credentials in any text or JSON file, or explain which rules matched
    Redact {
        /// File to redact, or `-` for stdin (default: stdin)
        #[arg(default_value = "-")]
        path: String,
        /// Print the matched rules as JSON with locations and counts, never values
        #[arg(long)]
        explain: bool,
        /// Load project config from PATH instead of ./suzi.toml
        #[arg(long, value_name = "PATH")]
        config: Option<std::path::PathBuf>,
        /// Search parent directories for suzi.toml when --config is not set
        #[arg(long)]
        discover_config: bool,
        /// Select [environments.<NAME>] for configured `[redact] variables`
        #[arg(long, value_name = "NAME")]
        env: Option<String>,
    },
    /// Report which OpenAPI operations .http files test, without sending HTTP
    Coverage(crate::coverage::CoverageArgs),
    /// Add a small working example to this project, without overwriting anything
    Init {
        /// Print the created, updated, and skipped files as a single JSON document
        #[arg(long)]
        json: bool,
    },
    /// Report every setup problem at once: config, secrets, environments, gitignore, and skill
    Doctor {
        /// Print the report as a single JSON document
        #[arg(long)]
        json: bool,
    },
    /// Print the supported .http directive and suzi.toml setting schema
    Schema {
        /// Print only these directives, such as `assert capture`, without the suzi.toml settings
        #[arg(value_name = "DIRECTIVE")]
        directives: Vec<String>,
        /// Print the schema as a single JSON document
        #[arg(long)]
        json: bool,
    },
    /// Import an OpenAPI document, Postman collection, HAR archive, or curl command into .http
    Import {
        /// Input format (openapi, postman, har, or curl)
        #[arg(value_enum)]
        format: crate::import::ImportFormat,
        /// Input file path, or `-` for stdin
        input: String,
        /// Write the generated .http file into DIR instead of printing to stdout
        #[arg(long, value_name = "DIR")]
        out: Option<std::path::PathBuf>,
    },
    /// Print one request as a curl command for POSIX shells, with shell variables for secrets
    Export {
        /// Output format (curl)
        #[arg(value_enum)]
        format: crate::export::ExportFormat,
        /// File or directory that has the request, or `-` to read .http source from stdin (default: current directory)
        #[arg(default_value = ".")]
        path: String,
        /// Name of the request to export
        #[arg(long, value_name = "NAME")]
        request: String,
        /// Select [environments.<NAME>] from the project config
        #[arg(long, value_name = "NAME")]
        env: Option<String>,
        #[command(flatten)]
        location: ConfigLocationArgs,
    },
    /// Serve recorded fixtures as a mock API on 127.0.0.1
    Mock {
        /// Fixture directory written by `suzi run --record`
        dir: std::path::PathBuf,
        /// TCP port on 127.0.0.1 (default: 0 for an ephemeral port)
        #[arg(long, value_name = "PORT", default_value_t = 0)]
        port: u16,
    },
    /// List configured environments
    Env {
        #[command(subcommand)]
        command: EnvCommand,
    },
    /// Inspect effective configuration
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Manage locally stored secrets
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    /// Approve this project's command secret programs and redaction exceptions
    Trust {
        #[command(flatten)]
        location: ConfigLocationArgs,
    },
    /// Manage opt-in persisted sessions
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Generate shell completion scripts
    Completions {
        /// Shell to generate completions for (bash, zsh, fish, powershell, elvish)
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Write the embedded agent skill
    Skill {
        /// Print the skill to stdout instead of writing a file
        #[arg(long)]
        stdout: bool,
        /// With --stdout, print this reference file instead of the core skill
        #[arg(
            long,
            value_name = "NAME",
            requires = "stdout",
            value_parser = clap::builder::PossibleValuesParser::new(skill::reference_names())
        )]
        reference: Option<String>,
        /// Check whether the installed skill matches the embedded skill
        #[arg(long, conflicts_with = "stdout")]
        check: bool,
        /// Harnesses whose project skill paths to check (repeatable; default claude)
        #[arg(
            long,
            value_name = "NAME",
            requires = "check",
            conflicts_with = "stdout"
        )]
        harness: Vec<String>,
    },
    /// Run the stdio MCP server
    Mcp,
    /// Install the agent skill and/or MCP server config into agent harnesses
    Install {
        /// Harnesses to configure (repeatable; e.g. claude, codex, opencode, omp, pi, cursor, gemini, copilot, cline, devin)
        #[arg(long, value_name = "NAME")]
        harness: Vec<String>,
        /// Install into the current project directory (default for non-interactive runs)
        #[arg(long, conflicts_with = "global")]
        project: bool,
        /// Install into the home directory instead of the current project
        #[arg(long, conflicts_with = "project")]
        global: bool,
        /// Install only the agent skill
        #[arg(long)]
        skill: bool,
        /// Install only the MCP server config
        #[arg(long)]
        mcp: bool,
    },
    /// Update suzi to the latest release and refresh the skills it installed
    Update {
        /// Only report whether a newer release exists (exit 1 if so)
        #[arg(long, conflicts_with = "skills")]
        check: bool,
        /// Only refresh installed skills to match this binary, without network access
        #[arg(long)]
        skills: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Serve a local browser UI on 127.0.0.1 for the configured path
    Ui {
        /// File or directory to expose (default: current directory)
        #[arg(default_value = ".")]
        path: String,
        /// TCP port on 127.0.0.1 (default: 0 for an ephemeral port)
        #[arg(long, value_name = "PORT", default_value_t = 0)]
        port: u16,
    },
}

#[derive(Debug, Subcommand)]
pub enum EnvCommand {
    /// List [environments.<NAME>] names from the project config
    List {
        /// Print environment names as a JSON object
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        location: ConfigLocationArgs,
    },
}

#[derive(Debug, clap::Args)]
pub struct ConfigLocationArgs {
    /// Load project config from PATH instead of ./suzi.toml
    #[arg(long, value_name = "PATH")]
    config: Option<std::path::PathBuf>,
    /// Search parent directories for suzi.toml when --config is not set
    #[arg(long)]
    discover_config: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Print redacted effective configuration settings
    Show {
        /// Print settings as a single JSON document
        #[arg(long)]
        json: bool,
        /// Select [environments.<NAME>] from the project config
        #[arg(long, value_name = "NAME")]
        env: Option<String>,
        #[command(flatten)]
        location: ConfigLocationArgs,
    },
}

#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// Store a secret value (hidden prompt on TTY, one line on stdin otherwise)
    Set { name: String },
    /// List stored secret names
    List {
        /// Print the names as a single JSON document
        #[arg(long)]
        json: bool,
    },
    /// Remove a stored secret
    Rm { name: String },
}

#[derive(Debug, Subcommand)]
pub enum SessionCommand {
    /// List session names
    List,
    /// Remove a persisted session
    Rm { name: String },
}

fn parse_oauth_login_timeout(value: &str) -> Result<u64, String> {
    let secs: u64 = value.parse().map_err(|_| {
        format!("invalid oauth login timeout: `{value}` (expected a positive integer)")
    })?;
    run::validate_oauth_login_timeout(secs)?;
    Ok(secs)
}

fn parse_body_limit(value: &str) -> Result<BodyLimit, String> {
    BodyLimit::parse(value)
}

fn parse_jobs(value: &str) -> Result<u64, String> {
    let jobs: u64 = value
        .parse()
        .map_err(|_| format!("invalid jobs: `{value}` (expected a positive integer)"))?;
    if jobs == 0 {
        return Err("jobs must be greater than 0".to_string());
    }
    Ok(jobs)
}

fn parse_timeout(value: &str) -> Result<u64, String> {
    let secs: u64 = value
        .parse()
        .map_err(|_| format!("invalid timeout: `{value}` (expected a positive integer)"))?;
    if secs == 0 {
        return Err("timeout must be greater than 0 seconds".to_string());
    }
    if std::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(secs))
        .is_none()
    {
        return Err("timeout is too large".to_string());
    }
    Ok(secs)
}

pub fn run() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            if code != 0 {
                let (error_json, mut context) = scan_cli_args();
                if error_json {
                    context.argument = clap_error_argument(&err);
                    let error = SuziError {
                        code: ErrorCode::Usage,
                        message: err.to_string().trim_end().to_string(),
                        hint: None,
                        context: Box::new(context),
                    };
                    emit_error(true, &error);
                } else {
                    let _ = err.print();
                }
            } else {
                let _ = err.print();
            }
            return code;
        }
    };
    execute(cli)
}

pub fn execute(cli: Cli) -> i32 {
    let notice = wants_update_notice(&cli)
        .then(crate::update::Notice::start)
        .flatten();
    let code = execute_command(cli);
    if let Some(notice) = notice {
        notice.finish();
    }
    code
}

/// Commands whose output is for a person and that do not promise to work offline.
fn wants_update_notice(cli: &Cli) -> bool {
    !cli.error_json
        && matches!(
            &cli.command,
            Command::Run {
                json: false,
                watch: false,
                dry_run: false,
                replay: None,
                ..
            }
        )
}

fn execute_command(cli: Cli) -> i32 {
    let error_json = cli.error_json;
    match cli.command {
        Command::Run {
            path,
            vars,
            data,
            watch,
            no_ignore,
            dry_run,
            json,
            compact,
            fail_fast,
            fail_on_status,
            jobs,
            verbose,
            stream,
            body_limit,
            timeout,
            cacert,
            client_cert,
            client_key,
            junit,
            env_file,
            record,
            record_raw,
            replay,
            update_snapshots,
            spec,
            config,
            discover_config,
            env,
            tag,
            request,
            with_deps,
            no_browser,
            oauth_login_timeout,
            session,
        } => run_command(
            &path,
            vars,
            data,
            watch,
            no_ignore,
            dry_run,
            json,
            compact,
            fail_fast,
            fail_on_status,
            jobs,
            verbose,
            stream,
            body_limit,
            timeout,
            cacert,
            client_cert,
            client_key,
            junit,
            env_file,
            record,
            record_raw,
            replay,
            update_snapshots,
            spec,
            config,
            discover_config,
            env,
            tag,
            request,
            with_deps,
            no_browser,
            oauth_login_timeout,
            session,
            error_json,
        ),
        Command::List {
            path,
            no_ignore,
            tag,
            request,
            json,
            detailed,
        } => list_command(&path, no_ignore, &tag, &request, json, detailed, error_json),
        Command::Check {
            path,
            no_ignore,
            data,
            json,
        } => check_command(&path, no_ignore, data.as_deref(), json, error_json),
        Command::Redact {
            path,
            explain,
            config,
            discover_config,
            env,
        } => redact_command(
            &path,
            explain,
            config.as_deref(),
            discover_config,
            env.as_deref(),
            error_json,
        ),
        Command::Coverage(args) => coverage_command(&args, error_json),
        Command::Init { json } => init_command(json, error_json),
        Command::Doctor { json } => doctor_command(json, error_json),
        Command::Schema { directives, json } => schema_command(&directives, json, error_json),
        Command::Import { format, input, out } => {
            import_command(format, &input, out.as_deref(), error_json)
        }
        Command::Export {
            format,
            path,
            request,
            env,
            location,
        } => export_command(
            format,
            &path,
            &request,
            env.as_deref(),
            &location,
            error_json,
        ),
        Command::Mock { dir, port } => match crate::mock::serve(&dir, port, error_json) {
            Ok(()) => 0,
            Err(err) => report_error(error_json, err.with_command("mock"), 2),
        },
        Command::Env { command } => match command {
            EnvCommand::List { json, location } => env_list_command(
                json,
                location.config.as_deref(),
                location.discover_config,
                error_json,
            ),
        },
        Command::Config { command } => match command {
            ConfigCommand::Show {
                json,
                env,
                location,
            } => config_show_command(
                json,
                env.as_deref(),
                location.config.as_deref(),
                location.discover_config,
                error_json,
            ),
        },
        Command::Secret { command } => match command {
            SecretCommand::Set { name } => secret_set_command(&name, error_json),
            SecretCommand::List { json } => secret_list_command(json, error_json),
            SecretCommand::Rm { name } => secret_rm_command(&name, error_json),
        },
        Command::Trust { location } => trust_command(
            location.config.as_deref(),
            location.discover_config,
            error_json,
        ),
        Command::Session { command } => match command {
            SessionCommand::List => session_list_command(error_json),
            SessionCommand::Rm { name } => session_rm_command(&name, error_json),
        },
        Command::Skill {
            stdout,
            reference,
            check,
            harness,
        } => skill_command(stdout, reference.as_deref(), check, &harness, error_json),
        Command::Completions { shell } => completions_command(shell, error_json),
        Command::Mcp => crate::mcp::serve_with_error_json(error_json),
        Command::Install {
            harness,
            project,
            global,
            skill,
            mcp,
        } => {
            let root = match current_root(error_json, "install") {
                Ok(root) => root,
                Err(code) => return code,
            };
            let scope = if global {
                Some(Scope::Global)
            } else if project {
                Some(Scope::Project)
            } else {
                None
            };
            install::run_with_error_json(&harness, scope, skill, mcp, &root, error_json)
        }
        Command::Update {
            check,
            skills,
            json,
        } => match current_root(error_json, "update") {
            Ok(root) => crate::update::run(check, skills, json, &root, error_json),
            Err(code) => code,
        },
        Command::Ui { path, port } => crate::ui::serve_with_error_json(&path, port, error_json),
    }
}

fn write_stdout_or_exit(text: &str, error_json: bool, command: &str) -> Option<i32> {
    match crate::output::write_stdout(text) {
        Ok(()) | Err(crate::output::StdoutWriteError::BrokenPipe) => None,
        Err(err) => {
            let error =
                SuziError::io(format!("failed to write stdout: {err}")).with_command(command);
            Some(report_error(error_json, error, 2))
        }
    }
}

fn emit_error(error_json: bool, error: &SuziError) {
    if error_json {
        eprintln!("{}", error.envelope_string());
    } else {
        eprintln!("error: {}", error.message);
        if let Some(hint) = &error.hint {
            eprintln!("  hint: {hint}");
        }
    }
}

fn report_error(error_json: bool, error: SuziError, exit_code: i32) -> i32 {
    emit_error(error_json, &error);
    exit_code
}

fn clap_error_argument(err: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue};
    let Some(ContextValue::String(value)) = err.get(ContextKind::InvalidArg) else {
        return None;
    };
    let token = value.split_whitespace().next()?;
    let name = token.split('=').next().unwrap_or(token);
    (name.len() > 1
        && name.starts_with('-')
        && name
            .chars()
            .skip(1)
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    .then(|| name.to_string())
}

fn scan_cli_args() -> (bool, ErrorContext) {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let mut error_json = false;
    let mut context = ErrorContext::default();
    let mut before_subcommand = true;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "--error-json" || arg == "--json-errors" {
            error_json = true;
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            before_subcommand = false;
            i += 1;
            continue;
        }
        if before_subcommand && context.command.is_none() {
            let known = matches!(
                arg.as_str(),
                "run"
                    | "list"
                    | "check"
                    | "redact"
                    | "coverage"
                    | "schema"
                    | "import"
                    | "export"
                    | "mock"
                    | "env"
                    | "config"
                    | "secret"
                    | "session"
                    | "completions"
                    | "skill"
                    | "install"
                    | "update"
                    | "mcp"
                    | "ui"
            );
            if known {
                let mut command = arg.clone();
                if matches!(arg.as_str(), "env" | "config" | "secret" | "session")
                    && let Some(next) = args.get(i + 1)
                    && matches!(next.as_str(), "list" | "show" | "set" | "rm")
                {
                    command = format!("{command} {next}");
                    i += 1;
                }
                context.command = Some(command);
                before_subcommand = false;
            }
        }
        i += 1;
    }
    (error_json, context)
}

fn import_command(
    format: crate::import::ImportFormat,
    input: &str,
    out: Option<&std::path::Path>,
    error_json: bool,
) -> i32 {
    match crate::import::import_file(format, std::path::Path::new(input), out) {
        Ok(imported) => {
            for warning in &imported.warnings {
                eprintln!("warning: {warning}");
            }
            if let Some(path) = imported.written {
                let line = format!("{}\n", path.display());
                if let Some(code) = write_stdout_or_exit(&line, error_json, "import") {
                    return code;
                }
            } else if let Some(code) = write_stdout_or_exit(&imported.content, error_json, "import")
            {
                return code;
            }
            0
        }
        Err(err) => report_error(error_json, err.with_command("import"), 2),
    }
}

fn export_command(
    format: crate::export::ExportFormat,
    path: &str,
    request: &str,
    env: Option<&str>,
    location: &ConfigLocationArgs,
    error_json: bool,
) -> i32 {
    let root = match current_root(error_json, "export") {
        Ok(root) => root,
        Err(code) => return code,
    };
    match crate::export::export_request(
        format,
        std::path::Path::new(path),
        request,
        &root,
        location.config.as_deref(),
        location.discover_config,
        env,
    ) {
        Ok(exported) => {
            for warning in &exported.warnings {
                eprintln!("warning: {warning}");
            }
            write_stdout_or_exit(&exported.content, error_json, "export").unwrap_or(0)
        }
        Err(err) => report_error(error_json, err.with_command("export"), 2),
    }
}

fn current_root(error_json: bool, command: &str) -> Result<std::path::PathBuf, i32> {
    std::env::current_dir().map_err(|e| {
        let error = SuziError::config(format!("failed to determine current directory: {e}"))
            .with_command(command);
        report_error(error_json, error, 2)
    })
}

#[allow(clippy::too_many_arguments)]
fn run_command(
    path: &str,
    vars: Vec<(String, String)>,
    data: Option<std::path::PathBuf>,
    watch: bool,
    no_ignore: bool,
    dry_run: bool,
    json: bool,
    compact: bool,
    fail_fast: bool,
    fail_on_status: bool,
    jobs: Option<u64>,
    verbose: bool,
    stream: bool,
    body_limit: Option<BodyLimit>,
    timeout: Option<u64>,
    cacert: Option<std::path::PathBuf>,
    client_cert: Option<std::path::PathBuf>,
    client_key: Option<std::path::PathBuf>,
    junit: Option<std::path::PathBuf>,
    env_file: Option<std::path::PathBuf>,
    record: Option<std::path::PathBuf>,
    record_raw: bool,
    replay: Option<std::path::PathBuf>,
    update_snapshots: bool,
    spec: Option<std::path::PathBuf>,
    config: Option<std::path::PathBuf>,
    discover_config: bool,
    env: Option<String>,
    tag: Vec<String>,
    request: Vec<String>,
    with_deps: bool,
    no_browser: bool,
    oauth_login_timeout: Option<u64>,
    session: Option<String>,
    error_json: bool,
) -> i32 {
    let root = match current_root(error_json, "run") {
        Ok(root) => root,
        Err(code) => return code,
    };
    let mut options = RunOptions::new(root);
    options.dry_run = dry_run;
    options.no_ignore = no_ignore;
    options.fail_fast = fail_fast;
    options.fail_on_status = fail_on_status;
    options.jobs = jobs.unwrap_or(1);
    options.stream = stream;
    if !(json && error_json) {
        let incremental_to_stderr = json;
        options.stream_sink = Some(run::StreamSink::new(move |event| {
            let rendered = crate::output::render_stream_event(event);
            if incremental_to_stderr {
                let mut stderr = std::io::stderr().lock();
                let _ = stderr.write_all(rendered.as_bytes());
                let _ = stderr.flush();
            } else {
                let mut stdout = std::io::stdout().lock();
                let _ = stdout.write_all(rendered.as_bytes());
                let _ = stdout.flush();
            }
        }));
    }
    options.timeout_override = timeout;
    options.body_limit_override = body_limit;
    options.cacert_override = cacert;
    options.client_cert_override = client_cert;
    options.client_key_override = client_key;
    options.env_file_override = env_file;
    options.record = record;
    options.record_raw = record_raw;
    options.replay = replay;
    options.update_snapshots = update_snapshots;
    options.spec = spec;
    options.config = config;
    options.discover_config = discover_config;
    options.env = env;
    options.tags = tag;
    options.request_names = request;
    options.with_deps = with_deps;
    options.no_browser = no_browser;
    options.oauth_login_timeout_secs =
        oauth_login_timeout.unwrap_or(run::DEFAULT_OAUTH_LOGIN_TIMEOUT_SECS);
    options.session_override = session;
    options.var_overrides = vars.into_iter().collect();
    options.data = data;
    if path == "-" {
        if watch {
            let error = SuziError::usage("--watch cannot read requests from stdin (`-`)")
                .with_command("run")
                .with_argument("--watch");
            return report_error(error_json, error, 2);
        }
        match std::io::read_to_string(std::io::stdin().lock()) {
            Ok(source) => options.inline_source = Some(source),
            Err(err) => {
                let error =
                    SuziError::io(format!("failed to read stdin: {err}")).with_command("run");
                return report_error(error_json, error, 2);
            }
        }
    }
    if !watch {
        return run_once(
            path,
            &options,
            json,
            compact,
            verbose,
            junit.as_deref(),
            error_json,
        );
    }
    let mut watched = vec![
        options.root.join("suzi.toml"),
        std::path::PathBuf::from(path),
    ];
    watched.extend(options.config.clone());
    watched.extend(options.env_file_override.clone());
    watched.extend(options.spec.clone());
    watched.extend(options.data.clone());
    loop {
        // Snapshot before running so an edit made during the run triggers another one.
        let before = watch_snapshot(&watched, no_ignore);
        run_once(
            path,
            &options,
            json,
            compact,
            verbose,
            junit.as_deref(),
            error_json,
        );
        if !error_json {
            eprintln!("watching for changes; press Ctrl-C to stop");
        }
        loop {
            let scan_start = std::time::Instant::now();
            if watch_snapshot(&watched, no_ignore) != before {
                break;
            }
            // Scanning a very large tree backs off so watching stays under ~10% of one core.
            std::thread::sleep(WATCH_INTERVAL.max(scan_start.elapsed() * 10));
        }
    }
}

const WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);

type WatchSnapshot = Vec<(std::path::PathBuf, Option<(std::time::SystemTime, u64)>)>;

/// Modification time and size of each watched file; directories expand to their `.http` files.
fn watch_snapshot(paths: &[std::path::PathBuf], no_ignore: bool) -> WatchSnapshot {
    paths
        .iter()
        .flat_map(|path| {
            if path.is_dir() {
                run::find_http_files(path, no_ignore).unwrap_or_default()
            } else {
                vec![path.clone()]
            }
        })
        .map(|path| {
            let stamp = std::fs::metadata(&path)
                .ok()
                .and_then(|meta| Some((meta.modified().ok()?, meta.len())));
            (path, stamp)
        })
        .collect()
}

fn run_once(
    path: &str,
    options: &RunOptions,
    json: bool,
    compact: bool,
    verbose: bool,
    junit: Option<&std::path::Path>,
    error_json: bool,
) -> i32 {
    let outcome = if options.inline_source.is_some() {
        run::run_inline(options, || false)
    } else {
        run::run_path(std::path::Path::new(path), options)
    };
    match outcome {
        Ok(output) => {
            if let Some(junit_path) = junit {
                let xml = crate::output::render_junit(&output);
                if let Err(err) = std::fs::write(junit_path, xml) {
                    let error =
                        SuziError::io(format!("failed to write {}: {err}", junit_path.display()))
                            .with_command("run")
                            .with_file(junit_path.display().to_string());
                    return report_error(error_json, error, 2);
                }
            }
            let text = if json && compact {
                format!("{}\n", crate::output::render_compact_json(&output))
            } else if json {
                format!("{}\n", crate::output::render_json(&output))
            } else {
                crate::output::render_human_verbose(&output, verbose)
            };
            if let Some(code) = write_stdout_or_exit(&text, error_json, "run") {
                return code;
            }
            if output.summary.failed > 0 && error_json {
                let redactor = crate::redact::Redactor::new(output.findings.iter().cloned());
                for result in &output.results {
                    if let Some(error) = SuziError::from_request_result(result, &redactor) {
                        emit_error(true, &error.with_command("run"));
                    }
                }
            }
            if output.summary.failed > 0 { 1 } else { 0 }
        }
        Err(err) => {
            let error = SuziError::from_run_failure(err).with_command("run");
            report_error(error_json, error, 2)
        }
    }
}

fn list_command(
    path: &str,
    no_ignore: bool,
    tags: &[String],
    requests: &[String],
    json: bool,
    detailed: bool,
    error_json: bool,
) -> i32 {
    if detailed {
        return match run::list_detailed_path(std::path::Path::new(path), tags, requests, no_ignore)
        {
            Ok(value) => {
                let text = format!(
                    "{}\n",
                    serde_json::to_string(&value).unwrap_or_else(|_| "[]".to_string())
                );
                if let Some(code) = write_stdout_or_exit(&text, error_json, "list") {
                    return code;
                }
                0
            }
            Err(err) => {
                let error = SuziError::from_run_failure(err).with_command("list");
                report_error(error_json, error, 2)
            }
        };
    }
    match run::list_path(std::path::Path::new(path), tags, requests, no_ignore) {
        Ok(entries) => {
            let text = if json {
                format!("{}\n", crate::output::render_list_json(&entries))
            } else {
                crate::output::render_list_human(&entries)
            };
            if let Some(code) = write_stdout_or_exit(&text, error_json, "list") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::from_run_failure(err).with_command("list");
            report_error(error_json, error, 2)
        }
    }
}

fn check_command(
    path: &str,
    no_ignore: bool,
    data: Option<&std::path::Path>,
    json: bool,
    error_json: bool,
) -> i32 {
    let root = match current_root(error_json, "check") {
        Ok(root) => root,
        Err(code) => return code,
    };
    let report = if path == "-" {
        match std::io::read_to_string(std::io::stdin().lock()) {
            Ok(source) => crate::check::check_source(&source, &root, false, data),
            Err(err) => {
                let error =
                    SuziError::io(format!("failed to read stdin: {err}")).with_command("check");
                return report_error(error_json, error, 2);
            }
        }
    } else {
        match run::collect_http_files_with(std::path::Path::new(path), no_ignore) {
            Ok(paths) => {
                let files: Vec<_> = paths
                    .into_iter()
                    .map(|path| (run::normalize_display_path(&path), path))
                    .collect();
                crate::check::check_files(&files, &root, false, data)
            }
            Err(err) => {
                let mut error = SuziError::from_run_failure(err).with_command("check");
                error.message = error.message.replace("`run` or `list`", "`check`");
                return report_error(error_json, error, 2);
            }
        }
    };
    let text = if json {
        format!("{}\n", serde_json::json!(report))
    } else {
        crate::check::render_human(&report)
    };
    if let Some(code) = write_stdout_or_exit(&text, error_json, "check") {
        return code;
    }
    if error_json {
        for problem in &report.errors {
            let mut error = SuziError::new(problem.code, problem.message.clone())
                .with_command("check")
                .with_file(problem.file.clone())
                .with_hint(problem.hint.clone());
            error.context.line = problem.line;
            emit_error(true, &error);
        }
    }
    if report.ok { 0 } else { 2 }
}

fn redact_command(
    path: &str,
    explain: bool,
    config: Option<&std::path::Path>,
    discover_config: bool,
    env: Option<&str>,
    error_json: bool,
) -> i32 {
    let root = match current_root(error_json, "redact") {
        Ok(root) => root,
        Err(code) => return code,
    };
    let settings =
        match crate::config::load_with_discovery(config, &root, env, discover_config, false) {
            Ok(settings) => settings,
            Err(err) => {
                // Deliberately no environment hint here: that helper reads the secret store to
                // redact its suggestions, while `redact` promises not to touch it.
                let error = SuziError::classify(err).with_command("redact");
                return report_error(error_json, error, 2);
            }
        };
    let input = if path == "-" {
        match std::io::read_to_string(std::io::stdin().lock()) {
            Ok(input) => input,
            Err(err) => {
                let error =
                    SuziError::io(format!("failed to read stdin: {err}")).with_command("redact");
                return report_error(error_json, error, 2);
            }
        }
    } else {
        match std::fs::read_to_string(path) {
            Ok(input) => input,
            Err(err) => {
                let error = SuziError::io(format!("failed to read `{path}`: {err}"))
                    .with_file(path)
                    .with_command("redact");
                return report_error(error_json, error, 2);
            }
        }
    };
    let rules = settings.redaction;
    let mut findings = crate::redact::Findings::with_rules(std::sync::Arc::new(rules.clone()));
    let mut variables = std::collections::BTreeMap::new();
    for (name, value) in &settings.env_vars {
        if findings.rules().redacts_variable(name) {
            variables.insert(name.clone(), value.clone());
        }
    }
    for (name, value) in std::env::vars_os() {
        let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
            continue;
        };
        if name.starts_with("SUZI_SECRET_") {
            if !value.is_empty() {
                findings.insert(value.to_string());
            }
        } else if findings.rules().redacts_variable(name) {
            variables.insert(name.to_string(), value.to_string());
        }
    }
    for (name, value) in variables {
        if !value.is_empty() {
            findings.add_certain(value, format!("variable:{name}"));
        }
    }
    for (name, value) in sensitive_header_lines(&input, &rules) {
        if !value.is_empty() {
            let header = std::collections::BTreeMap::from([(name, value)]);
            crate::redact::collect_response_credentials("", &header, &mut findings);
        }
    }
    crate::redact::collect_response_credentials(
        &input,
        &std::collections::BTreeMap::new(),
        &mut findings,
    );
    let redactor = crate::redact::Redactor::from_findings(&findings);
    let output = if explain {
        let mut log = crate::redact::RedactionLog::default();
        log.add_contextual(&findings);
        if serde_json::from_str::<serde_json::Value>(&input).is_ok() {
            log.add_text(&input, &redactor);
        } else {
            let header_redactor = crate::redact::Redactor::for_header_names(&findings);
            let mut rest = String::with_capacity(input.len());
            for chunk in input.split_inclusive('\n') {
                let (content, ending) = split_line_ending(chunk);
                if let Some((name, value)) = sensitive_header_line(content, &rules) {
                    let lower = name.to_ascii_lowercase();
                    let location = format!("header:{lower}");
                    log.add_matches(&lower, &location, &header_redactor);
                    log.add_matches(value, &location, &redactor);
                    rest.push_str(ending);
                } else {
                    rest.push_str(content);
                    rest.push_str(ending);
                }
            }
            log.add_text(&rest, &redactor);
        }
        format!("{}\n", log.to_json(&redactor, &findings))
    } else {
        let redacted = crate::redact::redact_contextual_text(&input, findings.contextual());
        let redacted = redact_header_lines(&redacted, &rules, findings.contextual());
        redactor.redact(&redacted)
    };
    write_stdout_or_exit(&output, error_json, "redact").unwrap_or(0)
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn sensitive_header_line<'a>(
    content: &'a str,
    rules: &crate::redact::RedactionRules,
) -> Option<(&'a str, &'a str)> {
    let (prefix, value) = content.split_once(':')?;
    let name = prefix.trim();
    (valid_header_name(name) && rules.is_sensitive_header(name)).then_some((name, value.trim()))
}

fn sensitive_header_lines(
    input: &str,
    rules: &crate::redact::RedactionRules,
) -> Vec<(String, String)> {
    input
        .lines()
        .filter_map(|line| sensitive_header_line(line, rules))
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

fn split_line_ending(chunk: &str) -> (&str, &str) {
    for ending in ["\r\n", "\n", "\r"] {
        if let Some(content) = chunk.strip_suffix(ending) {
            return (content, ending);
        }
    }
    (chunk, "")
}

fn redact_header_lines(
    text: &str,
    rules: &crate::redact::RedactionRules,
    contextual: &[crate::redact::ContextualFinding],
) -> String {
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        let (content, ending) = split_line_ending(chunk);
        let (prefix, value) = match content.split_once(':') {
            Some((prefix, value)) if valid_header_name(prefix.trim()) => (prefix, value),
            _ => {
                out.push_str(chunk);
                continue;
            }
        };
        let name = prefix.trim();
        let trimmed = value.trim();
        if rules.is_sensitive_header(name)
            && !trimmed.is_empty()
            && crate::redact::redact_contextual_header(name, trimmed, contextual) == "***"
        {
            let start = value.find(trimmed).unwrap_or(0);
            out.push_str(prefix);
            out.push(':');
            out.push_str(&value[..start]);
            out.push_str("***");
            out.push_str(&value[start + trimmed.len()..]);
            out.push_str(ending);
        } else {
            out.push_str(chunk);
        }
    }
    out
}

fn coverage_command(args: &crate::coverage::CoverageArgs, error_json: bool) -> i32 {
    let fail =
        |error: SuziError, code| report_error(error_json, error.with_command("coverage"), code);
    let report = match crate::coverage::report(args) {
        Ok(report) => report,
        Err(error) => return fail(error, 2),
    };
    let text = if args.json {
        format!("{}\n", serde_json::json!(report))
    } else {
        crate::coverage::render_human(&report)
    };
    if let Some(code) = write_stdout_or_exit(&text, error_json, "coverage") {
        return code;
    }
    match args.shortfall(&report) {
        Some(message) => fail(SuziError::new(ErrorCode::Assertion, message), 1),
        None => 0,
    }
}

fn init_command(json: bool, error_json: bool) -> i32 {
    let root = match current_root(error_json, "init") {
        Ok(root) => root,
        Err(code) => return code,
    };
    let report = crate::init::init(&root);
    let text = if json {
        format!("{}\n", serde_json::json!(report))
    } else {
        crate::init::render_human(&report)
    };
    if let Some(code) = write_stdout_or_exit(&text, error_json, "init") {
        return code;
    }
    for problem in &report.errors {
        let error = SuziError::io(problem.message.clone())
            .with_command("init")
            .with_file(problem.path);
        emit_error(error_json, &error);
    }
    if report.ok { 0 } else { 2 }
}

fn doctor_command(json: bool, error_json: bool) -> i32 {
    let root = match current_root(error_json, "doctor") {
        Ok(root) => root,
        Err(code) => return code,
    };
    let report = crate::doctor::diagnose(&root);
    let text = if json {
        format!("{}\n", serde_json::json!(report))
    } else {
        crate::doctor::render_human(&report)
    };
    if let Some(code) = write_stdout_or_exit(&text, error_json, "doctor") {
        return code;
    }
    if error_json {
        for finding in report.errors() {
            let mut error = SuziError::new(finding.code.error_code(), finding.message.clone())
                .with_command("doctor")
                .with_hint(Some(finding.fix.clone()));
            error.context.file = finding.file.clone();
            error.context.line = finding.line;
            emit_error(true, &error);
        }
    }
    if report.ok { 0 } else { 2 }
}

fn schema_command(directives: &[String], json: bool, error_json: bool) -> i32 {
    let schema = match crate::schema::schema_for(directives) {
        Ok(schema) => schema,
        Err(error) => return report_error(error_json, error.with_command("schema"), 2),
    };
    let text = if json {
        format!("{schema}\n")
    } else {
        crate::schema::render_schema_human(&schema)
    };
    if let Some(code) = write_stdout_or_exit(&text, error_json, "schema") {
        return code;
    }
    0
}

fn env_list_command(
    json: bool,
    config: Option<&std::path::Path>,
    discover_config: bool,
    error_json: bool,
) -> i32 {
    let root = match current_root(error_json, "env list") {
        Ok(root) => root,
        Err(code) => return code,
    };
    match crate::config::environment_names_with_options(config, &root, discover_config, false) {
        Ok(environments) => {
            let text = if json {
                format!("{}\n", serde_json::json!({ "environments": environments }))
            } else {
                environments
                    .iter()
                    .map(|name| format!("{name}\n"))
                    .collect()
            };
            if let Some(code) = write_stdout_or_exit(&text, error_json, "env list") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::classify(err).with_command("env list");
            report_error(error_json, error, 2)
        }
    }
}

fn config_show_command(
    json: bool,
    env: Option<&str>,
    config: Option<&std::path::Path>,
    discover_config: bool,
    error_json: bool,
) -> i32 {
    let root = match current_root(error_json, "config show") {
        Ok(root) => root,
        Err(code) => return code,
    };
    match crate::config::show_value(config, &root, env, discover_config, false) {
        Ok(value) => {
            let text = if json {
                format!("{value}\n")
            } else {
                render_config_show_human(&value)
            };
            if let Some(code) = write_stdout_or_exit(&text, error_json, "config show") {
                return code;
            }
            0
        }
        Err(err) => {
            let hint =
                crate::config::environment_hint(&err, config, &root, env, discover_config, false);
            let error = SuziError::classify(err)
                .with_hint(hint)
                .with_command("config show");
            report_error(error_json, error, 2)
        }
    }
}

fn show_scalar(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "none".to_string(),
        serde_json::Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

fn render_config_show_human(value: &serde_json::Value) -> String {
    let settings = &value["settings"];
    let mut lines = vec![
        format!("config: {}", show_scalar(&value["config"])),
        format!("discovered: {}", value["discovered"]),
        format!("env: {}", show_scalar(&value["env"])),
    ];
    for key in [
        "timeout_secs",
        "body_limit",
        "session",
        "env_file",
        "cacert",
        "client_cert",
        "client_key",
        "secret_backend",
        "secret_commands",
        "secret_hosts",
        "policy",
    ] {
        lines.push(format!("{key}: {}", show_scalar(&settings[key])));
    }
    if let Some(redaction) = settings.get("redaction") {
        lines.push(format!("redaction: {redaction}"));
    }
    lines.push("env_vars:".to_string());
    if let Some(vars) = settings["env_vars"].as_object() {
        for (key, value) in vars {
            lines.push(format!("  {key}: {}", show_scalar(value)));
        }
    }
    lines.join("\n") + "\n"
}

fn secret_backend(
    root: &std::path::Path,
    error_json: bool,
    command: &str,
) -> Result<crate::config::SecretBackend, i32> {
    crate::config::load(None, root, None)
        .map(|settings| settings.secret_backend)
        .map_err(|err| {
            let error = SuziError::classify(err).with_command(command);
            report_error(error_json, error, 2)
        })
}

fn invalid_secret_name(name: &str, error_json: bool, command: &str) -> i32 {
    let error = SuziError::usage(format!(
        "invalid secret name: {name:?} (must match [A-Za-z_][A-Za-z0-9_]*)"
    ))
    .with_command(command);
    report_error(error_json, error, 2)
}

fn secret_set_command(name: &str, error_json: bool) -> i32 {
    if !secrets::is_valid_name(name) {
        return invalid_secret_name(name, error_json, "secret set");
    }
    let root = match current_root(error_json, "secret set") {
        Ok(root) => root,
        Err(code) => return code,
    };
    let backend = match secret_backend(&root, error_json, "secret set") {
        Ok(backend) => backend,
        Err(code) => return code,
    };
    if backend == crate::config::SecretBackend::Command {
        let error = SuziError::config(
            "secret backend `command` is read-only; configure [secrets.commands] in suzi.toml",
        )
        .with_command("secret set");
        return report_error(error_json, error, 2);
    }
    let value = if std::io::stdin().is_terminal() {
        match rpassword::prompt_password(format!("Value for {name}: ")) {
            Ok(value) => value,
            Err(err) => {
                let error = SuziError::io(format!("failed to read secret value: {err}"))
                    .with_command("secret set");
                return report_error(error_json, error, 2);
            }
        }
    } else {
        let stdin = std::io::stdin();
        let mut locked = stdin.lock();
        match read_piped_secret(&mut locked) {
            Ok(value) => value,
            Err(err) => {
                let error = SuziError::from_message(ErrorCode::Io, err).with_command("secret set");
                return report_error(error_json, error, 2);
            }
        }
    };
    match secrets::set_secret_for_backend(&root, backend, name, &value) {
        Ok(()) => {
            let line = format!("{name}\n");
            if let Some(code) = write_stdout_or_exit(&line, error_json, "secret set") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::classify(err).with_command("secret set");
            report_error(error_json, error, 2)
        }
    }
}

/// Read one secret value line from non-TTY stdin, trimming the trailing newline.
pub fn read_piped_secret<R: BufRead>(reader: &mut R) -> Result<String, String> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed to read secret value from stdin: {e}"))?;
    if read == 0 {
        return Ok(String::new());
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(line)
}

fn secret_rm_command(name: &str, error_json: bool) -> i32 {
    if !secrets::is_valid_name(name) {
        return invalid_secret_name(name, error_json, "secret rm");
    }
    let root = match current_root(error_json, "secret rm") {
        Ok(root) => root,
        Err(code) => return code,
    };
    let backend = match secret_backend(&root, error_json, "secret rm") {
        Ok(backend) => backend,
        Err(code) => return code,
    };
    if backend == crate::config::SecretBackend::Command {
        let error = SuziError::config(
            "secret backend `command` is read-only; configure [secrets.commands] in suzi.toml",
        )
        .with_command("secret rm");
        return report_error(error_json, error, 2);
    }
    match secrets::remove_secret_for_backend(&root, backend, name) {
        Ok(()) => {
            let line = format!("{name}\n");
            if let Some(code) = write_stdout_or_exit(&line, error_json, "secret rm") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::classify(err).with_command("secret rm");
            report_error(error_json, error, 2)
        }
    }
}

fn trust_command(config: Option<&std::path::Path>, discover_config: bool, error_json: bool) -> i32 {
    let root = match current_root(error_json, "trust") {
        Ok(root) => root,
        Err(code) => return code,
    };
    match crate::config::trust_project(config, &root, discover_config, false) {
        Ok(display) => {
            let line = format!("trusted {display}\n");
            if let Some(code) = write_stdout_or_exit(&line, error_json, "trust") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::classify(err).with_command("trust");
            report_error(error_json, error, 2)
        }
    }
}

fn secret_list_command(json: bool, error_json: bool) -> i32 {
    let root = match current_root(error_json, "secret list") {
        Ok(root) => root,
        Err(code) => return code,
    };
    let settings = match crate::config::load(None, &root, None) {
        Ok(settings) => settings,
        Err(err) => {
            let error = SuziError::classify(err).with_command("secret list");
            return report_error(error_json, error, 2);
        }
    };
    let backend = settings.secret_backend;
    let names = match backend {
        crate::config::SecretBackend::Command => Ok(settings.secret_commands.into_keys().collect()),
        _ => secrets::list_secret_names_for_backend(&root, backend),
    };
    match names {
        Ok(names) => {
            let text = if json {
                format!("{}\n", serde_json::json!({ "secrets": names }))
            } else {
                names.iter().map(|name| format!("{name}\n")).collect()
            };
            if let Some(code) = write_stdout_or_exit(&text, error_json, "secret list") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::classify(err).with_command("secret list");
            report_error(error_json, error, 2)
        }
    }
}

fn session_list_command(error_json: bool) -> i32 {
    let root = match current_root(error_json, "session list") {
        Ok(root) => root,
        Err(code) => return code,
    };
    match session::list(&root) {
        Ok(names) => {
            let text: String = names.iter().map(|name| format!("{name}\n")).collect();
            if let Some(code) = write_stdout_or_exit(&text, error_json, "session list") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::classify(err).with_command("session list");
            report_error(error_json, error, 2)
        }
    }
}

fn session_rm_command(name: &str, error_json: bool) -> i32 {
    let root = match current_root(error_json, "session rm") {
        Ok(root) => root,
        Err(code) => return code,
    };
    match session::remove(&root, name) {
        Ok(()) => {
            let line = format!("{name}\n");
            if let Some(code) = write_stdout_or_exit(&line, error_json, "session rm") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::classify(err).with_command("session rm");
            report_error(error_json, error, 2)
        }
    }
}

fn completions_command(shell: Shell, error_json: bool) -> i32 {
    let mut cmd = Cli::command();
    let mut output = Vec::new();
    generate(shell, &mut cmd, "suzi", &mut output);
    let text = String::from_utf8_lossy(&output);
    if let Some(code) = write_stdout_or_exit(&text, error_json, "completions") {
        return code;
    }
    0
}

fn skill_command(
    stdout: bool,
    reference: Option<&str>,
    check: bool,
    harnesses: &[String],
    error_json: bool,
) -> i32 {
    if stdout {
        let content = reference
            .and_then(skill::reference)
            .unwrap_or_else(skill::content);
        return write_stdout_or_exit(content, error_json, "skill").unwrap_or_default();
    }
    let root = match current_root(error_json, "skill") {
        Ok(root) => root,
        Err(code) => return code,
    };
    if check {
        let targets = match install::skill_check_paths(harnesses) {
            Ok(targets) => targets,
            Err(err) => {
                let error = SuziError::classify(err).with_command("skill");
                return report_error(error_json, error, 2);
            }
        };
        let mut failed = false;
        for (harness, relative) in targets {
            let hint = install::skill_command(harness);
            match skill::check_skill_at(&root, relative) {
                Ok(skill::SkillStatus::UpToDate) => {}
                Ok(skill::SkillStatus::Missing(path)) => {
                    let error = SuziError::config(format!(
                        "skill is missing at {path} ({harness}); run `{hint}` to install it"
                    ))
                    .with_command("skill")
                    .with_file(path);
                    emit_error(error_json, &error);
                    failed = true;
                }
                Ok(skill::SkillStatus::Stale(path)) => {
                    let error = SuziError::config(format!(
                        "skill is stale at {path} ({harness}); run `{hint}` to update it"
                    ))
                    .with_command("skill")
                    .with_file(path);
                    emit_error(error_json, &error);
                    failed = true;
                }
                Err(err) => {
                    let error = SuziError::classify(err)
                        .with_command("skill")
                        .with_file(relative);
                    return report_error(error_json, error, 2);
                }
            }
        }
        return if failed { 1 } else { 0 };
    }
    match skill::write_skill(&root) {
        Ok(_) => {
            let line = format!("{}\n", skill::SKILL_REL_PATH);
            if let Some(code) = write_stdout_or_exit(&line, error_json, "skill") {
                return code;
            }
            0
        }
        Err(err) => {
            let error = SuziError::classify(err).with_command("skill");
            report_error(error_json, error, 2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn clap_usage_errors_exit_2_and_defaults() {
        let err = Cli::try_parse_from(["suzi"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--timeout", "0"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--timeout", "abc"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--body-limit", "abc"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--body-limit=-1"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--body-limit", "1.5"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--oauth-login-timeout", "0"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--jobs", "0"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--jobs", "abc"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "run", "--oauth-login-timeout", "abc"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "bogus"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "--help"]).unwrap_err();
        assert_eq!(err.exit_code(), 0);

        let cli = Cli::try_parse_from(["suzi", "run"]).unwrap();
        match cli.command {
            Command::Run {
                path,
                vars,
                data,
                watch,
                no_ignore,
                dry_run,
                json,
                compact,
                fail_fast,
                fail_on_status,
                jobs,
                verbose,
                stream,
                body_limit,
                timeout,
                cacert,
                client_cert,
                client_key,
                junit,
                env_file,
                record,
                record_raw,
                replay,
                update_snapshots,
                spec,
                config,
                discover_config,
                env,
                tag,
                request,
                with_deps,
                no_browser,
                oauth_login_timeout,
                session,
            } => {
                assert_eq!(path, ".");
                assert!(vars.is_empty());
                assert!(!watch);
                assert_eq!(data, None);
                assert!(!no_ignore);
                assert!(!dry_run);
                assert!(!json);
                assert!(!compact);
                assert!(!fail_fast);
                assert!(!fail_on_status);
                assert_eq!(jobs, None);
                assert!(!verbose);
                assert!(!stream);
                assert_eq!(body_limit, None);
                assert_eq!(timeout, None);
                assert_eq!(cacert, None);
                assert_eq!(client_cert, None);
                assert_eq!(client_key, None);
                assert_eq!(junit, None);
                assert_eq!(env_file, None);
                assert_eq!(record, None);
                assert!(!record_raw);
                assert_eq!(replay, None);
                assert!(!update_snapshots);
                assert_eq!(spec, None);
                assert_eq!(config, None);
                assert!(!discover_config);
                assert_eq!(env, None);
                assert!(tag.is_empty());
                assert!(request.is_empty());
                assert!(!with_deps);
                assert!(!no_browser);
                assert_eq!(oauth_login_timeout, None);
                assert_eq!(session, None);
            }
            _ => panic!("expected run"),
        }
        let cli = Cli::try_parse_from([
            "suzi",
            "run",
            "dir",
            "--dry-run",
            "--json",
            "--compact",
            "--fail-fast",
            "--fail-on-status",
            "--spec",
            "api.yaml",
            "--jobs",
            "4",
            "--verbose",
            "--stream",
            "--body-limit",
            "full",
            "--timeout",
            "5",
            "--cacert",
            "ca.pem",
            "--client-cert",
            "client.pem",
            "--client-key",
            "key.pem",
            "--junit",
            "report.xml",
            "--env-file",
            "vars.env",
            "--record",
            "fixtures",
            "--record-raw",
            "--config",
            "suzi.toml",
            "--discover-config",
            "--env",
            "dev",
            "--tag",
            "smoke",
            "--tag",
            "auth",
            "--request",
            "login",
            "--request",
            "me",
            "--with-deps",
            "--no-browser",
            "--oauth-login-timeout",
            "45",
            "--session",
            "ci",
        ])
        .unwrap();
        match cli.command {
            Command::Run {
                path,
                vars,
                data,
                watch,
                no_ignore,
                dry_run,
                json,
                compact,
                fail_fast,
                fail_on_status,
                jobs,
                verbose,
                stream,
                body_limit,
                timeout,
                cacert,
                client_cert,
                client_key,
                junit,
                env_file,
                record,
                record_raw,
                replay,
                update_snapshots,
                spec,
                config,
                discover_config,
                env,
                tag,
                request,
                with_deps,
                no_browser,
                oauth_login_timeout,
                session,
            } => {
                assert_eq!(path, "dir");
                assert!(vars.is_empty());
                assert!(!watch);
                assert_eq!(data, None);
                assert!(!no_ignore);
                assert!(dry_run);
                assert!(json);
                assert!(compact);
                assert!(fail_fast);
                assert!(fail_on_status);
                assert_eq!(jobs, Some(4));
                assert!(verbose);
                assert!(stream);
                assert_eq!(body_limit, Some(BodyLimit::Full));
                assert_eq!(timeout, Some(5));
                assert_eq!(cacert, Some(std::path::PathBuf::from("ca.pem")));
                assert_eq!(client_cert, Some(std::path::PathBuf::from("client.pem")));
                assert!(!update_snapshots);
                assert_eq!(client_key, Some(std::path::PathBuf::from("key.pem")));
                assert_eq!(junit, Some(std::path::PathBuf::from("report.xml")));
                assert_eq!(env_file, Some(std::path::PathBuf::from("vars.env")));
                assert_eq!(record, Some(std::path::PathBuf::from("fixtures")));
                assert!(record_raw);
                assert_eq!(replay, None);
                assert_eq!(spec, Some(std::path::PathBuf::from("api.yaml")));
                assert_eq!(config, Some(std::path::PathBuf::from("suzi.toml")));
                assert!(discover_config);
                assert_eq!(env.as_deref(), Some("dev"));
                assert_eq!(tag, vec!["smoke", "auth"]);
                assert_eq!(request, vec!["login", "me"]);
                assert!(with_deps);
                assert!(no_browser);
                assert_eq!(oauth_login_timeout, Some(45));
                assert_eq!(session.as_deref(), Some("ci"));
            }
            _ => panic!("expected run"),
        }
        let cli = Cli::try_parse_from(["suzi", "run", "--replay", "fixtures"]).unwrap();
        match cli.command {
            Command::Run {
                record,
                record_raw,
                replay,
                dry_run,
                ..
            } => {
                assert_eq!(record, None);
                assert!(!record_raw);
                assert_eq!(replay, Some(std::path::PathBuf::from("fixtures")));
                assert!(!dry_run);
            }
            _ => panic!("expected run"),
        }
        let err =
            Cli::try_parse_from(["suzi", "run", "--record", "a", "--replay", "b"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(Cli::try_parse_from(["suzi", "run", "--record-raw"]).is_err());
        let err = Cli::try_parse_from(["suzi", "run", "--replay", "a", "--dry-run"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let help = Cli::try_parse_from(["suzi", "run", "--help"]).unwrap_err();
        assert!(help.to_string().contains("--record <DIR>"));
        assert!(help.to_string().contains("--verbose"));
        assert!(help.to_string().contains("--stream"));
        assert!(help.to_string().contains("--body-limit <BYTES|full>"));
        assert!(help.to_string().contains("--replay <DIR>"));
        assert!(help.to_string().contains("--config <PATH>"));
        assert!(help.to_string().contains("--env <NAME>"));
        assert!(help.to_string().contains("--session <NAME>"));
        assert!(help.to_string().contains("--jobs <N>"));
        let help = Cli::try_parse_from(["suzi", "run", "--help"]).unwrap_err();
        assert!(help.to_string().contains("--junit <PATH>"));
        let err = Cli::try_parse_from(["suzi", "run", "--insecure"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let help = Cli::try_parse_from(["suzi", "run", "--help"]).unwrap_err();
        assert_eq!(help.exit_code(), 0);
        assert!(help.to_string().contains("--cacert"));
        assert!(help.to_string().contains("--client-cert <PEM>"));
        assert!(help.to_string().contains("--client-key <PEM>"));
        assert!(!help.to_string().contains("--insecure"));
        assert!(help.to_string().contains("--tag <TAG>"));
        assert!(help.to_string().contains("--request <NAME>"));
        assert!(help.to_string().contains("--with-deps"));
        let cli = Cli::try_parse_from(["suzi", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::List { path, no_ignore, tag, request, json, detailed }
                if path == "." && tag.is_empty() && request.is_empty() && !no_ignore && !json && !detailed
        ));
        let cli = Cli::try_parse_from([
            "suzi",
            "list",
            "dir",
            "--tag",
            "smoke",
            "--tag",
            "auth",
            "--request",
            "login",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::List { path, no_ignore, tag, request, json, detailed }
                if path == "dir"
                    && tag == vec!["smoke", "auth"]
                    && request == vec!["login"]
                    && !no_ignore
                    && json
                    && !detailed
        ));
        let cli = Cli::try_parse_from(["suzi", "list", "dir", "--detailed", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::List {
                detailed: true,
                json: true,
                ..
            }
        ));
        let err = Cli::try_parse_from(["suzi", "list", "--detailed"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let help = Cli::try_parse_from(["suzi", "list", "--help"]).unwrap_err();
        assert_eq!(help.exit_code(), 0);
        assert!(help.to_string().contains("--tag <TAG>"));
        assert!(help.to_string().contains("--request <NAME>"));
        assert!(help.to_string().contains("--json"));
        assert!(help.to_string().contains("--detailed"));
        let cli = Cli::try_parse_from(["suzi", "schema", "--json"]).unwrap();
        assert!(matches!(cli.command, Command::Schema { json: true, .. }));
        let cli = Cli::try_parse_from(["suzi", "schema"]).unwrap();
        assert!(matches!(cli.command, Command::Schema { json: false, .. }));
        let help = Cli::try_parse_from(["suzi", "schema", "--help"]).unwrap_err();
        assert!(help.to_string().contains("--json"));
        let cli = Cli::try_parse_from(["suzi", "skill", "--stdout"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Skill {
                stdout: true,
                reference: None,
                check: false,
                ref harness
            } if harness.is_empty()
        ));
        let cli = Cli::try_parse_from(["suzi", "skill", "--check"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Skill {
                stdout: false,
                reference: None,
                check: true,
                ref harness
            } if harness.is_empty()
        ));
        let cli = Cli::try_parse_from(["suzi", "skill", "--check", "--harness", "codex"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Skill {
                stdout: false,
                reference: None,
                check: true,
                ref harness
            } if harness == &vec!["codex".to_string()]
        ));
        let err = Cli::try_parse_from(["suzi", "skill", "--reference", "run"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "skill", "--harness", "codex"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "skill", "--stdout", "--check"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let cli = Cli::try_parse_from(["suzi", "secret", "set", "NAME"]).unwrap();
        assert!(
            matches!(cli.command, Command::Secret { command: SecretCommand::Set { name } } if name == "NAME")
        );
        let cli = Cli::try_parse_from(["suzi", "secret", "rm", "NAME"]).unwrap();
        assert!(
            matches!(cli.command, Command::Secret { command: SecretCommand::Rm { name } } if name == "NAME")
        );
        let err = Cli::try_parse_from(["suzi", "secret", "rm"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let cli = Cli::try_parse_from(["suzi", "session", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Session {
                command: SessionCommand::List
            }
        ));
        let cli = Cli::try_parse_from(["suzi", "session", "rm", "ci"]).unwrap();
        assert!(
            matches!(cli.command, Command::Session { command: SessionCommand::Rm { name } } if name == "ci")
        );
        let err = Cli::try_parse_from(["suzi", "session", "rm"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);

        let cli = Cli::try_parse_from(["suzi", "ui"]).unwrap();
        assert!(matches!(cli.command, Command::Ui { path, port } if path == "." && port == 0));
        let cli = Cli::try_parse_from(["suzi", "ui", "dir", "--port", "8080"]).unwrap();
        assert!(matches!(cli.command, Command::Ui { path, port } if path == "dir" && port == 8080));
        for args in [
            vec!["suzi", "ui", "--port", "nope"],
            vec!["suzi", "ui", "--port", "70000"],
            vec!["suzi", "ui", "--port", "-1"],
        ] {
            let err = Cli::try_parse_from(args).unwrap_err();
            assert_eq!(err.exit_code(), 2);
        }
        let help = Cli::try_parse_from(["suzi", "ui", "--help"]).unwrap_err();
        assert_eq!(help.exit_code(), 0);
        assert!(help.to_string().contains("--port <PORT>"));
        for (name, shell) in [
            ("bash", Shell::Bash),
            ("zsh", Shell::Zsh),
            ("fish", Shell::Fish),
            ("powershell", Shell::PowerShell),
            ("elvish", Shell::Elvish),
        ] {
            let cli = Cli::try_parse_from(["suzi", "completions", name]).unwrap();
            assert!(matches!(cli.command, Command::Completions { shell: s } if s == shell));
        }
        let err = Cli::try_parse_from(["suzi", "completions"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from(["suzi", "completions", "tcsh"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn piped_secret_reading_trims_trailing_newline_only() {
        assert_eq!(
            read_piped_secret(&mut Cursor::new(b"tok123\n".to_vec())).unwrap(),
            "tok123"
        );
        assert_eq!(
            read_piped_secret(&mut Cursor::new(b"tok123".to_vec())).unwrap(),
            "tok123"
        );
        assert_eq!(
            read_piped_secret(&mut Cursor::new(b"tok123\r\n".to_vec())).unwrap(),
            "tok123"
        );
        assert_eq!(
            read_piped_secret(&mut Cursor::new(b" tok \n".to_vec())).unwrap(),
            " tok "
        );
        assert_eq!(
            read_piped_secret(&mut Cursor::new(b"".to_vec())).unwrap(),
            ""
        );
    }
}
