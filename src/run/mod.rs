//! Request execution: selection, HTTP, OAuth, retries, assertions, captures, and replay.

mod assertions;
mod body;
mod charset;
mod client;
pub(crate) mod data;
mod describe;
mod discovery;
mod download;
mod execute;
mod fixtures;
mod grpc;
mod oauth;
mod options;
mod queue;
mod redirect;
mod results;
mod retry;
mod scrub;
mod select;
mod snapshot;
mod stream;
mod timing;
mod transport;
mod websocket;

pub use assertions::{evaluate_assertions, evaluate_response, render_json_value};
pub use describe::{
    list_detailed_path, list_path, request_detail, request_provides, request_requires,
};
pub use discovery::{
    collect_http_files, collect_http_files_with, find_http_files, normalize_display_path,
};
pub use execute::{run_file_groups, run_file_groups_with_cancel, run_inline, run_path};
pub use options::{
    DEFAULT_OAUTH_LOGIN_TIMEOUT_SECS, DEFAULT_TIMEOUT_SECS, INLINE_FILE_NAME, RunOptions,
    parse_var_override, validate_oauth_login_timeout, validate_var_name,
};
pub use results::{
    AssertionResult, Direction, DownloadResult, DryRunRequest, EmittedStreamEvent,
    MAX_IN_MEMORY_BODY_BYTES, MessageData, RequestResult, RequestTiming, ResponseResult,
    RunFailure, RunOutput, ShownStep, StreamEvent, StreamResult, StreamSink, Summary,
    WebSocketClose, WebSocketMessage, WebSocketResult,
};
pub use select::{ListedRequest, RequestTarget, selection_matches};

pub(crate) use assertions::INVALID_ASSERT_VALUE;
pub(crate) use body::sanitize_form_filename;
pub(crate) fn redact_url_literals(
    text: &str,
    known: &std::collections::BTreeSet<String>,
    literals: &std::collections::BTreeSet<String>,
) -> String {
    redirect::redact_origin_with_literals(text, known, literals)
}
pub(crate) use client::resolve_client_identity_paths;
pub(crate) use describe::for_each_request_template;
pub(crate) use discovery::confine_path_to_root;
pub(crate) use fixtures::{Fixture, load_fixtures};
pub(crate) use results::row_suffix;
pub(crate) use select::{select_requests, visit_selected};
