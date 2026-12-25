//! gRPC messages: compiling `.proto` files, and converting between JSON and protobuf.

use std::path::{Path, PathBuf};

use prost_reflect::prost::Message as _;
use prost_reflect::{DynamicMessage, MessageDescriptor, MethodDescriptor, SerializeOptions};
use protox::file::{File, FileResolver, GoogleFileResolver};

use crate::parser::{
    ProtoDirective, Request, confined_file_metadata, read_confined_file, validate_relative_path,
};

const MAX_PROTO_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const OK: u16 = 0;
pub(crate) const UNAVAILABLE: u16 = 14;
pub(crate) const UNAUTHENTICATED: u16 = 16;

/// Status names, by code.
const STATUS_NAMES: [&str; 17] = [
    "OK",
    "CANCELLED",
    "UNKNOWN",
    "INVALID_ARGUMENT",
    "DEADLINE_EXCEEDED",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION",
    "ABORTED",
    "OUT_OF_RANGE",
    "UNIMPLEMENTED",
    "INTERNAL",
    "UNAVAILABLE",
    "DATA_LOSS",
    "UNAUTHENTICATED",
];

fn status_name(code: u16) -> Option<&'static str> {
    STATUS_NAMES.get(usize::from(code)).copied()
}

/// The code with its name, such as `5 NOT_FOUND`.
pub(crate) fn shown_status(code: u16) -> String {
    match status_name(code) {
        Some(name) => format!("{code} {name}"),
        None => code.to_string(),
    }
}

pub(crate) fn status_code(name: &str) -> Option<u16> {
    let code = STATUS_NAMES.iter().position(|known| *known == name)?;
    u16::try_from(code).ok()
}

/// Finds imports next to the `.proto` file, in the directories above it up to the one of the
/// `.http` file, and in the import directories of the directive.
struct Files {
    base_dir: PathBuf,
    dirs: Vec<PathBuf>,
}

/// Read a `.proto` file. Compiler errors quote the source, so no other file may get that far.
fn read_proto(base_dir: &Path, relative: &str) -> Result<String, String> {
    let is_proto = |path: &Path| path.extension().is_some_and(|ext| ext == "proto");
    if !is_proto(Path::new(relative)) {
        return Err(format!("proto file `{relative}` must end in .proto"));
    }
    let (target, size) = confined_file_metadata(base_dir, relative, "proto file")?;
    if !is_proto(&target) {
        return Err(format!(
            "proto file `{relative}` links to a file that does not end in .proto"
        ));
    }
    if size > MAX_PROTO_FILE_BYTES {
        return Err(format!(
            "proto file `{relative}` exceeds {MAX_PROTO_FILE_BYTES} bytes"
        ));
    }
    String::from_utf8(read_confined_file(base_dir, relative, "proto file")?)
        .map_err(|_| format!("proto file `{relative}` is not UTF-8"))
}

impl FileResolver for Files {
    fn open_file(&self, name: &str) -> Result<File, protox::Error> {
        // The standard `google/protobuf` files are built in.
        if let Ok(file) = GoogleFileResolver::new().open_file(name) {
            return Ok(file);
        }
        validate_relative_path(name, "import").map_err(protox::Error::new)?;
        for dir in &self.dirs {
            let relative = dir.join(name);
            if self.base_dir.join(&relative).is_file() {
                let text = read_proto(&self.base_dir, &relative.to_string_lossy())
                    .map_err(protox::Error::new)?;
                return File::from_source(name, &text);
            }
        }
        Err(protox::Error::file_not_found(name))
    }
}

/// The method that the path of `url` names, from the `.proto` file of the directive.
fn find_method(
    base_dir: &Path,
    proto: &ProtoDirective,
    path: &str,
) -> Result<MethodDescriptor, String> {
    let (service_name, method_name) = path
        .strip_prefix('/')
        .and_then(|path| path.split_once('/'))
        .filter(|(service, method)| {
            !service.is_empty() && !method.is_empty() && !method.contains('/')
        })
        .ok_or("a GRPC URL must end in /package.Service/Method")?;

    let file = Path::new(&proto.path);
    // Check the file itself first: the compiler reports a missing one as a missing import.
    read_proto(base_dir, &proto.path)?;
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let dirs = file
        .ancestors()
        .skip(1)
        .map(Path::to_path_buf)
        .chain(proto.imports.iter().map(PathBuf::from))
        .collect();
    let mut compiler = protox::Compiler::with_file_resolver(Files {
        base_dir: base_dir.to_path_buf(),
        dirs,
    });
    compiler
        .open_file(&*name)
        .map_err(|err| format!("invalid proto file `{}`: {err}", proto.path))?;
    let pool = compiler.descriptor_pool();

    let Some(service) = pool.get_service_by_name(service_name) else {
        let known: Vec<String> = pool
            .services()
            .map(|service| format!("`{}`", service.full_name()))
            .collect();
        return Err(format!(
            "no service `{service_name}` in proto file `{}`; it has {}",
            proto.path,
            if known.is_empty() {
                "no services".to_string()
            } else {
                known.join(", ")
            }
        ));
    };
    let Some(method) = service
        .methods()
        .find(|method| method.name() == method_name)
    else {
        let known: Vec<String> = service
            .methods()
            .map(|method| format!("`{}`", method.name()))
            .collect();
        return Err(format!(
            "service `{service_name}` has no method `{method_name}`; it has {}",
            known.join(", ")
        ));
    };
    if method.is_client_streaming() || method.is_server_streaming() {
        return Err(format!(
            "`{service_name}/{method_name}` is a streaming method; GRPC requests support unary methods only"
        ));
    }
    Ok(method)
}

/// The method of a resolved `GRPC` request.
pub(crate) fn method(
    base_dir: &Path,
    proto: Option<&ProtoDirective>,
    url: &str,
) -> Result<MethodDescriptor, String> {
    let proto = proto.ok_or("a GRPC request needs `# @proto <file.proto>`")?;
    let url = url::Url::parse(url).map_err(|err| format!("invalid URL: {err}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("a GRPC URL must use http or https".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("a GRPC URL cannot have a query or fragment".to_string());
    }
    find_method(base_dir, proto, url.path())
}

/// What is wrong with a `GRPC` request as written, as far as its templates let that be told.
pub(crate) fn problem(base_dir: &Path, request: &Request) -> Option<String> {
    let proto = request.directives.proto.as_ref()?;
    let url = &request.url_template;
    let (path, unknown_start) = match url.split_once("://") {
        Some((_, rest)) => (rest.find('/').map_or("", |start| &rest[start..]), false),
        // A variable has the scheme and host, and perhaps a part of the path.
        None => {
            let rest = url.split_once("}}").map_or("", |(_, rest)| rest);
            (rest, rest.split('/').count() != 3)
        }
    };
    if unknown_start || path.contains("{{") {
        return read_proto(base_dir, &proto.path).err();
    }
    let method = match find_method(base_dir, proto, path) {
        Ok(method) => method,
        Err(message) => return Some(message),
    };
    let body = request.body.as_deref().unwrap_or_default();
    if body.contains("{{") {
        return None;
    }
    encode(method.input(), body).err()
}

/// The protobuf form of a JSON message. No text means an empty message.
pub(crate) fn encode(message: MessageDescriptor, json: &str) -> Result<Vec<u8>, String> {
    let name = message.full_name().to_string();
    let json = if json.trim().is_empty() { "{}" } else { json };
    let mut source = serde_json::Deserializer::from_str(json);
    DynamicMessage::deserialize(message, &mut source)
        .and_then(|message| source.end().map(|()| message))
        .map(|message| message.encode_to_vec())
        .map_err(|err| format!("the request body is not a valid `{name}` message: {err}"))
}

/// The JSON form of a protobuf message, with fields that have their default value.
pub(crate) fn decode(message: MessageDescriptor, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let name = message.full_name().to_string();
    let failed = |err: &dyn std::fmt::Display| {
        format!("the response is not a valid `{name}` message: {err}")
    };
    let message = DynamicMessage::decode(message, bytes).map_err(|err| failed(&err))?;
    let mut json = serde_json::Serializer::new(Vec::new());
    let options = SerializeOptions::new().skip_default_fields(false);
    message
        .serialize_with_options(&mut json, &options)
        .map_err(|err| failed(&err))?;
    Ok(json.into_inner())
}
