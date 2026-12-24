use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde_json::{Number, Value};

const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_ERRORS: usize = 8;
const TOO_DEEP: &str = "values nested too deeply";

/// Which rules apply where JSON Schema and OpenAPI schemas differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialect {
    /// `# @assert schema`: unsupported keywords are ignored.
    Plain,
    /// OpenAPI 3.0: `nullable`, boolean `exclusiveMinimum`, and `$ref` replacing its siblings.
    OpenApi30,
    /// OpenAPI 3.1 and later: JSON Schema 2020-12.
    OpenApi31,
}

/// Validate the supported JSON Schema subset shape at parse time.
pub fn check_schema(schema: &Value) -> Result<(), String> {
    if !schema.is_object() && !schema.is_boolean() {
        return Err("schema root must be a JSON object or boolean".to_string());
    }
    check_at(schema, schema, "$", 0, Dialect::Plain)
}

fn check_at(
    schema: &Value,
    root: &Value,
    path: &str,
    depth: usize,
    dialect: Dialect,
) -> Result<(), String> {
    let openapi = dialect != Dialect::Plain;
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!("schema {path}: nesting is too deep"));
    }
    let Some(map) = schema.as_object() else {
        if schema.is_boolean() {
            return Ok(());
        }
        return Err(format!("schema {path}: must be a JSON object or boolean"));
    };
    let fail = |msg: &str| Err(format!("schema {path}: {msg}"));
    if dialect == Dialect::OpenApi30 && map.contains_key("$ref") {
        return Ok(());
    }

    if let Some(kind) = map.get("type") {
        match kind {
            Value::String(name) => {
                if !is_schema_type(name) {
                    return fail(&format!("unknown type `{name}`"));
                }
            }
            Value::Array(names) if !names.is_empty() => {
                let mut seen = BTreeSet::new();
                for name in names {
                    let Some(name) = name.as_str() else {
                        return fail("`type` array must contain only strings");
                    };
                    if !is_schema_type(name) {
                        return fail(&format!("unknown type `{name}`"));
                    }
                    if !seen.insert(name) {
                        return fail(&format!("duplicate type `{name}`"));
                    }
                }
            }
            _ => return fail("`type` must be a type string or non-empty array of type strings"),
        }
    }
    if let Some(values) = map.get("enum")
        && !values.as_array().is_some_and(|array| !array.is_empty())
    {
        return fail("`enum` must be a non-empty array");
    }
    for keyword in ["properties", "patternProperties", "$defs", "definitions"] {
        if let Some(value) = map.get(keyword) {
            let Some(entries) = value.as_object() else {
                return fail(&format!("`{keyword}` must be an object of schemas"));
            };
            for (key, sub) in entries {
                if keyword == "patternProperties" && !openapi {
                    check_pattern(key).map_err(|err| format!("schema {path}: {err}"))?;
                }
                check_at(sub, root, &child_key(path, key), depth + 1, dialect)?;
            }
        }
    }
    if let Some(required) = map.get("required")
        && !required
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
    {
        return fail("`required` must be an array of strings");
    }
    for keyword in [
        "additionalProperties",
        "additionalItems",
        "not",
        "if",
        "then",
        "else",
        "contains",
    ] {
        if let Some(value) = map.get(keyword) {
            check_at(
                value,
                root,
                &format!("{path}.{keyword}"),
                depth + 1,
                dialect,
            )?;
        }
    }
    if let Some(items) = map.get("items") {
        if let Some(tuple) = items.as_array() {
            if tuple.is_empty() {
                return fail("`items` array must not be empty");
            }
            for (index, sub) in tuple.iter().enumerate() {
                check_at(sub, root, &child_index(path, index), depth + 1, dialect)?;
            }
        } else {
            check_at(items, root, &format!("{path}.items"), depth + 1, dialect)?;
        }
    }
    for keyword in ["prefixItems", "allOf", "anyOf", "oneOf"] {
        if let Some(value) = map.get(keyword) {
            let Some(items) = value.as_array() else {
                return fail(&format!("`{keyword}` must be an array of schemas"));
            };
            if keyword != "prefixItems" && items.is_empty() {
                return fail(&format!("`{keyword}` must not be empty"));
            }
            for (index, sub) in items.iter().enumerate() {
                check_at(sub, root, &child_index(path, index), depth + 1, dialect)?;
            }
        }
    }
    if let Some(pattern) = map.get("pattern") {
        let Some(pattern) = pattern.as_str() else {
            return fail("`pattern` must be a string");
        };
        // OpenAPI patterns are ECMAScript; ones this engine lacks are reported as not checked.
        if !openapi {
            check_pattern(pattern).map_err(|err| format!("schema {path}: {err}"))?;
        }
    }
    for keyword in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        if let Some(value) = map.get(keyword)
            && !value.is_number()
            && !(dialect == Dialect::OpenApi30
                && value.is_boolean()
                && keyword.starts_with("exclusive"))
        {
            return fail(&format!("`{keyword}` must be a number"));
        }
    }
    if let Some(value) = map.get("multipleOf")
        && !value.as_f64().is_some_and(|number| number > 0.0)
    {
        return fail("`multipleOf` must be a positive number");
    }
    for keyword in [
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minProperties",
        "maxProperties",
    ] {
        if let Some(value) = map.get(keyword)
            && value.as_u64().is_none()
        {
            return fail(&format!("`{keyword}` must be a non-negative integer"));
        }
    }
    if let Some(value) = map.get("uniqueItems")
        && !value.is_boolean()
    {
        return fail("`uniqueItems` must be a boolean");
    }
    if let Some(reference) = map.get("$ref") {
        let Some(reference) = reference.as_str() else {
            return fail("`$ref` must be a string");
        };
        let Some(target) = resolve_ref(root, reference) else {
            if openapi {
                return Ok(());
            }
            return fail(&format!("unresolved `$ref` `{reference}`"));
        };
        if !target.is_object() && !target.is_boolean() {
            return fail(&format!("`$ref` `{reference}` does not point to a schema"));
        }
    }
    Ok(())
}

fn check_pattern(pattern: &str) -> Result<(), String> {
    Regex::new(pattern)
        .map(|_| ())
        .map_err(|err| format!("invalid `pattern` `{pattern}`: {err}"))
}

fn is_schema_type(name: &str) -> bool {
    matches!(
        name,
        "string" | "number" | "integer" | "boolean" | "array" | "object" | "null"
    )
}

pub(crate) fn resolve_ref<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    if reference == "#" {
        return Some(root);
    }
    let pointer = reference.strip_prefix("#/")?;
    let mut current = root;
    for raw in pointer.split('/') {
        let token = raw.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Object(map) => map.get(&token)?,
            Value::Array(items) => items.get(token.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

/// Validate an instance against a schema already checked with [`check_schema`].
/// Errors carry JSON paths and never echo instance values.
pub fn validate(schema: &Value, instance: &Value) -> Vec<String> {
    let ctx = Context::new(schema, Dialect::Plain);
    let mut errors = Vec::new();
    validate_at(schema, instance, "$", 0, &ctx, &mut errors, MAX_ERRORS);
    errors
}

/// Result of [`validate_openapi`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct OpenApiOutcome {
    /// Definite mismatches; same guarantees as [`validate`].
    pub errors: Vec<String>,
    /// Schema features that could not be checked. The instance is only known to be valid when both
    /// this and `errors` are empty.
    pub not_checked: BTreeSet<String>,
    /// The schema uses `format`, which is an annotation and never checked.
    pub has_format: bool,
}

/// Validate a response against a schema inside the OpenAPI document `root`.
pub(crate) fn validate_openapi(
    schema: &Value,
    root: &Value,
    dialect: Dialect,
    instance: &Value,
) -> OpenApiOutcome {
    let ctx = Context::new(root, dialect);
    let mut gaps = Gaps::default();
    gaps.scan(schema, &ctx);
    if let Some(dialect) = root.get("jsonSchemaDialect")
        && !is_known_dialect(dialect)
    {
        gaps.blocked.insert("`jsonSchemaDialect`".to_string());
    }
    let mut errors = Vec::new();
    if gaps.blocked.is_empty() {
        validate_at(schema, instance, "$", 0, &ctx, &mut errors, MAX_ERRORS);
    }
    if ctx.inconclusive.borrow().contains(TOO_DEEP) {
        // A `not` or `oneOf` may have counted a value accepted only because of its depth.
        errors.clear();
    }
    let mut not_checked = gaps.found;
    not_checked.append(&mut gaps.blocked);
    not_checked.append(&mut ctx.inconclusive.into_inner());
    OpenApiOutcome {
        errors,
        not_checked,
        has_format: gaps.format,
    }
}

/// In the OpenAPI dialects a keyword that cannot be checked accepts everything, so an error always
/// means the instance is invalid; what was let through is reported as not checked.
struct Context<'a> {
    root: &'a Value,
    dialect: Dialect,
    /// What let an instance through without proof.
    inconclusive: RefCell<BTreeSet<String>>,
    /// Whether the subschema at an address has unchecked features, `format` included.
    has_gaps: RefCell<BTreeMap<usize, bool>>,
}

impl<'a> Context<'a> {
    fn new(root: &'a Value, dialect: Dialect) -> Self {
        Self {
            root,
            dialect,
            inconclusive: RefCell::default(),
            has_gaps: RefCell::default(),
        }
    }

    fn openapi(&self) -> bool {
        self.dialect != Dialect::Plain
    }

    /// Whether `schema` accepting an instance may only be due to a feature that was not checked.
    /// Records `keyword` when so.
    fn is_doubtful(&self, schema: &Value, keyword: &str) -> bool {
        if !self.openapi() {
            return false;
        }
        let key = std::ptr::from_ref(schema) as usize;
        let known = self.has_gaps.borrow().get(&key).copied();
        let doubtful = known.unwrap_or_else(|| {
            let mut gaps = Gaps::default();
            gaps.scan(schema, self);
            let doubtful = gaps.format || !gaps.found.is_empty();
            self.has_gaps.borrow_mut().insert(key, doubtful);
            doubtful
        });
        if doubtful {
            self.inconclusive.borrow_mut().insert(format!(
                "`{keyword}` whose result depends on unchecked keywords"
            ));
        }
        doubtful
    }
}

/// Schema features reachable from a schema that validation cannot decide.
#[derive(Default)]
struct Gaps {
    found: BTreeSet<String>,
    /// Problems that make any result meaningless, such as a malformed schema.
    blocked: BTreeSet<String>,
    format: bool,
    visited: BTreeSet<usize>,
}

impl Gaps {
    fn scan(&mut self, schema: &Value, ctx: &Context<'_>) {
        if let Err(message) = check_at(schema, ctx.root, "$", 0, ctx.dialect) {
            self.blocked.insert(format!("malformed {message}"));
            return;
        }
        self.walk(schema, ctx);
    }

    /// Call only on schemas that passed `check_at`, which also bounds the nesting.
    fn walk(&mut self, schema: &Value, ctx: &Context<'_>) {
        if !self.visited.insert(std::ptr::from_ref(schema) as usize) {
            return;
        }
        let Some(map) = schema.as_object() else {
            return;
        };
        if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
            match resolve_ref(ctx.root, reference) {
                Some(target) => self.scan(target, ctx),
                None if reference.starts_with('#') => {
                    self.found.insert("unresolved `$ref`".to_string());
                }
                None => {
                    self.found.insert("external `$ref`".to_string());
                }
            }
            if ctx.dialect == Dialect::OpenApi30 {
                return;
            }
        }
        for (keyword, value) in map {
            match keyword.as_str() {
                "properties" | "patternProperties" => {
                    for (key, sub) in value.as_object().into_iter().flatten() {
                        if keyword == "patternProperties" && Regex::new(key).is_err() {
                            self.found
                                .insert("`patternProperties` regular expression".to_string());
                        }
                        self.walk(sub, ctx);
                    }
                }
                "additionalProperties"
                | "additionalItems"
                | "not"
                | "if"
                | "then"
                | "else"
                | "contains" => self.walk(value, ctx),
                "items" | "prefixItems" | "allOf" | "anyOf" | "oneOf" => match value {
                    Value::Array(items) => items.iter().for_each(|sub| self.walk(sub, ctx)),
                    sub => self.walk(sub, ctx),
                },
                "pattern" => {
                    if value.as_str().is_some_and(|text| Regex::new(text).is_err()) {
                        self.found
                            .insert("`pattern` regular expression".to_string());
                    }
                }
                "format" => self.format = true,
                "$schema" if !is_known_dialect(value) => {
                    self.blocked.insert("`$schema`".to_string());
                }
                "$id" => {
                    self.blocked.insert("`$id`".to_string());
                }
                "$ref" | "$defs" | "definitions" | "type" | "enum" | "const" | "required"
                | "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum"
                | "multipleOf" | "minLength" | "maxLength" | "minItems" | "maxItems"
                | "uniqueItems" | "minProperties" | "maxProperties" | "nullable" => {}
                // Annotations, which never decide validity.
                "title" | "description" | "default" | "example" | "examples" | "deprecated"
                | "readOnly" | "writeOnly" | "externalDocs" | "xml" | "discriminator"
                | "$comment" | "$schema" | "$anchor" | "contentMediaType" | "contentEncoding"
                | "contentSchema" => {}
                extension if extension.starts_with("x-") => {}
                unsupported => {
                    self.found.insert(format!("`{unsupported}`"));
                }
            }
        }
    }
}

fn is_known_dialect(uri: &Value) -> bool {
    uri.as_str().is_some_and(|uri| {
        uri.contains("json-schema.org/draft/2020-12/") || uri.contains("spec.openapis.org/oas/")
    })
}

/// Whether a property is only ever sent in requests, so a response may omit it even if required.
fn is_write_only(schema: Option<&Value>, root: &Value) -> bool {
    let mut current = schema;
    for _ in 0..MAX_SCHEMA_DEPTH {
        let Some(schema) = current else {
            return false;
        };
        if schema.get("writeOnly") == Some(&Value::Bool(true)) {
            return true;
        }
        current = schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| resolve_ref(root, reference));
    }
    false
}

fn is_valid(schema: &Value, instance: &Value, path: &str, depth: usize, ctx: &Context<'_>) -> bool {
    if depth > MAX_SCHEMA_DEPTH && !ctx.openapi() {
        return false;
    }
    let mut errors = Vec::new();
    validate_at(schema, instance, path, depth, ctx, &mut errors, 1);
    errors.is_empty()
}

fn validate_at(
    schema: &Value,
    instance: &Value,
    path: &str,
    depth: usize,
    ctx: &Context<'_>,
    errors: &mut Vec<String>,
    limit: usize,
) {
    if errors.len() >= limit {
        return;
    }
    if depth > MAX_SCHEMA_DEPTH {
        if ctx.openapi() {
            ctx.inconclusive.borrow_mut().insert(TOO_DEEP.to_string());
            return;
        }
        push(
            errors,
            limit,
            format!("{path}: schema recursion limit exceeded"),
        );
        return;
    }
    let Some(map) = schema.as_object() else {
        if schema == &Value::Bool(false) {
            push(errors, limit, format!("{path}: rejected by schema"));
        }
        return;
    };

    let openapi30 = ctx.dialect == Dialect::OpenApi30;
    // Honoured wherever it is written: generators also put it next to `$ref`, `allOf`, or `enum`.
    if openapi30 && instance.is_null() && map.get("nullable") == Some(&Value::Bool(true)) {
        return;
    }
    if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
        match resolve_ref(ctx.root, reference) {
            Some(target) => {
                validate_at(target, instance, path, depth + 1, ctx, errors, limit);
            }
            None if ctx.openapi() => {}
            None => push(
                errors,
                limit,
                format!("{path}: unresolved schema reference `{reference}`"),
            ),
        }
        if openapi30 {
            return;
        }
    }

    if let Some(kind) = map.get("type")
        && !matches_type(instance, kind)
    {
        push(
            errors,
            limit,
            format!(
                "{path}: expected {}, got {}",
                describe_type(kind),
                json_type_name(instance)
            ),
        );
    }
    if let Some(values) = map.get("enum").and_then(Value::as_array)
        && !values.iter().any(|value| json_equal(value, instance))
    {
        push(
            errors,
            limit,
            format!("{path}: value is not one of the allowed enum values"),
        );
    }
    if let Some(expected) = map.get("const")
        && !json_equal(instance, expected)
    {
        push(
            errors,
            limit,
            format!("{path}: value does not match the expected constant"),
        );
    }

    if let Value::Number(number) = instance {
        // OpenAPI 3.0 makes a bound exclusive with a boolean next to it.
        let exclusive = |keyword: &str| openapi30 && map.get(keyword) == Some(&Value::Bool(true));
        if let Some(Value::Number(bound)) = map.get("minimum") {
            let ordering = compare_numbers(number, bound);
            if exclusive("exclusiveMinimum") && ordering != Ordering::Greater {
                push(errors, limit, format!("{path}: expected > {bound}"));
            } else if ordering == Ordering::Less {
                push(errors, limit, format!("{path}: expected >= {bound}"));
            }
        }
        if let Some(Value::Number(bound)) = map.get("maximum") {
            let ordering = compare_numbers(number, bound);
            if exclusive("exclusiveMaximum") && ordering != Ordering::Less {
                push(errors, limit, format!("{path}: expected < {bound}"));
            } else if ordering == Ordering::Greater {
                push(errors, limit, format!("{path}: expected <= {bound}"));
            }
        }
        if let Some(Value::Number(bound)) = map.get("exclusiveMinimum")
            && compare_numbers(number, bound) != Ordering::Greater
        {
            push(errors, limit, format!("{path}: expected > {bound}"));
        }
        if let Some(Value::Number(bound)) = map.get("exclusiveMaximum")
            && compare_numbers(number, bound) != Ordering::Less
        {
            push(errors, limit, format!("{path}: expected < {bound}"));
        }
        if let Some(Value::Number(divisor)) = map.get("multipleOf") {
            let is_multiple = if let (Some(value), Some(divisor)) =
                (integer_as_i128(number), integer_as_i128(divisor))
            {
                value.checked_rem(divisor) == Some(0)
            } else {
                let value = number.as_f64().unwrap_or(f64::NAN);
                let divisor = divisor.as_f64().unwrap_or(f64::NAN);
                let quotient = value / divisor;
                divisor != 0.0 && (quotient - quotient.round()).abs() <= 1e-9
            };
            if !is_multiple {
                push(
                    errors,
                    limit,
                    format!("{path}: expected a multiple of {divisor}"),
                );
            }
        }
    }

    if let Some(text) = instance.as_str() {
        let length = text.chars().count() as u64;
        if let Some(min) = map.get("minLength").and_then(Value::as_u64)
            && length < min
        {
            push(
                errors,
                limit,
                format!("{path}: expected at least {min} characters"),
            );
        }
        if let Some(max) = map.get("maxLength").and_then(Value::as_u64)
            && length > max
        {
            push(
                errors,
                limit,
                format!("{path}: expected at most {max} characters"),
            );
        }
        if let Some(pattern) = map.get("pattern").and_then(Value::as_str) {
            let matched = Regex::new(pattern).map_or(ctx.openapi(), |regex| regex.is_match(text));
            if !matched {
                push(
                    errors,
                    limit,
                    format!("{path}: does not match the required pattern"),
                );
            }
        }
    }

    if let Some(object) = instance.as_object() {
        let property_count = object.len() as u64;
        if let Some(min) = map.get("minProperties").and_then(Value::as_u64)
            && property_count < min
        {
            push(
                errors,
                limit,
                format!("{path}: expected at least {min} properties"),
            );
        }
        if let Some(max) = map.get("maxProperties").and_then(Value::as_u64)
            && property_count > max
        {
            push(
                errors,
                limit,
                format!("{path}: expected at most {max} properties"),
            );
        }
        let properties = map.get("properties").and_then(Value::as_object);
        if let Some(required) = map.get("required").and_then(Value::as_array) {
            for key in required.iter().filter_map(Value::as_str) {
                if !object.contains_key(key)
                    && !(ctx.openapi()
                        && is_write_only(properties.and_then(|all| all.get(key)), ctx.root))
                {
                    push(
                        errors,
                        limit,
                        format!("{}: required property is missing", child_key(path, key)),
                    );
                }
            }
        }
        let pattern_properties = map.get("patternProperties").and_then(Value::as_object);
        if let Some(properties) = properties {
            for (key, sub) in properties {
                if let Some(value) = object.get(key) {
                    validate_at(
                        sub,
                        value,
                        &child_key(path, key),
                        depth + 1,
                        ctx,
                        errors,
                        limit,
                    );
                }
            }
        }
        let mut covered: BTreeSet<&str> = BTreeSet::new();
        if let Some(properties) = properties {
            covered.extend(
                object
                    .keys()
                    .filter(|key| properties.contains_key(*key))
                    .map(String::as_str),
            );
        }
        let mut covers_all = false;
        if let Some(pattern_properties) = pattern_properties {
            for (pattern, sub) in pattern_properties {
                let Ok(regex) = Regex::new(pattern) else {
                    covers_all = ctx.openapi();
                    continue;
                };
                for (key, value) in object {
                    if regex.is_match(key) {
                        covered.insert(key.as_str());
                        validate_at(
                            sub,
                            value,
                            &child_key(path, key),
                            depth + 1,
                            ctx,
                            errors,
                            limit,
                        );
                    }
                }
            }
        }
        if let Some(additional) = map.get("additionalProperties")
            && !covers_all
        {
            for (key, value) in object {
                if covered.contains(key.as_str()) {
                    continue;
                }
                match additional {
                    Value::Bool(true) => {}
                    Value::Bool(false) => push(
                        errors,
                        limit,
                        format!("{}: unexpected property", child_key(path, key)),
                    ),
                    _ => validate_at(
                        additional,
                        value,
                        &child_key(path, key),
                        depth + 1,
                        ctx,
                        errors,
                        limit,
                    ),
                }
            }
        }
    }

    if let Some(array) = instance.as_array() {
        let item_count = array.len() as u64;
        if let Some(min) = map.get("minItems").and_then(Value::as_u64)
            && item_count < min
        {
            push(
                errors,
                limit,
                format!("{path}: expected at least {min} items"),
            );
        }
        if let Some(max) = map.get("maxItems").and_then(Value::as_u64)
            && item_count > max
        {
            push(
                errors,
                limit,
                format!("{path}: expected at most {max} items"),
            );
        }
        if map.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            let unique = array
                .iter()
                .enumerate()
                .all(|(index, item)| array[..index].iter().all(|other| !json_equal(other, item)));
            if !unique {
                push(
                    errors,
                    limit,
                    format!("{path}: expected unique array items"),
                );
            }
        }
        let mut prefix_len = 0;
        if let Some(prefix) = map.get("prefixItems").and_then(Value::as_array) {
            prefix_len = prefix.len();
            for (index, sub) in prefix.iter().enumerate().take(array.len()) {
                validate_at(
                    sub,
                    &array[index],
                    &child_index(path, index),
                    depth + 1,
                    ctx,
                    errors,
                    limit,
                );
            }
        }
        if let Some(contains) = map.get("contains")
            && !(ctx.openapi() && map.contains_key("minContains"))
        {
            let matched = array.iter().enumerate().any(|(index, item)| {
                is_valid(contains, item, &child_index(path, index), depth + 1, ctx)
            });
            if !matched {
                push(
                    errors,
                    limit,
                    format!("{path}: expected at least one item to match `contains`"),
                );
            }
        }
        if let Some(items) = map.get("items") {
            if let Some(tuple) = items.as_array() {
                for (index, sub) in tuple.iter().enumerate().take(array.len()) {
                    validate_at(
                        sub,
                        &array[index],
                        &child_index(path, index),
                        depth + 1,
                        ctx,
                        errors,
                        limit,
                    );
                }
                if array.len() > tuple.len() {
                    match map.get("additionalItems") {
                        Some(Value::Bool(false)) => {
                            for (index, _) in array.iter().enumerate().skip(tuple.len()) {
                                push(
                                    errors,
                                    limit,
                                    format!("{}: unexpected item", child_index(path, index)),
                                );
                            }
                        }
                        Some(Value::Bool(true)) | None => {}
                        Some(additional) => {
                            for (index, value) in array.iter().enumerate().skip(tuple.len()) {
                                validate_at(
                                    additional,
                                    value,
                                    &child_index(path, index),
                                    depth + 1,
                                    ctx,
                                    errors,
                                    limit,
                                );
                            }
                        }
                    }
                }
            } else {
                for (index, value) in array.iter().enumerate().skip(prefix_len) {
                    validate_at(
                        items,
                        value,
                        &child_index(path, index),
                        depth + 1,
                        ctx,
                        errors,
                        limit,
                    );
                }
            }
        }
    }

    if let Some(all) = map.get("allOf").and_then(Value::as_array) {
        for sub in all {
            validate_at(sub, instance, path, depth + 1, ctx, errors, limit);
        }
    }
    if let Some(any) = map.get("anyOf").and_then(Value::as_array)
        && !any
            .iter()
            .any(|sub| is_valid(sub, instance, path, depth + 1, ctx))
    {
        push(
            errors,
            limit,
            format!("{path}: did not match any schema in anyOf"),
        );
    }
    if let Some(one) = map.get("oneOf").and_then(Value::as_array) {
        let matched = one
            .iter()
            .filter(|sub| is_valid(sub, instance, path, depth + 1, ctx))
            .count();
        let doubtful = matched > 1 && one.iter().any(|sub| ctx.is_doubtful(sub, "oneOf"));
        if matched != 1 && !doubtful {
            push(
                errors,
                limit,
                format!(
                    "{path}: expected exactly one schema in oneOf to match (matched {matched})"
                ),
            );
        }
    }
    if let Some(not) = map.get("not")
        && is_valid(not, instance, path, depth + 1, ctx)
        && !ctx.is_doubtful(not, "not")
    {
        push(
            errors,
            limit,
            format!("{path}: matched a schema forbidden by not"),
        );
    }
    if let Some(condition) = map.get("if") {
        if is_valid(condition, instance, path, depth + 1, ctx) {
            if let Some(then) = map.get("then")
                && !ctx.is_doubtful(condition, "if")
            {
                validate_at(then, instance, path, depth + 1, ctx, errors, limit);
            }
        } else if let Some(otherwise) = map.get("else") {
            validate_at(otherwise, instance, path, depth + 1, ctx, errors, limit);
        }
    }
}

fn json_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => compare_numbers(a, b) == Ordering::Equal,
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| json_equal(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, value)| b.get(key).is_some_and(|other| json_equal(value, other)))
        }
        _ => left == right,
    }
}

fn compare_numbers(left: &Number, right: &Number) -> Ordering {
    match (integer_as_i128(left), integer_as_i128(right)) {
        (Some(left), Some(right)) => left.cmp(&right),
        (None, None) => {
            let left = left.as_f64().unwrap_or(f64::NAN);
            let right = right.as_f64().unwrap_or(f64::NAN);
            if left < right {
                Ordering::Less
            } else if left > right {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
        (Some(integer), None) => compare_integer_float(integer, right),
        (None, Some(integer)) => compare_integer_float(integer, left).reverse(),
    }
}

fn compare_integer_float(integer: i128, float_number: &Number) -> Ordering {
    let float = float_number.as_f64().unwrap_or(f64::NAN);
    const LIMIT: f64 = 170141183460469231731687303715884105728.0; // 2^127
    if float >= LIMIT {
        return Ordering::Less;
    }
    if float < -LIMIT {
        return Ordering::Greater;
    }
    let truncated = float.trunc() as i128;
    match integer.cmp(&truncated) {
        Ordering::Equal if float.fract() == 0.0 => Ordering::Equal,
        Ordering::Equal if float > 0.0 => Ordering::Less,
        Ordering::Equal => Ordering::Greater,
        order => order,
    }
}

fn integer_as_i128(number: &Number) -> Option<i128> {
    if number.is_i64() || number.is_u64() {
        return number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from));
    }
    let float = number.as_f64()?;
    if !float.is_finite() || float.fract() != 0.0 {
        return None;
    }
    // f64-to-int casts saturate, so reject values outside i128's range first.
    const LIMIT: f64 = 170141183460469231731687303715884105728.0; // 2^127
    if float < -LIMIT || float >= LIMIT {
        return None;
    }
    Some(float as i128)
}

fn push(errors: &mut Vec<String>, limit: usize, message: String) {
    if errors.len() < limit {
        errors.push(message);
    }
}

fn matches_type(instance: &Value, expected: &Value) -> bool {
    match expected {
        Value::String(name) => type_name_matches(instance, name),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| type_name_matches(instance, name)),
        _ => false,
    }
}

fn type_name_matches(instance: &Value, expected: &str) -> bool {
    match expected {
        "null" => instance.is_null(),
        "boolean" => instance.is_boolean(),
        "string" => instance.is_string(),
        "array" => instance.is_array(),
        "object" => instance.is_object(),
        "number" => instance.is_number(),
        "integer" => match instance {
            Value::Number(number) => {
                number.is_i64()
                    || number.is_u64()
                    || number.as_f64().is_some_and(|value| value.fract() == 0.0)
            }
            _ => false,
        },
        _ => false,
    }
}

fn describe_type(kind: &Value) -> String {
    match kind {
        Value::String(name) => name.clone(),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" or "),
        _ => "a valid type".to_string(),
    }
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn child_key(path: &str, key: &str) -> String {
    let simple = !key.is_empty()
        && key
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    if simple {
        format!("{path}.{key}")
    } else {
        format!("{path}[{}]", Value::String(key.to_string()))
    }
}

fn child_index(path: &str, index: usize) -> String {
    format!("{path}[{index}]")
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{Dialect, check_schema, validate, validate_openapi};

    #[test]
    fn validates_core_keywords_with_paths() {
        let schema = json!({
            "type": "object",
            "required": ["id", "items"],
            "additionalProperties": false,
            "properties": {
                "id": {"type": "integer", "minimum": 1},
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {"name": {"type": "string", "minLength": 2}}
                    }
                }
            }
        });
        check_schema(&schema).unwrap();
        assert!(validate(&schema, &json!({"id": 2, "items": [{"name": "ok"}]})).is_empty());
        let errors = validate(
            &schema,
            &json!({"id": 0, "items": [{"name": "x"}], "extra": true}),
        );
        assert!(
            errors.iter().any(|e| e.contains("$.id: expected >= 1")),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("$.items[0].name: expected at least 2 characters")),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("$.extra: unexpected property")),
            "{errors:?}"
        );
        let errors = validate(&schema, &json!({"items": []}));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("$.id: required property is missing")),
            "{errors:?}"
        );
    }

    #[test]
    fn supports_boolean_schemas_refs_and_combinators() {
        let schema = json!({
            "$defs": {"name": {"type": "string", "pattern": "^[a-z]+$"}},
            "oneOf": [
                {"type": "null"},
                {"$ref": "#/$defs/name"}
            ]
        });
        check_schema(&schema).unwrap();
        assert!(validate(&schema, &json!(null)).is_empty());
        assert!(validate(&schema, &json!("abc")).is_empty());
        let errors = validate(&schema, &json!("ABC"));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("$: expected exactly one schema in oneOf")),
            "{errors:?}"
        );
        let contains = json!({"type": "array", "contains": {"type": "integer"}});
        check_schema(&contains).unwrap();
        assert!(validate(&contains, &json!([1, "a"])).is_empty());
        let errors = validate(&contains, &json!(["a", "b"]));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("$: expected at least one item to match `contains`")),
            "{errors:?}"
        );
        let false_schema = json!(false);
        check_schema(&false_schema).unwrap();
        assert_eq!(
            validate(&false_schema, &json!(1)),
            vec!["$: rejected by schema"]
        );
    }

    #[test]
    fn keeps_large_integers_distinct() {
        let const_schema = json!({"const": 9_007_199_254_740_992_i64});
        check_schema(&const_schema).unwrap();
        assert!(validate(&const_schema, &json!(9_007_199_254_740_992_i64)).is_empty());
        assert!(!validate(&const_schema, &json!(9_007_199_254_740_993_i64)).is_empty());
        assert!(validate(&const_schema, &json!(9_007_199_254_740_992.0_f64)).is_empty());
        let next_schema = json!({"const": 9_007_199_254_740_993_i64});
        assert!(!validate(&next_schema, &json!(9_007_199_254_740_992.0_f64)).is_empty());
        let big_u64 = json!({"const": 18_446_744_073_709_551_615_u64});
        check_schema(&big_u64).unwrap();
        assert!(validate(&big_u64, &json!(18_446_744_073_709_551_615_u64)).is_empty());
        assert!(!validate(&big_u64, &json!(18_446_744_073_709_551_614_u64)).is_empty());
        let enum_schema = json!({"enum": [9_007_199_254_740_993_i64]});
        check_schema(&enum_schema).unwrap();
        assert!(!validate(&enum_schema, &json!(9_007_199_254_740_992_i64)).is_empty());
        let unique = json!({"type": "array", "uniqueItems": true});
        check_schema(&unique).unwrap();
        assert!(
            validate(
                &unique,
                &json!([9_007_199_254_740_992_i64, 9_007_199_254_740_993_i64])
            )
            .is_empty()
        );
        assert!(!validate(&unique, &json!([1, 1.0])).is_empty());
    }

    #[test]
    fn numeric_bounds_and_multiple_of_keep_large_integers_exact() {
        let minimum = json!({"minimum": 9_007_199_254_740_993_i64});
        check_schema(&minimum).unwrap();
        let errors = validate(&minimum, &json!(9_007_199_254_740_992_i64));
        assert!(
            errors
                .iter()
                .any(|e| e.contains("expected >= 9007199254740993")),
            "{errors:?}"
        );
        assert!(validate(&minimum, &json!(9_007_199_254_740_993_i64)).is_empty());
        let maximum = json!({"maximum": 9_007_199_254_740_992_i64});
        check_schema(&maximum).unwrap();
        assert!(!validate(&maximum, &json!(9_007_199_254_740_993_i64)).is_empty());
        let exclusive_minimum = json!({"exclusiveMinimum": 9_007_199_254_740_993_i64});
        check_schema(&exclusive_minimum).unwrap();
        assert!(!validate(&exclusive_minimum, &json!(9_007_199_254_740_993_i64)).is_empty());
        assert!(validate(&exclusive_minimum, &json!(9_007_199_254_740_994_i64)).is_empty());
        let exclusive_maximum = json!({"exclusiveMaximum": 9_007_199_254_740_993_i64});
        check_schema(&exclusive_maximum).unwrap();
        assert!(!validate(&exclusive_maximum, &json!(9_007_199_254_740_993_i64)).is_empty());
        assert!(validate(&exclusive_maximum, &json!(9_007_199_254_740_992_i64)).is_empty());
        let even = json!({"multipleOf": 2});
        check_schema(&even).unwrap();
        assert!(!validate(&even, &json!(9_007_199_254_740_993_i64)).is_empty());
        assert!(validate(&even, &json!(9_007_199_254_740_992_i64)).is_empty());
        assert!(validate(&even, &json!(-9_007_199_254_740_992_i64)).is_empty());
        assert!(!validate(&even, &json!(-9_007_199_254_740_993_i64)).is_empty());
        let half = json!({"multipleOf": 0.5});
        check_schema(&half).unwrap();
        assert!(validate(&half, &json!(1.5)).is_empty());
        assert!(!validate(&half, &json!(1.2)).is_empty());
        let fractional_minimum = json!({"minimum": 1.5});
        check_schema(&fractional_minimum).unwrap();
        assert!(!validate(&fractional_minimum, &json!(1)).is_empty());
        assert!(validate(&fractional_minimum, &json!(2)).is_empty());
    }

    #[test]
    fn covers_documented_keywords_and_numeric_equality() {
        let cases: Vec<(&str, Value, Vec<Value>, Vec<Value>)> = vec![
            (
                "enum",
                json!({"enum": ["a", 1]}),
                vec![json!("a"), json!(1.0)],
                vec![json!("b")],
            ),
            (
                "const",
                json!({"const": 1}),
                vec![json!(1.0)],
                vec![json!(2)],
            ),
            (
                "minItems",
                json!({"minItems": 2}),
                vec![json!([1, 2])],
                vec![json!([1])],
            ),
            (
                "maxItems",
                json!({"maxItems": 1}),
                vec![json!([1])],
                vec![json!([1, 2])],
            ),
            (
                "minProperties",
                json!({"minProperties": 1}),
                vec![json!({"a": 1})],
                vec![json!({})],
            ),
            (
                "maxProperties",
                json!({"maxProperties": 1}),
                vec![json!({"a": 1})],
                vec![json!({"a": 1, "b": 2})],
            ),
            (
                "maxLength",
                json!({"maxLength": 3}),
                vec![json!("abc")],
                vec![json!("abcd")],
            ),
            (
                "maximum",
                json!({"maximum": 5}),
                vec![json!(5)],
                vec![json!(6)],
            ),
            (
                "exclusiveMinimum",
                json!({"exclusiveMinimum": 5}),
                vec![json!(6)],
                vec![json!(5)],
            ),
            (
                "exclusiveMaximum",
                json!({"exclusiveMaximum": 5}),
                vec![json!(4)],
                vec![json!(5)],
            ),
            (
                "multipleOf",
                json!({"multipleOf": 0.5}),
                vec![json!(1.5)],
                vec![json!(1.2)],
            ),
            (
                "uniqueItems",
                json!({"uniqueItems": true}),
                vec![json!([1, 2]), json!([1, "1"])],
                vec![json!([1, 1.0])],
            ),
            (
                "prefixItems",
                json!({"prefixItems": [{"type": "string"}]}),
                vec![json!(["ok", 5])],
                vec![json!([5])],
            ),
            (
                "tuple items + additionalItems false",
                json!({"items": [{"type": "string"}], "additionalItems": false}),
                vec![json!(["ok"])],
                vec![json!(["ok", 2])],
            ),
            (
                "tuple items + additionalItems schema",
                json!({
                    "items": [{"type": "string"}],
                    "additionalItems": {"type": "integer"}
                }),
                vec![json!(["ok", 2])],
                vec![json!(["ok", "no"])],
            ),
            (
                "patternProperties",
                json!({"patternProperties": {"^x-": {"type": "integer"}}}),
                vec![json!({"x-a": 1})],
                vec![json!({"x-a": "no"})],
            ),
            (
                "allOf",
                json!({"allOf": [{"type": "integer"}, {"minimum": 3}]}),
                vec![json!(4)],
                vec![json!(2)],
            ),
            (
                "anyOf",
                json!({"anyOf": [{"type": "string"}, {"type": "integer"}]}),
                vec![json!("a"), json!(1)],
                vec![json!(true)],
            ),
            (
                "not",
                json!({"not": {"type": "string"}}),
                vec![json!(1)],
                vec![json!("x")],
            ),
            (
                "if/then/else",
                json!({
                    "if": {"type": "integer"},
                    "then": {"minimum": 0},
                    "else": {"type": "string"}
                }),
                vec![json!(1), json!("x")],
                vec![json!(-1), json!(true)],
            ),
        ];

        for (name, schema, passing, failing) in cases {
            check_schema(&schema).unwrap_or_else(|err| panic!("{name}: {err}"));
            for value in passing {
                let errors = validate(&schema, &value);
                assert!(errors.is_empty(), "{name}: {value}: {errors:?}");
            }
            for value in failing {
                let errors = validate(&schema, &value);
                assert!(!errors.is_empty(), "{name}: {value}: expected errors");
            }
        }
    }

    #[test]
    fn rejects_malformed_schema_shapes() {
        assert!(check_schema(&json!([1])).unwrap_err().contains("root"));
        assert!(
            check_schema(&json!({"type": "bogus"}))
                .unwrap_err()
                .contains("unknown type")
        );
        assert!(
            check_schema(&json!({"pattern": "("}))
                .unwrap_err()
                .contains("invalid `pattern`")
        );
        assert!(
            check_schema(&json!({"$ref": "#/missing"}))
                .unwrap_err()
                .contains("unresolved")
        );
    }

    /// Errors, unchecked features, and whether `format` was seen.
    fn openapi(
        dialect: Dialect,
        schema: Value,
        instance: Value,
    ) -> (Vec<String>, Vec<String>, bool) {
        let root = json!({"components": {"schemas": {
            "Name": {"type": "string"},
            "Id": {"type": "string", "format": "uuid"},
            "Tree": {"type": "object", "properties": {
                "kids": {"type": "array", "items": {"$ref": "#/components/schemas/Tree"}}
            }}
        }}});
        let outcome = validate_openapi(&schema, &root, dialect, &instance);
        (
            outcome.errors,
            outcome.not_checked.into_iter().collect(),
            outcome.has_format,
        )
    }

    #[test]
    fn openapi_dialects_differ_where_the_specs_do() {
        use Dialect::{OpenApi30, OpenApi31};
        let name = "#/components/schemas/Name";
        for (dialect, schema, instance, errors) in [
            (
                OpenApi30,
                json!({"type": "string", "nullable": true}),
                json!(null),
                vec![],
            ),
            (
                OpenApi30,
                json!({"nullable": true, "allOf": [{"$ref": name}]}),
                json!(null),
                vec![],
            ),
            (
                OpenApi30,
                json!({"nullable": true, "enum": ["a"]}),
                json!(null),
                vec![],
            ),
            (
                OpenApi30,
                json!({"type": "string", "nullable": true}),
                json!(1),
                vec!["$: expected string, got number"],
            ),
            (
                OpenApi31,
                json!({"type": "string", "nullable": true}),
                json!(null),
                vec!["$: expected string, got null"],
            ),
            (
                OpenApi31,
                json!({"type": ["string", "null"]}),
                json!(null),
                vec![],
            ),
            (
                OpenApi30,
                json!({"minimum": 5, "exclusiveMinimum": true}),
                json!(5),
                vec!["$: expected > 5"],
            ),
            (
                OpenApi30,
                json!({"maximum": 5, "exclusiveMaximum": true}),
                json!(5),
                vec!["$: expected < 5"],
            ),
            (
                OpenApi30,
                json!({"minimum": 5, "exclusiveMinimum": false}),
                json!(5),
                vec![],
            ),
            (
                OpenApi31,
                json!({"exclusiveMinimum": 5}),
                json!(5),
                vec!["$: expected > 5"],
            ),
            // `$ref` replaces its siblings in 3.0 only.
            (
                OpenApi30,
                json!({"$ref": name, "maxLength": 1}),
                json!("long"),
                vec![],
            ),
            (
                OpenApi31,
                json!({"$ref": name, "maxLength": 1}),
                json!("long"),
                vec!["$: expected at most 1 characters"],
            ),
            // A response may omit what only requests send.
            (
                OpenApi30,
                json!({"required": ["pw", "id"], "properties": {"pw": {"writeOnly": true}}}),
                json!({}),
                vec!["$.id: required property is missing"],
            ),
            (
                OpenApi30,
                json!({"type": "object", "properties": {"a": {"items": {"$ref": name}}}}),
                json!({"a": ["x", 2]}),
                vec!["$.a[1]: expected string, got number"],
            ),
        ] {
            let label = format!("{dialect:?} {schema} {instance}");
            let (found, not_checked, _) = openapi(dialect, schema, instance);
            assert_eq!(found, errors, "{label}");
            assert!(not_checked.is_empty(), "{label}: {not_checked:?}");
        }
    }

    #[test]
    fn unsupported_openapi_schema_features_are_reported_and_never_fail() {
        use Dialect::{OpenApi30, OpenApi31};
        for (dialect, schema, instance, expected) in [
            (
                OpenApi31,
                json!({"propertyNames": {"maxLength": 1}}),
                json!({"long": 1}),
                "`propertyNames`",
            ),
            (
                OpenApi31,
                json!({"unevaluatedProperties": false}),
                json!({"a": 1}),
                "`unevaluatedProperties`",
            ),
            (
                OpenApi31,
                json!({"contains": {"type": "string"}, "minContains": 0}),
                json!([1]),
                "`minContains`",
            ),
            (
                OpenApi30,
                json!({"items": {"$ref": "https://example.com/s.json"}}),
                json!([1]),
                "external `$ref`",
            ),
            (
                OpenApi30,
                json!({"$ref": "#/components/schemas/Nope"}),
                json!(1),
                "unresolved `$ref`",
            ),
            (
                OpenApi30,
                json!({"pattern": "^(?!x)"}),
                json!("x"),
                "`pattern` regular expression",
            ),
            (
                OpenApi31,
                json!({"patternProperties": {"(?=x)": {}}, "additionalProperties": false}),
                json!({"x": 1}),
                "`patternProperties` regular expression",
            ),
            (
                OpenApi30,
                json!({"type": "any"}),
                json!(1),
                "malformed schema $: unknown type `any`",
            ),
            (
                OpenApi31,
                json!({"$id": "https://example.com/s", "type": "string"}),
                json!(1),
                "`$id`",
            ),
            (
                OpenApi31,
                json!({"$schema": "http://json-schema.org/draft-07/schema#", "type": "string"}),
                json!(1),
                "`$schema`",
            ),
            (OpenApi30, json!({"typo": 1}), json!(1), "`typo`"),
        ] {
            let label = format!("{schema} {instance}");
            let (errors, not_checked, _) = openapi(dialect, schema, instance);
            assert!(errors.is_empty(), "{label}: {errors:?}");
            assert_eq!(not_checked, [expected], "{label}");
        }
        // What can be checked still is.
        let (errors, not_checked, _) = openapi(
            OpenApi31,
            json!({"type": "object", "propertyNames": {"maxLength": 1}}),
            json!([]),
        );
        assert_eq!(errors, ["$: expected object, got array"]);
        assert_eq!(not_checked, ["`propertyNames`"]);
    }

    #[test]
    fn unchecked_keywords_do_not_decide_one_of_not_or_if() {
        let id = json!({"$ref": "#/components/schemas/Id"});
        let doubtful =
            |keyword: &str| format!("`{keyword}` whose result depends on unchecked keywords");
        for (schema, instance, keyword) in [
            (
                json!({"oneOf": [id, {"type": "string", "format": "email"}]}),
                json!("x"),
                "oneOf",
            ),
            (json!({"not": id}), json!("x"), "not"),
            (json!({"if": id, "then": false}), json!("x"), "if"),
        ] {
            let (errors, not_checked, has_format) = openapi(Dialect::OpenApi31, schema, instance);
            assert!(errors.is_empty(), "{keyword}: {errors:?}");
            assert_eq!(not_checked, [doubtful(keyword)]);
            assert!(has_format);
        }
        // No match at all is certain, whatever `format` would have said.
        let (errors, not_checked, _) = openapi(
            Dialect::OpenApi31,
            json!({"oneOf": [id, {"type": "boolean"}]}),
            json!(1),
        );
        assert_eq!(
            errors,
            ["$: expected exactly one schema in oneOf to match (matched 0)"]
        );
        assert!(not_checked.is_empty());
        let (errors, ..) = openapi(Dialect::OpenApi31, json!({"oneOf": [true, true]}), json!(1));
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn deep_openapi_values_are_not_checked_rather_than_failed() {
        let tree = json!({"$ref": "#/components/schemas/Tree"});
        let nest =
            |depth: usize, leaf: Value| (0..depth).fold(leaf, |inner, _| json!({"kids": [inner]}));
        let (errors, not_checked, _) = openapi(Dialect::OpenApi30, tree.clone(), nest(5, json!(1)));
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(not_checked.is_empty());
        let (errors, not_checked, _) = openapi(Dialect::OpenApi30, tree, nest(40, json!({})));
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(not_checked, ["values nested too deeply"]);
    }
}
