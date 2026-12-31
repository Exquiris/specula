use crate::{Error, Result, Store, TimestampError, Window, digest, identifier, timestamp};
use regex::Regex;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json, value::RawValue};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_RECORD: usize = 256 * 1024;
const MAX_RECORDS: usize = 250_000;
const REJECTION_PAGE: usize = 30;
pub(crate) const TEMPLATE_VERSION: u8 = 15;
const REDACTION_POLICY_CONFLICT: Error = Error::Invalid(
    "import conflicts with a previous redaction policy; use a fresh database to apply a different policy",
);

#[derive(Clone, Copy, Debug, serde::Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Adapter {
    Macos,
    Json,
    Syslog,
    Otel,
}

impl Adapter {
    fn name(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Json => "json",
            Self::Syslog => "syslog",
            Self::Otel => "otel",
        }
    }

    fn timestamp(self, value: &str) -> std::result::Result<i64, TimestampError> {
        static COMPACT_OFFSET_TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?[+-][0-9]{4}\z")
                .expect("valid compact-offset timestamp pattern")
        });
        if matches!(self, Self::Macos) && COMPACT_OFFSET_TIMESTAMP.is_match(value) {
            // Keep RFC 3339 calendar and offset validation for compact macOS offsets.
            let (hours, minutes) = value.split_at(value.len() - 2);
            return timestamp(&format!("{hours}:{minutes}"));
        }
        timestamp(value)
    }

    fn message_field(self) -> &'static str {
        match self {
            Self::Macos => "eventMessage",
            Self::Json | Self::Syslog | Self::Otel => "message",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub enum InputFormat {
    #[default]
    Auto,
    Ndjson,
    JsonArray,
}

pub struct ImportOptions<'a> {
    pub adapter: Adapter,
    pub source: &'a str,
    pub path: &'a Path,
    pub input_format: InputFormat,
    pub coverage: Option<&'a Path>,
    pub redact_fields: &'a [String],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    from: String,
    to: String,
    scope: String,
    complete: bool,
}

#[derive(Default, Serialize)]
struct Accounting {
    accepted: usize,
    duplicates: usize,
    rejected: usize,
    suspected_overlap: usize,
    rejection_reasons: BTreeMap<String, usize>,
    rejection_examples: Vec<(usize, String)>,
}

#[derive(Default, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub(crate) struct Resource {
    pub(crate) host: Option<String>,
    pub(crate) service: Option<String>,
    pub(crate) process: Option<String>,
    pub(crate) process_image_path: Option<String>,
    pub(crate) process_instance: Option<String>,
    pub(crate) subsystem: Option<String>,
    pub(crate) category: Option<String>,
}

impl Resource {
    pub(crate) fn known_identity(&self) -> bool {
        let has_process = self.process.is_some() || self.process_image_path.is_some();
        self.host.is_some()
            && ((has_process && self.process_instance.is_some())
                || (!has_process && self.service.is_some()))
    }

    pub(crate) fn could_match(&self, other: &Self) -> bool {
        [
            (&self.host, &other.host),
            (&self.service, &other.service),
            (&self.process, &other.process),
            (&self.process_image_path, &other.process_image_path),
            (&self.process_instance, &other.process_instance),
            (&self.subsystem, &other.subsystem),
            (&self.category, &other.category),
        ]
        .into_iter()
        .all(|(left, right)| left.is_none() || right.is_none() || left == right)
    }
}

struct Event {
    id: String,
    content_key: String,
    overlap_key: String,
    explicit_id: bool,
    origin: i64,
    observed: Option<i64>,
    resource: Resource,
    resource_identity: Resource,
    template: String,
    parameters: BTreeMap<String, Value>,
    facts: Value,
    trace: Option<String>,
    severity: &'static str,
    sample: String,
}

fn severity_level(value: &str) -> Option<(u8, &'static str)> {
    match value.trim().to_ascii_lowercase().as_str() {
        "fatal" | "fault" | "critical" | "emergency" | "alert" => Some((5, "critical")),
        "error" => Some((4, "error")),
        "warn" | "warning" => Some((3, "warning")),
        "info" | "notice" | "default" => Some((2, "info")),
        "debug" | "trace" => Some((1, "debug")),
        _ => None,
    }
}

static CREDENTIAL_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:set-cookie|cookie|(?:proxy-)?authorization)(?:\\+)?["']?\s*[:=]\s*"#)
        .expect("static credential header pattern")
});
static HEADER_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[^\r\n]*(?:(?:\r\n|[\r\n])[ \t]+[^\r\n]*)*")
        .expect("static folded header value pattern")
});
// Search each family independently. A bearer match can consume the scheme
// of a password-bearing URL, leaving its userinfo outside the first match.
static SECRETS: LazyLock<[Regex; 4]> = LazyLock::new(|| {
    [
        r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
        r"(?i)\bbearer\s+[a-z0-9._~+/=-]+",
        r"(?i)\b(?:sk_(?:live|test)_[a-z0-9_-]+|gh[pousr]_[a-z0-9_]+|AKIA[A-Z0-9]{16})\b",
        // Embedded JSON may escape either forward slash in the authority prefix.
        r"(?i)\b[a-z][a-z0-9+.-]*:(?:\\*/){2}[^\s/@]*:[^\s/@]+@",
    ]
    .map(|pattern| Regex::new(pattern).expect("static redaction pattern"))
});
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)(?:\\+["'])?\b(?:password|passwd|secret|token|api[_-]?key"#,
        r#"|client[_-]?secret|(?:access|refresh|id)[_-]?token)"#,
        r#"(?:(\\+["'])|["']?)\s*[:=]"#
    ))
    .expect("static credential assignment pattern")
});
static QUOTED_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    // Consume escapes as pairs. A missing closing quote masks the rest of
    // the message because the credential boundary is unknown.
    Regex::new(concat!(
        r#"(?s)\A(?:"(?:\\.|[^"\\])*(?:"|\\?\z)"#,
        r#"|'(?:\\.|[^'\\])*(?:'|\\?\z))"#
    ))
    .expect("static credential value pattern")
});
static CHURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?",
        r"|\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b",
        // A bare request field can carry an outcome such as request=failed.
        r#"|(?:\brequest[_-]?id|"request[_-]?id"|'request[_-]?id')\s*[=:]\s*"#,
        r#"(?:"[a-z0-9._-]+"|'[a-z0-9._-]+'|[a-z0-9._-]+)"#
    ))
    .expect("static template pattern")
});

/// Inspect a bounded local export to select an adapter for the guided workflow.
pub fn detect_adapter(path: &Path) -> Result<Adapter> {
    let bytes = bounded_file(path, MAX_FILE)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::Failed("input must be UTF-8"))?;
    let text = text.trim_start_matches('\u{feff}').trim_start();
    if crate::textlog::looks_like_bracket_log(text.lines().next().unwrap_or("")) {
        return Ok(Adapter::Syslog);
    }
    if text.starts_with('{') || text.starts_with('[') {
        if text.contains("\"eventMessage\"") {
            Ok(Adapter::Macos)
        } else {
            Ok(Adapter::Json)
        }
    } else {
        Ok(Adapter::Syslog)
    }
}

fn bounded_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    // Reject named pipes/devices before open. O_NONBLOCK also protects against a
    // local replacement with a FIFO between the metadata check and open.
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::Failed("input must be a regular file"));
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Failed("input must be a regular file"));
    }
    if metadata.len() > limit as u64 {
        return Err(Error::Failed("input exceeds file limit"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::Failed("input exceeds file limit"));
    }
    Ok(bytes)
}

fn contains_secret(value: &str) -> bool {
    CREDENTIAL_HEADER.is_match(value)
        || SECRETS.iter().any(|pattern| pattern.is_match(value))
        || ASSIGNMENT.is_match(value)
}

fn redact_secrets(value: &str) -> Cow<'_, str> {
    // Match headers against the original text. An assignment such as
    // "token= Authorization: ..." can otherwise consume the header name.
    let mut ranges: Vec<_> = SECRETS
        .iter()
        .flat_map(|pattern| pattern.find_iter(value))
        .map(|found| found.range())
        .collect();
    // A second header inside a masked line can extend onto another line.
    // Scan prefixes independently and reuse the end of shared folded values.
    let mut header_end = 0;
    for prefix in CREDENTIAL_HEADER.find_iter(value) {
        if prefix.end() >= header_end {
            let body = HEADER_VALUE
                .find(&value[prefix.end()..])
                .expect("header value may be empty");
            header_end = prefix.end() + body.end();
        }
        ranges.push(prefix.start()..header_end);
    }
    // Find each assignment prefix independently of its value. A value can
    // consume the start of a nested assignment whose quoted tail extends
    // past the outer match.
    let mut escaped_line_end = 0;
    let mut unquoted_end = 0;
    let mut query_end = 0;
    for assignment in ASSIGNMENT.captures_iter(value) {
        let prefix = assignment.get(0).expect("full assignment match");
        let remainder = &value[prefix.end()..];
        let body = remainder.trim_start();
        let body_start = value.len() - body.len();
        // Commas and semicolons are valid query data. Nested '?' prefixes
        // share the same boundary, so scan each parameter only once.
        let query = value[..prefix.start()].ends_with(['?', '&']) && prefix.as_str().ends_with('=');
        if query && body_start >= query_end {
            query_end = body
                .find(|c: char| c.is_whitespace() || matches!(c, '&' | '#'))
                .map_or(value.len(), |offset| body_start + offset);
        }
        let end = if assignment.get(1).is_some()
            || (body.starts_with('\\') && body.trim_start_matches('\\').starts_with(['"', '\'']))
        {
            // Whitespace after the delimiter can span lines. Mask through the
            // value's line, reusing its end for nested escaped assignments.
            if body_start >= escaped_line_end {
                escaped_line_end = body
                    .find(['\r', '\n'])
                    .map_or(value.len(), |offset| body_start + offset);
            }
            escaped_line_end
        } else if body.starts_with(['"', '\'']) {
            QUOTED_VALUE
                .find(body)
                .map_or(value.len(), |found| body_start + found.end())
        } else if query {
            query_end
        } else {
            // A chain such as token=password=... can share one unquoted
            // span. Scan its terminator once instead of rescanning each suffix.
            if body_start >= unquoted_end {
                unquoted_end = body
                    .find(|character: char| {
                        character.is_whitespace() || matches!(character, ',' | ';')
                    })
                    .map_or(value.len(), |offset| body_start + offset);
            }
            if unquoted_end == body_start {
                prefix.end()
            } else {
                unquoted_end
            }
        };
        // Quoted values can also extend past a space or ampersand.
        let end = if query { end.max(query_end) } else { end };
        ranges.push(prefix.start()..end);
    }
    ranges.sort_unstable_by_key(|range| range.start);
    let mut ranges = ranges.into_iter();
    let Some(mut masked) = ranges.next() else {
        return Cow::Borrowed(value);
    };
    let mut output = String::new();
    let mut cursor = 0;
    for next in ranges {
        if next.start < masked.end {
            masked.end = masked.end.max(next.end);
        } else {
            output.push_str(&value[cursor..masked.start]);
            output.push_str("[redacted]");
            cursor = masked.end;
            masked = next;
        }
    }
    output.push_str(&value[cursor..masked.start]);
    output.push_str("[redacted]");
    output.push_str(&value[masked.end..]);
    Cow::Owned(output)
}

fn safe_text(value: &str) -> String {
    redact_secrets(value)
        .chars()
        .map(|character| {
            if character.is_control() || matches!(character, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}') {
                '�'
            } else {
                character
            }
        })
        .collect()
}

fn value_id(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

// Parse scalars directly with arbitrary precision. Keep containers on the
// unique-key path so a user object cannot impersonate serde_json's internal
// number representation. Each raw child starts a new parser, so enforce the
// original container depth limit across parsers.
struct RecordVisitor {
    depth: usize,
}

fn record_value(raw: &RawValue, depth: usize) -> serde_json::Result<Value> {
    let text = raw.get();
    if !text.starts_with(['{', '[']) {
        return serde_json::from_str(text);
    }
    if depth >= 127 {
        return Err(de::Error::custom("record nesting limit"));
    }
    serde_json::Deserializer::from_str(text).deserialize_any(RecordVisitor { depth: depth + 1 })
}

impl<'de> Visitor<'de> for RecordVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JSON with unique object keys")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut input: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(raw) = input.next_element::<&RawValue>()? {
            values.push(record_value(raw, self.depth).map_err(de::Error::custom)?);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut input: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut values = Map::new();
        while let Some((key, raw)) = input.next_entry::<String, &RawValue>()? {
            let value = record_value(raw, self.depth).map_err(de::Error::custom)?;
            if values.insert(key, value).is_some() {
                return Err(de::Error::custom("ambiguous JSON object"));
            }
        }
        Ok(Value::Object(values))
    }
}

struct Normalizer<'a> {
    adapter: Adapter,
    source: &'a str,
    fingerprint: &'a str,
    redacted: BTreeSet<&'a str>,
    key: &'a [u8],
}

struct Rejection {
    reason: &'static str,
    origin: Option<i64>,
}

impl From<&'static str> for Rejection {
    fn from(reason: &'static str) -> Self {
        Self {
            reason,
            origin: None,
        }
    }
}

impl Normalizer<'_> {
    fn normalize(&self, raw: &[u8], position: usize) -> std::result::Result<Event, Rejection> {
        if raw.len() > MAX_RECORD {
            return Err("record_too_large".into());
        }
        let value = serde_json::from_slice::<&RawValue>(raw)
            .and_then(|raw| record_value(raw, 0))
            .map_err(|_| "malformed_or_ambiguous_json_or_depth_limit")?;
        let fields = value.as_object().ok_or("unsupported_record")?;
        let origin = fields
            .get("timestamp")
            .and_then(Value::as_str)
            .ok_or("missing_or_invalid_timestamp")?;
        let origin = self
            .adapter
            .timestamp(origin)
            .map_err(|error| match error {
                TimestampError::Invalid => "missing_or_invalid_timestamp",
                TimestampError::LeapSecond => "unsupported_leap_second",
                TimestampError::Precision => "unsupported_timestamp_precision",
            })?;
        self.normalize_fields(fields, position, origin)
            .map_err(|reason| Rejection {
                reason,
                origin: Some(origin),
            })
    }

    fn normalize_fields(
        &self,
        fields: &serde_json::Map<String, Value>,
        position: usize,
        origin: i64,
    ) -> std::result::Result<Event, &'static str> {
        let observed = match fields.get("observed_timestamp") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let value = value.as_str().ok_or("invalid_observed_timestamp")?;
                Some(self.adapter.timestamp(value).map_err(|error| match error {
                    TimestampError::Invalid => "invalid_observed_timestamp",
                    TimestampError::LeapSecond => "unsupported_observed_leap_second",
                    TimestampError::Precision => "unsupported_observed_timestamp_precision",
                })?)
            }
        };
        let message_field = self.adapter.message_field();
        let message = fields
            .get(message_field)
            .and_then(Value::as_str)
            .ok_or("missing_or_invalid_message")?;
        let explicit = match (self.adapter, fields.get("event_id")) {
            (Adapter::Json, Some(Value::String(id))) if value_id(id) => Some(id.as_str()),
            (Adapter::Json, Some(value)) if !value.is_null() => return Err("invalid_event_id"),
            _ => None,
        };
        let id = match explicit {
            Some(id) => digest(&[b"event-v1", self.source.as_bytes(), id.as_bytes()]),
            None => digest(&[
                b"position-v1",
                self.source.as_bytes(),
                self.fingerprint.as_bytes(),
                &(position as u64).to_be_bytes(),
            ]),
        };
        // ID conflicts compare the entire record. Generic exports may omit
        // event_id or emit null, so ignore only that top-level key for overlap.
        let canonical = serde_json::to_vec(fields).map_err(|_| "unsupported_record")?;
        let content_key = digest(&[self.key, b"content-v2", &canonical]);
        let overlap_bytes =
            if matches!(self.adapter, Adapter::Json) && fields.contains_key("event_id") {
                let body: BTreeMap<_, _> = fields
                    .iter()
                    .filter(|(key, _)| *key != "event_id")
                    .collect();
                serde_json::to_vec(&body).map_err(|_| "unsupported_record")?
            } else {
                canonical
            };
        let overlap_key = digest(&[self.key, b"overlap-v1", &overlap_bytes]);
        let redacted_message = if self.redacted.contains(message_field) {
            "[redacted]".into()
        } else {
            // Masking can expand a bounded record. Only truncate the stored sample.
            if matches!(self.adapter, Adapter::Syslog) {
                // Redact the entire block before rendering line breaks safely.
                redact_secrets(message)
                    .split('\n')
                    .map(|line| safe_text(&line.replace('\t', "    ")))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                safe_text(message)
            }
        };
        let template_message = if matches!(self.adapter, Adapter::Syslog) {
            crate::textlog::summary_template(&redacted_message)
        } else {
            redacted_message.clone()
        };
        let normalized = CHURN.replace_all(&template_message, "<dynamic>");
        let normalized = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
        // Keep the fingerprint stable when a redaction revision leaves the normalized text unchanged.
        let template = digest(&[b"specula-template-v2", normalized.as_bytes()]);
        let valid_resource_label = |value: &str| {
            let trimmed = value.trim();
            !trimmed.is_empty()
                && trimmed.len() <= 128
                && !contains_secret(trimmed)
                && !trimmed.chars().any(char::is_control)
        };
        let resource_field = |key: &str| {
            if self.redacted.contains(key) {
                return None;
            }
            let value = fields.get(key)?.as_str()?;
            valid_resource_label(value).then_some(value)
        };
        let correlation = |key: &str| {
            if self.redacted.contains(key) {
                return None;
            }
            let value = fields.get(key)?.as_str()?;
            (value_id(value) && !contains_secret(value))
                .then(|| digest(&[self.key, key.as_bytes(), value.as_bytes()]))
        };
        let host = resource_field("host");
        let service = resource_field("service");
        let process = resource_field("process");
        let process_image_path = match self.adapter {
            Adapter::Macos => resource_field("processImagePath"),
            Adapter::Json | Adapter::Syslog | Adapter::Otel => None,
        };
        let subsystem = resource_field("subsystem");
        let category = resource_field("category");
        let process_instance = correlation("process_instance");
        let discarded_resource = ["host", "service", "process", "subsystem", "category"]
            .into_iter()
            .chain(matches!(self.adapter, Adapter::Macos).then_some("processImagePath"))
            .any(|key| {
                fields.get(key).is_some_and(|value| {
                    !value.is_null() && !value.as_str().is_some_and(valid_resource_label)
                })
            });
        let masked_resource = [
            "host",
            "service",
            "process",
            "subsystem",
            "category",
            "process_instance",
        ]
        .into_iter()
        .chain(matches!(self.adapter, Adapter::Macos).then_some("processImagePath"))
        .any(|key| {
            fields
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|value| contains_secret(value.trim()))
        });
        let display = |value: Option<&str>| value.map(|value| safe_text(value.trim()));
        // Sanitization can give different labels identical display text.
        let identity = |field: &[u8], value: Option<&str>| {
            value.map(|value| digest(&[self.key, b"resource-v1", field, value.as_bytes()]))
        };
        let resource_identity = Resource {
            host: identity(b"host", host),
            service: identity(b"service", service),
            process: identity(b"process", process),
            process_image_path: identity(b"processImagePath", process_image_path),
            process_instance: process_instance.clone(),
            subsystem: identity(b"subsystem", subsystem),
            category: identity(b"category", category),
        };
        let resource = Resource {
            host: display(host),
            service: display(service),
            process: display(process),
            process_image_path: display(process_image_path),
            process_instance,
            subsystem: display(subsystem),
            category: display(category),
        };
        let supplied_severity = resource_field("severity").and_then(severity_level);
        let native_severity = match self.adapter {
            Adapter::Macos => resource_field("messageType").and_then(severity_level),
            Adapter::Json | Adapter::Syslog | Adapter::Otel => None,
        };
        let severity_conflict = matches!((native_severity, supplied_severity),
            (Some(native), Some(supplied)) if native != supplied);
        // A lower-priority field must not hide a supplied high-severity signal.
        let severity = native_severity
            .max(supplied_severity)
            .map_or("unknown", |(_, level)| level);
        let attributes = fields.get("attributes").and_then(Value::as_object);
        let mut parameters = BTreeMap::new();
        for key in ["status_code", "destination_port", "destination", "success"] {
            if self.redacted.contains(key) || self.redacted.contains("attributes") {
                continue;
            }
            let Some(value) = attributes.and_then(|fields| fields.get(key)) else {
                continue;
            };
            let parameter = match key {
                "destination" => value
                    .as_str()
                    .filter(|value| value_id(value) && !contains_secret(value))
                    .map(|value| json!(digest(&[self.key, b"destination", value.as_bytes()]))),
                "success" => value.as_bool().map(|value| json!(value)),
                "status_code" => value
                    .as_u64()
                    .filter(|value| (100..=599).contains(value))
                    .map(|value| json!(value)),
                "destination_port" => value
                    .as_u64()
                    .filter(|value| (1..=65535).contains(value))
                    .map(|value| json!(value)),
                _ => None,
            };
            if let Some(parameter) = parameter {
                parameters.insert(key.to_owned(), parameter);
            }
        }
        let mut validated_pid = None;
        let mut pid = None;
        let pid_fields: &[&str] = match self.adapter {
            Adapter::Json | Adapter::Syslog | Adapter::Otel => &["pid"],
            Adapter::Macos => &["pid", "processID"],
        };
        for &key in pid_fields {
            let Some(value) = fields.get(key).filter(|value| !value.is_null()) else {
                continue;
            };
            let value = value
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or("invalid_pid")?;
            if validated_pid.is_some_and(|previous| previous != value) {
                return Err("conflicting_pid_aliases");
            }
            validated_pid = Some(value);
            if pid.is_none() && !self.redacted.contains(key) {
                pid = Some(value);
            }
        }
        let has_instance = fields
            .get("process_instance")
            .is_some_and(|value| !value.is_null());
        // A masked PID can no longer validate a host-qualified instance claim.
        let pid_fully_redacted = validated_pid.is_some() && pid.is_none();
        let unresolved_process = pid_fully_redacted
            || ((validated_pid.is_some() || has_instance)
                && (resource.host.is_none() || resource.process_instance.is_none()));
        Ok(Event {
            id,
            content_key,
            overlap_key,
            explicit_id: explicit.is_some(),
            origin,
            observed,
            resource,
            resource_identity,
            template,
            parameters,
            facts: json!({
                "pid": pid, "unresolved_process": unresolved_process,
                "severity_conflict": severity_conflict,
                "masked_resource": masked_resource,
                "discarded_resource": discarded_resource,
                "span_id": correlation("span_id"),
                "correlation_id": correlation("correlation_id"),
                "parse_status": "accepted", "template_version": TEMPLATE_VERSION,
                "record_identity": if explicit.is_some() { "source_record_id" } else { "export_position" },
            }),
            trace: correlation("trace_id"),
            severity,
            sample: {
                let mut chars = redacted_message.chars();
                let limit = if matches!(self.adapter, Adapter::Syslog)
                    && message.contains("Connected processes {")
                {
                    8192
                } else {
                    512
                };
                let mut sample: String = chars.by_ref().take(limit).collect();
                if chars.next().is_some() {
                    sample.push_str("… [sample truncated]");
                }
                sample
            },
        })
    }
}

pub fn check_import_report(batch: i64, offset: i64) -> Result<()> {
    if batch <= 0 || !(0..=MAX_RECORDS as i64).contains(&offset) {
        return Err(Error::Invalid("invalid import ID or rejection offset"));
    }
    Ok(())
}

pub struct PreparedImport<'a> {
    options: ImportOptions<'a>,
    manifest: Option<Manifest>,
    coverage: Option<Window>,
}

fn otel_attribute(value: &Value) -> Option<Value> {
    let value = value.get("value")?;
    ["stringValue", "intValue", "doubleValue", "boolValue"]
        .iter()
        .find_map(|key| value.get(key).cloned())
}

fn unix_nanos(value: &Value) -> Option<i64> {
    value
        .as_str()
        .and_then(|value| value.parse().ok())
        .or_else(|| value.as_i64())
}

/// Convert OTLP JSON process metric points into Specula's existing process evidence contract.
/// Only process identity and numeric samples are retained; command lines and owner names are
/// deliberately excluded because they can expose secrets or personal information.
fn otel_process_records(input: &str) -> Result<String> {
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Sample {
        host: Option<String>,
        process: Option<String>,
        metrics: BTreeMap<String, Vec<Value>>,
        uptime_seconds: Option<f64>,
    }

    let mut samples = BTreeMap::<(String, u32, i64), Sample>::new();
    let mut output = String::new();
    for line in input.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(document) = serde_json::from_str::<Value>(line) else {
            output.push_str("{}\n");
            continue;
        };
        let Some(resources) = document["resourceMetrics"].as_array() else {
            output.push_str("{}\n");
            continue;
        };
        let mut accepted_from_batch = false;
        for resource_metrics in resources {
            let attributes: BTreeMap<String, Value> = resource_metrics["resource"]["attributes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|attribute| {
                    Some((
                        attribute["key"].as_str()?.to_owned(),
                        otel_attribute(attribute)?,
                    ))
                })
                .collect();
            let pid = attributes
                .get("process.pid")
                .and_then(|value| {
                    value
                        .as_u64()
                        .or_else(|| value.as_str()?.parse::<u64>().ok())
                })
                .and_then(|pid| u32::try_from(pid).ok());
            let host = attributes
                .get("host.name")
                .or_else(|| attributes.get("host.id"))
                .and_then(Value::as_str)
                .filter(|host| !host.trim().is_empty())
                .map(str::to_owned);
            let process = attributes
                .get("process.executable.name")
                .or_else(|| attributes.get("process.command"))
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())
                .map(str::to_owned);
            let (Some(pid), Some(host)) = (pid, host) else {
                continue;
            };
            let Some(scopes) = resource_metrics["scopeMetrics"].as_array() else {
                continue;
            };
            for scope in scopes {
                let Some(metrics) = scope["metrics"].as_array() else {
                    continue;
                };
                for metric in metrics {
                    let Some(name) = metric["name"]
                        .as_str()
                        .filter(|name| name.starts_with("process."))
                    else {
                        continue;
                    };
                    if name.len() > 128 {
                        return Err(Error::Failed("OpenTelemetry metric name exceeds limit"));
                    }
                    let points = metric["gauge"]["dataPoints"]
                        .as_array()
                        .or_else(|| metric["sum"]["dataPoints"].as_array());
                    let Some(points) = points else {
                        continue;
                    };
                    for point in points {
                        let Some(timestamp_ns) = unix_nanos(&point["timeUnixNano"]) else {
                            continue;
                        };
                        let number = point.get("asDouble").and_then(Value::as_f64).or_else(|| {
                            point.get("asInt").and_then(|value| {
                                value
                                    .as_i64()
                                    .or_else(|| value.as_str()?.parse::<i64>().ok())
                                    .map(|number| number as f64)
                            })
                        });
                        let Some(number) = number.filter(|number| number.is_finite()) else {
                            continue;
                        };
                        let key = (host.clone(), pid, timestamp_ns);
                        if !samples.contains_key(&key) && samples.len() >= MAX_RECORDS {
                            return Err(Error::Failed(
                                "OpenTelemetry process import exceeds record limit",
                            ));
                        }
                        let sample = samples.entry(key).or_default();
                        sample.host = Some(host.clone());
                        sample.process = process.clone();
                        if !sample.metrics.contains_key(name) && sample.metrics.len() >= 64 {
                            return Err(Error::Failed(
                                "OpenTelemetry process sample exceeds metric limit",
                            ));
                        }
                        let values = sample.metrics.entry(name.to_owned()).or_default();
                        if values.len() >= 32 {
                            return Err(Error::Failed(
                                "OpenTelemetry process sample exceeds value limit",
                            ));
                        }
                        values.push(json!(number));
                        if name == "process.uptime" && number >= 0.0 {
                            sample.uptime_seconds = Some(number);
                        }
                        accepted_from_batch = true;
                    }
                }
            }
        }
        if !accepted_from_batch {
            output.push_str("{}\n");
        }
    }

    for ((host, pid, timestamp_ns), sample) in samples {
        let seconds = timestamp_ns.div_euclid(1_000_000_000);
        let nanos = timestamp_ns.rem_euclid(1_000_000_000) as u32;
        let Some(timestamp) = chrono::DateTime::from_timestamp(seconds, nanos) else {
            output.push_str("{}\n");
            continue;
        };
        let metric_text = sample
            .metrics
            .iter()
            .map(|(name, values)| {
                format!(
                    "{name}={}",
                    values
                        .iter()
                        .map(Value::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        let process_instance = sample.uptime_seconds.map(|uptime| {
            let started = timestamp_ns.saturating_sub((uptime * 1_000_000_000.0) as i64);
            format!("pid-{pid}-started-{started}")
        });
        let record = json!({
            "timestamp": timestamp.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            "message": format!("OpenTelemetry process sample {metric_text}"),
            "host": host,
            "process": sample.process,
            "pid": pid,
            "process_instance": process_instance
        });
        let record = record.to_string();
        if record.len() > MAX_RECORD || output.len().saturating_add(record.len() + 1) > MAX_FILE {
            return Err(Error::Failed(
                "OpenTelemetry process import exceeds size limit",
            ));
        }
        output.push_str(&record);
        output.push('\n');
    }
    Ok(output)
}

impl PreparedImport<'_> {
    /// Protect both input files before SQLite can initialize or recover the store.
    pub fn execute(self, database: Option<&Path>) -> Result<Value> {
        Store::open_with_inputs(database, Some(&self.options))?.import_prepared(self)
    }
}

impl<'a> ImportOptions<'a> {
    /// Validate arguments and snapshot the coverage declaration before opening SQLite.
    pub fn prepare(self) -> Result<PreparedImport<'a>> {
        if !identifier(self.source)
            || self.redact_fields.len() > 32
            || self.redact_fields.iter().any(|field| !identifier(field))
        {
            return Err(Error::Invalid("invalid source ID or redaction field"));
        }
        // Structural fields are necessary for accounting and analysis.
        if self.redact_fields.iter().any(|field| {
            matches!(
                field.as_str(),
                "timestamp" | "observed_timestamp" | "event_id"
            )
        }) {
            return Err(Error::Invalid("cannot redact structural field"));
        }
        let manifest = self
            .coverage
            .map(|path| -> Result<Manifest> {
                let bytes = bounded_file(path, 4096)?;
                let manifest: Manifest = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::Invalid("invalid coverage manifest"))?;
                if !manifest.complete || !identifier(&manifest.scope) {
                    return Err(Error::Invalid(
                        "coverage requires complete=true and a scope ID",
                    ));
                }
                Ok(manifest)
            })
            .transpose()?;
        let coverage = manifest
            .as_ref()
            .map(|manifest| Window::parse(&manifest.from, &manifest.to))
            .transpose()?;
        Ok(PreparedImport {
            options: self,
            manifest,
            coverage,
        })
    }
}

impl Store {
    pub fn import(&mut self, options: ImportOptions<'_>) -> Result<Value> {
        self.import_prepared(options.prepare()?)
    }

    pub fn import_prepared(&mut self, prepared: PreparedImport<'_>) -> Result<Value> {
        let PreparedImport {
            options,
            manifest,
            coverage,
        } = prepared;
        // Freeze a bounded byte snapshot before hashing and framing. A second
        // pass through a mutable input file could assign incorrect event IDs.
        let input = bounded_file(options.path, MAX_FILE)?;
        let input =
            std::str::from_utf8(&input).map_err(|_| Error::Failed("input must be UTF-8"))?;
        let transformed_input;
        let framed_input = if matches!(options.adapter, Adapter::Otel) {
            transformed_input = otel_process_records(input.trim_start_matches('\u{feff}'))?;
            transformed_input.as_str()
        } else {
            input.strip_prefix('\u{feff}').unwrap_or(input)
        };
        let text_year = if matches!(options.adapter, Adapter::Syslog) {
            Some(crate::textlog::file_year(
                std::fs::metadata(options.path)?.modified()?,
            ))
        } else {
            None
        };
        let starts_with_array = framed_input
            .trim_start_matches(json_whitespace)
            .starts_with('[');
        let array = if text_year.is_some() {
            false
        } else {
            match options.input_format {
                InputFormat::Auto => starts_with_array,
                InputFormat::Ndjson => false,
                InputFormat::JsonArray => {
                    if !starts_with_array {
                        return Err(Error::Failed("expected a JSON array"));
                    }
                    true
                }
            }
        };
        let default_fingerprint = digest(&[b"export-v1", input.as_bytes()]);
        // Alternate framing can change the meaning of fallback record positions.
        // Matching the default framing keeps existing export identities stable.
        let line_fingerprint =
            starts_with_array.then(|| digest(&[b"export-ndjson-v1", input.as_bytes()]));
        let fingerprint = if !array {
            line_fingerprint.as_ref().unwrap_or(&default_fingerprint)
        } else {
            &default_fingerprint
        };
        let context = serde_json::to_string(&coverage.map(|window| {
            (
                window.from_unix_ns,
                window.to_unix_ns,
                manifest.as_ref().map(|manifest| &manifest.scope),
            )
        }))?;
        let context = match text_year {
            Some(year) if framed_input.contains("Connected processes {") => {
                format!("{context}:syslog-utc-year-{year}:process-block-v2")
            }
            Some(year) => format!("{context}:syslog-utc-year-{year}"),
            None => context,
        };
        let key = self.local_key.clone();
        let normalizer = Normalizer {
            adapter: options.adapter,
            source: options.source,
            fingerprint,
            redacted: options.redact_fields.iter().map(String::as_str).collect(),
            key: &key,
        };
        let redaction_policy = serde_json::to_string(&normalizer.redacted)?;
        let transaction = self.write()?;
        let adapter: Option<String> = transaction
            .query_row(
                "SELECT adapter FROM sources WHERE id=?1",
                [options.source],
                |row| row.get(0),
            )
            .optional()?;
        if adapter
            .as_deref()
            .is_some_and(|adapter| adapter != options.adapter.name())
        {
            return Err(Error::Invalid("source ID already uses a different adapter"));
        }
        if transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM batches
             WHERE source=?1 AND fingerprint IN (?2,?3) AND redaction_policy<>?4)",
            params![
                options.source,
                default_fingerprint,
                line_fingerprint,
                redaction_policy
            ],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(REDACTION_POLICY_CONFLICT);
        }
        if let Some(batch) = transaction
            .query_row(
                "SELECT id FROM batches WHERE source=?1 AND fingerprint=?2 AND context=?3",
                params![options.source, fingerprint, context],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
        {
            let old: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE batch=?1 AND
                 (json_extract(facts,'$.template_version') IS NULL OR json_extract(facts,'$.template_version')<>?2))",
                params![batch, TEMPLATE_VERSION], |row| row.get(0),
            )?;
            if old {
                return Err(Error::Invalid(
                    "import uses an older template version; reimport into a fresh database",
                ));
            }
            let report = import_report(&transaction, batch, true)?;
            transaction.commit()?;
            return Ok(report);
        }
        transaction.execute(
            "INSERT OR IGNORE INTO sources VALUES (?1, ?2)",
            params![options.source, options.adapter.name()],
        )?;
        let imported_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_nanos()).ok())
            .ok_or(Error::Failed("local clock outside supported range"))?;
        transaction.execute(
            "INSERT INTO batches(source,fingerprint,context,redaction_policy,imported_ns,coverage_from,coverage_to,scope)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![options.source, fingerprint, context, redaction_policy, imported_ns, coverage.map(|w| w.from_unix_ns),
                coverage.map(|w| w.to_unix_ns), manifest.as_ref().map(|m| &m.scope)],
        )?;
        let batch = transaction.last_insert_rowid();
        let mut state = ImportState::default();
        let mut unlocated_rejection = false;
        let mut process_record = |position, raw: &[u8]| {
            let converted = text_year
                .and_then(|year| crate::textlog::parse(raw, year))
                .map(|value| serde_json::to_vec(&value))
                .transpose()?;
            let normalized = if text_year.is_some() && converted.is_none() {
                Err(Rejection::from("unrecognized_syslog_timestamp_or_line"))
            } else {
                normalizer.normalize(converted.as_deref().unwrap_or(raw), position)
            };
            let (outcome, origin) = match normalized {
                Ok(event) if coverage.is_some_and(|window| !window.contains(event.origin)) => (
                    Some("timestamp_outside_declared_coverage"),
                    Some(event.origin),
                ),
                Ok(event) => {
                    let origin = event.origin;
                    let outcome = insert_event(
                        &transaction,
                        batch,
                        position,
                        &normalizer,
                        &redaction_policy,
                        event,
                        &mut state,
                    )?;
                    (outcome, Some(origin))
                }
                Err(rejection) => (Some(rejection.reason), rejection.origin),
            };
            if let Some(reason) = outcome {
                state.accounting.rejected += 1;
                unlocated_rejection |= origin.is_none();
                let conflicting_origin = origin
                    .filter(|&origin| coverage.is_some_and(|window| !window.contains(origin)));
                transaction
                    .prepare_cached("INSERT INTO rejections VALUES (?1, ?2, ?3, ?4)")?
                    .execute(params![batch, position, reason, conflicting_origin])?;
            }
            Ok(())
        };
        if text_year.is_some() {
            visit_syslog_records(framed_input, &mut process_record)?;
        } else {
            visit_records(framed_input, array, &mut process_record)?;
        }
        let accounting = state.accounting;
        transaction.execute(
            "UPDATE batches SET accepted=?2,duplicates=?3,rejected=?4,uncertain_overlaps=?5,unlocated_rejection=?6 WHERE id=?1",
            params![batch, accounting.accepted, accounting.duplicates, accounting.rejected, accounting.suspected_overlap,
                unlocated_rejection],
        )?;
        let report = import_report(&transaction, batch, false)?;
        transaction.commit()?;
        Ok(report)
    }
    pub fn import_report(&mut self, batch: i64, offset: i64) -> Result<Value> {
        check_import_report(batch, offset)?;
        let transaction = self.connection.transaction()?;
        if !transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM batches WHERE id=?1)",
            [batch],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(Error::Invalid("unknown import ID"));
        }
        let mut report = import_report(&transaction, batch, false)?;
        let mut rejections = {
            let mut statement = transaction.prepare(
                "SELECT position,reason FROM rejections WHERE batch=?1 ORDER BY position LIMIT ?2 OFFSET ?3"
            )?;
            statement
                .query_map(params![batch, REJECTION_PAGE + 1, offset], |row| {
                    Ok((row.get::<_, usize>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let next_offset =
            (rejections.len() > REJECTION_PAGE).then_some(offset + REJECTION_PAGE as i64);
        rejections.truncate(REJECTION_PAGE);
        report["accounting"]["rejection_examples"] = json!(rejections);
        report["next_offset"] = json!(next_offset);
        transaction.commit()?;
        Ok(report)
    }
}

#[derive(Default)]
struct ImportState {
    accounting: Accounting,
    // One source and fingerprint per transaction. Inserts from this export
    // cannot change whether a different export contains matching content.
    overlaps: BTreeMap<(String, bool), bool>,
}

fn insert_event(
    transaction: &Transaction<'_>,
    batch: i64,
    position: usize,
    normalizer: &Normalizer<'_>,
    redaction_policy: &str,
    event: Event,
    state: &mut ImportState,
) -> Result<Option<&'static str>> {
    let accounting = &mut state.accounting;
    let source = normalizer.source;
    let fingerprint = normalizer.fingerprint;
    let existing: Option<(String, String)> = transaction
        .prepare_cached("SELECT e.content_key,b.redaction_policy FROM events e JOIN batches b ON b.id=e.batch WHERE e.id=?1")?
        .query_row([&event.id], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    if let Some((content_key, original_policy)) = existing {
        if original_policy != redaction_policy {
            return Err(REDACTION_POLICY_CONFLICT);
        }
        if content_key != event.content_key {
            return Ok(Some("conflicting_event_id"));
        }
        accounting.duplicates += 1;
    } else {
        let key = (event.overlap_key.clone(), event.explicit_id);
        let overlap = match state.overlaps.entry(key) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let found = transaction
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM events e JOIN batches b ON b.id=e.batch
                         WHERE e.source=?1 AND e.overlap_key=?2
                         AND (e.explicit_id=0 OR ?3=0) AND b.fingerprint<>?4)",
                    )?
                    .query_row(
                        params![source, event.overlap_key, event.explicit_id, fingerprint],
                        |row| row.get(0),
                    )?;
                entry.insert(found);
                found
            }
        };
        if overlap {
            accounting.suspected_overlap += 1;
            transaction
                .prepare_cached("INSERT OR IGNORE INTO overlap VALUES (?1,?2)")?
                .execute(params![batch, event.origin])?;
        }
        transaction
            .prepare_cached(
                "INSERT INTO events VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            )?
            .execute(params![
                event.id,
                batch,
                source,
                position,
                event.origin,
                event.observed,
                event.content_key,
                event.overlap_key,
                event.explicit_id,
                serde_json::to_string(&event.resource)?,
                event.template,
                serde_json::to_string(&event.parameters)?,
                serde_json::to_string(&event.facts)?,
                event.trace,
                event.severity,
                event.sample,
                serde_json::to_string(&event.resource_identity)?
            ])?;
        accounting.accepted += 1;
    }
    transaction
        .prepare_cached("INSERT OR IGNORE INTO owned_observations VALUES (?1,?2)")?
        .execute(params![batch, event.id])?;
    Ok(None)
}

fn import_report(transaction: &Transaction<'_>, batch: i64, replay: bool) -> Result<Value> {
    let (mut accounting, source, declared): (Accounting, String, bool) = transaction.query_row(
        "SELECT accepted,duplicates,rejected,uncertain_overlaps,source,scope IS NOT NULL FROM batches WHERE id=?1",
        [batch], |row| Ok((Accounting {
            accepted: row.get(0)?, duplicates: row.get(1)?, rejected: row.get(2)?,
            suspected_overlap: row.get(3)?, ..Accounting::default()
        }, row.get(4)?, row.get(5)?)),
    )?;
    accounting.rejection_reasons = transaction
        .prepare("SELECT reason,count(*) FROM rejections WHERE batch=?1 GROUP BY reason")?
        .query_map([batch], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    accounting.rejection_examples = transaction
        .prepare(
            "SELECT position,reason FROM rejections WHERE batch=?1 ORDER BY position LIMIT ?2",
        )?
        .query_map(params![batch, REJECTION_PAGE], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    if replay {
        accounting.duplicates += accounting.accepted;
        accounting.accepted = 0;
        accounting.suspected_overlap = 0;
    }
    Ok(json!({
        "schema_version": 1, "import_id": batch, "source_id": source, "exact_replay": replay,
        "records": accounting.accepted + accounting.duplicates + accounting.rejected,
        "coverage_declaration": if declared { "operator_attested" } else { "unknown" },
        "accounting": accounting,
    }))
}

// macOS install.log can emit an indented process list after this header.
// Only join complete, bounded blocks. Unrecognized lines retain their positions
// and normal rejection behaviour.
fn visit_syslog_records(
    input: &str,
    mut visit: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<()> {
    let lines: Vec<&str> = input.lines().collect();
    let mut index = 0;
    let mut records = 0;
    while index < lines.len() {
        let line = lines[index];
        let position = index + 1;
        index += 1;
        if line.trim_matches(json_whitespace).is_empty() {
            continue;
        }
        records += 1;
        if records > MAX_RECORDS {
            return Err(Error::Failed("input exceeds record count limit"));
        }
        if line.trim_end().ends_with("Connected processes {") {
            let mut end = index;
            let mut size = line.len();
            while end < lines.len() {
                let next = lines[end];
                size = size.saturating_add(next.len() + 1);
                if size > MAX_RECORD || !next.starts_with(char::is_whitespace) {
                    break;
                }
                end += 1;
                if next.trim() == "}" {
                    let block = lines[position - 1..end].join("\n");
                    visit(position, block.as_bytes())?;
                    index = end;
                    break;
                }
            }
            if index == end && end > position && lines[end - 1].trim() == "}" {
                continue;
            }
        }
        visit(position, line.as_bytes())?;
    }
    Ok(())
}

fn json_whitespace(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

fn visit_records(
    input: &str,
    array: bool,
    mut visit: impl FnMut(usize, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut count = 0;
    let mut visit_next = |raw: &[u8], position| {
        count += 1;
        if count > MAX_RECORDS {
            return Err(Error::Failed("input exceeds record count limit"));
        }
        visit(position, raw)
    };
    if !array {
        for (index, line) in input.lines().enumerate() {
            if !line.trim_matches(json_whitespace).is_empty() {
                visit_next(line.as_bytes(), index + 1)?;
            }
        }
        return Ok(());
    }

    let body = &input.trim_start_matches(json_whitespace)[1..];
    let mut position = 1;
    let mut start = 0;
    let mut stack = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    for (index, byte) in body.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                stack.push(if byte == b'[' { b']' } else { b'}' });
                if stack.len() > 128 {
                    return Err(Error::Failed("array nesting limit exceeded"));
                }
            }
            b',' | b']' if stack.is_empty() => {
                let raw = body[start..index].trim_matches(json_whitespace);
                if raw.is_empty() {
                    if position != 1 || byte != b']' {
                        return Err(Error::Failed("invalid JSON array framing"));
                    }
                } else {
                    visit_next(raw.as_bytes(), position)?;
                }
                if byte == b']' {
                    if !body[index + 1..].trim_matches(json_whitespace).is_empty() {
                        return Err(Error::Failed("trailing data after JSON array"));
                    }
                    return Ok(());
                }
                start = index + 1;
                position += 1;
            }
            b']' | b'}' if stack.pop() != Some(byte) => {
                return Err(Error::Failed("invalid JSON array framing"));
            }
            _ => {}
        }
    }
    Err(Error::Failed("unterminated JSON array"))
}

#[cfg(test)]
mod scaling_tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn repeated_import(count: usize) -> usize {
        let folder = tempfile::tempdir().unwrap();
        let mut store = Store::open(Some(&folder.path().join("store"))).unwrap();
        let path = folder.path().join("export");
        let record = "{\"timestamp\":\"2025-01-01T00:00:00Z\",\"message\":\"pulse\"}\n";
        std::fs::write(&path, record.repeat(count)).unwrap();
        let options = || ImportOptions {
            input_format: InputFormat::Auto,
            adapter: Adapter::Json,
            source: "pulse",
            path: &path,
            coverage: None,
            redact_fields: &[],
        };
        // Count SQLite VM work, independent of machine speed or filesystem latency.
        let ticks = Arc::new(AtomicUsize::new(0));
        let counter = ticks.clone();
        store.connection.progress_handler(
            100,
            Some(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                false
            }),
        );
        let first = store.import(options()).unwrap();
        let work = ticks.load(Ordering::Relaxed);
        assert_eq!(first["accounting"]["accepted"], count);
        assert_eq!(first["accounting"]["suspected_overlap"], 0);
        let positions: usize = store
            .connection
            .query_row("SELECT count(DISTINCT position) FROM events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(positions, count);
        assert_eq!(
            store.import(options()).unwrap()["accounting"]["duplicates"],
            count
        );
        std::fs::write(&path, record.repeat(3)).unwrap();
        let later = store.import(options()).unwrap();
        assert_eq!(later["accounting"]["accepted"], 3);
        assert_eq!(later["accounting"]["suspected_overlap"], 3);
        work
    }

    #[test]
    fn repeated_positions_scale_without_quadratic_overlap_scans() {
        let small = repeated_import(250);
        let large = repeated_import(1000);
        assert!(
            small > 0 && large < 6 * small,
            "SQLite work for 4x records: {small} -> {large}"
        );
    }
}
