mod activity;
mod analysis;
mod context;
mod graph;
mod ingest;
mod packet;
mod process_view;
mod store;
mod textlog;

pub use analysis::{check_finding_id, check_offset, positive_id};
pub use context::assessment_class;
pub use ingest::{
    Adapter, ImportOptions, InputFormat, PreparedImport, check_import_report, detect_adapter,
};
pub use store::Store;

use chrono::DateTime;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;

const HOUR: i64 = 3_600_000_000_000;
const MAX_HOURS: i64 = 744;
const MAX_EVENTS_PER_WINDOW: usize = 100_000;

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Failed(&'static str),
}

impl Error {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Invalid(_) => 2,
            Self::Failed(_) => 1,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) | Self::Failed(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        // SQLite error strings can include SQL and supplied values.
        use rusqlite::ErrorCode::*;
        let message = match error.sqlite_error_code() {
            Some(DiskFull) => "storage capacity reached",
            Some(DatabaseBusy | DatabaseLocked) => "store busy",
            Some(ReadOnly | PermissionDenied | CannotOpen) => "store inaccessible",
            Some(DatabaseCorrupt | NotADatabase) => "store invalid or corrupt",
            _ => "storage operation failed",
        };
        Self::Failed(message)
    }
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Failed("local I/O failed")
    }
}

impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::Failed("JSON encoding or stored data validation failed")
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Window {
    from_unix_ns: i64,
    to_unix_ns: i64,
}

impl Window {
    pub fn parse(from: &str, to: &str) -> Result<Self> {
        let from = timestamp(from).map_err(|error| match error {
            TimestampError::Invalid => Error::Invalid("invalid window start"),
            TimestampError::LeapSecond => Error::Invalid("unsupported leap second in window start"),
            TimestampError::Precision => {
                Error::Invalid("unsupported timestamp precision in window start")
            }
        })?;
        let to = timestamp(to).map_err(|error| match error {
            TimestampError::Invalid => Error::Invalid("invalid window end"),
            TimestampError::LeapSecond => Error::Invalid("unsupported leap second in window end"),
            TimestampError::Precision => {
                Error::Invalid("unsupported timestamp precision in window end")
            }
        })?;
        Self::new(from, to)
    }

    fn new(from: i64, to: i64) -> Result<Self> {
        if to <= from || to.saturating_sub(from) > MAX_HOURS * HOUR {
            return Err(Error::Invalid(
                "window must be positive and at most 31 days",
            ));
        }
        Ok(Self {
            from_unix_ns: from,
            to_unix_ns: to,
        })
    }

    fn contains(self, time: i64) -> bool {
        self.from_unix_ns <= time && time < self.to_unix_ns
    }

    fn hours(self) -> impl Iterator<Item = (i64, i64)> {
        let start_hour = self.from_unix_ns.div_euclid(HOUR);
        let first_complete = start_hour + i64::from(self.from_unix_ns.rem_euclid(HOUR) != 0);
        (first_complete..self.to_unix_ns.div_euclid(HOUR))
            .map(|hour| (hour * HOUR, (hour + 1) * HOUR))
    }
}

enum TimestampError {
    Invalid,
    LeapSecond,
    Precision,
}

fn timestamp(value: &str) -> std::result::Result<i64, TimestampError> {
    // Chrono also accepts a Unicode minus. Require the ASCII RFC 3339 zone
    // syntax here, after any macOS compact offset has been canonicalized.
    let suffix = value.as_bytes().get(19..).ok_or(TimestampError::Invalid)?;
    let (fraction_digits, zone) = if let Some(fraction) = suffix.strip_prefix(b".") {
        let digits = fraction
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        (digits, &fraction[digits..])
    } else {
        (0, suffix)
    };
    if !matches!(
        zone,
        [b'Z' | b'z']
            | [
                b'+' | b'-',
                b'0'..=b'9',
                b'0'..=b'9',
                b':',
                b'0'..=b'9',
                b'0'..=b'9'
            ]
    ) {
        return Err(TimestampError::Invalid);
    }
    let parsed = DateTime::parse_from_rfc3339(value).map_err(|_| TimestampError::Invalid)?;
    // Chrono accepts wider fractions and truncates them to nanoseconds.
    // A point rounded down this way could cross a half-open window boundary.
    if fraction_digits > 9 {
        return Err(TimestampError::Precision);
    }
    // Chrono represents :60 with an extra second of nanoseconds. Converting
    // that to Unix nanoseconds would alias the first second of the next minute.
    if parsed.timestamp_subsec_nanos() >= 1_000_000_000 {
        return Err(TimestampError::LeapSecond);
    }
    parsed.timestamp_nanos_opt().ok_or(TimestampError::Invalid)
}

fn digest(parts: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hex::encode(hash.finalize())
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}
