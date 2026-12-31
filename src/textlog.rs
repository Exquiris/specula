use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use regex::Regex;
use serde_json::{Value, json};
use std::sync::LazyLock;
use std::time::SystemTime;

// Accept timestamped lines only. Yearless syslog is interpreted in UTC using
// the file modification year, which is reported to the operator.
static ISO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,9})?)(Z|[+-]\d\d:?\d\d)?\s+(.+)$")
        .unwrap()
});
// Application logs often enclose an ISO timestamp in brackets, sometimes
// preceded by a short component or level label. A colon may separate date/time.
static BRACKET_ISO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\[([A-Za-z][A-Za-z0-9_. -]{0,39})\]\s+)?\[(\d{4}-\d\d-\d\d)[T :](\d\d:\d\d:\d\d(?:\.\d{1,9})?)(Z|[+-]\d\d:?\d\d)?\]\s*(.*)$").unwrap()
});
static LABEL_ISO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[([A-Za-z][A-Za-z0-9_. -]{0,39})\]\s+(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d(?:\.\d{1,9})?)(Z|[+-]\d\d:?\d\d)?\s+(.+)$").unwrap()
});
static BRACKET_LEVEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\[(debug|info|notice|default|warning|warn|error|fault|critical|trace)\]\s*")
        .unwrap()
});

pub fn looks_like_bracket_log(line: &str) -> bool {
    let line = line.trim_start();
    BRACKET_ISO.is_match(line) || LABEL_ISO.is_match(line)
}

fn bracket_time(date: &str, time: &str, zone: Option<&str>) -> Option<String> {
    let zone = zone.unwrap_or("Z");
    let zone = if zone.len() == 5 {
        format!("{}:{}", &zone[..3], &zone[3..])
    } else {
        zone.to_owned()
    };
    Some(
        DateTime::parse_from_rfc3339(&format!("{date}T{time}{zone}"))
            .ok()?
            .to_utc()
            .to_rfc3339(),
    )
}

static BSD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(.+)$").unwrap());
static WEEKDAY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d(?:\.\d{1,9})?)\s+(.+)$"
).unwrap()
});
static PROCESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$").unwrap());

static LEVEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"^(?:\([^\n]{0,200}\)\s+)?<(Debug|Info|Notice|Default|Warning|Warn|Error|Fault|Critical)>:"
).unwrap()
});

// Normalize volatile fields emitted by airportd without discarding fault,
// crash, threshold or outcome values.
static AIRPORT_CHURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)@\[\d+\.\d+\]|\btid\[0x[0-9a-f]+\]|",
        r"\[airport\]/\d+|\bcount\[\s*\d+\s*\]|",
        r"\btook \d+(?:\.\d+)?|\b(?:last|max|diff)\[\d+\.\d+\]"
    ))
    .unwrap()
});

static LAUNCHD_CHURN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bpid/\d+|\[\d+\]\)").unwrap());

pub fn summary_template(message: &str) -> String {
    if message.contains("[airport]") || message.contains("airportd") {
        AIRPORT_CHURN.replace_all(message, "<dynamic>").into_owned()
    } else if message.starts_with('(') {
        LAUNCHD_CHURN
            .replace_all(message, |caps: &regex::Captures<'_>| {
                if caps[0].starts_with("pid/") {
                    "pid/<dynamic>"
                } else {
                    "[<dynamic>])"
                }
            })
            .into_owned()
    } else {
        message.to_owned()
    }
}

pub fn summary_label(message: &str) -> String {
    for marker in ["Health check alive", "Processed events"] {
        if message.contains(marker) {
            let suffix = if message.contains("fault[") && !message.contains("fault[0]") {
                " (inspect fault values)"
            } else {
                ""
            };
            return format!("{marker}{suffix}");
        }
    }
    let mut result = message.chars().take(160).collect::<String>();
    if message.chars().count() > 160 {
        result.push('…');
    }
    result
}

pub fn file_year(time: SystemTime) -> i32 {
    DateTime::<Utc>::from(time).year()
}

pub fn parse(raw: &[u8], year: i32) -> Option<Value> {
    let raw = std::str::from_utf8(raw).ok()?;
    let (header, continuation) = raw.split_once('\n').unwrap_or((raw, ""));
    let line = header.trim();
    let mut bracket_label = None;
    let (timestamp, body) = if let Some(c) = BRACKET_ISO.captures(line) {
        bracket_label = c.get(1).map(|m| m.as_str());
        (
            bracket_time(
                c.get(2)?.as_str(),
                c.get(3)?.as_str(),
                c.get(4).map(|m| m.as_str()),
            )?,
            c.get(5)?.as_str(),
        )
    } else if let Some(c) = LABEL_ISO.captures(line) {
        bracket_label = c.get(1).map(|m| m.as_str());
        (
            bracket_time(
                c.get(2)?.as_str(),
                c.get(3)?.as_str(),
                c.get(4).map(|m| m.as_str()),
            )?,
            c.get(5)?.as_str(),
        )
    } else if let Some(c) = ISO.captures(line) {
        let base = c.get(1)?.as_str().replace(' ', "T");
        let zone = c.get(2).map_or("Z", |m| m.as_str());
        let zone = if zone.len() == 5 {
            format!("{}:{}", &zone[..3], &zone[3..])
        } else {
            zone.to_owned()
        };
        let time = DateTime::parse_from_rfc3339(&format!("{base}{zone}")).ok()?;
        (time.to_utc().to_rfc3339(), c.get(3)?.as_str())
    } else if let Some(c) = WEEKDAY.captures(line) {
        let time = NaiveDateTime::parse_from_str(
            &format!("{} {}", year, c.get(1)?.as_str()),
            "%Y %b %e %H:%M:%S%.f",
        )
        .ok()?;
        (time.and_utc().to_rfc3339(), c.get(2)?.as_str())
    } else {
        let c = BSD.captures(line)?;
        let time = NaiveDateTime::parse_from_str(
            &format!("{} {}", year, c.get(1)?.as_str()),
            "%Y %b %e %H:%M:%S",
        )
        .ok()?;
        (time.and_utc().to_rfc3339(), c.get(2)?.as_str())
    };
    let mut value = json!({"timestamp": timestamp, "message": body});
    if let Some(level) = LEVEL.captures(body) {
        value["severity"] = json!(&level[1]);
    } else if let Some(level) = BRACKET_LEVEL.captures(body) {
        value["severity"] = json!(&level[1]);
    } else if let Some(label) = bracket_label {
        if BRACKET_LEVEL.is_match(&format!("[{label}]")) {
            value["severity"] = json!(label);
        }
    }
    if let Some(c) = PROCESS.captures(body) {
        value["host"] = json!(&c[1]);
        value["process"] = json!(&c[2]);
        if let Ok(pid) = c.get(3).map_or("", |m| m.as_str()).parse::<u32>() {
            value["pid"] = json!(pid);
        }
        value["message"] = json!(&c[4]);
    }
    if !continuation.is_empty() {
        if let Some(message) = value["message"].as_str() {
            value["message"] = json!(format!("{message}\n{continuation}"));
        }
    }
    Some(value)
}

#[cfg(test)]
mod bracket_tests {
    use super::*;

    #[test]
    fn parses_bracketed_application_timestamps() {
        for line in [
            "[2026-12-31 09:32:34.123] [warning] example",
            "[2026-12-31:09:32:34.123] [error] example",
            "[info] 2026-12-31 09:32:34 example",
        ] {
            assert!(looks_like_bracket_log(line));
            let record = parse(line.as_bytes(), 2026).unwrap();
            assert!(
                record["timestamp"]
                    .as_str()
                    .unwrap()
                    .starts_with("2026-12-31T09:32:34")
            );
            assert!(record["severity"].is_string());
        }
        assert!(!looks_like_bracket_log(r#"[{"timestamp":"2026-12-31"}]"#));
    }
}
