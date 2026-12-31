//! Bounded discovery of local log files. No privileged commands or symlink traversal.
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const MAX_DEPTH: usize = 4;
const MAX_ENTRIES: usize = 4096;
const MAX_FILES: usize = 256;
const MAX_BYTES: u64 = 64 * 1024 * 1024;

pub struct Candidate {
    pub path: PathBuf,
    pub source: String,
    pub status: &'static str,
}

fn supported_name(path: &Path, rotated: bool) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    if name.ends_with(".gz") || name.starts_with('.') {
        return false;
    }
    if [".log", ".jsonl", ".ndjson", ".json"]
        .iter()
        .any(|ext| name.ends_with(ext))
    {
        return true;
    }
    if rotated {
        if let Some((base, suffix)) = name.rsplit_once('.') {
            return base.ends_with(".log")
                && (suffix == "old" || suffix.chars().all(|c| c.is_ascii_digit()));
        }
    }
    false
}

fn source_name(path: &Path, group: &str) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("log");
    let stem: String = stem
        .chars()
        .take(48.min(64usize.saturating_sub(group.len() + 18)))
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let identity = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let hash = hex::encode(Sha256::digest(identity.to_string_lossy().as_bytes()));
    format!("{group}-{stem}-{}", &hash[..16])
}

pub fn discover(extra: &[PathBuf], rotated: bool) -> (Vec<Candidate>, bool) {
    let mut roots: Vec<(PathBuf, &str)> = Vec::new();
    let mut seeds: Vec<(PathBuf, String)> = Vec::new();
    if cfg!(target_os = "macos") {
        roots.push(("/var/log".into(), "system"));
        roots.push(("/Library/Logs".into(), "library"));
        for (path, source) in [
            ("/var/log/system.log", "system-system"),
            ("/var/log/install.log", "system-install"),
            ("/var/log/wifi.log", "system-wifi"),
            (
                "/var/log/com.apple.xpc.launchd/launchd.log",
                "system-launchd",
            ),
        ] {
            seeds.push((path.into(), source.into()));
        }
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            roots.push((home.join("Library/Logs"), "user"));
            for name in ["wifi", "launchd"] {
                seeds.push((
                    home.join("Desktop").join(format!("{name}.log")),
                    format!("desktop-{name}"),
                ));
            }
        }
    }
    for path in extra {
        roots.push((path.clone(), "custom"));
    }
    discover_roots(roots, seeds, rotated)
}

fn discover_roots(
    roots: Vec<(PathBuf, &str)>,
    seeds: Vec<(PathBuf, String)>,
    rotated: bool,
) -> (Vec<Candidate>, bool) {
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let mut seen_dirs = HashSet::new();
    let mut entries = 0;
    let mut limited = false;
    for (path, source) in seeds {
        add_candidate(path, source, &mut seen, &mut results);
    }
    for (root, group) in roots {
        let mut stack = vec![(root, 0usize)];
        while let Some((path, depth)) = stack.pop() {
            if results.len() >= MAX_FILES || entries >= MAX_ENTRIES {
                limited = true;
                break;
            }
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) => {
                    if group == "custom" {
                        let status = if error.kind() == std::io::ErrorKind::NotFound {
                            "missing"
                        } else {
                            "inaccessible"
                        };
                        results.push(Candidate {
                            path,
                            source: group.into(),
                            status,
                        });
                    }
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                if group == "custom" {
                    results.push(Candidate {
                        path,
                        source: group.into(),
                        status: "skipped_non_regular",
                    });
                }
                continue;
            }
            if meta.is_file() {
                if supported_name(&path, rotated) {
                    let source = source_name(&path, group);
                    add_candidate(path, source, &mut seen, &mut results);
                } else if group == "custom" {
                    results.push(Candidate {
                        path,
                        source: group.into(),
                        status: "unsupported_name",
                    });
                }
                continue;
            }
            if !meta.is_dir() || depth > MAX_DEPTH {
                continue;
            }
            if let Ok(canonical) = path.canonicalize() {
                if !seen_dirs.insert(canonical) {
                    continue;
                }
            } else {
                continue;
            }
            let Ok(dir) = std::fs::read_dir(&path) else {
                results.push(Candidate {
                    path,
                    source: group.into(),
                    status: "inaccessible",
                });
                continue;
            };
            let remaining = MAX_ENTRIES - entries;
            let mut children: Vec<_> = dir
                .take(remaining + 1)
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            if children.len() > remaining {
                limited = true;
                children.truncate(remaining);
            }
            entries += children.len();
            children.sort();
            for child in children.into_iter().rev() {
                if child
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.starts_with('.'))
                {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(&child) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    if depth < MAX_DEPTH {
                        stack.push((child, depth + 1));
                    } else {
                        limited = true;
                    }
                } else if meta.is_file() && supported_name(&child, rotated) {
                    if results.len() >= MAX_FILES {
                        limited = true;
                        break;
                    }
                    let source = source_name(&child, group);
                    add_candidate(child, source, &mut seen, &mut results);
                }
            }
        }
    }
    (results, limited)
}

fn add_candidate(
    path: PathBuf,
    source: String,
    seen: &mut HashSet<PathBuf>,
    results: &mut Vec<Candidate>,
) {
    let status = match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => "skipped_non_regular",
        Ok(meta) if meta.len() > MAX_BYTES => "too_large",
        Ok(_) => "available",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing",
        Err(_) => "inaccessible",
    };
    let key = path.canonicalize().unwrap_or_else(|_| path.clone());
    if seen.insert(key) {
        results.push(Candidate {
            path,
            source,
            status,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_nested_logs_without_following_links_or_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("app");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("service.log"), "sample").unwrap();
        std::fs::write(nested.join("service.log.1"), "older").unwrap();
        std::fs::write(nested.join("service.log.gz"), "compressed").unwrap();
        std::fs::write(nested.join("settings.txt"), "ignored").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&nested, dir.path().join("link")).unwrap();
        let roots = || {
            vec![
                (dir.path().to_path_buf(), "custom"),
                (nested.clone(), "custom"),
            ]
        };
        let (normal, limited) = discover_roots(roots(), vec![], false);
        assert!(!limited);
        assert_eq!(normal.len(), 1);
        assert_eq!(normal[0].status, "available");
        let (rotated, _) = discover_roots(roots(), vec![], true);
        assert_eq!(rotated.len(), 2);
        assert_ne!(rotated[0].source, rotated[1].source);
        assert_eq!(
            normal[0].source,
            rotated
                .iter()
                .find(|c| c.path.ends_with("service.log"))
                .unwrap()
                .source
        );
    }

    #[test]
    fn seeded_sources_keep_their_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("launchd.log");
        std::fs::write(&path, "sample").unwrap();
        let (files, _) = discover_roots(
            vec![(dir.path().to_path_buf(), "system")],
            vec![(path, "system-launchd".into())],
            false,
        );
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].source, "system-launchd");
    }

    #[test]
    fn generated_source_ids_fit_the_import_limit() {
        let path = Path::new("codex-desktop-12345678-1234-1234-1234-123456789012-long-log.log");
        for group in ["system", "library", "user", "custom"] {
            let source = source_name(path, group);
            assert!(source.len() <= 64);
            assert!(
                source
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            );
        }
    }

    #[test]
    fn skips_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.log");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_BYTES + 1)
            .unwrap();
        let (files, _) = discover_roots(vec![(dir.path().to_path_buf(), "custom")], vec![], false);
        assert_eq!(files[0].status, "too_large");
    }
}
