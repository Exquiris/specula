use clap::Subcommand;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use specula::{Error, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const DEFAULT_VERSION: &str = "0.167.0";
const PROCESS_FILE: &str = "process-metrics.jsonl";

#[derive(Subcommand)]
pub enum CommandAction {
    /// Download and verify the official OpenTelemetry Collector Contrib binary
    Install {
        /// Collector release version (defaults to the version pinned by this Specula release)
        #[arg(long)]
        version: Option<String>,
    },
    /// Stop the managed collector and remove its binary
    Remove,
    /// Start local process metric sampling in the background
    Start,
    /// Stop the managed local collector
    Stop,
}

fn supported_platform() -> Result<()> {
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        return Err(Error::Invalid(
            "managed OpenTelemetry collection is supported on macOS and Linux",
        ));
    }
    Ok(())
}

fn root() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or(Error::Failed("home directory is unavailable"))?;
    #[cfg(target_os = "macos")]
    {
        Ok(home.join("Library/Application Support/Specula/otel"))
    }
    #[cfg(target_os = "linux")]
    {
        let data_home = match std::env::var_os("XDG_DATA_HOME") {
            Some(path) => {
                let path = PathBuf::from(path);
                if !path.is_absolute() {
                    return Err(Error::Invalid("XDG_DATA_HOME must be an absolute path"));
                }
                path
            }
            None => home.join(".local/share"),
        };
        Ok(data_home.join("specula/otel"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = home;
        Err(Error::Invalid(
            "managed OpenTelemetry collection is supported on macOS and Linux",
        ))
    }
}

fn executable() -> Result<PathBuf> {
    Ok(root()?.join("otelcol-contrib"))
}

fn config_path() -> Result<PathBuf> {
    Ok(root()?.join("config.yaml"))
}

fn pid_path() -> Result<PathBuf> {
    Ok(root()?.join("collector.pid"))
}

fn log_path() -> Result<PathBuf> {
    Ok(root()?.join("collector.log"))
}

fn data_path() -> Result<PathBuf> {
    Ok(root()?.join(PROCESS_FILE))
}

#[cfg(unix)]
fn make_private(path: &Path, directory: bool) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(Error::Failed(
            "managed OpenTelemetry path is not a regular private path",
        ));
    }
    // SAFETY: geteuid reads the current process identity and has no arguments.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(Error::Failed(
            "managed OpenTelemetry path has another owner",
        ));
    }
    let mode = if directory { 0o700 } else { 0o600 };
    if metadata.mode() & 0o777 != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

#[cfg(unix)]
fn make_private_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    make_private(path, false)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn make_private_executable(_: &Path) -> Result<()> {
    Err(Error::Invalid(
        "managed OpenTelemetry collection requires a Unix platform",
    ))
}

#[cfg(not(unix))]
fn make_private(_: &Path, _: bool) -> Result<()> {
    Err(Error::Invalid(
        "managed OpenTelemetry collection requires a Unix platform",
    ))
}

fn ensure_root() -> Result<PathBuf> {
    let path = root()?;
    fs::create_dir_all(&path)?;
    make_private(&path, true)?;
    Ok(path)
}

fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => make_private(path, false)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    make_private(path, false)
}

fn open_collector_log() -> Result<File> {
    let path = log_path()?;
    match fs::symlink_metadata(&path) {
        Ok(_) => make_private(&path, false)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    make_private(log_path()?.as_path(), false)?;
    Ok(file)
}

struct OperationLock(File);

impl OperationLock {
    fn acquire() -> Result<Self> {
        let root = ensure_root()?;
        let path = root.join("collector.lock");
        if path.exists() {
            make_private(&path, false)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(path)?;
        make_private(&root.join("collector.lock"), false)?;
        // SAFETY: flock operates on the live file descriptor owned by `file`.
        if unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&file),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        } != 0
        {
            return Err(Error::Failed(
                "another OpenTelemetry lifecycle command is in progress",
            ));
        }
        Ok(Self(file))
    }
}

impl Drop for OperationLock {
    fn drop(&mut self) {
        // SAFETY: the lock is held by this live file descriptor until drop.
        let _ = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.0), libc::LOCK_UN) };
    }
}

fn yaml_string(path: &Path) -> Result<String> {
    Ok(serde_json::to_string(&path.to_string_lossy().to_string())?)
}

fn ensure_config() -> Result<PathBuf> {
    let root = ensure_root()?;
    let config = root.join("config.yaml");
    if config.exists() {
        make_private(&config, false)?;
    }
    let data = yaml_string(&root.join(PROCESS_FILE))?;
    let config_text = format!(
        "receivers:\n  host_metrics:\n    collection_interval: 15s\n    scrapers:\n      process: {{}}\n\nprocessors:\n  resourcedetection:\n    detectors: [system]\n    system:\n      hostname_sources: [os]\n  resource/remove_process_details:\n    attributes:\n      - key: process.command\n        action: delete\n      - key: process.command_line\n        action: delete\n      - key: process.executable.path\n        action: delete\n      - key: process.owner\n        action: delete\n\nexporters:\n  file:\n    path: {data}\n    format: json\n    rotation:\n      max_megabytes: 16\n      max_backups: 3\n\nservice:\n  telemetry:\n    metrics:\n      readers: []\n  pipelines:\n    metrics:\n      receivers: [host_metrics]\n      processors: [resourcedetection, resource/remove_process_details]\n      exporters: [file]\n"
    );
    write_private(&config, config_text.as_bytes())?;
    Ok(config)
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 32
        && version.split('.').count() == 3
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn download(url: &str, destination: &Path) -> Result<()> {
    let status = Command::new("curl")
        .args([
            "--fail",
            "--location",
            "--progress-bar",
            "--show-error",
            "--max-time",
            "180",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--output",
        ])
        .arg(destination)
        .arg(url)
        .status()?;
    if !status.success() {
        return Err(Error::Failed("OpenTelemetry release download failed"));
    }
    Ok(())
}

fn archive_name(version: &str) -> Result<String> {
    let version = version.strip_prefix('v').unwrap_or(version);
    if !valid_version(version) {
        return Err(Error::Invalid(
            "OpenTelemetry version must be a numeric x.y.z release",
        ));
    }
    let architecture = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => {
            return Err(Error::Invalid(
                "OpenTelemetry collection requires arm64 or amd64",
            ));
        }
    };
    let operating_system = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        return Err(Error::Invalid(
            "managed OpenTelemetry collection is supported on macOS and Linux",
        ));
    };
    Ok(format!(
        "otelcol-contrib_{version}_{operating_system}_{architecture}.tar.gz"
    ))
}

fn install(version: Option<&str>) -> Result<Value> {
    supported_platform()?;
    let requested_version = version.unwrap_or(DEFAULT_VERSION);
    let version = requested_version
        .strip_prefix('v')
        .unwrap_or(requested_version);
    let archive = archive_name(version)?;
    let root = ensure_root()?;
    if is_running()? {
        return Err(Error::Failed(
            "stop the managed collector before installing another version",
        ));
    }
    let staging = root.join(format!("install-{}", std::process::id()));
    fs::create_dir(&staging)?;
    make_private(&staging, true)?;
    let archive_path = staging.join(&archive);
    let checksum_path = staging.join(format!("{archive}.sha256"));
    let extracted_path = staging.join("otelcol-contrib");
    let base = format!(
        "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v{version}/{archive}"
    );
    let outcome = (|| {
        download(&base, &archive_path)?;
        download(&format!("{base}.sha256"), &checksum_path)?;
        let checksum_text = fs::read_to_string(&checksum_path)?;
        let expected = checksum_text
            .split_whitespace()
            .next()
            .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .ok_or(Error::Failed("OpenTelemetry release checksum is invalid"))?;
        if !sha256(&archive_path)?.eq_ignore_ascii_case(expected) {
            return Err(Error::Failed(
                "OpenTelemetry release checksum did not match",
            ));
        }
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&extracted_path)?;
        let status = Command::new("tar")
            .arg("-xOzf")
            .arg(&archive_path)
            .arg("otelcol-contrib")
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(Error::Failed(
                "OpenTelemetry archive did not contain its collector binary",
            ));
        }
        make_private_executable(&extracted_path)?;
        fs::rename(&extracted_path, executable()?)?;
        write_private(&root.join("version"), version.as_bytes())?;
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(&staging);
    outcome?;
    cleanup?;
    Ok(
        json!({"schema_version":1,"command":"otel install","status":"installed","version":version,"collector":executable()?}),
    )
}

fn process_command(pid: u32) -> Result<Option<String>> {
    let output = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()?;
    if !output.status.success() || output.stdout.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8_lossy(&output.stdout).trim().to_owned(),
    ))
}

fn is_managed_process(pid: u32) -> Result<bool> {
    let Some(command) = process_command(pid)? else {
        return Ok(false);
    };
    let binary = executable()?.to_string_lossy().into_owned();
    let config = config_path()?.to_string_lossy().into_owned();
    Ok(command.contains(&binary) && command.contains(&config))
}

fn read_pid() -> Result<Option<u32>> {
    let path = pid_path()?;
    let contents = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let pid = contents
        .trim()
        .parse::<u32>()
        .map_err(|_| Error::Failed("managed collector PID file is invalid"))?;
    Ok(Some(pid))
}

fn is_running() -> Result<bool> {
    let Some(pid) = read_pid()? else {
        return Ok(false);
    };
    if is_managed_process(pid)? {
        return Ok(true);
    }
    if process_command(pid)?.is_some() {
        return Err(Error::Failed(
            "collector PID file refers to another running process",
        ));
    }
    fs::remove_file(pid_path()?)?;
    Ok(false)
}

fn start() -> Result<Value> {
    supported_platform()?;
    let binary = executable()?;
    if !binary.is_file() {
        return Err(Error::Failed("install the OpenTelemetry Collector first"));
    }
    make_private_executable(&binary)?;
    if let Some(pid) = read_pid()? {
        if is_managed_process(pid)? {
            return Ok(
                json!({"schema_version":1,"command":"otel start","status":"already_running","pid":pid}),
            );
        }
        if process_command(pid)?.is_some() {
            return Err(Error::Failed(
                "collector PID file refers to another running process",
            ));
        }
        fs::remove_file(pid_path()?)?;
    }
    let config = ensure_config()?;
    let log = open_collector_log()?;
    let mut child = Command::new(&binary)
        .arg("--config")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .spawn()?;
    let pid = child.id();
    std::thread::sleep(Duration::from_millis(300));
    if child.try_wait()?.is_some() || !is_managed_process(pid)? {
        return Err(Error::Failed(
            "OpenTelemetry Collector exited during startup; inspect collector.log",
        ));
    }
    write_private(&pid_path()?, pid.to_string().as_bytes())?;
    Ok(
        json!({"schema_version":1,"command":"otel start","status":"started","pid":pid,"metrics_file":data_path()?}),
    )
}

fn stop() -> Result<Value> {
    supported_platform()?;
    let Some(pid) = read_pid()? else {
        return Ok(json!({"schema_version":1,"command":"otel stop","status":"not_running"}));
    };
    if !is_managed_process(pid)? {
        if process_command(pid)?.is_some() {
            return Err(Error::Failed(
                "collector PID file refers to another running process",
            ));
        }
        fs::remove_file(pid_path()?)?;
        return Ok(json!({"schema_version":1,"command":"otel stop","status":"not_running"}));
    }
    // SAFETY: the PID was parsed from Specula's private file and verified against the exact managed executable and config arguments.
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0 {
        return Err(Error::Failed(
            "could not signal the managed OpenTelemetry Collector",
        ));
    }
    for _ in 0..50 {
        if process_command(pid)?.is_none() {
            fs::remove_file(pid_path()?)?;
            return Ok(
                json!({"schema_version":1,"command":"otel stop","status":"stopped","pid":pid}),
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(Error::Failed(
        "OpenTelemetry Collector did not stop after SIGTERM",
    ))
}

fn remove() -> Result<Value> {
    supported_platform()?;
    if read_pid()?.is_some() {
        stop()?;
    }
    let binary = executable()?;
    match fs::remove_file(&binary) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let version = root()?.join("version");
    if version.exists() {
        fs::remove_file(version)?;
    }
    Ok(
        json!({"schema_version":1,"command":"otel remove","status":"removed","preserved":["config.yaml",PROCESS_FILE,"collector.log"]}),
    )
}

pub fn run(action: CommandAction) -> Result<Value> {
    supported_platform()?;
    let _lock = OperationLock::acquire()?;
    match action {
        CommandAction::Install { version } => install(version.as_deref()),
        CommandAction::Remove => remove(),
        CommandAction::Start => start(),
        CommandAction::Stop => stop(),
    }
}
