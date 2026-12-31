mod collect;
mod otel;
mod presentation;

use clap::{Parser, Subcommand, ValueEnum, error::ErrorKind};
use serde_json::Value;
use specula::{Adapter, Error, ImportOptions, InputFormat, Result, Store, Window};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    version,
    about = "Investigate changes in offline log exports",
    after_help = "Quick start:\n  specula investigate ~/Desktop/launchd.log\n  specula investigate ~/Desktop/wifi.log\n\nUse --output json for automation. Use investigate --help for overrides."
)]
struct Cli {
    /// Output style. Auto uses readable text on a terminal and JSON when piped.
    #[arg(long, global = true, value_enum, default_value = "auto")]
    output: OutputStyle,
    /// Colour terminal headings
    #[arg(long, global = true, value_enum, default_value = "auto")]
    color: Color,
    /// Path to the SQLite store (default: ./specula.sqlite3)
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputStyle {
    Auto,
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum Color {
    Auto,
    Always,
    Never,
}

#[derive(Subcommand)]
enum Command {
    /// Manage opt in OpenTelemetry process sampling
    Otel {
        #[command(subcommand)]
        command: otel::CommandAction,
    },
    /// Import a local log and analyse its observed time range
    Investigate {
        file: PathBuf,
        /// Override the detected log format
        #[arg(long, value_enum)]
        adapter: Option<Adapter>,
        /// Override the source name derived from the filename
        #[arg(long)]
        source_id: Option<String>,
        /// Attest the exact source scope and interval covered by this export
        #[arg(long)]
        coverage: Option<PathBuf>,
        /// Suppress a supported input field before templating and persistence
        #[arg(long = "redact-field")]
        redact_fields: Vec<String>,
        /// Include every source in the selected time window
        #[arg(long)]
        all_sources: bool,
        /// Compare against an existing baseline ID
        #[arg(long)]
        baseline: Option<i64>,
        /// Override the detected window (requires --to)
        #[arg(long, requires = "to")]
        from: Option<String>,
        #[arg(long, requires = "from")]
        to: Option<String>,
    },
    /// Remove all data from the selected store and reclaim disk space
    Clear {
        /// Confirm permanent removal of imports, analyses, baselines and feedback
        #[arg(long)]
        yes: bool,
    },
    /// Discover, import and analyse local log files
    Collect {
        /// List candidate files without reading or importing them
        #[arg(long, alias = "dry-run")]
        list: bool,
        /// Also discover uncompressed numbered or .old log rotations
        #[arg(long)]
        include_rotated: bool,
        /// Suppress supported input fields before templating and persistence
        #[arg(long = "redact-field")]
        redact_fields: Vec<String>,
        /// Add a log file or directory to the discovery roots (repeatable)
        #[arg(long = "path")]
        paths: Vec<PathBuf>,
    },
    /// Import a local structured log or OTLP JSON metrics export
    Import {
        #[arg(long)]
        source: Adapter,
        #[arg(long)]
        source_id: String,
        /// Select explicit framing for an ambiguous export
        #[arg(long, value_enum, default_value = "auto")]
        input_format: InputFormat,
        #[arg(long)]
        coverage: Option<PathBuf>,
        #[arg(long = "redact-field")]
        redact_fields: Vec<String>,
        file: PathBuf,
    },
    /// Inspect a saved import, with paginated rejection positions
    ImportReport {
        #[arg(long)]
        import: i64,
        #[arg(long, default_value_t = 0)]
        offset: i64,
    },
    /// Approve an immutable snapshot of historical data
    Baseline {
        #[command(subcommand)]
        command: Baseline,
    },
    /// Investigate a window using an explicit baseline ID or none
    Analyse {
        #[arg(long)]
        baseline: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
    },
    /// List ranked findings for a saved analysis
    Findings {
        #[arg(long)]
        analysis: i64,
        /// Override the output style for this command
        #[arg(long, value_enum)]
        format: Option<Format>,
        #[arg(long, default_value_t = 0)]
        offset: i64,
    },
    /// List noteworthy observations separately from comparative findings
    Observations {
        #[arg(long)]
        analysis: i64,
    },
    /// Explain a saved finding and resolve evidence
    Explain {
        finding_id: String,
        #[arg(long, default_value_t = 0)]
        evidence_offset: i64,
    },
    /// Export a bounded investigation packet for an agent
    Packet {
        finding_id: String,
        #[arg(long, default_value_t = 0)]
        evidence_offset: i64,
    },
    /// Inspect recorded process identities for a finding or PID
    Process {
        finding_id: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, requires = "to")]
        from: Option<String>,
        #[arg(long, requires = "from")]
        to: Option<String>,
    },
    /// Inspect recent records and bounded cross-source activity context
    Activity {
        #[arg(long)]
        source: String,
        /// Include unassociated records close in time
        #[arg(long)]
        include_nearby: bool,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Export an interactive, offline HTML graph
    Graph {
        #[arg(conflicts_with_all = ["analysis", "source"])]
        finding_id: Option<String>,
        #[arg(long, conflicts_with_all = ["finding_id", "source"])]
        analysis: Option<i64>,
        /// Browse stored log records for a source, with attention levels
        #[arg(long, conflicts_with_all = ["finding_id", "analysis"])]
        source: Option<String>,
        /// Show recent activity sequences and cross-source context for --source
        #[arg(long, requires = "source")]
        context: bool,
        /// Include unassociated nearby records in a collapsed context branch
        #[arg(long, requires = "context")]
        include_nearby: bool,
        /// Page offset for the overview or a source graph
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Export a Mermaid chart for a finding or saved analysis
    Diagram {
        #[arg(required_unless_present = "analysis", conflicts_with = "analysis")]
        finding_id: Option<String>,
        #[arg(long, conflicts_with = "finding_id")]
        analysis: Option<i64>,
        /// Diagram source or a standalone image
        #[arg(long, value_enum, default_value = "mermaid")]
        format: DiagramFormat,
    },
    /// Show matching activity over time for a saved finding
    Timeline { finding_id: String },
    /// Show records near the evidence for a saved finding
    Related { finding_id: String },
    /// Set an operator review label
    Feedback {
        finding_id: String,
        #[arg(long, value_enum)]
        status: Feedback,
    },
}

#[derive(Subcommand)]
enum Baseline {
    Build {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum DiagramFormat {
    Mermaid,
    Svg,
}

#[derive(Clone, ValueEnum)]
enum Format {
    Json,
    Text,
}

#[derive(Clone, ValueEnum)]
enum Feedback {
    Reviewed,
    Dismissed,
}

fn store_observations(store: &Store, analysis: i64) -> Result<Value> {
    let rollup = store.finding_rollup(analysis)?;
    Ok(
        serde_json::json!({"schema_version":1,"analysis_id":analysis,
        "observations":rollup["observations"],"counts":rollup["counts"]}),
    )
}

fn collection_progress(completed: usize, total: usize, source: &str) {
    let width = 16;
    let filled = (completed * width).checked_div(total).unwrap_or(width);
    let source: String = source
        .chars()
        .take(28)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '?'
            }
        })
        .collect();
    let mut stderr = io::stderr().lock();
    let _ = write!(
        stderr,
        "\r\x1b[2KCollecting [{}{}] {}/{}  {}",
        "=".repeat(filled),
        " ".repeat(width - filled),
        completed,
        total,
        source
    );
    let _ = stderr.flush();
}

fn run(cli: Cli) -> Result<Value> {
    let open = || Store::open(cli.db.as_deref());
    match cli.command {
        Command::Otel { command } => otel::run(command),
        Command::Clear { yes } => {
            let path = cli
                .db
                .as_deref()
                .unwrap_or_else(|| std::path::Path::new("specula.sqlite3"));
            if !path.try_exists()? {
                return Ok(
                    serde_json::json!({"schema_version":1,"status":"not_found","path":path}),
                );
            }
            open()?.clear_data(yes)
        }
        Command::Collect {
            list,
            include_rotated,
            redact_fields,
            paths,
        } => {
            let (candidates, limited) = collect::discover(&paths, include_rotated);
            let mut results = Vec::new();
            let show_progress = !list
                && !matches!(cli.output, OutputStyle::Json)
                && io::stderr().is_terminal()
                && std::env::var("TERM").as_deref() != Ok("dumb");
            let total = candidates.len();
            for (index, candidate) in candidates.into_iter().enumerate() {
                let path = candidate.path;
                let source = candidate.source;
                if show_progress {
                    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("log");
                    collection_progress(index, total, name);
                }
                if candidate.status != "available" || list {
                    results.push(
                        serde_json::json!({"path":path,"source":source,"status":candidate.status}),
                    );
                    continue;
                }
                let result = run(Cli {
                    output: OutputStyle::Json,
                    color: Color::Never,
                    db: cli.db.clone(),
                    command: Command::Investigate {
                        file: path.clone(),
                        adapter: None,
                        source_id: Some(source.clone()),
                        coverage: None,
                        redact_fields: redact_fields.clone(),
                        all_sources: false,
                        baseline: None,
                        from: None,
                        to: None,
                    },
                });
                match result {
                    Ok(report) => results.push(serde_json::json!({"path":path,"source":source,
                        "status":if report["import"]["accounting"]["accepted"].as_u64().unwrap_or(0) == 0
                            && report["import"]["accounting"]["duplicates"].as_u64().unwrap_or(0) == 0
                            && report["import"]["exact_replay"] != true { "no_usable_records" } else { "imported" },
                        "import":report["import"], "analysis":report["analysis"]})),
                    Err(error) => results.push(serde_json::json!({"path":path,"source":source,
                        "status":"failed","error":error.to_string()})),
                }
            }
            if show_progress {
                collection_progress(total, total, "done");
                let _ = writeln!(io::stderr().lock());
            }
            Ok(
                serde_json::json!({"schema_version":1,"command":"collect","list_only":list,
                "sources":results,"discovery_limited":limited,"note":"Known log directories are searched within limits. Unified logs and compressed files are not collected."}),
            )
        }
        Command::Investigate {
            file,
            adapter,
            source_id,
            coverage,
            redact_fields,
            all_sources,
            baseline,
            from,
            to,
        } => {
            let adapter = match adapter {
                Some(adapter) => adapter,
                None => specula::detect_adapter(&file)?,
            };
            let source = source_id.unwrap_or_else(|| {
                let name = file.file_stem().and_then(|s| s.to_str()).unwrap_or("log");
                let clean: String = name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                            c
                        } else {
                            '_'
                        }
                    })
                    .take(64)
                    .collect();
                if clean.is_empty() {
                    "log".into()
                } else {
                    clean
                }
            });
            if let Some(id) = baseline {
                specula::positive_id(id)?;
            }
            let override_window = match (from.as_deref(), to.as_deref()) {
                (Some(from), Some(to)) => Some(Window::parse(from, to)?),
                _ => None,
            };
            let imported = ImportOptions {
                adapter,
                source: &source,
                path: &file,
                input_format: InputFormat::Auto,
                coverage: coverage.as_deref(),
                redact_fields: &redact_fields,
            }
            .prepare()?
            .execute(cli.db.as_deref())?;
            let batch = imported["import_id"]
                .as_i64()
                .ok_or(Error::Failed("missing import ID"))?;
            let mut store = open()?;
            let imported_window = store.import_window(batch)?;
            let window = imported_window.map(|window| override_window.unwrap_or(window));
            let candidate = if baseline.is_none() && !all_sources {
                window
                    .map(|w| store.baseline_candidate(&source, w))
                    .transpose()?
                    .flatten()
            } else {
                None
            };
            let (analysis, findings) = if let Some(window) = window {
                let analysis = store.analyse_scoped(
                    baseline,
                    window,
                    if all_sources { None } else { Some(&source) },
                )?;
                let id = analysis["analysis_id"]
                    .as_i64()
                    .ok_or(Error::Failed("missing analysis ID"))?;
                let findings = store.findings(id, 0)?;
                (Some(analysis), Some(findings))
            } else {
                (None, None)
            };
            let rollup = analysis
                .as_ref()
                .map(|a| {
                    let id = a["analysis_id"]
                        .as_i64()
                        .ok_or(Error::Failed("missing analysis ID"))?;
                    store.finding_rollup(id)
                })
                .transpose()?;
            let mut analysis = analysis;
            if let (Some(report), Some(summary)) = (analysis.as_mut(), rollup.as_ref()) {
                report["assessment_counts"] = summary["counts"].clone();
            }
            let preview = store.import_preview(batch)?;
            let patterns = store.import_patterns(batch)?;
            let attention = store.import_attention(batch)?;
            Ok(serde_json::json!({
                "schema_version": 1, "adapter": adapter, "scope": if all_sources { None } else { Some(&source) }, "import": imported, "preview": preview, "patterns": patterns, "attention": attention,
                "analysis": analysis, "findings": findings, "rollup": rollup, "baseline_candidate": candidate,
                "timestamp_note": if matches!(adapter, Adapter::Syslog) {
                    Some("Text timestamps without a zone are treated as UTC. Yearless dates use the file modification year in UTC.")
                } else { None }
            }))
        }
        Command::Import {
            source,
            source_id,
            input_format,
            coverage,
            redact_fields,
            file,
        } => {
            let prepared = ImportOptions {
                adapter: source,
                source: &source_id,
                input_format,
                path: &file,
                coverage: coverage.as_deref(),
                redact_fields: &redact_fields,
            }
            .prepare()?;
            prepared.execute(cli.db.as_deref())
        }
        Command::ImportReport { import, offset } => {
            specula::check_import_report(import, offset)?;
            open()?.import_report(import, offset)
        }
        Command::Baseline {
            command: Baseline::Build { from, to },
        } => {
            let window = Window::parse(&from, &to)?;
            open()?.build_baseline(window)
        }
        Command::Analyse { baseline, from, to } => {
            let baseline = if baseline == "none" {
                None
            } else {
                Some(
                    baseline
                        .parse()
                        .map_err(|_| Error::Invalid("expected a baseline ID or none"))?,
                )
            };
            let window = Window::parse(&from, &to)?;
            if let Some(id) = baseline {
                specula::positive_id(id)?;
            }
            let mut store = open()?;
            let mut report = store.analyse(baseline, window)?;
            let id = report["analysis_id"]
                .as_i64()
                .ok_or(Error::Failed("missing analysis ID"))?;
            report["assessment_counts"] = store.finding_rollup(id)?["counts"].clone();
            Ok(report)
        }
        Command::Findings {
            analysis,
            format: _,
            offset,
        } => {
            specula::positive_id(analysis)?;
            specula::check_offset(offset)?;
            let mut store = open()?;
            let mut report = store.findings(analysis, offset)?;
            if let Some(items) = report["findings"].as_array_mut() {
                for item in items {
                    item["assessment_class"] = serde_json::json!(specula::assessment_class(item));
                }
            }
            let counts = store.finding_rollup(analysis)?["counts"].clone();
            report["analysis"]["assessment_counts"] = counts.clone();
            report["assessment_counts"] = counts;
            Ok(report)
        }
        Command::Observations { analysis } => store_observations(&open()?, analysis),
        Command::Explain {
            finding_id,
            evidence_offset,
        } => {
            specula::check_finding_id(&finding_id)?;
            specula::check_offset(evidence_offset)?;
            open()?.explain(&finding_id, evidence_offset)
        }
        Command::Packet {
            finding_id,
            evidence_offset,
        } => {
            specula::check_finding_id(&finding_id)?;
            specula::check_offset(evidence_offset)?;
            let path = cli
                .db
                .as_deref()
                .unwrap_or_else(|| std::path::Path::new("specula.sqlite3"));
            if !path.try_exists()? {
                return Err(Error::Failed(
                    "store not found; select the database with --db",
                ));
            }
            open()?.investigation_packet(&finding_id, evidence_offset)
        }
        Command::Process {
            finding_id,
            source,
            pid,
            from,
            to,
        } => {
            let window = match (from.as_deref(), to.as_deref()) {
                (Some(from), Some(to)) => Some(Window::parse(from, to)?),
                _ => None,
            };
            open()?.process_activity(finding_id.as_deref(), source.as_deref(), pid, window)
        }
        Command::Activity {
            source,
            offset,
            include_nearby,
        } => open()?.activity_context_with_nearby(&source, offset, include_nearby),
        Command::Graph {
            finding_id,
            analysis,
            source,
            context,
            include_nearby,
            offset,
        } => {
            let mut store = open()?;
            if let Some(source) = source {
                if context {
                    store.activity_graph(&source, offset, include_nearby)
                } else {
                    store.source_graph(&source, offset)
                }
            } else if analysis.is_none() && finding_id.is_none() {
                store.overview_graph(offset)
            } else if offset != 0 {
                Err(Error::Invalid(
                    "offset is available for overview and source graphs",
                ))
            } else {
                store.investigation_graph(analysis, finding_id.as_deref())
            }
        }
        Command::Diagram {
            finding_id,
            analysis,
            format,
        } => {
            let mut store = open()?;
            let mut diagram = if let Some(id) = finding_id {
                store.finding_diagram(&id)?
            } else {
                store.analysis_diagram(
                    analysis.ok_or(Error::Invalid("provide a finding ID or analysis ID"))?,
                )?
            };
            diagram["diagram_format"] = serde_json::json!(match format {
                DiagramFormat::Mermaid => "mermaid",
                DiagramFormat::Svg => "svg",
            });
            Ok(diagram)
        }
        Command::Timeline { finding_id } | Command::Related { finding_id } => {
            specula::check_finding_id(&finding_id)?;
            open()?.finding_context(&finding_id)
        }
        Command::Feedback { finding_id, status } => {
            specula::check_finding_id(&finding_id)?;
            open()?.feedback(
                &finding_id,
                match status {
                    Feedback::Reviewed => "reviewed",
                    Feedback::Dismissed => "dismissed",
                },
            )
        }
    }
}

// Keep stdout machine-readable. Never print source contents or paths.
fn import_advice(report: &Value, output: &mut impl Write) {
    let accounting = &report["accounting"];
    let rejected = accounting["rejected"].as_u64().unwrap_or(0);
    if rejected == 0 {
        return;
    }
    let accepted = accounting["accepted"].as_u64().unwrap_or(0);
    let duplicates = accounting["duplicates"].as_u64().unwrap_or(0);
    let _ = writeln!(
        output,
        "specula: {rejected} record(s) rejected ({accepted} accepted, {duplicates} duplicates)."
    );
    if accounting["rejection_reasons"]
        .get("malformed_or_ambiguous_json_or_depth_limit")
        .is_some()
    {
        let _ = writeln!(
            output,
            "specula: import expects a JSON array or one JSON object per line. Plain-text .log files are unsupported. For macOS unified logs, export with log show --style json."
        );
    }
    if accepted == 0 && duplicates == 0 {
        let _ = writeln!(
            output,
            "specula: no usable records were imported; check the input format before analysing."
        );
    }
}

/// Write a private local export and ask the desktop to open it.
fn open_graph_file(html: &str) -> Result<()> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| Error::Failed("randomness unavailable"))?;
    let path = std::env::temp_dir().join(format!("specula-overview-{}.html", hex::encode(random)));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    file.write_all(html.as_bytes())?;
    drop(file);
    #[cfg(target_os = "macos")]
    let opener = std::process::Command::new("open").arg(&path).status();
    #[cfg(target_os = "linux")]
    let opener = std::process::Command::new("xdg-open").arg(&path).status();
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let opener: std::io::Result<std::process::ExitStatus> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no desktop opener",
    ));
    if !opener.is_ok_and(|status| status.success()) {
        eprintln!("Could not open browser. Graph saved to {}", path.display());
    } else {
        println!("Graph saved to {}", path.display());
    }
    Ok(())
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {
        let _ = writeln!(io::stderr().lock(), "specula: unexpected internal failure");
    }));
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            return if error.print().is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Err(_) => {
            let _ = writeln!(
                io::stderr().lock(),
                "specula: invalid arguments. Use --help for command syntax."
            );
            return ExitCode::from(2);
        }
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
        let is_import = matches!(&cli.command, Command::Import { .. });
        let kind = match &cli.command {
            Command::Otel { .. } => "otel",
            Command::Clear { .. } => "clear",
            Command::Collect { .. } => "collect",
            Command::Investigate { .. } => "investigate",
            Command::Import { .. } => "import",
            Command::Analyse { .. } => "analyse",
            Command::Findings { .. } => "findings",
            Command::Explain { .. } => "explain",
            Command::Packet { .. } => "packet",
            Command::Observations { .. } => "observations",
            Command::Activity { .. } => "activity",
            Command::Graph { .. } => "graph",
            Command::Process { .. } => "process",
            Command::Diagram { .. } => "diagram",
            Command::Timeline { .. } => "timeline",
            Command::Related { .. } => "related",
            Command::Baseline { .. } => "baseline",
            _ => "other",
        };
        let style = match &cli.command {
            Command::Findings {
                format: Some(Format::Json),
                ..
            } => OutputStyle::Json,
            Command::Findings {
                format: Some(Format::Text),
                ..
            } => OutputStyle::Text,
            _ => cli.output,
        };
        let text = match style {
            OutputStyle::Auto if matches!(kind, "packet" | "activity") => false,
            OutputStyle::Auto => matches!(kind, "diagram" | "graph") || io::stdout().is_terminal(),
            OutputStyle::Text => true,
            OutputStyle::Json => false,
        };
        let color = match cli.color {
            Color::Always => true,
            Color::Never => false,
            Color::Auto => {
                io::stdout().is_terminal()
                    && std::env::var_os("NO_COLOR").is_none()
                    && std::env::var("TERM").as_deref() != Ok("dumb")
            }
        };
        let database = cli.db.as_deref().map(std::path::absolute).transpose()?;
        let open_overview = matches!(
            &cli.command,
            Command::Graph {
                finding_id: None,
                analysis: None,
                source: None,
                ..
            }
        ) && matches!(cli.output, OutputStyle::Auto)
            && io::stdout().is_terminal();
        let report = run(cli)?;
        if open_overview {
            let html = presentation::render("graph", &report, false);
            return open_graph_file(&html);
        }
        if is_import && !text {
            import_advice(&report, &mut io::stderr().lock());
        }
        let mut output = io::BufWriter::new(io::stdout().lock());
        if text {
            write!(
                output,
                "{}",
                presentation::with_database(
                    &presentation::render(kind, &report, color),
                    database.as_deref()
                )
            )?;
        } else {
            serde_json::to_writer(&mut output, &report)?;
            writeln!(output)?;
        }
        output.flush()?;
        Ok(())
    }));
    match result {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(error)) => {
            let _ = writeln!(io::stderr().lock(), "specula: {error}");
            ExitCode::from(error.exit_code())
        }
        Err(_) => ExitCode::FAILURE,
    }
}
