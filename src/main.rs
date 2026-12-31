use clap::{Parser, Subcommand, ValueEnum, error::ErrorKind};
use serde_json::Value;
use specula::{Adapter, Error, ImportOptions, InputFormat, Result, Store, Window};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(version, about = "Investigate changes in offline log exports")]
struct Cli {
    /// Path to a private local SQLite store
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Import one local JSON array or NDJSON export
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
        #[arg(long, value_enum)]
        format: Format,
        #[arg(long, default_value_t = 0)]
        offset: i64,
    },
    /// Explain a saved finding and resolve evidence
    Explain {
        finding_id: String,
        #[arg(long, default_value_t = 0)]
        evidence_offset: i64,
    },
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

#[derive(Clone, ValueEnum)]
enum Format {
    Json,
}

#[derive(Clone, ValueEnum)]
enum Feedback {
    Reviewed,
    Dismissed,
}

fn run(cli: Cli) -> Result<Value> {
    let open = || Store::open(cli.db.as_deref());
    match cli.command {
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
            open()?.analyse(baseline, window)
        }
        Command::Findings {
            analysis,
            format: Format::Json,
            offset,
        } => {
            specula::positive_id(analysis)?;
            specula::check_offset(offset)?;
            open()?.findings(analysis, offset)
        }
        Command::Explain {
            finding_id,
            evidence_offset,
        } => {
            specula::check_finding_id(&finding_id)?;
            specula::check_offset(evidence_offset)?;
            open()?.explain(&finding_id, evidence_offset)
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
        let report = run(cli)?;
        let mut output = io::BufWriter::new(io::stdout().lock());
        serde_json::to_writer(&mut output, &report)?;
        writeln!(output)?;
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
