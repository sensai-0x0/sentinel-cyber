//! `sentinel-eval` command line. Exit codes: 0 clean / all gates pass, 1 problems / a gate
//! failed, 2 usage, I/O or input error.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use sentinel_eval::score::{self, Baseline};
use sentinel_eval::validate::validate_paths;
use sentinel_eval::{EvalError, UdmSchema, render, text::sanitise};

#[derive(Debug, Parser)]
#[command(
    name = "sentinel-eval",
    version,
    about = "Sentinel canonical-model (UDM v2) validation and scoring harness"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Schema-validate canonical-model .json/.ndjson files and directories; check bundle
    /// integrity and scenario referential integrity.
    Validate {
        /// Files or directories (searched recursively).
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Score predicted incidents against scenario ground truth and apply the gates.
    Score {
        /// Directory containing scenario directories (each with a scenario.json).
        #[arg(long)]
        scenarios: PathBuf,
        /// Predicted incidents: NDJSON of incident bundles or incident messages (or a .json file
        /// holding one, or an array).
        #[arg(long)]
        predictions: PathBuf,
        /// A previous `--json` report; high precision must not fall below it.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Print the JSON report instead of the table.
        #[arg(long)]
        json: bool,
        /// Also write the JSON report to this file.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

const OK: u8 = 0;
const FAILED: u8 = 1;
const ERROR: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Validate { paths } => run_validate(&paths),
        Command::Score {
            scenarios,
            predictions,
            baseline,
            json,
            out,
        } => run_score(
            &scenarios,
            &predictions,
            baseline.as_deref(),
            json,
            out.as_deref(),
        ),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "error: {}", sanitise(&e.to_string()));
            ExitCode::from(ERROR)
        }
    }
}

fn io_err(e: std::io::Error) -> EvalError {
    EvalError::Io {
        path: PathBuf::from("<stdout>"),
        source: e,
    }
}

fn run_validate(paths: &[PathBuf]) -> Result<u8, EvalError> {
    let schema = UdmSchema::load()?;
    let report = validate_paths(paths, &schema)?;
    let mut err = std::io::stderr().lock();
    for note in &report.notes {
        let _ = writeln!(err, "note: {}", sanitise(note));
    }
    let mut out = std::io::stdout().lock();
    for problem in &report.problems {
        writeln!(out, "{problem}").map_err(io_err)?;
    }
    writeln!(out, "{}", report.summary()).map_err(io_err)?;
    Ok(if report.is_clean() { OK } else { FAILED })
}

fn run_score(
    scenarios: &std::path::Path,
    predictions: &std::path::Path,
    baseline: Option<&std::path::Path>,
    json: bool,
    out_path: Option<&std::path::Path>,
) -> Result<u8, EvalError> {
    let schema = UdmSchema::load()?;
    let loaded = score::load_scenarios(scenarios)?;
    let predicted = score::load_predictions(predictions, &schema)?;
    let baseline = baseline.map(Baseline::load).transpose()?;
    let report = score::score(&loaded, &predicted, baseline.as_ref());
    let rendered_json = serde_json::to_string_pretty(&report)?;
    if let Some(path) = out_path {
        fs::write(path, format!("{rendered_json}\n")).map_err(|e| EvalError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
    }
    let mut out = std::io::stdout().lock();
    if json {
        writeln!(out, "{rendered_json}").map_err(io_err)?;
    } else {
        write!(out, "{}", render::table(&report)).map_err(io_err)?;
    }
    Ok(if report.passed { OK } else { FAILED })
}
