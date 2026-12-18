//! Command-line argument definitions.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "integrityguard",
    version = concat!(env!("CARGO_PKG_VERSION"), " | PTS6845 | https://battingchart300.github.io"),
    about = "Local read-only file integrity scanner"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Monitor a configured profile until stopped.
    Watch {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = "default")]
        profile: String,
        /// Seconds between full scans (0 disables them). Overrides the profile.
        #[arg(long)]
        interval: Option<u64>,
    },
    /// Recursively scan a user-selected folder.
    Scan {
        #[command(flatten)]
        target: Target,
    },
    /// List recent scans in the encrypted history database.
    History {
        #[arg(long, default_value_t = 20)]
        limit: u32,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Create or verify a reference snapshot.
    Baseline {
        #[command(subcommand)]
        command: BaselineCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum BaselineCommand {
    /// Create a new baseline outside the monitored folder.
    Create {
        #[command(flatten)]
        target: Target,
        #[arg(short = 'o', long, required_unless_present = "config")]
        output: Option<PathBuf>,
    },
    /// Compare a folder with an existing baseline.
    Verify {
        #[command(flatten)]
        target: Target,
        #[arg(long, required_unless_present = "config")]
        baseline: Option<PathBuf>,
    },
}

/// Choose a positional folder or a configured profile.
#[derive(Debug, Args)]
pub struct Target {
    #[arg(required_unless_present = "config", conflicts_with = "config")]
    pub folder: Option<PathBuf>,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long, requires = "config")]
    pub profile: Option<String>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}
