//! Command-line argument definitions.

use clap::{Parser, Subcommand};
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
    /// Recursively scan a user-selected folder.
    Scan { folder: PathBuf },
}
