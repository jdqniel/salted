//! Command-line interface.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};

use crate::config::{Config, STARTER};
use crate::scrub::{Dialect, Report, scrub};

const DEFAULT_CONFIG: &str = "salted.toml";
const BUFFER: usize = 256 * 1024;

#[derive(Parser)]
#[command(version, about, arg_required_else_help = true)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scrub a SQL dump
    Scrub(ScrubArgs),
    /// Write a starter config with common PII rules
    Init {
        /// Where to write the config
        #[arg(short, long, value_name = "PATH", default_value = DEFAULT_CONFIG)]
        config: PathBuf,
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
    /// Validate a config
    Check {
        /// Config to validate
        #[arg(short, long, value_name = "PATH", default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
}

#[derive(Args)]
struct ScrubArgs {
    /// Plain SQL dump to read [default: stdin]
    input: Option<PathBuf>,
    /// Write here instead of stdout; the file appears only if the scrub succeeds
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Rules to apply
    #[arg(short, long, value_name = "PATH", default_value = DEFAULT_CONFIG)]
    config: PathBuf,
    /// Secret that seeds every fake value [env: SALTED_SALT]
    #[arg(long, value_name = "STRING")]
    salt: Option<String>,
    /// Use a random salt; fake values will differ on every run
    #[arg(long, conflicts_with = "salt")]
    ephemeral_salt: bool,
    /// SQL dialect of the dump
    #[arg(long, value_enum, default_value_t = Dialect::Auto)]
    dialect: Dialect,
    /// Print a summary to stderr
    #[arg(long)]
    stats: bool,
}

pub fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Scrub(args) => run_scrub(&args),
        Command::Init { config, force } => init(&config, force),
        Command::Check { config } => check(&config),
    }
}

fn init(path: &Path, force: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = match options.open(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            bail!(
                "{} already exists; use --force to overwrite",
                path.display()
            )
        }
        other => other.with_context(|| format!("cannot create {}", path.display()))?,
    };
    file.write_all(STARTER.as_bytes())?;
    eprintln!("salted: wrote {}", path.display());
    Ok(())
}

fn check(path: &Path) -> Result<()> {
    let config = Config::load(path)?;
    println!("{}: ok, {} rules", path.display(), config.rule_count());
    Ok(())
}

fn salt(args: &ScrubArgs, config: &Config) -> Result<Vec<u8>> {
    if args.ephemeral_salt {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt)
            .map_err(|e| anyhow::anyhow!("cannot generate a random salt: {e}"))?;
        return Ok(salt.to_vec());
    }
    let salt = match (&args.salt, std::env::var("SALTED_SALT")) {
        (Some(salt), _) => salt.clone(),
        (None, Ok(salt)) => salt,
        (None, Err(std::env::VarError::NotUnicode(_))) => bail!("SALTED_SALT is not valid UTF-8"),
        (None, Err(_)) => match &config.salt {
            Some(salt) => salt.clone(),
            None => bail!("no salt: set SALTED_SALT, pass --salt, or use --ephemeral-salt"),
        },
    };
    if salt.is_empty() {
        bail!("the salt is empty");
    }
    if salt.len() < 16 {
        eprintln!(
            "salted: warning: short salt; anyone who guesses it can match fake values to real ones (try `openssl rand -hex 32`)"
        );
    }
    Ok(salt.into_bytes())
}

fn run_scrub(args: &ScrubArgs) -> Result<()> {
    let config = Config::load(&args.config)?;
    let salt = salt(args, &config)?;
    let input: Box<dyn Read> = match &args.input {
        Some(path) if path.as_os_str() != "-" => {
            Box::new(File::open(path).with_context(|| format!("cannot open {}", path.display()))?)
        }
        _ => {
            if io::stdin().is_terminal() {
                eprintln!("salted: reading a dump from the terminal; pipe one in or pass a file");
            }
            Box::new(io::stdin().lock())
        }
    };
    let run = |out: &mut dyn Write| {
        let out = BufWriter::with_capacity(BUFFER, out);
        scrub(input, out, &config, &salt, args.dialect)
    };
    let report = match &args.output {
        Some(path) => write_file(path, run)?,
        None => run(&mut io::stdout().lock())?,
    };
    for warning in &report.warnings {
        eprintln!("salted: warning: {warning}");
    }
    if args.stats {
        eprintln!("salted: {}", report.stats);
    }
    Ok(())
}

/// Writes through a temporary file, so a failed run never leaves a partial dump behind.
fn write_file(path: &Path, run: impl FnOnce(&mut dyn Write) -> Result<Report>) -> Result<Report> {
    let context = || format!("cannot write {}", path.display());
    // Devices and pipes cannot be renamed over.
    if fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .with_context(context)?;
        return run(&mut file);
    }
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut file = tempfile::NamedTempFile::new_in(dir).with_context(context)?;
    let report = run(&mut file)?;
    file.persist(path).with_context(context)?;
    Ok(report)
}
