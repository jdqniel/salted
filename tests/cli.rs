//! The `salted` binary: streams, files, salts and exit codes.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

const SQL: &str = "INSERT INTO users (id, email) VALUES (1, 'ada@corp.com');\n";
const SALT: &str = "0123456789abcdef0123456789abcdef";

fn salted(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_salted"));
    command
        .args(args)
        .current_dir(dir)
        .env_remove("SALTED_SALT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run(command: &mut Command, input: &str) -> Output {
    let mut child = command.spawn().unwrap();
    // The process may exit before reading its input.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn project() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("salted.toml"),
        "[columns]\nemail = 'email'\n",
    )
    .unwrap();
    dir
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

#[test]
fn stdin_to_stdout_with_stats_on_stderr() {
    let dir = project();
    let out = run(
        &mut salted(dir.path(), &["scrub", "--salt", SALT, "--stats"]),
        SQL,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let sql = text(&out.stdout);
    assert!(sql.starts_with("INSERT INTO users (id, email) VALUES (1, 'user_"));
    assert!(sql.ends_with("@example.invalid');\n"));
    assert!(text(&out.stderr).contains("scrubbed 1 values in 1 tables"));
}

#[test]
fn rows_come_out_before_the_input_ends() {
    let dir = project();
    let mut child = salted(dir.path(), &["scrub", "--salt", SALT])
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut first = String::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    // More than every internal buffer, then no EOF: output must already be flowing.
    let writer = std::thread::spawn(move || {
        for _ in 0..20_000 {
            if stdin.write_all(SQL.as_bytes()).is_err() {
                break;
            }
        }
        stdin
    });
    stdout.read_line(&mut first).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    drop(writer.join().unwrap());
    assert!(first.contains("@example.invalid"));
}

#[test]
fn file_to_file_matches_the_stream() {
    let dir = project();
    fs::write(dir.path().join("in.sql"), SQL).unwrap();
    let args = ["scrub", "in.sql", "-o", "out.sql", "--dialect", "postgres"];
    let out = run(salted(dir.path(), &args).env("SALTED_SALT", SALT), "");
    assert!(out.status.success() && out.stdout.is_empty());
    let streamed = run(&mut salted(dir.path(), &["scrub", "--salt", SALT]), SQL);
    assert_eq!(
        fs::read(dir.path().join("out.sql")).unwrap(),
        streamed.stdout
    );
}

#[test]
fn failed_runs_leave_the_output_file_alone() {
    let dir = project();
    fs::write(dir.path().join("out.sql"), "old").unwrap();
    let args = ["scrub", "--salt", SALT, "-o", "out.sql"];
    let out = run(
        &mut salted(dir.path(), &args),
        "INSERT INTO users (email) VALUES ('a",
    );
    assert!(!out.status.success());
    assert_eq!(
        fs::read_to_string(dir.path().join("out.sql")).unwrap(),
        "old"
    );
    assert_eq!(
        fs::read_dir(dir.path()).unwrap().count(),
        2,
        "leftover temp file"
    );
}

#[test]
fn a_salt_is_required() {
    let dir = project();
    let out = run(&mut salted(dir.path(), &["scrub"]), SQL);
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(text(&out.stderr).contains("SALTED_SALT"));

    let ephemeral = || run(&mut salted(dir.path(), &["scrub", "--ephemeral-salt"]), SQL).stdout;
    let (a, b) = (ephemeral(), ephemeral());
    assert!(text(&a).contains("@example.invalid"));
    assert_ne!(a, b);
}

#[test]
fn salt_precedence_is_flag_env_config() {
    let dir = project();
    fs::write(
        dir.path().join("salted.toml"),
        "salt = 'config-config-config'\n[columns]\nemail = 'email'\n",
    )
    .unwrap();
    let with = |args: &[&str], env: Option<&str>| {
        let mut command = salted(dir.path(), args);
        if let Some(env) = env {
            command.env("SALTED_SALT", env);
        }
        run(&mut command, SQL).stdout
    };
    let flag = with(&["scrub", "--salt", SALT], Some("env-env-env-env-env"));
    let env = with(&["scrub"], Some("env-env-env-env-env"));
    let config = with(&["scrub"], None);
    assert_eq!(flag, with(&["scrub", "--salt", SALT], None));
    assert_eq!(
        config,
        with(&["scrub", "--salt", "config-config-config"], None)
    );
    assert!(flag != env && env != config && flag != config);
}

#[test]
fn init_then_check() {
    let dir = tempfile::tempdir().unwrap();
    let missing = run(&mut salted(dir.path(), &["check"]), "");
    assert!(text(&missing.stderr).contains("salted init"));

    assert!(run(&mut salted(dir.path(), &["init"]), "").status.success());
    let check = run(&mut salted(dir.path(), &["check", "-c", "salted.toml"]), "");
    assert!(check.status.success() && text(&check.stdout).contains("ok"));

    let again = run(&mut salted(dir.path(), &["init"]), "");
    assert!(!again.status.success(), "init must not overwrite");

    fs::write(dir.path().join("bad.toml"), "[columns]\nemail = 'emial'\n").unwrap();
    let bad = run(&mut salted(dir.path(), &["check", "-c", "bad.toml"]), "");
    assert!(!bad.status.success() && text(&bad.stderr).contains("columns.email"));
}
