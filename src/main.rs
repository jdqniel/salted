use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    match salted::cli::run(salted::cli::Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // `salted scrub ... | head` closing early is not worth a message.
            let broken_pipe = err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
            });
            if !broken_pipe {
                eprintln!("salted: error: {err:#}");
            }
            ExitCode::FAILURE
        }
    }
}
