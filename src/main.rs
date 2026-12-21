use std::process::ExitCode;

use clap::Parser;
use rattle_specguard::cli::Cli;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match rattle_specguard::run(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}
