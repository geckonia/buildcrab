use std::process::ExitCode;

use buildcrab::{Cli, Command, registry};
use buildcrab_core::engine;
use clap::Parser;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Info) | None => match registry().and_then(|registry| engine::info(&registry))
        {
            Ok(info) => match serde_json::to_string_pretty(&info) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("buildcrab: cannot serialize engine info: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("buildcrab: cannot build engine info: {error}");
                ExitCode::FAILURE
            }
        },
    }
}
