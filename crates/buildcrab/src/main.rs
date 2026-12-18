use buildcrab::{Cli, Command, SUPPORTED_FORMATS};
use buildcrab_core::Stage;
use clap::Parser;

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Info) | None => {
            println!("buildcrab {}", env!("CARGO_PKG_VERSION"));
            let stages: Vec<&str> = [Stage::Init, Stage::Install, Stage::Scriptlet, Stage::Build]
                .iter()
                .map(|s| s.name())
                .collect();
            println!("stages: {}", stages.join(", "));
            if SUPPORTED_FORMATS.is_empty() {
                println!("supported formats: none yet (see docs/design.md)");
            } else {
                println!("supported formats: {}", SUPPORTED_FORMATS.join(", "));
            }
        }
    }
}
