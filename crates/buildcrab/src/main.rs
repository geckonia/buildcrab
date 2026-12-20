use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ExitCode::from(u8::try_from(buildcrab::run_cli_os(&args)).unwrap_or(1))
}
