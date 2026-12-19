use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => args.push(arg),
            Err(arg) => {
                eprintln!("buildcrab: argument is not valid UTF-8: {arg:?}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::from(u8::try_from(buildcrab::run_cli(&args)).unwrap_or(1))
}
