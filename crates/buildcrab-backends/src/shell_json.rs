//! JSON shell surface: `buildcrab shell <request.json>
//! <result.json>`.
//!
//! Thin adapter: read one typed shell request, enter the
//! root it names, write one result. A result is always
//! written when the result path is writable — including an
//! unreadable, invalid, or contract-mismatched request —
//! and the exit code is 0 only when the shell ran; the
//! shell's own exit code is result data.

use std::path::Path;

use buildcrab_core::contract::ErrorKind;
use buildcrab_core::engine;
use buildcrab_core::fsutil::read_text_capped;
use buildcrab_core::shell::{ShellResult, parse_shell_request};

/// Request read cap, as on the build surface: contract
/// bounds keep a real request far below this.
const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;

fn write_json(path: &Path, value: &impl serde::Serialize) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| format!("cannot serialize {}: {error}", path.display()))?;
    text.push('\n');
    buildcrab_core::fsutil::atomic_write(
        path,
        text.as_bytes(),
        None,
        buildcrab_core::fsutil::AtomicTarget::ReplaceName,
        buildcrab_core::fsutil::AtomicParent::Resolve,
    )
}

/// Write a stable shell refusal result for failures before
/// the shell can run (a caught panic). Best effort: the
/// caller reports the failure on stderr either way.
pub(crate) fn write_shell_refusal(path: &Path, message: &str) {
    let result = ShellResult::refused(
        engine::ENGINE_VERSION,
        ErrorKind::Engine,
        message.to_owned(),
    );
    if let Err(error) = write_json(path, &result) {
        eprintln!("buildcrab: {error}");
    }
}

/// `shell <request.json> <result.json>`: always write a
/// result when the result path is writable; exit 0 iff the
/// shell ran.
pub(crate) fn run_shell(request_path: &Path, result_path: &Path) -> i32 {
    let result = match read_text_capped(request_path, MAX_REQUEST_BYTES, "shell request") {
        Ok(text) => match parse_shell_request(&text, engine::ENGINE_VERSION) {
            Ok(request) => buildcrab_core::shell::run_shell(&request, engine::ENGINE_VERSION, None),
            Err(result) => *result,
        },
        Err(message) => {
            ShellResult::refused(engine::ENGINE_VERSION, ErrorKind::InvalidRequest, message)
        }
    };
    let ran = result.ran();
    match write_json(result_path, &result) {
        Ok(()) => {
            if ran {
                0
            } else {
                1
            }
        }
        Err(message) => {
            eprintln!("buildcrab: {message}");
            1
        }
    }
}
