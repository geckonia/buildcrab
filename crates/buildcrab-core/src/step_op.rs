//! Typed step operations: engine logic run in Rust by
//! the executor against the prepared root. Each op emits one
//! machine JSON record line; findings are recorded and
//! the build proceeds as-is, never refused by an op's
//! validation. A genuine inability to produce the op's
//! output (unreadable input, unwritable destination, a
//! format tool failing) is a step failure naming it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::image_operation::{TOOL_TIMEOUT, run_bounded_tool};
use crate::install::{ExecutorError, Step, StepOp, StepOutcome, typed_tool_env};
use crate::paths::{
    TempFile, contained_ancestors, contained_dir, contained_path, exclusive_temp_dir,
    exclusive_temp_file, sanitised_bare_join, sanitised_join,
};
use crate::runner::PosixPath;

/// Run one op step against `root` (the prepared root as
/// the executor sees it on the host). `env` is the step
/// environment resolved against that root. `helper` is
/// the engine helper binary an `InstallHelper` op copies
/// into the root, when the executor knows one.
pub fn run_op(
    step: &Step,
    root: &Path,
    env: &BTreeMap<String, String>,
    helper: Option<&Path>,
) -> Result<StepOutcome, ExecutorError> {
    let Some(op) = &step.op else {
        return Err(ExecutorError::unsupported(format!(
            "unsupported: step {:?} declares no typed op",
            step.id
        )));
    };
    let result = match op {
        StepOp::DebEpoch { changelog } => deb_epoch(root, changelog, env),
        StepOp::DebBuildDatePin {
            source_dir,
            changelog,
            required,
        } => deb_build_date_pin(root, source_dir, changelog, *required, env),
        StepOp::DebBaselibs {
            artifact_dir,
            changelog,
            pairs,
        } => deb_baselibs(root, artifact_dir, changelog, pairs, env),
        StepOp::DebOrigtar {
            source_dir,
            entries,
        } => deb_origtar(root, source_dir, entries, env),
        StepOp::DebTransform {
            sources_dir,
            build_dir,
        } => deb_transform(root, sources_dir, build_dir, env),
        StepOp::ApkReproRecord { recipe_dir } => apk_repro_record(root, recipe_dir, env),
        StepOp::DebOverlay {
            source_dir,
            overlays,
        } => deb_overlay(root, source_dir, overlays),
        StepOp::DebLinkedSources {
            sources_dir,
            artifact_dir,
            files,
        } => deb_linked_sources(root, sources_dir, artifact_dir, files),
        StepOp::DebObscpio {
            archive_dir,
            extracted,
            remove_archive,
        } => deb_obscpio(root, archive_dir, extracted, *remove_archive),
        StepOp::DebStamp {
            extracted,
            source,
            version,
            stamped,
        } => deb_stamp(root, extracted, source, version, stamped),
        StepOp::InstallHelper { destination } => install_helper(root, destination, helper),
        StepOp::TarExtract {
            label,
            archive,
            dest,
            excludes,
        } => tar_extract(root, label, archive, dest, excludes, env),
    };
    match result {
        Ok(outcome) => Ok(outcome),
        Err(message) => Ok(StepOutcome {
            exit_code: Some(1),
            output: format!(
                "{}\n{message}\n",
                serde_json::json!({
                    "record": op.name(),
                    "step": step.id,
                    "status": "failed",
                    "error": message,
                })
            ),
            ..StepOutcome::default()
        }),
    }
}

fn record_outcome(record: serde_json::Value) -> StepOutcome {
    let output = format!("{record}\n");
    StepOutcome {
        exit_code: Some(0),
        streams: Some(crate::install::SeparateStreams::new(
            output.clone(),
            String::new(),
        )),
        output,
        ..StepOutcome::default()
    }
}

/// Resolve a root-relative path, refusing a symlinked
/// ancestor below the root that resolves outside it:
/// host-side ops never follow a planted ancestor link
/// out of the prepared root.
fn under(root: &Path, path: &PosixPath) -> Result<PathBuf, String> {
    let joined = root.join(path.relative());
    contained_ancestors(root, &joined).map_err(|error| error.to_string())?;
    Ok(joined)
}

/// Resolve a root-relative directory the op traverses:
/// a final-component directory symlink resolving
/// outside the root refuses, exactly as a symlinked
/// ancestor does.
fn under_dir(root: &Path, path: &PosixPath) -> Result<PathBuf, String> {
    let joined = root.join(path.relative());
    contained_dir(root, &joined).map_err(|error| error.to_string())?;
    Ok(joined)
}

/// Resolve a root-relative file the op reads: a final
/// symlink resolving outside the root refuses instead
/// of reading through it.
fn under_file(root: &Path, path: &PosixPath) -> Result<PathBuf, String> {
    let joined = root.join(path.relative());
    contained_path(root, &joined).map_err(|error| error.to_string())?;
    Ok(joined)
}

/// Judge a derived path (a joined subdir, a beside
/// directory, a manifest-named input) against the
/// root, final component included.
fn contained(root: &Path, path: &Path) -> Result<(), String> {
    contained_path(root, path).map_err(|error| error.to_string())
}

/// The directory beside a source directory, contained:
/// a source at the root itself has no beside inside
/// the root, so its beside is the root, never the
/// root's parent on the host.
fn beside_dir(root: &Path, source: &Path) -> PathBuf {
    if source == root {
        return root.to_path_buf();
    }
    source
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.to_path_buf())
}

/// Sanitised join below a checked base, as a step error.
fn join_under(base: &Path, relative: &str) -> Result<PathBuf, String> {
    sanitised_join(base, relative).map_err(|error| error.to_string())
}

fn bare_under(base: &Path, name: &str) -> Result<PathBuf, String> {
    sanitised_bare_join(base, name).map_err(|error| error.to_string())
}

/// Remove a tree this op owns without following a
/// planted symlink at its root: a link is unlinked
/// itself, never emptied through.
fn remove_tree_plain(path: &Path) {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            let _ = std::fs::remove_dir_all(path);
        }
        Ok(_) => {
            let _ = std::fs::remove_file(path);
        }
        Err(_) => {}
    }
}

/// Read a file the op inputs from the root: a final
/// symlink (or symlinked ancestor) resolving outside
/// the root refuses instead of reading through it.
fn read_bytes_contained(root: &Path, path: &Path) -> Result<Vec<u8>, String> {
    contained(root, path)?;
    std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn read_text_contained(root: &Path, path: &Path) -> Result<String, String> {
    contained(root, path)?;
    read_text(path)
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// Write `bytes` to `path` at `mode`, publishing through
/// an exclusive private sibling temp file so a planted
/// symlink at the destination (or at a guessed temp
/// name) is replaced, never written through, and a
/// failed write leaves the existing file standing.
fn write_plain(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = mode;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    let (tmp, mut file) = exclusive_temp_file(&parent, "write")
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    let mut tmp = TempFile::new(tmp);
    let write = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))?;
        }
        file.sync_all()
    })();
    drop(file);
    if let Err(error) = write {
        return Err(format!("cannot write {}: {error}", path.display()));
    }
    if let Err(error) = std::fs::rename(tmp.path(), path) {
        return Err(format!("cannot publish {}: {error}", path.display()));
    }
    tmp.disarm();
    Ok(())
}

/// Stream `reader` to `path` at `mode` through the
/// same exclusive sibling temp publish as
/// [`write_plain`], without holding the content in
/// memory.
fn write_stream_plain(path: &Path, reader: &mut dyn Read, mode: u32) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = mode;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    let (tmp, mut file) = exclusive_temp_file(&parent, "write")
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    let mut tmp = TempFile::new(tmp);
    let write = (|| -> std::io::Result<()> {
        std::io::copy(reader, &mut file)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))?;
        }
        file.sync_all()
    })();
    drop(file);
    if let Err(error) = write {
        return Err(format!("cannot write {}: {error}", path.display()));
    }
    if let Err(error) = std::fs::rename(tmp.path(), path) {
        return Err(format!("cannot publish {}: {error}", path.display()));
    }
    tmp.disarm();
    Ok(())
}

fn copy_plain(source: &Path, destination: &Path, mode: u32) -> Result<(), String> {
    let bytes = std::fs::read(source)
        .map_err(|error| format!("cannot read {}: {error}", source.display()))?;
    write_plain(destination, &bytes, mode)
}

/// `cp -p` shape: mode and mtime travel with the copy,
/// so a staged source keeps the timestamp stock
/// preserves instead of the copy time.
fn copy_preserving_mtime(source: &Path, destination: &Path) -> Result<(), String> {
    let modified = std::fs::metadata(source)
        .and_then(|metadata| metadata.modified())
        .map_err(|error| format!("cannot stat {}: {error}", source.display()))?;
    copy_plain(source, destination, file_mode(source))?;
    // Stamp without opening for write: a read-only
    // source mode (0444) must still copy, as `cp -p`.
    #[cfg(unix)]
    {
        let epoch = modified
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        let times = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec {
                tv_sec: epoch.as_secs() as i64,
                tv_nsec: i64::from(epoch.subsec_nanos()),
            },
            last_modification: rustix::fs::Timespec {
                tv_sec: epoch.as_secs() as i64,
                tv_nsec: i64::from(epoch.subsec_nanos()),
            },
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            destination,
            &times,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(|error| format!("cannot stamp {}: {error}", destination.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .open(destination)
            .and_then(|file| file.set_modified(modified))
            .map_err(|error| format!("cannot stamp {}: {error}", destination.display()))?;
    }
    Ok(())
}

fn file_mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|metadata| metadata.permissions().mode() & 0o7777)
            .unwrap_or(0o644)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0o644
    }
}

fn is_plain_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
        .unwrap_or(false)
}

/// A member whose ancestor below the destination is a
/// symlink would land outside the destination; extraction
/// records it instead of following the link.
fn traverses_symlink(destination: &Path, relative: &str) -> bool {
    let mut current = destination.to_path_buf();
    let components: Vec<&str> = relative.split('/').collect();
    for component in &components[..components.len().saturating_sub(1)] {
        if component.is_empty() || *component == "." {
            continue;
        }
        current.push(component);
        if std::fs::symlink_metadata(&current)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// The latest debian changelog entry's timestamp, parsed
/// from its trailer line (` -- Name <mail>  Date`). The
/// date spellings dpkg writes are RFC 2822; a trailer
/// that does not parse yields `None`, recorded by the
/// caller, never a refusal.
pub fn changelog_epoch(text: &str) -> Option<u64> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix(" -- ") else {
            continue;
        };
        // Trailer: maintainer, then two spaces, then date.
        let Some((_, date)) = rest.rsplit_once("  ") else {
            continue;
        };
        if let Some(epoch) = parse_rfc2822(date.trim()) {
            return Some(epoch);
        }
    }
    None
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Parse an RFC 2822 date (`Thu, 01 Jan 1970 00:00:00
/// +0000`, weekday optional) to epoch seconds.
pub fn parse_rfc2822(text: &str) -> Option<u64> {
    let text = text.trim();
    let text = match text.split_once(", ") {
        Some((weekday, rest))
            if ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(&weekday) =>
        {
            rest
        }
        _ => text,
    };
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields.len() != 5 {
        return None;
    }
    let day: i64 = fields[0].parse().ok()?;
    let month = MONTHS.iter().position(|name| *name == fields[1])? as i64 + 1;
    let year: i64 = fields[2].parse().ok()?;
    let mut time = fields[3].split(':');
    let hour: i64 = time.next()?.parse().ok()?;
    let minute: i64 = time.next()?.parse().ok()?;
    let second: i64 = time.next()?.parse().ok()?;
    if time.next().is_some()
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..62).contains(&second)
    {
        return None;
    }
    let zone = fields[4];
    let (sign, digits) = match zone.strip_prefix('+') {
        Some(digits) => (1i64, digits),
        None => (-1i64, zone.strip_prefix('-')?),
    };
    if digits.len() != 4 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let zone_hour: i64 = digits[..2].parse().ok()?;
    let zone_minute: i64 = digits[2..].parse().ok()?;
    let seconds = civil_seconds(year, month, day, hour, minute, second)
        - sign * (zone_hour * 3600 + zone_minute * 60);
    u64::try_from(seconds).ok()
}

/// Epoch seconds for a civil date/time read as UTC:
/// days since 1970-01-01 by civil calendar arithmetic.
fn civil_seconds(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year.rem_euclid(400);
    let month_prime = (month + 9).rem_euclid(12);
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    days * 86_400 + hour * 3600 + minute * 60 + second
}

/// Render epoch seconds as an RFC 2822 UTC date.
pub fn format_rfc2822(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let seconds = epoch % 86_400;
    // 1970-01-01 was a Thursday.
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days.rem_euclid(7)) as usize];
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{weekday}, {day:02} {} {year:04} {:02}:{:02}:{:02} +0000",
        MONTHS[(month - 1) as usize],
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    )
}

/// The epoch an op stamps with: a declared
/// `SOURCE_DATE_EPOCH` in the step environment wins,
/// else the changelog latest entry, else `None`. The
/// record fields name both inputs as found.
fn effective_epoch(
    changelog_path: &Path,
    env: &BTreeMap<String, String>,
) -> (Option<u64>, serde_json::Value) {
    let declared = env
        .get("SOURCE_DATE_EPOCH")
        .and_then(|value| value.parse::<u64>().ok());
    let changelog = std::fs::read_to_string(changelog_path)
        .ok()
        .and_then(|text| changelog_epoch(&text));
    (
        declared.or(changelog),
        serde_json::json!({
            "declared_epoch": declared,
            "changelog_epoch": changelog,
            "epoch_agrees": match (declared, changelog) {
                (Some(a), Some(b)) => Some(a == b),
                _ => None,
            },
        }),
    )
}

fn deb_epoch(
    root: &Path,
    changelog: &PosixPath,
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    let (epoch, fields) = effective_epoch(&under_file(root, changelog)?, env);
    let mut outcome = record_outcome(serde_json::json!({
        "record": "deb-epoch",
        "changelog": changelog.as_str(),
        "epoch": epoch,
        "inputs": fields,
    }));
    if let Some(epoch) = epoch {
        outcome
            .exported_env
            .insert("SOURCE_DATE_EPOCH".to_owned(), epoch.to_string());
    }
    Ok(outcome)
}

fn digest_hex(algorithm: &str, bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let digest: Vec<u8> = match algorithm {
        "md5" => md5::Md5::digest(bytes).to_vec(),
        "sha1" => sha1::Sha1::digest(bytes).to_vec(),
        _ => sha2::Sha256::digest(bytes).to_vec(),
    };
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn deb_build_date_pin(
    root: &Path,
    source_dir: &PosixPath,
    changelog: &PosixPath,
    required: bool,
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    let (epoch, fields) = effective_epoch(&under_file(root, changelog)?, env);
    let source = under_dir(root, source_dir)?;
    let beside = beside_dir(root, &source);
    contained(root, &beside)?;
    let mut notes: Vec<String> = Vec::new();
    let find = |extension: &str| -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = std::fs::read_dir(&beside)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.path())
                    .filter(|path| {
                        path.file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.ends_with(extension))
                            && is_plain_file(path)
                    })
                    .collect()
            })
            .unwrap_or_default();
        found.sort();
        found
    };
    let buildinfos = find(".buildinfo");
    let changes_files = find(".changes");
    let mut pinned: Option<String> = None;
    match (epoch, buildinfos.as_slice(), changes_files.as_slice()) {
        (Some(epoch), [buildinfo], [changes]) => {
            let text = read_text(buildinfo)?;
            if text.starts_with("-----BEGIN PGP ") {
                notes.push("buildinfo is signed; left as found".to_owned());
            } else if !text.lines().any(|line| line.starts_with("Build-Date: ")) {
                notes.push("buildinfo carries no Build-Date; left as found".to_owned());
            } else {
                let date = format_rfc2822(epoch);
                let rewritten: String = text
                    .lines()
                    .map(|line| {
                        if line.starts_with("Build-Date: ") {
                            format!("Build-Date: {date}")
                        } else {
                            line.to_owned()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
                    + if text.ends_with('\n') { "\n" } else { "" };
                write_plain(buildinfo, rewritten.as_bytes(), 0o644)?;
                pinned = buildinfo
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned);
                // Recompute the .changes rows naming the
                // pinned buildinfo, in every checksum field
                // as found.
                let name = pinned.clone().unwrap_or_default();
                let size = rewritten.len();
                let changes_text = read_text(changes)?;
                if changes_text.starts_with("-----BEGIN PGP ") {
                    notes.push("changes is signed; checksums left as found".to_owned());
                } else {
                    let mut field = String::new();
                    let mut rows = 0usize;
                    let rewritten_changes: String = changes_text
                        .lines()
                        .map(|line| {
                            if !line.starts_with([' ', '\t']) && line.contains(':') {
                                field = line.split(':').next().unwrap_or_default().to_owned();
                                return line.to_owned();
                            }
                            let algorithm = match field.as_str() {
                                "Files" => Some("md5"),
                                "Checksums-Sha1" => Some("sha1"),
                                "Checksums-Sha256" => Some("sha256"),
                                _ => None,
                            };
                            let Some(algorithm) = algorithm else {
                                return line.to_owned();
                            };
                            let parts: Vec<&str> = line.split_whitespace().collect();
                            if parts.last() != Some(&name.as_str()) || parts.len() < 3 {
                                return line.to_owned();
                            }
                            rows += 1;
                            let mut parts: Vec<String> =
                                parts.iter().map(|part| (*part).to_owned()).collect();
                            parts[0] = digest_hex(algorithm, rewritten.as_bytes());
                            parts[1] = size.to_string();
                            format!(" {}", parts.join(" "))
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                        + if changes_text.ends_with('\n') {
                            "\n"
                        } else {
                            ""
                        };
                    write_plain(changes, rewritten_changes.as_bytes(), 0o644)?;
                    notes.push(format!("recomputed {rows} checksum rows"));
                }
            }
        }
        (None, [_], [_]) => notes.push("no epoch declared or derivable; left as found".to_owned()),
        (None, _, _) if !required && buildinfos.is_empty() && changes_files.is_empty() => {
            notes.push("no epoch declared or derivable; left as found".to_owned())
        }
        (_, buildinfos, changes_files) => {
            // The pair policy is a verdict, not a note:
            // required means exactly one of each, optional
            // means neither or exactly one of each. A
            // partial or multiplied pair fails the step
            // instead of recording success over it.
            if required || !buildinfos.is_empty() || !changes_files.is_empty() {
                return Err(format!(
                    "found {} .buildinfo and {} .changes beside the source; {}",
                    buildinfos.len(),
                    changes_files.len(),
                    if required {
                        "dpkg-buildpackage always writes the pair"
                    } else {
                        "a build.script writes neither or exactly one pair"
                    }
                ));
            }
            notes.push("no .buildinfo/.changes pair beside the source; left as found".to_owned());
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-build-date-pin",
        "epoch": epoch,
        "inputs": fields,
        "pinned": pinned,
        "notes": notes,
    })))
}

/// One member of a `.deb` ar archive.
struct ArMember {
    name: String,
    mode: u32,
    mtime: u64,
    data: Vec<u8>,
}

fn parse_ar(bytes: &[u8]) -> Result<Vec<ArMember>, String> {
    if !bytes.starts_with(b"!<arch>\n") {
        return Err("not an ar archive".to_owned());
    }
    let mut members = Vec::new();
    let mut offset = 8usize;
    while offset + 60 <= bytes.len() {
        let header = &bytes[offset..offset + 60];
        if &header[58..60] != b"`\n" {
            return Err("malformed ar member header".to_owned());
        }
        let field = |range: std::ops::Range<usize>| -> String {
            String::from_utf8_lossy(&header[range]).trim().to_owned()
        };
        let name = field(0..16).trim_end_matches('/').to_owned();
        let mtime: u64 = field(16..28).parse().unwrap_or(0);
        let mode = u32::from_str_radix(&field(40..48), 8).unwrap_or(0o100644);
        let size: usize = field(48..58)
            .parse()
            .map_err(|_| "malformed ar member size".to_owned())?;
        let start = offset + 60;
        let end = start
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "truncated ar member".to_owned())?;
        members.push(ArMember {
            name,
            mode,
            mtime,
            data: bytes[start..end].to_vec(),
        });
        offset = end + (size % 2);
    }
    Ok(members)
}

fn write_ar(members: &[ArMember], epoch: u64) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for member in members {
        // The name field is 16 bytes: the `/` terminator
        // only fits beside a shorter name. A full-width
        // name stands without it; appending it would
        // shift every later header field.
        let name = if member.name.len() < 16 {
            format!("{}/", member.name)
        } else {
            member.name.clone()
        };
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
            name,
            epoch.min(member.mtime),
            0,
            0,
            member.mode,
            member.data.len()
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&member.data);
        if member.data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn gzip_bytes(bytes: &[u8], level: u32) -> Result<Vec<u8>, String> {
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::new(level));
    encoder
        .write_all(bytes)
        .and_then(|()| encoder.finish())
        .map_err(|error| format!("gzip failed: {error}"))
}

fn gunzip_bytes(bytes: &[u8]) -> Result<Vec<u8>, String> {
    gunzip_bytes_bounded(bytes, MAX_ARCHIVE_TOTAL_BYTES)
}

/// Gunzip every member: APK v2 packages concatenate
/// signature, control, and data gzip members, and a
/// single-member decoder would silently drop the
/// payload. Expansion past `limit` refuses instead of
/// allocating the whole archive without bound.
fn gunzip_bytes_bounded(bytes: &[u8], limit: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(bytes)
        .take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|error| format!("gunzip failed: {error}"))?;
    if out.len() as u64 > limit {
        return Err(format!(
            "gunzip expands past the {limit}-byte bound; refusing"
        ));
    }
    Ok(out)
}

/// Decompress a control/data tar member by name suffix.
/// xz/bzip2 members go through the host tool as typed
/// argv; the record names the tool when it is absent.
fn decompress_member(
    name: &str,
    data: &[u8],
    env: &BTreeMap<String, String>,
) -> Result<Vec<u8>, String> {
    if name.ends_with(".gz") {
        gunzip_bytes(data)
    } else if name.ends_with(".zst") {
        let decoder = ruzstd::decoding::StreamingDecoder::new(data)
            .map_err(|error| format!("zstd decode failed: {error}"))?;
        let mut out = Vec::new();
        decoder
            .take(MAX_ARCHIVE_TOTAL_BYTES + 1)
            .read_to_end(&mut out)
            .map_err(|error| format!("zstd decode failed: {error}"))?;
        if out.len() as u64 > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "zstd expands past the {MAX_ARCHIVE_TOTAL_BYTES}-byte bound; refusing"
            ));
        }
        Ok(out)
    } else if name.ends_with(".xz") {
        tool_decompress("xz", data, env)
    } else if name.ends_with(".bz2") {
        tool_decompress("bzip2", data, env)
    } else {
        Ok(data.to_vec())
    }
}

fn tool_decompress(
    program: &str,
    data: &[u8],
    env: &BTreeMap<String, String>,
) -> Result<Vec<u8>, String> {
    // The expanded archive streams into a bounded file
    // sink, never the diagnostic stdout capture: a
    // member expanding past the capture bound is judged
    // against the archive bound, as the gzip and zstd
    // paths judge it.
    let dir = exclusive_temp_dir(&std::env::temp_dir(), "tool-decompress")
        .map_err(|error| format!("host {program}: cannot stage expansion: {error}"))?;
    let out = dir.join("expanded");
    let result =
        tool_decompress_to_file(program, Some(data.to_vec()), None, &out, env).and_then(|()| {
            let len = std::fs::metadata(&out).map(|meta| meta.len()).unwrap_or(0);
            if len > MAX_ARCHIVE_TOTAL_BYTES {
                return Err(format!(
                    "{program} expands past the {MAX_ARCHIVE_TOTAL_BYTES}-byte bound; refusing"
                ));
            }
            std::fs::read(&out).map_err(|error| format!("host {program}: {error}"))
        });
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// Run a host decompressor with stdout bound to `out`
/// (published by the tool runner only on success), so
/// expansion is bounded by the archive file bound, not
/// the diagnostic capture bound.
fn tool_decompress_to_file(
    program: &str,
    stdin_bytes: Option<Vec<u8>>,
    stdin_file: Option<&Path>,
    out: &Path,
    env: &BTreeMap<String, String>,
) -> Result<(), String> {
    let envs: Vec<(String, String)> = typed_tool_env(env).into_iter().collect();
    let output = run_bounded_tool(
        program,
        &["-dc".to_owned()],
        &envs,
        stdin_bytes,
        stdin_file,
        Some(out),
        TOOL_TIMEOUT,
        None,
    )
    .map_err(|error| format!("host {program}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "host {program} exited with {}: {}",
            output.status,
            output.stderr.trim()
        ))
    }
}

struct TarEntryData {
    path: String,
    mode: u32,
    mtime: u64,
    kind: tar::EntryType,
    link: Option<String>,
    data: Vec<u8>,
}

fn read_tar(bytes: &[u8]) -> Result<Vec<TarEntryData>, String> {
    // Concatenated tar segments (APK v2: signature,
    // control, and data members, each a tar stream
    // ending in zero blocks) parse segment by segment;
    // a single archive reader stops at the first
    // end-of-archive marker and drops the payload.
    let mut all = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes[offset..].iter().all(|byte| *byte == 0) {
            break;
        }
        let end = tar_segment_end(bytes, offset)?;
        all.extend(read_tar_segment(&bytes[offset..end])?);
        offset = end;
    }
    Ok(all)
}

/// End of the tar segment starting at `offset`: walk
/// 512-byte header/data blocks to the zero-block
/// end-of-archive marker, which the segment includes.
fn tar_segment_end(bytes: &[u8], offset: usize) -> Result<usize, String> {
    let mut cursor = offset;
    loop {
        if cursor >= bytes.len() || bytes[cursor..].iter().all(|byte| *byte == 0) {
            return Ok(bytes.len());
        }
        let header = bytes
            .get(cursor..cursor + 512)
            .ok_or_else(|| "truncated tar header".to_owned())?;
        if header.iter().all(|byte| *byte == 0) {
            // One zero block may be padding between
            // segments; consume the run and stop.
            while bytes
                .get(cursor..cursor + 512)
                .is_some_and(|block| block.iter().all(|byte| *byte == 0))
            {
                cursor += 512;
            }
            return Ok(cursor);
        }
        let size = tar_header_size(header)?;
        // Base-256 sizes reach usize::MAX: the rounded
        // block length is checked, never wrapping past
        // the truncation check below.
        let data_len = size
            .div_ceil(512)
            .checked_mul(512)
            .ok_or_else(|| "tar member size overflows".to_owned())?;
        cursor = cursor
            .checked_add(512)
            .and_then(|next| next.checked_add(data_len))
            .filter(|next| *next <= bytes.len())
            .ok_or_else(|| "truncated tar member".to_owned())?;
    }
}

fn tar_header_size(header: &[u8]) -> Result<usize, String> {
    let field = &header[124..136];
    if field[0] & 0x80 != 0 {
        // Base-256 size.
        let mut size: u128 = u128::from(field[0] & 0x7f);
        for byte in &field[1..] {
            size = size
                .checked_mul(256)
                .and_then(|size| size.checked_add(u128::from(*byte)))
                .ok_or_else(|| "tar member size overflows".to_owned())?;
        }
        return usize::try_from(size).map_err(|_| "tar member size overflows".to_owned());
    }
    let text = std::str::from_utf8(field)
        .map_err(|_| "malformed tar member size".to_owned())?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if text.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(text, 8).map_err(|_| "malformed tar member size".to_owned())
}

fn read_tar_segment(bytes: &[u8]) -> Result<Vec<TarEntryData>, String> {
    let mut archive = tar::Archive::new(bytes);
    let mut entries = Vec::new();
    for entry in archive
        .entries()
        .map_err(|error| format!("cannot list tar: {error}"))?
    {
        let mut entry = entry.map_err(|error| format!("cannot read tar entry: {error}"))?;
        let path = entry
            .path()
            .map_err(|error| format!("cannot read tar entry path: {error}"))?
            .to_string_lossy()
            .into_owned();
        let header = entry.header();
        let kind = header.entry_type();
        let mode = header.mode().unwrap_or(0o644);
        let mtime = header.mtime().unwrap_or(0);
        let link = header
            .link_name()
            .ok()
            .flatten()
            .map(|name| name.to_string_lossy().into_owned());
        let mut data = Vec::new();
        if kind.is_file() {
            entry
                .read_to_end(&mut data)
                .map_err(|error| format!("cannot read tar member {path}: {error}"))?;
        }
        entries.push(TarEntryData {
            path,
            mode,
            mtime,
            kind,
            link,
            data,
        });
    }
    Ok(entries)
}

/// Write a tar with sorted members, zero owners, and
/// mtimes clamped to `epoch` (older preserved).
fn write_tar(entries: &[TarEntryData], epoch: u64) -> Result<Vec<u8>, String> {
    let mut sorted: Vec<&TarEntryData> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut builder = tar::Builder::new(Vec::new());
    for entry in sorted {
        let mut header = tar::Header::new_gnu();
        header.set_mode(entry.mode);
        header.set_mtime(entry.mtime.min(epoch));
        header.set_uid(0);
        header.set_gid(0);
        header.set_entry_type(entry.kind);
        header.set_size(if entry.kind.is_file() {
            entry.data.len() as u64
        } else {
            0
        });
        if let Some(link) = &entry.link {
            header
                .set_link_name(link)
                .map_err(|error| format!("cannot write tar link {}: {error}", entry.path))?;
        }
        header.set_cksum();
        builder
            .append_data(&mut header, &entry.path, entry.data.as_slice())
            .map_err(|error| format!("cannot write tar member {}: {error}", entry.path))?;
    }
    builder
        .into_inner()
        .map_err(|error| format!("cannot finish tar: {error}"))
}

fn deb_baselibs(
    root: &Path,
    artifact_dir: &PosixPath,
    changelog: &PosixPath,
    pairs: &[crate::install::BaselibsPairOp],
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    let (epoch, fields) = effective_epoch(&under_file(root, changelog)?, env);
    let dir = under_dir(root, artifact_dir)?;
    let mut generated: Vec<serde_json::Value> = Vec::new();
    for pair in pairs {
        let prefix = format!("{}_", pair.package);
        let suffix = format!("_{}.deb", pair.arch);
        let mut candidates: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.path())
                    .filter(|path| {
                        path.file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| {
                                name.starts_with(&prefix) && name.ends_with(&suffix)
                            })
                            && is_plain_file(path)
                    })
                    .collect()
            })
            .unwrap_or_default();
        candidates.sort();
        let note = |status: &str, detail: String| {
            serde_json::json!({
                "package": pair.package,
                "arch": pair.arch,
                "targetarch": pair.targetarch,
                "targettype": pair.targettype,
                "status": status,
                "detail": detail,
            })
        };
        // A declared pair whose package is absent is
        // missing by name, never a generic skip.
        let deb = match candidates.as_slice() {
            [] => {
                generated.push(note(
                    "missing",
                    format!(
                        "declared baselibs package {} ({}) not found: no {prefix}*{suffix} in {}",
                        pair.package,
                        pair.arch,
                        dir.display()
                    ),
                ));
                continue;
            }
            [deb] => deb,
            many => {
                generated.push(note(
                    "ambiguous",
                    format!(
                        "declared baselibs package {} ({}) matches {} candidate .deb files: {}",
                        pair.package,
                        pair.arch,
                        many.len(),
                        many.iter()
                            .filter_map(|path| path
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
                continue;
            }
        };
        match repackage_baselibs(deb, &dir, pair, epoch, env) {
            Ok(output) => generated.push(note("generated", output)),
            Err(error) => generated.push(note("failed", error)),
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-baselibs",
        "epoch": epoch,
        "inputs": fields,
        "notes": if epoch.is_none() {
            vec!["no epoch declared or derivable; member mtimes left as found"]
        } else {
            Vec::new()
        },
        "pairs": generated,
    })))
}

fn repackage_baselibs(
    deb: &Path,
    dir: &Path,
    pair: &crate::install::BaselibsPairOp,
    epoch: Option<u64>,
    env: &BTreeMap<String, String>,
) -> Result<String, String> {
    // No epoch: clamp at u64::MAX, which preserves every
    // member mtime as found instead of stamping zero.
    let clamp = epoch.unwrap_or(u64::MAX);
    let bytes =
        std::fs::read(deb).map_err(|error| format!("cannot read {}: {error}", deb.display()))?;
    let members = parse_ar(&bytes)?;
    let control = members
        .iter()
        .find(|member| member.name.starts_with("control.tar"))
        .ok_or_else(|| "no control.tar member".to_owned())?;
    let control_tar = decompress_member(&control.name, &control.data, env)?;
    let mut entries = read_tar(&control_tar)?;
    let control_entry = entries
        .iter()
        .find(|entry| entry.path.trim_start_matches("./") == "control" && entry.kind.is_file())
        .ok_or_else(|| "no control file in control.tar".to_owned())?;
    let control_text = String::from_utf8_lossy(&control_entry.data).into_owned();
    let control_mtime = control_entry.mtime;
    let version = control_text
        .lines()
        .find_map(|line| line.strip_prefix("Version: "))
        .map(|value| value.trim().to_owned())
        .ok_or_else(|| "control carries no Version".to_owned())?;
    let output = format!(
        "{}-{}_{}_{}.deb",
        pair.package, pair.targettype, version, pair.targetarch
    );
    let output_path = bare_under(dir, &output)?;
    if output_path.exists() || std::fs::symlink_metadata(&output_path).is_ok() {
        return Err(format!("{output} already exists; left as found"));
    }
    // Rewrite control: rename, force architecture, reset
    // relations (a -devel package keeps its base
    // dependency), drop maintainer scripts and conffiles.
    let drop_fields = [
        "Depends",
        "Pre-Depends",
        "Provides",
        "Recommends",
        "Suggests",
        "Replaces",
        "Conflicts",
        "Enhances",
    ];
    let mut rewritten: Vec<String> = Vec::new();
    let mut dropping = false;
    for line in control_text.lines() {
        if !line.starts_with([' ', '\t']) {
            let field = line.split(':').next().unwrap_or_default();
            dropping = drop_fields.contains(&field);
            if field == "Package" {
                rewritten.push(format!("Package: {}-{}", pair.package, pair.targettype));
                continue;
            }
            if field == "Architecture" {
                rewritten.push(format!("Architecture: {}", pair.targetarch));
                continue;
            }
        }
        if !dropping {
            rewritten.push(line.to_owned());
        }
    }
    if pair.package.ends_with("-devel") {
        rewritten.push(format!("Depends: {} = {version}", pair.package));
    }
    let rewritten_control = rewritten.join("\n") + "\n";
    entries.retain(|entry| {
        let name = entry.path.trim_start_matches("./");
        !matches!(
            name,
            "conffiles" | "postinst" | "postrm" | "preinst" | "prerm"
        )
    });
    for entry in &mut entries {
        if entry.path.trim_start_matches("./") == "control" {
            entry.data = rewritten_control.clone().into_bytes();
        }
    }
    if !pair.package.ends_with("-devel") {
        entries.push(TarEntryData {
            path: "./postinst".to_owned(),
            mode: 0o755,
            mtime: epoch.unwrap_or(control_mtime),
            kind: tar::EntryType::Regular,
            link: None,
            data: b"#!/bin/sh".to_vec(),
        });
    }
    let new_control = gzip_bytes(&write_tar(&entries, clamp)?, 9)?;
    let mut out_members: Vec<ArMember> = Vec::new();
    for member in &members {
        if member.name.starts_with("control.tar") {
            out_members.push(ArMember {
                name: "control.tar.gz".to_owned(),
                mode: member.mode,
                mtime: epoch.unwrap_or(member.mtime),
                data: new_control.clone(),
            });
        } else {
            out_members.push(ArMember {
                name: member.name.clone(),
                mode: member.mode,
                mtime: member.mtime,
                data: member.data.clone(),
            });
        }
    }
    write_plain(&output_path, &write_ar(&out_members, clamp), 0o644)?;
    Ok(output)
}

fn deb_origtar(
    root: &Path,
    source_dir: &PosixPath,
    entries: &[crate::install::OrigtarEntryOp],
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    let source = under_dir(root, source_dir)?;
    let beside = beside_dir(root, &source);
    contained(root, &beside)?;
    let origtar_dir = bare_under(&source, "build.origtar")?;
    contained(root, &origtar_dir)?;
    let mut exported: Vec<serde_json::Value> = Vec::new();
    let mut all_exported = true;
    for entry in entries {
        let status = (|| -> Result<String, String> {
            let tar_path = bare_under(&origtar_dir, &entry.tar)?;
            let output_path = bare_under(&beside, &entry.output)?;
            if output_path.exists() || std::fs::symlink_metadata(&output_path).is_ok() {
                return Err(format!(
                    "output {} already exists beside the source root; left as found",
                    entry.output
                ));
            }
            if !is_plain_file(&tar_path) {
                return Err(format!(
                    "declared tarball {} is missing: not a regular file in build.origtar",
                    entry.tar
                ));
            }
            export_origtar(&source, &origtar_dir, &tar_path, entry, &output_path, env)
        })();
        let status = match status {
            Ok(how) => how,
            Err(error) => {
                all_exported = false;
                format!("failed: {error}")
            }
        };
        exported.push(serde_json::json!({
            "tar": entry.tar,
            "delta": entry.delta,
            "output": entry.output,
            "status": status,
        }));
    }
    // The directory leaves the tree only after every
    // declared export stands beside the source and
    // nothing undeclared stands in it: zero declared
    // entries export nothing, and a file no entry
    // names is not this op's to delete. On any
    // failure, or with undeclared contents, it is the
    // only copy of the tarballs and deltas and stays,
    // named in the record.
    let declared: BTreeSet<&str> = entries
        .iter()
        .flat_map(|entry| [Some(entry.tar.as_str()), entry.delta.as_deref()])
        .flatten()
        .collect();
    let undeclared: Vec<String> = std::fs::read_dir(&origtar_dir)
        .map(|read| {
            read.filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| !declared.contains(name.as_str()))
                .collect()
        })
        .unwrap_or_default();
    let removed = if std::fs::symlink_metadata(&origtar_dir).is_err() {
        true
    } else if all_exported && !entries.is_empty() && undeclared.is_empty() {
        remove_tree_plain(&origtar_dir);
        std::fs::symlink_metadata(&origtar_dir).is_err()
    } else {
        false
    };
    Ok(record_outcome(serde_json::json!({
        "record": "deb-origtar",
        "exports": exported,
        "build_origtar_removed": removed,
        "build_origtar_undeclared": undeclared,
        "build_origtar_preserved": if removed {
            None
        } else {
            Some(origtar_dir.to_string_lossy().into_owned())
        },
    })))
}

/// The top directories a tar's members stand under,
/// with leading `./` components normalized away: a
/// `./pkg-1.0/file` member's top is `pkg-1.0`, never
/// the `.` prefix.
fn tar_top_directories(members: &[TarEntryData]) -> BTreeSet<&str> {
    members
        .iter()
        .filter_map(|member| member.path.trim_start_matches("./").split('/').next())
        .filter(|top| !top.is_empty() && *top != "." && *top != "..")
        .collect()
}

fn export_origtar(
    source: &Path,
    origtar_dir: &Path,
    tar_path: &Path,
    entry: &crate::install::OrigtarEntryOp,
    output_path: &Path,
    env: &BTreeMap<String, String>,
) -> Result<String, String> {
    let Some(delta) = &entry.delta else {
        let bytes = std::fs::read(tar_path)
            .map_err(|error| format!("cannot read {}: {error}", tar_path.display()))?;
        write_plain(output_path, &gzip_bytes(&bytes, 9)?, 0o644)?;
        return Ok("exported gzipped".to_owned());
    };
    // Delta form: recreate the tarball from its single
    // top directory, then pristine-tar gentar as typed
    // argv. The delta recreates the exact original
    // bytes; a host without pristine-tar, a failing
    // gentar, or a tarball shape the delta cannot apply
    // to refuses naming it, as stock recreation fails
    // there too, instead of exporting a gzipped
    // substitute under the delta's name.
    let delta_path = bare_under(origtar_dir, delta)?;
    if !is_plain_file(&delta_path) {
        return Err(format!(
            "declared pristine-tar delta {delta} is missing: not a regular file in build.origtar"
        ));
    }
    let bytes = std::fs::read(tar_path)
        .map_err(|error| format!("cannot read {}: {error}", tar_path.display()))?;
    let members = read_tar(&bytes)?;
    let tops = tar_top_directories(&members);
    if tops.len() != 1 {
        return Err(format!(
            "tarball carries {} top directories; the pristine-tar delta form needs exactly one, refusing a gzipped substitute",
            tops.len()
        ));
    }
    let tmp = exclusive_temp_dir(source, "origtar")
        .map_err(|error| format!("cannot create origtar staging: {error}"))?;
    let result = (|| -> Result<String, String> {
        let (extracted, notes) = extract_tar_entries(&members, &tmp)?;
        if !notes.is_empty() || extracted != members.len() {
            return Err(format!(
                "tarball members diverge from a faithful recreation ({}); refusing the delta form",
                notes.join("; ")
            ));
        }
        let top = tops.iter().next().expect("one top");
        let top_dir = bare_under(&tmp, top)?;
        // Faithful recreation is judged, not assumed:
        // the extracted tree's member set (paths, kinds,
        // symlink targets, mtimes) must match the
        // tarball's, or the delta form refuses naming
        // the divergence instead of gentar applying a
        // delta to a different tree. A hardlink group
        // compares as files: which name the filesystem
        // walk meets first is arbitrary, the shared
        // inode is the shape.
        let mut recreated = Vec::new();
        collect_tree(&top_dir, Path::new(top), &mut recreated)?;
        // The top directory's own member, when the
        // tarball carries one, is part of the set;
        // collect_tree walks its children.
        if let Some(member) = members.iter().find(|member| {
            member.kind == tar::EntryType::Directory
                && member.path.trim_start_matches("./").trim_end_matches('/') == *top
        }) {
            recreated.push(TarEntryData {
                path: format!("{top}/"),
                mode: member.mode,
                mtime: std::fs::metadata(&top_dir)
                    .ok()
                    .and_then(|meta| meta.modified().ok())
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|duration| duration.as_secs())
                    .unwrap_or(member.mtime),
                kind: tar::EntryType::Directory,
                link: None,
                data: Vec::new(),
            });
        }
        let normalized = |entries: &[TarEntryData]| {
            entries
                .iter()
                .map(|entry| {
                    let class = match entry.kind {
                        tar::EntryType::Directory => "directory",
                        tar::EntryType::Symlink => "symlink",
                        tar::EntryType::Link => "file",
                        kind if kind.is_file() => "file",
                        _ => "special",
                    };
                    (
                        entry
                            .path
                            .trim_start_matches("./")
                            .trim_end_matches('/')
                            .to_owned(),
                        class,
                        if entry.kind == tar::EntryType::Symlink {
                            entry.link.clone()
                        } else {
                            None
                        },
                        entry.mtime,
                    )
                })
                .collect::<BTreeSet<_>>()
        };
        let member_set = normalized(&members);
        // An implicit parent directory the tarball
        // carries no member for is a filesystem
        // necessity of the unpack, not a divergence:
        // the recreated tar below carries the member
        // set exactly, without it.
        let recreated_set: BTreeSet<_> = normalized(&recreated)
            .into_iter()
            .filter(|(path, class, ..)| {
                *class != "directory"
                    || member_set.iter().any(|(member, ..)| member == path)
                    || !member_set
                        .iter()
                        .any(|(member, ..)| member.starts_with(&format!("{path}/")))
            })
            .collect();
        if member_set != recreated_set {
            let missing: Vec<&String> = member_set
                .difference(&recreated_set)
                .map(|(path, ..)| path)
                .collect();
            let extra: Vec<&String> = recreated_set
                .difference(&member_set)
                .map(|(path, ..)| path)
                .collect();
            return Err(format!(
                "recreated tree diverges from the tarball members (missing {missing:?}, extra {extra:?}); refusing the delta form"
            ));
        }
        let output = run_bounded_tool(
            "pristine-tar",
            &[
                "gentar".to_owned(),
                delta_path.to_string_lossy().into_owned(),
                output_path.to_string_lossy().into_owned(),
            ],
            &{
                let mut envs: Vec<(String, String)> = typed_tool_env(env).into_iter().collect();
                envs.push((
                    "PRISTINE_TAR_TMP".to_owned(),
                    tmp.to_string_lossy().into_owned(),
                ));
                envs
            },
            None,
            None,
            None,
            TOOL_TIMEOUT,
            Some(&tmp),
        );
        // gentar writes the output name directly; a
        // partial file from a failed run is this op's
        // own and leaves, the declared inputs stay.
        let discard_partial = |output_path: &Path| {
            if is_plain_file(output_path) {
                let _ = std::fs::remove_file(output_path);
            }
        };
        match output {
            Ok(output) if output.status.success() && is_plain_file(output_path) => {
                Ok("exported through pristine-tar delta".to_owned())
            }
            Ok(output) if output.status.success() => {
                discard_partial(output_path);
                Err("pristine-tar gentar produced no output file; refusing".to_owned())
            }
            Ok(output) => {
                discard_partial(output_path);
                Err(format!(
                    "pristine-tar gentar exited with {}: {}; refusing a gzipped substitute",
                    output.status,
                    output.stderr.trim()
                ))
            }
            Err(error) => {
                discard_partial(output_path);
                Err(format!(
                    "host pristine-tar cannot run: {error}; the delta form refuses naming the tool"
                ))
            }
        }
    })();
    remove_tree_plain(&tmp);
    result
}

/// Resolve a member path below `destination` through
/// symlink ancestors as the chroot would: a relative
/// target splices at the symlink's directory, an absolute
/// target restarts at the destination (the root). A path
/// resolving outside the destination errors.
fn resolve_member(destination: &Path, relative: &str) -> Result<String, String> {
    let mut queue: std::collections::VecDeque<String> = relative
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .map(str::to_owned)
        .collect();
    let mut resolved: Vec<String> = Vec::new();
    for _ in 0..64 {
        let Some(component) = queue.pop_front() else {
            return Ok(resolved.join("/"));
        };
        if component == ".." {
            if resolved.pop().is_none() {
                return Err(format!("tar member {relative} escapes the destination"));
            }
            continue;
        }
        let mut candidate = resolved.clone();
        candidate.push(component);
        let candidate_path = destination.join(candidate.join("/"));
        let is_symlink = std::fs::symlink_metadata(&candidate_path)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false);
        if is_symlink && !queue.is_empty() {
            let target = std::fs::read_link(&candidate_path).map_err(|error| {
                format!("cannot read symlink {}: {error}", candidate_path.display())
            })?;
            let target = target.to_string_lossy().into_owned();
            if target.starts_with('/') {
                resolved.clear();
            }
            let mut spliced: std::collections::VecDeque<String> = target
                .split('/')
                .filter(|component| !component.is_empty() && *component != ".")
                .map(str::to_owned)
                .collect();
            spliced.extend(queue);
            queue = spliced;
            continue;
        }
        resolved = candidate;
    }
    Err(format!("tar member {relative} symlink loop"))
}

/// Stamp one extracted member's mtime without
/// following a symlink member to its target.
/// Preservation is unix-only: on other platforms the
/// stamp is a no-op (windows is check-only).
fn set_member_mtime(path: &Path, mtime: u64) -> Result<(), String> {
    #[cfg(unix)]
    {
        let times = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec {
                tv_sec: mtime as i64,
                tv_nsec: 0,
            },
            last_modification: rustix::fs::Timespec {
                tv_sec: mtime as i64,
                tv_nsec: 0,
            },
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            path,
            &times,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| error.to_string())?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mtime);
    }
    Ok(())
}

/// The shape a queued stamp expects at its path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StampKind {
    Directory,
    File,
    Symlink,
}

/// Re-judge a queued stamp against the destination as
/// it stands at stamp time: a later member may have
/// replaced an ancestor directory with a symlink (the
/// stamp would then write through it, outside the
/// destination) or replaced the member itself (the
/// stamp would land on the replacement). Returns why
/// the stamp is stale, or `None` when it still names
/// the member it was queued for.
fn stamp_replacement(
    destination: &Path,
    relative: &str,
    path: &Path,
    kind: StampKind,
) -> Option<&'static str> {
    if traverses_symlink(destination, relative) {
        return Some("traverses a symlink member");
    }
    let metadata = std::fs::symlink_metadata(path).ok()?;
    let replaced = match kind {
        StampKind::Directory => !metadata.is_dir() || metadata.file_type().is_symlink(),
        StampKind::File => !metadata.is_file() || metadata.file_type().is_symlink(),
        StampKind::Symlink => !metadata.file_type().is_symlink(),
    };
    replaced.then_some("was replaced by a later member")
}

/// Stamp extracted members' mtimes after every member
/// lands: files and symlinks in member order, then
/// directories deepest first, so writing children into
/// a directory does not move its stamped mtime.
/// Entries are `(relative, path, mtime, kind)`; each
/// stamp is re-judged against `destination` first, so
/// no stamp writes through a symlink member that
/// replaced an ancestor after the member landed. A
/// stale stamp is skipped, the remaining stamps still
/// land, and the first stale stamp errors at the end
/// for the caller to refuse or record.
fn stamp_member_mtimes(
    destination: &Path,
    stamps: &[(String, PathBuf, u64, StampKind)],
) -> Result<(), String> {
    let mut dir_stamps: Vec<&(String, PathBuf, u64, StampKind)> = stamps
        .iter()
        .filter(|stamp| stamp.3 == StampKind::Directory)
        .collect();
    dir_stamps.sort_by_key(|stamp| std::cmp::Reverse(stamp.1.components().count()));
    let mut stale: Option<String> = None;
    for (relative, path, mtime, kind) in stamps
        .iter()
        .filter(|stamp| stamp.3 != StampKind::Directory)
        .chain(dir_stamps)
    {
        if let Some(reason) = stamp_replacement(destination, relative, path, *kind) {
            stale.get_or_insert_with(|| format!("member {relative} {reason} at stamp time"));
            continue;
        }
        set_member_mtime(path, *mtime)
            .map_err(|error| format!("cannot stamp member mtime {}: {error}", path.display()))?;
    }
    match stale {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Extract tar entries below `destination` for the deb
/// ops, where member shape is judged fail-closed: a
/// member that would write outside the destination or
/// traverses a symlink member refuses naming the
/// divergence. Duplicate members, special shapes, and
/// stripped special mode bits record in the returned
/// notes instead of passing silent. Hardlink members
/// link to their resolved target inside the
/// destination.
fn extract_tar_entries(
    entries: &[TarEntryData],
    destination: &Path,
) -> Result<(usize, Vec<String>), String> {
    extract_tar_entries_mode(entries, destination, false, true)
}

fn extract_tar_entries_mode(
    entries: &[TarEntryData],
    destination: &Path,
    resolve_symlinks: bool,
    strict: bool,
) -> Result<(usize, Vec<String>), String> {
    let mut extractor = TarExtractor::new(destination, resolve_symlinks, strict);
    for entry in entries {
        extractor.push(
            &entry.path,
            entry.mode,
            entry.mtime,
            entry.kind,
            entry.link.as_deref(),
            &mut std::io::Cursor::new(&entry.data),
        )?;
    }
    extractor.finish()
}

/// Streaming tar extraction state: members land one at
/// a time from a reader, so a multi-GiB archive never
/// holds the compressed bytes, the expanded tar, and
/// every member's contents in memory together. Only
/// member metadata (seen names, queued stamps) is
/// retained, which duplicate handling needs.
struct TarExtractor {
    destination: PathBuf,
    resolve_symlinks: bool,
    strict: bool,
    extracted: usize,
    notes: Vec<String>,
    seen: BTreeSet<String>,
    stamps: Vec<(String, PathBuf, u64, StampKind, u32)>,
    inode_mtimes: BTreeMap<PathBuf, u64>,
}

impl TarExtractor {
    fn new(destination: &Path, resolve_symlinks: bool, strict: bool) -> Self {
        Self {
            destination: destination.to_path_buf(),
            resolve_symlinks,
            strict,
            extracted: 0,
            notes: Vec::new(),
            seen: BTreeSet::new(),
            stamps: Vec::new(),
            inode_mtimes: BTreeMap::new(),
        }
    }

    fn note(&mut self, message: String) {
        if self.notes.len() < 100 {
            self.notes.push(message);
        }
    }

    fn push(
        &mut self,
        path: &str,
        mode: u32,
        mtime: u64,
        kind: tar::EntryType,
        link: Option<&str>,
        data: &mut dyn Read,
    ) -> Result<(), String> {
        let relative = path.trim_start_matches("./");
        if relative.is_empty() {
            return Ok(());
        }
        if kind != tar::EntryType::Directory && !self.seen.insert(relative.to_owned()) {
            self.note(format!("duplicate member {relative} extracted as found"));
        }
        if mode & 0o7000 != 0 {
            self.note(format!(
                "member {relative} special mode {:o} stripped",
                mode & 0o7000
            ));
        }
        if relative.starts_with('/') {
            if self.strict {
                return Err(format!("tar member {relative} escapes the destination"));
            }
            self.note(format!(
                "member {relative} skipped: absolute path escapes the destination"
            ));
            return Ok(());
        }
        if !self.resolve_symlinks && traverses_symlink(&self.destination, relative) {
            if self.strict {
                return Err(format!("tar member {relative} traverses symlink member"));
            }
            self.note(format!(
                "member {relative} skipped: traverses symlink member"
            ));
            return Ok(());
        }
        let resolved = match resolve_member(&self.destination, relative) {
            Ok(resolved) => resolved,
            Err(error) => {
                if self.strict {
                    return Err(error);
                }
                self.note(format!("member {relative} skipped: {error}"));
                return Ok(());
            }
        };
        if resolved.is_empty() {
            return Ok(());
        }
        let target = self.destination.join(&resolved);
        match kind {
            tar::EntryType::Directory => {
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| !metadata.is_dir() || metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    let _ = std::fs::remove_file(&target);
                }
                std::fs::create_dir_all(&target)
                    .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
                self.stamps.push((
                    resolved.clone(),
                    target,
                    mtime,
                    StampKind::Directory,
                    mode & 0o777,
                ));
                self.extracted += 1;
            }
            tar::EntryType::Symlink => {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
                }
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    std::fs::remove_dir_all(&target)
                        .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
                } else {
                    let _ = std::fs::remove_file(&target);
                }
                #[cfg(unix)]
                if let Some(link) = &link {
                    std::os::unix::fs::symlink(link, &target)
                        .map_err(|error| format!("cannot link {}: {error}", target.display()))?;
                }
                self.stamps.push((
                    resolved.clone(),
                    target,
                    mtime,
                    StampKind::Symlink,
                    mode & 0o777,
                ));
                self.extracted += 1;
            }
            tar::EntryType::Link => {
                let Some(link) = &link else {
                    if self.strict {
                        return Err(format!("tar member {relative} hardlink has no target"));
                    }
                    self.note(format!("member {relative} skipped: hardlink has no target"));
                    return Ok(());
                };
                let link_relative = link.trim_start_matches("./");
                if link_relative.starts_with('/') {
                    if self.strict {
                        return Err(format!("tar member {relative} escapes the destination"));
                    }
                    self.note(format!(
                        "member {relative} skipped: hardlink target escapes the destination"
                    ));
                    return Ok(());
                }
                let source_resolved = match resolve_member(&self.destination, link_relative) {
                    Ok(resolved) => resolved,
                    Err(error) => {
                        if self.strict {
                            return Err(format!("tar member {relative} traverses symlink member"));
                        }
                        self.note(format!("member {relative} skipped: {error}"));
                        return Ok(());
                    }
                };
                let source = self.destination.join(&source_resolved);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
                }
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    std::fs::remove_dir_all(&target)
                        .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
                } else {
                    let _ = std::fs::remove_file(&target);
                }
                std::fs::hard_link(&source, &target).map_err(|error| {
                    format!(
                        "cannot hardlink {} to {}: {error}",
                        target.display(),
                        source.display()
                    )
                })?;
                // One inode carries one mtime: a hardlink
                // member stamped differently from its
                // target member cannot recreate faithfully
                // and records the divergence.
                if let Some(target_mtime) = self.inode_mtimes.get(&source)
                    && *target_mtime != mtime
                {
                    self.note(format!(
                        "hardlink member {relative} mtime {} diverges from its target mtime {target_mtime}",
                        mtime
                    ),
                );
                }
                self.inode_mtimes.insert(target.clone(), mtime);
                self.stamps.push((
                    resolved.clone(),
                    target,
                    mtime,
                    StampKind::File,
                    mode & 0o777,
                ));
                self.extracted += 1;
            }
            kind if kind.is_file() => {
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    std::fs::remove_dir_all(&target)
                        .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
                }
                write_stream_plain(&target, data, mode & 0o777)?;
                self.inode_mtimes.insert(target.clone(), mtime);
                self.stamps.push((
                    resolved.clone(),
                    target,
                    mtime,
                    StampKind::File,
                    mode & 0o777,
                ));
                self.extracted += 1;
            }
            _ => {
                self.note(format!("special member {relative} skipped"));
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(usize, Vec<String>), String> {
        // Stamp member mtimes faithfully: files and
        // symlinks in member order, then directories
        // deepest first with their modes, so no later
        // write moves a stamped directory.
        let stamps = std::mem::take(&mut self.stamps);
        let mut dir_stamps: Vec<&(String, PathBuf, u64, StampKind, u32)> = stamps
            .iter()
            .filter(|stamp| stamp.3 == StampKind::Directory)
            .collect();
        dir_stamps.sort_by_key(|stamp| std::cmp::Reverse(stamp.1.components().count()));
        let mut stale: Option<String> = None;
        for (relative, path, mtime, kind, mode) in stamps
            .iter()
            .filter(|stamp| stamp.3 != StampKind::Directory)
            .chain(dir_stamps)
        {
            if let Some(reason) = stamp_replacement(&self.destination, relative, path, *kind) {
                if self.strict {
                    stale.get_or_insert_with(|| {
                        format!("member {relative} {reason} at stamp time; refusing")
                    });
                } else {
                    self.note(format!("member {relative} stamp skipped: {reason}"));
                }
                continue;
            }
            if *kind == StampKind::Directory {
                #[cfg(not(unix))]
                {
                    let _ = mode;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if let Err(error) =
                        std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode))
                    {
                        if self.strict {
                            return Err(format!(
                                "cannot stamp directory mode {}: {error}",
                                path.display()
                            ));
                        }
                        self.note(format!(
                            "directory {} mode not stamped: {error}",
                            path.display()
                        ));
                    }
                }
            }
            if let Err(error) = set_member_mtime(path, *mtime) {
                if self.strict {
                    return Err(format!(
                        "cannot stamp member mtime {}: {error}",
                        path.display()
                    ));
                }
                self.note(format!(
                    "member {} mtime not stamped: {error}",
                    path.display()
                ));
            }
        }
        if let Some(error) = stale {
            return Err(error);
        }
        if self.notes.len() == 100 {
            self.notes
                .push("further extraction divergence notes truncated".to_owned());
        }
        Ok((self.extracted, std::mem::take(&mut self.notes)))
    }
}

/// Extract a staged bootstrap/runtime tarball as found,
/// recording member shapes and every divergence the
/// extraction makes (skipped, duplicate, stripped).
fn tar_extract(
    root: &Path,
    label: &str,
    archive: &PosixPath,
    dest: &PosixPath,
    excludes: &[String],
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    let archive_path = under_file(root, archive)?;
    let dest_path = under_dir(root, dest)?;
    // The archive expands into a bounded staging file
    // and members extract one at a time from it: the
    // compressed bytes, the expanded tar, and member
    // contents never stand in memory together, however
    // large the staged runtime tarball is.
    let staging = exclusive_temp_dir(&std::env::temp_dir(), "tar-extract")
        .map_err(|error| format!("cannot stage {label} archive expansion: {error}"))?;
    let result = (|| -> Result<StepOutcome, String> {
        let plain_path = staging.join("expanded.tar");
        decompress_archive_to_file(archive.as_str(), &archive_path, &plain_path, env)?;
        let plain_len = std::fs::metadata(&plain_path)
            .map(|meta| meta.len())
            .unwrap_or(0);
        // Every segment parses whole before the
        // destination is touched: a malformed later
        // segment refuses with the destination standing
        // as found, never with an earlier segment
        // already installed over it.
        validate_tar_segments_file(&plain_path, plain_len)?;
        std::fs::create_dir_all(&dest_path)
            .map_err(|error| format!("cannot create {}: {error}", dest_path.display()))?;
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut excluded = 0usize;
        let mut members = 0usize;
        let mut extractor = TarExtractor::new(&dest_path, true, false);
        let mut offset = 0u64;
        while offset < plain_len {
            let segment_end = tar_segment_end_file(&plain_path, offset, plain_len)?;
            if segment_end <= offset {
                break;
            }
            let mut segment = std::fs::File::open(&plain_path)
                .map_err(|error| format!("cannot read expanded {label} archive: {error}"))?;
            use std::io::{Seek, SeekFrom};
            segment
                .seek(SeekFrom::Start(offset))
                .map_err(|error| format!("cannot read expanded {label} archive: {error}"))?;
            let mut archive_reader = tar::Archive::new(segment.take(segment_end - offset));
            for entry in archive_reader
                .entries()
                .map_err(|error| format!("cannot list tar: {error}"))?
            {
                let mut entry = entry.map_err(|error| format!("cannot read tar entry: {error}"))?;
                let path = entry
                    .path()
                    .map_err(|error| format!("cannot read tar entry path: {error}"))?
                    .to_string_lossy()
                    .into_owned();
                let header = entry.header();
                let kind = header.entry_type();
                let mode = header.mode().unwrap_or(0o644);
                let mtime = header.mtime().unwrap_or(0);
                let link = header
                    .link_name()
                    .ok()
                    .flatten()
                    .map(|name| name.to_string_lossy().into_owned());
                members += 1;
                let relative = path.trim_start_matches("./").trim_end_matches('/');
                if excludes.iter().any(|exclude| exclude == relative) {
                    excluded += 1;
                    continue;
                }
                let kind_name = match kind {
                    tar::EntryType::Directory => "directory",
                    tar::EntryType::Symlink => "symlink",
                    tar::EntryType::Link => "hardlink",
                    kind if kind.is_file() => "file",
                    _ => "special",
                };
                *counts.entry(kind_name.to_owned()).or_default() += 1;
                extractor.push(&path, mode, mtime, kind, link.as_deref(), &mut entry)?;
            }
            offset = segment_end;
        }
        let (extracted, notes) = extractor.finish()?;
        Ok(record_outcome(serde_json::json!({
            "record": "tar-extract",
            "label": label,
            "archive": archive.as_str(),
            "dest": dest.as_str(),
            "members": members,
            "extracted": extracted,
            "excluded": excluded,
            "kinds": counts,
            "notes": notes,
        })))
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Parse every segment of the expanded archive file
/// whole -- headers and member data -- without writing
/// anywhere, so extraction into a live destination
/// only starts on an archive already known to parse
/// end to end.
fn validate_tar_segments_file(path: &Path, len: u64) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    let mut offset = 0u64;
    while offset < len {
        let segment_end = tar_segment_end_file(path, offset, len)?;
        if segment_end <= offset {
            break;
        }
        let mut segment = std::fs::File::open(path)
            .map_err(|error| format!("cannot read expanded archive: {error}"))?;
        segment
            .seek(SeekFrom::Start(offset))
            .map_err(|error| format!("cannot read expanded archive: {error}"))?;
        let mut archive_reader = tar::Archive::new(segment.take(segment_end - offset));
        for entry in archive_reader
            .entries()
            .map_err(|error| format!("cannot list tar: {error}"))?
        {
            let mut entry = entry.map_err(|error| format!("cannot read tar entry: {error}"))?;
            let member = entry
                .path()
                .map_err(|error| format!("cannot read tar entry path: {error}"))?
                .to_string_lossy()
                .into_owned();
            std::io::copy(&mut entry, &mut std::io::sink())
                .map_err(|error| format!("cannot read tar member {member}: {error}"))?;
        }
        offset = segment_end;
    }
    Ok(())
}

/// End of the tar segment starting at `offset` in the
/// expanded archive file: the file counterpart of
/// [`tar_segment_end`], walking header blocks only so
/// member data never loads to find the boundary.
fn tar_segment_end_file(path: &Path, offset: u64, len: u64) -> Result<u64, String> {
    let mut file = std::fs::File::open(path)
        .map_err(|error| format!("cannot read expanded archive: {error}"))?;
    use std::io::{Seek, SeekFrom};
    let mut cursor = offset;
    loop {
        if cursor >= len {
            return Ok(len);
        }
        let mut header = [0u8; 512];
        file.seek(SeekFrom::Start(cursor))
            .and_then(|_| file.read_exact(&mut header))
            .map_err(|_| "truncated tar header".to_owned())?;
        if header.iter().all(|byte| *byte == 0) {
            // Zero-block run: padding between segments
            // or the end of the archive.
            while cursor < len {
                let mut block = [0u8; 512];
                let read = file
                    .seek(SeekFrom::Start(cursor))
                    .and_then(|_| file.read(&mut block))
                    .unwrap_or(0);
                if read == 0 || !block[..read].iter().all(|byte| *byte == 0) {
                    break;
                }
                cursor += 512;
            }
            return Ok(cursor.min(len));
        }
        let size = tar_header_size(&header)? as u64;
        let data_len = size
            .div_ceil(512)
            .checked_mul(512)
            .ok_or_else(|| "tar member size overflows".to_owned())?;
        cursor = cursor
            .checked_add(512)
            .and_then(|next| next.checked_add(data_len))
            .filter(|next| *next <= len)
            .ok_or_else(|| "truncated tar member".to_owned())?;
    }
}

/// Copy an expanded stream into `out`, refusing past
/// the archive bound.
fn copy_expanded_to_file(reader: impl Read, out: &Path, what: &str) -> Result<(), String> {
    let mut file = std::fs::File::create(out)
        .map_err(|error| format!("cannot stage expanded archive: {error}"))?;
    let copied = std::io::copy(&mut reader.take(MAX_ARCHIVE_TOTAL_BYTES + 1), &mut file)
        .map_err(|error| format!("{what} failed: {error}"))?;
    if copied > MAX_ARCHIVE_TOTAL_BYTES {
        return Err(format!(
            "{what} expands past the {MAX_ARCHIVE_TOTAL_BYTES}-byte bound; refusing"
        ));
    }
    Ok(())
}

/// Decompress a staged tarball file into `out` by
/// magic, falling back to the name suffix; plain tar
/// copies through. Every shape streams into the
/// bounded file sink.
fn decompress_archive_to_file(
    name: &str,
    archive_path: &Path,
    out: &Path,
    env: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut magic = [0u8; 6];
    let magic_len = std::fs::File::open(archive_path)
        .and_then(|mut file| file.read(&mut magic))
        .map_err(|error| format!("cannot read archive {}: {error}", archive_path.display()))?;
    let magic = &magic[..magic_len];
    let open = || {
        std::fs::File::open(archive_path)
            .map_err(|error| format!("cannot read archive {}: {error}", archive_path.display()))
    };
    if magic.starts_with(&[0x1f, 0x8b]) {
        copy_expanded_to_file(flate2::read::MultiGzDecoder::new(open()?), out, "gunzip")
    } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let decoder = ruzstd::decoding::StreamingDecoder::new(open()?)
            .map_err(|error| format!("zstd decode failed: {error}"))?;
        copy_expanded_to_file(decoder, out, "zstd decode")
    } else if magic.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        tool_decompress_to_file("xz", None, Some(archive_path), out, env)
    } else if magic.starts_with(b"BZh") {
        tool_decompress_to_file("bzip2", None, Some(archive_path), out, env)
    } else if name.ends_with(".gz") {
        copy_expanded_to_file(flate2::read::MultiGzDecoder::new(open()?), out, "gunzip")
    } else if name.ends_with(".zst") {
        let decoder = ruzstd::decoding::StreamingDecoder::new(open()?)
            .map_err(|error| format!("zstd decode failed: {error}"))?;
        copy_expanded_to_file(decoder, out, "zstd decode")
    } else if name.ends_with(".xz") {
        tool_decompress_to_file("xz", None, Some(archive_path), out, env)
    } else if name.ends_with(".bz2") {
        tool_decompress_to_file("bzip2", None, Some(archive_path), out, env)
    } else {
        copy_expanded_to_file(open()?, out, "archive copy")
    }
}

/// Collect a tree as tar entries under `prefix`. A
/// hardlinked file collects once as a regular member
/// and again as a link member naming the first, so a
/// recreated tar carries the link shape, not two
/// copies of the data.
fn collect_tree(dir: &Path, prefix: &Path, entries: &mut Vec<TarEntryData>) -> Result<(), String> {
    if std::fs::symlink_metadata(dir)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "collect tree root {} is a symlink; refusing to collect through it",
            dir.display()
        ));
    }
    let mut seen_inodes: BTreeMap<(u64, u64), String> = BTreeMap::new();
    collect_tree_inner(dir, prefix, entries, &mut seen_inodes)
}

fn collect_tree_inner(
    dir: &Path,
    prefix: &Path,
    entries: &mut Vec<TarEntryData>,
    seen_inodes: &mut BTreeMap<(u64, u64), String>,
) -> Result<(), String> {
    let mut children: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|error| format!("cannot read {}: {error}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    children.sort();
    for child in children {
        let name = child
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        let relative = prefix.join(&name);
        let relative_text = relative.to_string_lossy().into_owned();
        let metadata = std::fs::symlink_metadata(&child)
            .map_err(|error| format!("cannot stat {}: {error}", child.display()))?;
        let mtime = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if metadata.file_type().is_symlink() {
            entries.push(TarEntryData {
                path: relative_text,
                mode: 0o777,
                mtime,
                kind: tar::EntryType::Symlink,
                link: std::fs::read_link(&child)
                    .ok()
                    .map(|target| target.to_string_lossy().into_owned()),
                data: Vec::new(),
            });
        } else if metadata.is_dir() {
            entries.push(TarEntryData {
                path: format!("{relative_text}/"),
                mode: file_mode(&child),
                mtime,
                kind: tar::EntryType::Directory,
                link: None,
                data: Vec::new(),
            });
            collect_tree_inner(&child, &relative, entries, seen_inodes)?;
        } else if metadata.is_file() {
            #[cfg(unix)]
            let inode = {
                use std::os::unix::fs::MetadataExt;
                (metadata.nlink() > 1).then(|| (metadata.dev(), metadata.ino()))
            };
            #[cfg(not(unix))]
            let inode: Option<(u64, u64)> = None;
            if let Some(inode) = inode
                && let Some(first) = seen_inodes.get(&inode)
            {
                entries.push(TarEntryData {
                    path: relative_text,
                    mode: file_mode(&child),
                    mtime,
                    kind: tar::EntryType::Link,
                    link: Some(first.clone()),
                    data: Vec::new(),
                });
            } else {
                if let Some(inode) = inode {
                    seen_inodes.insert(inode, relative_text.clone());
                }
                entries.push(TarEntryData {
                    path: relative_text,
                    mode: file_mode(&child),
                    mtime,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: std::fs::read(&child)
                        .map_err(|error| format!("cannot read {}: {error}", child.display()))?,
                });
            }
        }
    }
    Ok(())
}

fn apk_repro_record(
    root: &Path,
    recipe_dir: &PosixPath,
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    // Profile keys abuild configuration can override:
    // exactly the canonical build-environment key set, so
    // a new canonical pin is recorded without a second list.
    let profile_keys =
        crate::reproducible::canonical_build_environment(0).expect("zero epoch validates");
    let mut configs: Vec<PathBuf> = vec![
        root.join("usr/share/abuild/default.conf"),
        root.join("etc/abuild.conf"),
    ];
    let mut notes: Vec<String> = Vec::new();
    if let Some(userdir) = env.get("ABUILD_USERDIR") {
        // Resolved against the root by the executor; a
        // value still naming the in-root path joins here,
        // sanitised so it cannot escape the root.
        let userdir_path = Path::new(userdir);
        let judged = if userdir_path.starts_with(root) {
            contained_path(root, &userdir_path.join("abuild.conf"))
                .map(|()| userdir_path.join("abuild.conf"))
                .map_err(|error| error.to_string())
        } else {
            userdir
                .strip_prefix('/')
                .ok_or_else(|| "ABUILD_USERDIR is not an in-root path".to_owned())
                .and_then(|relative| join_under(root, relative))
                .and_then(|dir| bare_under(&dir, "abuild.conf"))
        };
        match judged {
            Ok(config) => configs.push(config),
            Err(error) => notes.push(format!("ABUILD_USERDIR skipped: {error}")),
        }
    }
    configs.push(bare_under(&under_dir(root, recipe_dir)?, ".abuild")?);
    let mut assignments: Vec<serde_json::Value> = Vec::new();
    for config in &configs {
        // A config symlink (or a symlinked ancestor)
        // resolving outside the root is not read
        // through; it records as skipped, never silent.
        if let Err(error) = contained(root, config) {
            notes.push(format!("config skipped: {error}"));
            continue;
        }
        let text = match std::fs::read_to_string(config) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "apk reproducible profile: cannot read {}: {error}; refusing",
                    config.display()
                ));
            }
        };
        for line in text.lines() {
            let line = line.trim();
            let line = line.strip_prefix("export ").unwrap_or(line);
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if profile_keys.contains_key(key) {
                assignments.push(serde_json::json!({
                    "config": config.strip_prefix(root).unwrap_or(config).to_string_lossy(),
                    "key": key,
                    "value": value.trim().trim_matches(['"', '\'']),
                    "profile_value": env.get(key),
                    "agrees": env.get(key).map(|profile| {
                        profile == value.trim().trim_matches(['"', '\''])
                    }),
                }));
            }
        }
    }
    if let Some(note) = notes.first() {
        return Err(format!(
            "apk reproducible profile: unjudged abuild configuration ({note}); refusing"
        ));
    }
    for assignment in &assignments {
        if assignment["agrees"] == serde_json::Value::Bool(false) {
            return Err(format!(
                "apk reproducible profile: {} assigns {}={} over the profile value {}; refusing",
                assignment["config"].as_str().unwrap_or("abuild.conf"),
                assignment["key"].as_str().unwrap_or("?"),
                assignment["value"].as_str().unwrap_or("?"),
                assignment["profile_value"].as_str().unwrap_or("?"),
            ));
        }
    }
    let pigz = ["usr/bin/pigz", "bin/pigz", "usr/local/bin/pigz"]
        .into_iter()
        .find(|path| root.join(path).exists());
    if let Some(pigz) = pigz {
        return Err(format!(
            "apk reproducible profile: root carries {pigz}, which abuild prefers over gzip and which threads over every online processor; refusing"
        ));
    }
    let gzip_target = std::fs::read_link(root.join("usr/bin/gzip"))
        .ok()
        .map(|target| target.to_string_lossy().into_owned());
    // Success implies no pigz was found (presence refuses
    // above), so the record always carries `"pigz": null`;
    // presence is reported by the refusal, not the record.
    Ok(record_outcome(serde_json::json!({
        "record": "apk-repro-record",
        "epoch": env.get("SOURCE_DATE_EPOCH"),
        "config_assignments": assignments,
        "pigz": pigz,
        "gzip_symlink_target": gzip_target,
        "notes": notes,
    })))
}

fn install_helper(
    root: &Path,
    destination: &PosixPath,
    helper: Option<&Path>,
) -> Result<StepOutcome, String> {
    let helper =
        helper.ok_or_else(|| "executor knows no engine helper binary to install".to_owned())?;
    let target = under(root, destination)?;
    copy_plain(helper, &target, 0o755)?;
    Ok(record_outcome(serde_json::json!({
        "record": "install-helper",
        "destination": destination.as_str(),
        "source": helper.to_string_lossy(),
    })))
}

fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut values = Vec::new();
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return Err("converted archive is not base64".to_owned()),
        };
        values.push(value);
    }
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        if chunk.len() < 2 {
            return Err("converted archive is not base64".to_owned());
        }
        let mut block = [0u8; 4];
        block[..chunk.len()].copy_from_slice(chunk);
        let value = (u32::from(block[0]) << 18)
            | (u32::from(block[1]) << 12)
            | (u32::from(block[2]) << 6)
            | u32::from(block[3]);
        out.push((value >> 16) as u8);
        if chunk.len() > 2 {
            out.push((value >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(value as u8);
        }
    }
    Ok(out)
}

/// The mtime a zip member declares: the extended
/// timestamp extra field (epoch seconds) wins, then
/// the NTFS extra field, then the DOS date/time read
/// as UTC -- the archive carries no zone, and a
/// host-zone reading would make extraction depend on
/// the host. An invalid DOS date declares no mtime.
fn zip_member_mtime(member: &zip::read::ZipFile<'_, impl Read>) -> Option<u64> {
    let mut ntfs_ticks = None;
    for field in member.extra_data_fields() {
        match field {
            zip::ExtraField::ExtendedTimestamp(timestamp) => {
                if let Some(modified) = timestamp.mod_time() {
                    return Some(u64::from(modified));
                }
            }
            zip::ExtraField::Ntfs(ntfs) => ntfs_ticks = Some(ntfs.mtime()),
            _ => {}
        }
    }
    // NTFS times count 100ns intervals since
    // 1601-01-01 UTC; a zero value declares no mtime
    // and the DOS date stands, a pre-epoch value
    // clamps to the epoch as tar members clamp.
    if let Some(ticks) = ntfs_ticks.filter(|ticks| *ticks > 0) {
        return Some((ticks / 10_000_000).saturating_sub(11_644_473_600));
    }
    let datetime = member.last_modified()?;
    if !datetime.is_valid() {
        return None;
    }
    u64::try_from(civil_seconds(
        i64::from(datetime.year()),
        i64::from(datetime.month()),
        i64::from(datetime.day()),
        i64::from(datetime.hour()),
        i64::from(datetime.minute()),
        i64::from(datetime.second()),
    ))
    .ok()
}

/// Extract a zip archive below `destination`, judging
/// every member before it writes: an enclosed name
/// only (no absolute or `..` escape), no member
/// traversing a symlink member, special shapes
/// refused, and member count plus total extracted
/// bytes bounded. Symlink members extract as links
/// (the tar conversion records them as found) but
/// nothing writes through one.
/// Member mtimes stamp after extraction, as tar
/// extraction stamps them (unix-only; elsewhere the
/// stamp is a no-op).
fn extract_zip(bytes: &[u8], destination: &Path) -> Result<(), String> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|error| format!("cannot read zip archive: {error}"))?;
    if archive.len() > MAX_ARCHIVE_MEMBERS {
        return Err(format!(
            "zip archive carries over {MAX_ARCHIVE_MEMBERS} members; refusing"
        ));
    }
    let mut total_bytes = 0u64;
    let mut stamps: Vec<(String, PathBuf, u64, StampKind)> = Vec::new();
    for index in 0..archive.len() {
        let mut member = archive
            .by_index(index)
            .map_err(|error| format!("cannot read zip member {index}: {error}"))?;
        let Some(enclosed) = member.enclosed_name() else {
            return Err(format!(
                "zip member {:?} escapes the destination; refusing",
                String::from_utf8_lossy(member.name_raw())
            ));
        };
        let relative = enclosed.to_string_lossy().replace('\\', "/");
        if relative.is_empty() || relative.len() > MAX_ARCHIVE_NAME_BYTES {
            return Err(format!(
                "zip member name {relative:?} is not a bounded member name; refusing"
            ));
        }
        if traverses_symlink(destination, &relative) {
            return Err(format!(
                "zip member {relative} traverses a symlink member; refusing"
            ));
        }
        let target = join_under(destination, &relative)?;
        let mode = member.unix_mode().unwrap_or(0o100644);
        let mtime = zip_member_mtime(&member);
        if member.is_dir() {
            if std::fs::symlink_metadata(&target)
                .map(|metadata| !metadata.is_dir() || metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                let _ = std::fs::remove_file(&target);
            }
            std::fs::create_dir_all(&target)
                .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
            if let Some(mtime) = mtime {
                stamps.push((relative.clone(), target, mtime, StampKind::Directory));
            }
            continue;
        }
        total_bytes = total_bytes.saturating_add(member.size());
        if total_bytes > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "zip archive extracts over {MAX_ARCHIVE_TOTAL_BYTES} bytes; refusing"
            ));
        }
        let mut data = Vec::new();
        member
            .by_ref()
            .take(MAX_ARCHIVE_TOTAL_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|error| format!("cannot extract zip member {relative}: {error}"))?;
        if data.len() as u64 > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "zip archive extracts over {MAX_ARCHIVE_TOTAL_BYTES} bytes; refusing"
            ));
        }
        match mode & 0o170000 {
            0o120000 => {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
                }
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    std::fs::remove_dir_all(&target)
                        .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
                } else {
                    let _ = std::fs::remove_file(&target);
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(String::from_utf8_lossy(&data).into_owned(), &target)
                    .map_err(|error| format!("cannot link {}: {error}", target.display()))?;
                #[cfg(unix)]
                if let Some(mtime) = mtime {
                    stamps.push((relative.clone(), target, mtime, StampKind::Symlink));
                }
            }
            0o100000 | 0 => {
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    std::fs::remove_dir_all(&target)
                        .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
                }
                write_plain(&target, &data, mode & 0o777)?;
                if let Some(mtime) = mtime {
                    stamps.push((relative.clone(), target, mtime, StampKind::File));
                }
            }
            _ => {
                return Err(format!(
                    "zip member {relative} carries a special shape; refusing"
                ));
            }
        }
    }
    stamp_member_mtimes(destination, &stamps).map_err(|error| format!("{error}; refusing"))
}

/// Bounds for archive extraction (cpio, zip): member
/// count, total extracted bytes, and one member name.
/// Past a bound extraction refuses naming it instead
/// of filling the disk or memory without limit.
const MAX_ARCHIVE_MEMBERS: usize = 1_000_000;
const MAX_ARCHIVE_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_ARCHIVE_NAME_BYTES: usize = 4096;

/// Extract a newc cpio archive below `destination`.
/// Members that escape, traverse a symlink, or carry a
/// non-file shape are skipped and recorded, never
/// silent.
fn extract_newc(bytes: &[u8], destination: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let mut names = Vec::new();
    let mut notes = Vec::new();
    let note = |notes: &mut Vec<String>, message: String| {
        if notes.len() < 100 {
            notes.push(message);
        }
    };
    let mut members = 0usize;
    let mut total_bytes = 0u64;
    let mut offset = 0usize;
    let mut stamps: Vec<(String, PathBuf, u64, StampKind)> = Vec::new();
    while offset + 110 <= bytes.len() {
        let header = &bytes[offset..offset + 110];
        if &header[0..6] != b"070701" && &header[0..6] != b"070702" {
            return Err("debian.obscpio is not a newc archive".to_owned());
        }
        let field = |start: usize| -> Result<usize, String> {
            let text = std::str::from_utf8(&header[start..start + 8])
                .map_err(|_| "malformed cpio header".to_owned())?;
            usize::from_str_radix(text, 16).map_err(|_| "malformed cpio header".to_owned())
        };
        let mode = field(14)? as u32;
        let mtime = field(46)? as u64;
        let size = field(54)?;
        let name_size = field(94)?;
        // The name field carries its terminating NUL:
        // a zero size has no name to slice, and an
        // oversized one is not a member name.
        if name_size == 0 || name_size > MAX_ARCHIVE_NAME_BYTES {
            return Err(format!("malformed cpio name size {name_size}; refusing"));
        }
        members += 1;
        if members > MAX_ARCHIVE_MEMBERS {
            return Err(format!(
                "cpio archive carries over {MAX_ARCHIVE_MEMBERS} members; refusing"
            ));
        }
        total_bytes = total_bytes.saturating_add(size as u64);
        if total_bytes > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(format!(
                "cpio archive extracts over {MAX_ARCHIVE_TOTAL_BYTES} bytes; refusing"
            ));
        }
        let name_start = offset + 110;
        let name_end = name_start
            .checked_add(name_size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "truncated cpio name".to_owned())?;
        if bytes[name_end - 1] != 0 {
            return Err("malformed cpio name: not NUL terminated".to_owned());
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end - 1]).into_owned();
        let data_start = name_end.div_ceil(4) * 4;
        let data_end = data_start
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "truncated cpio data".to_owned())?;
        offset = data_end.div_ceil(4) * 4;
        if name == "TRAILER!!!" {
            break;
        }
        let relative = name.trim_start_matches("./");
        if relative.is_empty() {
            continue;
        }
        if relative.starts_with('/') || relative.split('/').any(|component| component == "..") {
            note(
                &mut notes,
                format!("member {relative} skipped: escapes the destination"),
            );
            continue;
        }
        if traverses_symlink(destination, relative) {
            note(
                &mut notes,
                format!("member {relative} skipped: traverses a symlink member"),
            );
            continue;
        }
        let target = join_under(destination, relative)?;
        match mode & 0o170000 {
            0o040000 => {
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    note(
                        &mut notes,
                        format!("member {relative} skipped: directory name is a symlink"),
                    );
                    continue;
                }
                std::fs::create_dir_all(&target)
                    .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
                stamps.push((relative.to_owned(), target, mtime, StampKind::Directory));
            }
            0o100000 => {
                if mode & 0o7000 != 0 {
                    note(
                        &mut notes,
                        format!(
                            "member {relative} special mode {:o} stripped",
                            mode & 0o7000
                        ),
                    );
                }
                write_plain(&target, &bytes[data_start..data_end], mode & 0o777)?;
                stamps.push((relative.to_owned(), target, mtime, StampKind::File));
                names.push(relative.to_owned());
            }
            _ => {
                note(&mut notes, format!("special member {relative} skipped"));
            }
        }
    }
    if let Err(error) = stamp_member_mtimes(destination, &stamps) {
        note(&mut notes, error);
    }
    if notes.len() == 100 {
        notes.push("further cpio divergence notes truncated".to_owned());
    }
    Ok((names, notes))
}

struct Manifest {
    values: BTreeMap<String, Vec<Vec<String>>>,
}

impl Manifest {
    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .and_then(|rows| rows.first())
            .and_then(|row| row.first())
            .map(String::as_str)
    }
    fn rows(&self, key: &str) -> &[Vec<String>] {
        self.values.get(key).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// Lines with terminators kept; a final unterminated
/// line stays a line, empty input has none.
fn byte_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            lines.push(&bytes[start..=index]);
            start = index + 1;
        }
    }
    if start < bytes.len() {
        lines.push(&bytes[start..]);
    }
    lines
}

fn deb_transform(
    root: &Path,
    sources_dir: &PosixPath,
    build_dir: &PosixPath,
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    let src = under_dir(root, sources_dir)?;
    let build = under_dir(root, build_dir)?;
    let out = bare_under(&build, "deb-transform")?;
    // `out` carries the manifest and generated inputs:
    // a final-component symlink out of the root refuses
    // instead of reading and writing through it.
    // Staging and the orig tree are removed and
    // recreated below, so a link there is unlinked
    // itself, never emptied or written through.
    contained(root, &out)?;
    let staging = bare_under(&build, "deb-debian")?;
    let origtree = bare_under(&build, "deb-orig")?;
    let manifest_path = bare_under(&out, "manifest")?;
    contained(root, &manifest_path)?;
    let manifest_text = read_text(&manifest_path)?;
    let mut manifest = Manifest {
        values: BTreeMap::new(),
    };
    for line in manifest_text.lines() {
        let mut fields = line.split('\t');
        let Some(key) = fields.next() else { continue };
        manifest
            .values
            .entry(key.to_owned())
            .or_default()
            .push(fields.map(str::to_owned).collect());
    }
    let quilt = manifest.get("format") == Some("quilt");
    let source = manifest.get("source").unwrap_or_default().to_owned();
    let version = manifest.get("version").unwrap_or_default().to_owned();
    let tarfile = manifest.get("tar").unwrap_or_default().to_owned();
    let orig = manifest.get("orig").unwrap_or_default().to_owned();
    let artifact = manifest.get("artifact").unwrap_or_default().to_owned();
    let dsc = manifest.get("dsc").unwrap_or_default().to_owned();
    let mut notes: Vec<String> = Vec::new();

    for dir in [&staging, &origtree, &build.join("deb-source")] {
        remove_tree_plain(dir);
    }
    std::fs::create_dir_all(staging.join("debian"))
        .and_then(|()| std::fs::create_dir_all(&origtree))
        .and_then(|()| std::fs::create_dir_all(&out))
        .map_err(|error| format!("cannot create transform directories: {error}"))?;

    // The orig tarball, converted to gzip as stock
    // converts it. A zstd archive arrives as base64 plain
    // tar converted at declaration.
    let mut zip_tree: Option<PathBuf> = None;
    let orig_path = bare_under(&out, &orig)?;
    let artifact_path = bare_under(&out, &artifact)?;
    let dsc_path = bare_under(&out, &dsc)?;
    let orig_bytes: Vec<u8> = if let Some(converted) = manifest.get("tar-converted") {
        let plain = base64_decode(&read_text_contained(root, &join_under(&out, converted)?)?)?;
        gzip_bytes(&plain, 9)?
    } else if tarfile.ends_with(".tar.gz") || tarfile.ends_with(".tgz") {
        read_bytes_contained(root, &join_under(&src, &tarfile)?)?
    } else if tarfile.ends_with(".zip") {
        let tmp = exclusive_temp_dir(&build, "deb-zip")
            .map_err(|error| format!("cannot create zip staging: {error}"))?;
        let archive_bytes = read_bytes_contained(root, &join_under(&src, &tarfile)?)?;
        if let Err(error) = extract_zip(&archive_bytes, &tmp) {
            remove_tree_plain(&tmp);
            return Err(format!("cannot extract {tarfile}: {error}"));
        }
        let mut entries = Vec::new();
        collect_tree(&tmp, Path::new("."), &mut entries)?;
        zip_tree = Some(tmp);
        gzip_bytes(&write_tar(&entries, u64::MAX)?, 9)?
    } else {
        let raw = read_bytes_contained(root, &join_under(&src, &tarfile)?)?;
        let plain = if tarfile.ends_with(".tar.bz2") {
            tool_decompress("bzip2", &raw, env)?
        } else if tarfile.ends_with(".tar.xz") {
            tool_decompress("xz", &raw, env)?
        } else {
            raw
        };
        gzip_bytes(&plain, 9)?
    };
    write_plain(&orig_path, &orig_bytes, 0o644)?;

    // Judge by record, extract as-is: member shapes are
    // named in the record, extraction refuses only what
    // would write outside the tree.
    let orig_entries = read_tar(&gunzip_bytes(&orig_bytes)?)?;
    let tops: BTreeSet<String> = orig_entries
        .iter()
        .filter_map(|entry| {
            entry
                .path
                .trim_start_matches("./")
                .split('/')
                .next()
                .map(str::to_owned)
        })
        .filter(|top| !top.is_empty() && *top != "..")
        .collect();
    notes.push(format!(
        "orig archive: {} members, top directories {:?}",
        orig_entries.len(),
        tops
    ));
    let (_, divergence) = extract_tar_entries(&orig_entries, &origtree)?;
    notes.extend(
        divergence
            .into_iter()
            .map(|note| format!("orig archive divergence: {note}")),
    );
    let top = tops.iter().next().cloned().unwrap_or_default();
    let origroot = if top.is_empty() {
        origtree.clone()
    } else {
        bare_under(&origtree, &top)?
    };
    // The top member may be a symlink shape: reading
    // the orig tree through a link out of the root
    // refuses; copy_tree judges the debian subtree.
    contained(root, &origroot)?;

    let mut debtar_files: BTreeSet<String> = BTreeSet::new();
    let mut provided_files: BTreeSet<String> = BTreeSet::new();
    if quilt && origroot.join("debian").is_dir() {
        notes.extend(copy_tree(
            &origroot.join("debian"),
            &staging.join("debian"),
        )?);
    }
    // Debian archives overlay the debian/ tree in order.
    for row in manifest.rows("debtar") {
        let Some(name) = row.first() else { continue };
        let archive_bytes = match manifest
            .rows("debtar-converted")
            .iter()
            .find(|row| row.first() == Some(name))
            .and_then(|row| row.get(1))
        {
            Some(converted) => {
                base64_decode(&read_text_contained(root, &join_under(&out, converted)?)?)?
            }
            None => {
                let raw = read_bytes_contained(root, &join_under(&src, name)?)?;
                if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
                    gunzip_bytes(&raw)?
                } else if name.ends_with(".tar.bz2") {
                    tool_decompress("bzip2", &raw, env)?
                } else if name.ends_with(".tar.xz") {
                    tool_decompress("xz", &raw, env)?
                } else if name.ends_with(".tar.zst") {
                    decompress_member(name, &raw, env)?
                } else {
                    raw
                }
            }
        };
        let entries = read_tar(&archive_bytes)?;
        notes.push(format!("debian archive {name}: {} members", entries.len()));
        let tmp = exclusive_temp_dir(&build, "deb-debtar")
            .map_err(|error| format!("cannot create debian archive staging: {error}"))?;
        let (_, divergence) = extract_tar_entries(&entries, &tmp)?;
        notes.extend(
            divergence
                .into_iter()
                .map(|note| format!("debian archive {name} divergence: {note}")),
        );
        let (from, prefix) = if tmp.join("debian").is_dir() {
            (tmp.join("debian"), "debian")
        } else {
            (tmp.clone(), "debian")
        };
        let mut files = Vec::new();
        collect_tree(&from, Path::new(prefix), &mut files)?;
        for file in &files {
            if file.kind.is_file() || file.kind == tar::EntryType::Link {
                debtar_files.insert(file.path.clone());
            }
        }
        notes.extend(copy_tree(&from, &staging.join("debian"))?);
        remove_tree_plain(&tmp);
    }
    if manifest.get("obscpio").is_some() {
        let bytes = read_bytes_contained(root, &bare_under(&src, "debian.obscpio")?)?;
        let (names, divergence) = extract_newc(&bytes, &staging)?;
        notes.extend(
            divergence
                .into_iter()
                .map(|note| format!("debian.obscpio divergence: {note}")),
        );
        for name in names {
            debtar_files.insert(name);
        }
    }
    for row in manifest.rows("overlay") {
        let Some(name) = row.first() else { continue };
        let suffix = name.strip_prefix("debian.").unwrap_or(name);
        if debtar_files.contains(&format!("debian/{suffix}")) {
            notes.push(format!(
                "{name} exists in both a debian archive and the package sources; overlay wins"
            ));
        }
        let from = join_under(&src, name)?;
        contained(root, &from)?;
        copy_plain(
            &from,
            &join_under(&staging, &format!("debian/{suffix}"))?,
            file_mode(&from),
        )?;
        provided_files.insert(format!("debian/{suffix}"));
    }
    for row in manifest.rows("file") {
        let Some(name) = row.first() else { continue };
        if debtar_files.contains(name) || provided_files.contains(name) {
            notes.push(format!(
                "extra file {name} duplicates an earlier file; it wins"
            ));
        }
        let from = join_under(&src, name)?;
        contained(root, &from)?;
        copy_plain(&from, &join_under(&staging, name)?, file_mode(&from))?;
        provided_files.insert(name.clone());
    }

    // The changelog: generated, overlaid, or the orig
    // tree's, then brought to the final version.
    let changelog_path = staging.join("debian/changelog");
    if manifest.get("changelog") == Some("generated")
        && !debtar_files.contains("debian/changelog")
        && !provided_files.contains("debian/changelog")
        && out.join("generated-changelog").exists()
    {
        contained(root, &out.join("generated-changelog"))?;
        copy_plain(&out.join("generated-changelog"), &changelog_path, 0o644)?;
    }
    if !changelog_path.exists() && origroot.join("debian/changelog").exists() {
        contained(root, &origroot.join("debian/changelog"))?;
        copy_plain(
            &origroot.join("debian/changelog"),
            &changelog_path,
            file_mode(&origroot.join("debian/changelog")),
        )?;
    }
    if !changelog_path.exists() {
        return Err(
            "no debian/changelog from overlay, generated .changes, or the tarball".to_owned(),
        );
    }
    let (epoch, epoch_fields) = effective_epoch(&changelog_path, env);
    // No epoch declared or derivable: changelog and
    // member mtimes stay exactly as found instead of
    // stamping the zero epoch, and nothing exports.
    let clamp = epoch.unwrap_or(u64::MAX);
    if epoch.is_none() {
        notes.push("no epoch declared or derivable; changelog and mtimes left as found".to_owned());
    }
    if let Some(tmp) = &zip_tree {
        let mut entries = Vec::new();
        collect_tree(tmp, Path::new("."), &mut entries)?;
        write_plain(
            &orig_path,
            &gzip_bytes(&write_tar(&entries, clamp)?, 9)?,
            0o644,
        )?;
        remove_tree_plain(tmp);
    }
    if let Some(epoch) = epoch {
        let changelog_text = read_text(&changelog_path)?;
        let rewritten_changelog = rewrite_changelog(&changelog_text, &source, &version, epoch);
        write_plain(&changelog_path, rewritten_changelog.as_bytes(), 0o644)?;
    }
    if !staging.join("debian/control").exists() && !origroot.join("debian/control").exists() {
        notes.push("no debian/control from overlay or tarball".to_owned());
    }

    // The artifact joins the generated set only when
    // this run wrote it: a stale plain file or a planted
    // symlink at its name is never claimed, checksummed,
    // or copied as this run's output.
    let mut artifact_written = false;
    if quilt {
        std::fs::create_dir_all(staging.join("debian/source"))
            .map_err(|error| format!("cannot create debian/source: {error}"))?;
        // A supplied format is judged, never silently
        // overwritten: matching quilt stands, a
        // conflicting format refuses naming it.
        let format_path = staging.join("debian/source/format");
        if format_path.exists() || std::fs::symlink_metadata(&format_path).is_ok() {
            if !is_plain_file(&format_path) {
                return Err(
                    "supplied debian/source/format is not a regular file; refusing".to_owned(),
                );
            }
            let supplied = read_text(&format_path)?;
            if supplied.trim() != "3.0 (quilt)" {
                return Err(format!(
                    "supplied debian/source/format {:?} conflicts with the quilt transform; refusing to overwrite it",
                    supplied.trim()
                ));
            }
            notes.push("supplied debian/source/format already names 3.0 (quilt)".to_owned());
        }
        write_plain(&format_path, b"3.0 (quilt)\n", 0o644)?;
        for row in manifest.rows("patch") {
            // level, source name, patch name
            let (Some(patch_source), Some(patch)) = (row.get(1), row.get(2)) else {
                continue;
            };
            if debtar_files.contains(&format!("debian/patches/{patch}"))
                || provided_files.contains(&format!("debian/patches/{patch}"))
            {
                notes.push(format!("patch {patch} duplicates an earlier file; it wins"));
            }
            let from = join_under(&src, patch_source)?;
            contained(root, &from)?;
            copy_plain(
                &from,
                &join_under(&staging, &format!("debian/patches/{patch}"))?,
                file_mode(&from),
            )?;
            provided_files.insert(format!("debian/patches/{patch}"));
        }
        if out.join("generated-series").exists() {
            contained(root, &out.join("generated-series"))?;
            copy_plain(
                &out.join("generated-series"),
                &staging.join("debian/patches/series"),
                0o644,
            )?;
        }
        let mut entries = Vec::new();
        collect_tree(&staging, Path::new("."), &mut entries)?;
        write_plain(
            &artifact_path,
            &gzip_bytes(&write_tar(&entries, clamp)?, 9)?,
            0o644,
        )?;
        artifact_written = true;
    } else {
        // Byte-preserving: CRLF, a missing final
        // newline, and non-UTF-8 bytes round-trip
        // through the diff exactly.
        let mut diff: Vec<u8> = Vec::new();
        let mut staging_entries = Vec::new();
        collect_tree(&staging, Path::new("."), &mut staging_entries)?;
        let mut files: Vec<&TarEntryData> = staging_entries
            .iter()
            .filter(|entry| entry.kind.is_file())
            .collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        for file in files {
            let relative = file.path.trim_start_matches("./");
            let old_path = join_under(&origroot, relative).unwrap_or_else(|_| origroot.clone());
            let old = if contained(root, &old_path).is_ok() {
                std::fs::read(&old_path).ok()
            } else {
                None
            };
            if old.as_deref() == Some(file.data.as_slice()) {
                continue;
            }
            let old_bytes: &[u8] = old.as_deref().unwrap_or_default();
            let old_lines = byte_lines(old_bytes);
            let new_lines = byte_lines(&file.data);
            diff.extend_from_slice(
                format!(
                    "--- {top}.orig/{relative}\n+++ {top}/{relative}\n@@ -{},{old_count} +{},{new_count} @@\n",
                    if old_lines.is_empty() { 0 } else { 1 },
                    if new_lines.is_empty() { 0 } else { 1 },
                    old_count = old_lines.len(),
                    new_count = new_lines.len()
                )
                .as_bytes(),
            );
            for line in &old_lines {
                diff.push(b'-');
                diff.extend_from_slice(line);
                if !line.ends_with(b"\n") {
                    diff.extend_from_slice(b"\n\\ No newline at end of file\n");
                }
            }
            for line in &new_lines {
                diff.push(b'+');
                diff.extend_from_slice(line);
                if !line.ends_with(b"\n") {
                    diff.extend_from_slice(b"\n\\ No newline at end of file\n");
                }
            }
        }
        for row in manifest.rows("patch") {
            // level, patch name (diff form)
            let (Some(level), Some(patch)) = (row.first(), row.get(1)) else {
                continue;
            };
            let level: usize = level.parse().unwrap_or(1);
            let text = read_text_contained(root, &join_under(&src, patch)?)?;
            diff.extend_from_slice(rewrite_patch_headers(&text, level, &top).as_bytes());
        }
        if !diff.is_empty() {
            write_plain(&artifact_path, &gzip_bytes(&diff, 9)?, 0o644)?;
            artifact_written = true;
        }
    }

    // Append checksum fields for the generated files to
    // the .dsc skeleton and place orig/artifact beside
    // the extracted tree. A generated file is read back
    // only as a contained plain file, never through a
    // link at its name.
    let mut generated = vec![orig.clone()];
    if artifact_written {
        generated.push(artifact.clone());
    } else if artifact != orig && artifact != dsc {
        // No artifact this run: a stale name in the
        // transform or build directory is not this run's
        // output and must not be collected as one. A
        // directory there is left standing, unclaimed.
        for stale in [&artifact_path, &bare_under(&build, &artifact)?] {
            match std::fs::symlink_metadata(stale) {
                Ok(metadata) if !metadata.is_dir() => {
                    let _ = std::fs::remove_file(stale);
                    notes.push(format!(
                        "stale artifact {} removed; no artifact generated",
                        stale.display()
                    ));
                }
                Ok(_) => notes.push(format!(
                    "stale artifact directory {} left unclaimed; no artifact generated",
                    stale.display()
                )),
                Err(_) => {}
            }
        }
    }
    let mut dsc_text = read_text_contained(root, &dsc_path)?;
    for (field, algorithm) in [
        ("Checksums-Sha1", "sha1"),
        ("Checksums-Sha256", "sha256"),
        ("Files", "md5"),
    ] {
        dsc_text.push_str(&format!("{field}:\n"));
        for file in &generated {
            let path = bare_under(&out, file)?;
            if !is_plain_file(&path) {
                return Err(format!(
                    "generated file {file} is not a regular file; refusing to checksum it"
                ));
            }
            let bytes = read_bytes_contained(root, &path)?;
            dsc_text.push_str(&format!(
                " {} {} {file}\n",
                digest_hex(algorithm, &bytes),
                bytes.len()
            ));
        }
    }
    write_plain(&dsc_path, dsc_text.as_bytes(), 0o644)?;
    for (from, name) in [(&orig_path, &orig), (&artifact_path, &artifact)] {
        if name == &artifact && !artifact_written {
            continue;
        }
        if !is_plain_file(from) {
            return Err(format!(
                "generated file {name} is not a regular file; refusing to copy it"
            ));
        }
        contained(root, from)?;
        copy_plain(from, &bare_under(&build, name)?, 0o644)?;
    }
    let mut outcome = record_outcome(serde_json::json!({
        "record": "debtransform",
        "format": if quilt { "quilt" } else { "diff" },
        "source": source,
        "version": version,
        "epoch": epoch,
        "inputs": epoch_fields,
        "generated": generated,
        "notes": notes,
    }));
    if let Some(epoch) = epoch {
        outcome
            .exported_env
            .insert("SOURCE_DATE_EPOCH".to_owned(), epoch.to_string());
    }
    Ok(outcome)
}

fn copy_tree(from: &Path, to: &Path) -> Result<Vec<String>, String> {
    // A symlinked source or destination root would copy
    // through the link out of the tree; nested links and
    // special shapes skip with a note instead of silence.
    for path in [from, to] {
        if std::fs::symlink_metadata(path)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!(
                "copy tree root {} is a symlink; refusing to copy through it",
                path.display()
            ));
        }
    }
    std::fs::create_dir_all(to)
        .map_err(|error| format!("cannot create {}: {error}", to.display()))?;
    let entries = std::fs::read_dir(from)
        .map_err(|error| format!("cannot read {}: {error}", from.display()))?;
    let mut notes = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", from.display()))?;
        let source = entry.path();
        let destination = to.join(entry.file_name());
        let metadata = std::fs::symlink_metadata(&source)
            .map_err(|error| format!("cannot stat {}: {error}", source.display()))?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            notes.extend(copy_tree(&source, &destination)?);
        } else if metadata.is_file() && !metadata.file_type().is_symlink() {
            copy_plain(&source, &destination, file_mode(&source))?;
        } else {
            notes.push(format!(
                "copy tree member {} skipped as found",
                source.display()
            ));
        }
    }
    Ok(notes)
}

/// Bring the changelog top entry to `version` with the
/// stock fake entry when it differs; a top entry that
/// does not parse is left as found.
fn rewrite_changelog(text: &str, source: &str, version: &str, epoch: u64) -> String {
    let mut lines = text.lines();
    let mut prefix: Vec<&str> = Vec::new();
    let mut first: Option<&str> = None;
    for line in &mut lines {
        if line.trim().is_empty() {
            prefix.push(line);
        } else {
            first = Some(line);
            break;
        }
    }
    let Some(first) = first else {
        return text.to_owned();
    };
    let Some(open) = first.find(" (") else {
        return text.to_owned();
    };
    let Some(close) = first[open..].find(')') else {
        return text.to_owned();
    };
    let current = &first[open + 2..open + close];
    if current == version {
        return text.to_owned();
    }
    let rest = &first[open + close + 1..];
    let mut out = String::new();
    for line in prefix {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!(
        "{source} ({version}){rest}\n\n  * version number update by debtransform\n\n -- debtransform <build@opensuse.org>  {}\n\n",
        format_rfc2822(epoch)
    ));
    out.push_str(first);
    out.push('\n');
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Rewrite patch file headers to the diff form's
/// `<top>.orig/` and `<top>/` prefixes, stripping
/// `level` leading components outside hunks.
fn rewrite_patch_headers(text: &str, level: usize, top: &str) -> String {
    let mut out = String::new();
    let mut old_left = 0i64;
    let mut new_left = 0i64;
    for line in text.lines() {
        if old_left > 0 || new_left > 0 {
            out.push_str(line);
            out.push('\n');
            match line.chars().next() {
                Some('-') => old_left -= 1,
                Some('+') => new_left -= 1,
                Some('\\') => {}
                _ => {
                    old_left -= 1;
                    new_left -= 1;
                }
            }
            continue;
        }
        if let Some(spec) = line
            .strip_prefix("@@ -")
            .and_then(|rest| rest.split_once(" @@"))
            .map(|(spec, _)| spec)
        {
            let mut sides = spec.split(" +");
            let parse_count = |side: Option<&str>| -> i64 {
                side.and_then(|side| side.split(',').nth(1))
                    .and_then(|count| count.parse().ok())
                    .unwrap_or(1)
            };
            old_left = parse_count(sides.next());
            new_left = parse_count(sides.next());
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let rewritten = line
            .strip_prefix("--- ")
            .map(|path| ("--- ", format!("{top}.orig/"), path))
            .or_else(|| {
                line.strip_prefix("+++ ")
                    .map(|path| ("+++ ", format!("{top}/"), path))
            });
        match rewritten {
            Some((kind, prefix, path)) => {
                let path = path.split('\t').next().unwrap_or(path);
                if path == "/dev/null" {
                    out.push_str(&format!("{kind}{path}\n"));
                } else {
                    let stripped = path.split('/').skip(level).collect::<Vec<_>>().join("/");
                    out.push_str(&format!("{kind}{prefix}{stripped}\n"));
                }
            }
            None => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

fn deb_overlay(
    root: &Path,
    source_dir: &PosixPath,
    overlays: &[String],
) -> Result<StepOutcome, String> {
    let dir = under_dir(root, source_dir)?;
    let mut moved = Vec::new();
    let mut skipped: Vec<serde_json::Value> = Vec::new();
    for name in overlays {
        let suffix = name.strip_prefix("debian.").unwrap_or(name);
        let judged = (|| -> Result<(PathBuf, PathBuf), String> {
            Ok((
                bare_under(&dir, name)?,
                join_under(&dir, &format!("debian/{suffix}"))?,
            ))
        })();
        let (from, to) = match judged {
            Ok(pair) => pair,
            Err(error) => {
                skipped.push(serde_json::json!({"name": name, "detail": error}));
                continue;
            }
        };
        if is_plain_file(&from) {
            copy_plain(&from, &to, file_mode(&from))?;
            let _ = std::fs::remove_file(&from);
            moved.push(name.clone());
        } else {
            skipped.push(serde_json::json!({
                "name": name,
                "detail": "declared overlay is missing: not a regular file",
            }));
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-overlay",
        "moved": moved,
        "skipped": skipped,
    })))
}

fn deb_linked_sources(
    root: &Path,
    sources_dir: &PosixPath,
    artifact_dir: &PosixPath,
    files: &[String],
) -> Result<StepOutcome, String> {
    let src = under_dir(root, sources_dir)?;
    let dest = under_dir(root, artifact_dir)?;
    let mut linked = Vec::new();
    let mut skipped: Vec<serde_json::Value> = Vec::new();
    for name in files {
        let judged = (|| -> Result<(PathBuf, PathBuf), String> {
            Ok((join_under(&src, name)?, join_under(&dest, name)?))
        })();
        let (from, to) = match judged {
            Ok(pair) => pair,
            Err(error) => {
                skipped.push(serde_json::json!({"name": name, "detail": error}));
                continue;
            }
        };
        if !is_plain_file(&from) {
            skipped.push(serde_json::json!({
                "name": name,
                "detail": "declared source file is missing: not a regular file",
            }));
        } else if to.exists() || std::fs::symlink_metadata(&to).is_ok() {
            skipped.push(serde_json::json!({
                "name": name,
                "detail": "destination already exists; left as found",
            }));
        } else {
            copy_preserving_mtime(&from, &to)?;
            linked.push(name.clone());
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-linked-sources",
        "linked": linked,
        "skipped": skipped,
    })))
}

fn deb_obscpio(
    root: &Path,
    archive_dir: &PosixPath,
    extracted: &PosixPath,
    remove_archive: bool,
) -> Result<StepOutcome, String> {
    let archive = bare_under(&under_dir(root, archive_dir)?, "debian.obscpio")?;
    contained(root, &archive)?;
    if !is_plain_file(&archive) {
        return Err(format!(
            "debian.obscpio {} is not a regular file; refusing to read it",
            archive.display()
        ));
    }
    let bytes = std::fs::read(&archive)
        .map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
    let extracted_dir = under_dir(root, extracted)?;
    let (names, mut notes) = extract_newc(&bytes, &extracted_dir)?;
    // Removal is decided on the physical tree: the
    // plan flag covers the equal-path shape, and an
    // archive directory that is a symlink alias of the
    // extracted tree is the same tree it unpacked over
    // however the plan spelled it.
    let aliased = match (
        std::fs::canonicalize(under_dir(root, archive_dir)?),
        std::fs::canonicalize(&extracted_dir),
    ) {
        (Ok(archive_physical), Ok(extracted_physical)) => archive_physical == extracted_physical,
        _ => false,
    };
    // The record states what actually happened to the
    // archive, not what was declared: a removal that
    // did not happen (not a plain file, remove failed)
    // records false and names why.
    let mut archive_removed = false;
    if remove_archive || aliased {
        if is_plain_file(&archive) {
            match std::fs::remove_file(&archive) {
                Ok(()) => archive_removed = std::fs::symlink_metadata(&archive).is_err(),
                Err(error) => notes.push(format!("debian.obscpio archive not removed: {error}")),
            }
        } else {
            notes.push("debian.obscpio archive not removed: not a plain file".to_owned());
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-obscpio-overlay",
        "files": names,
        "notes": notes,
        "archive_removed": archive_removed,
    })))
}

/// Judge the changelog top entry identity against the
/// `.dsc` source/version and the entry shape dpkg's
/// parser requires: header with distributions and
/// urgency, a body, and a trailer with a parseable
/// date. A prefix match alone validates nothing past
/// the version token.
fn validate_changelog_identity(text: &str, source: &str, version: &str) -> Result<(), String> {
    let prefix = format!("{source} ({version}) ");
    let Some(rest) = text.strip_prefix(&prefix) else {
        return Err(format!(
            "debian/changelog top entry does not name {source} ({version}) from the .dsc; refusing to stamp"
        ));
    };
    let mut lines = rest.lines();
    let header = lines.next().unwrap_or_default();
    let Some((distributions, metadata)) = header.split_once(';') else {
        return Err(
            "debian/changelog top entry header carries no urgency metadata; refusing to stamp"
                .to_owned(),
        );
    };
    if distributions.trim().is_empty()
        || !metadata
            .split(',')
            .any(|field| field.trim().starts_with("urgency="))
    {
        return Err("debian/changelog top entry header is malformed; refusing to stamp".to_owned());
    }
    let mut trailer = None;
    for line in lines {
        if line.starts_with(" -- ") {
            trailer = Some(line);
            break;
        }
        // The next entry header before a trailer means
        // this entry never closed.
        if !line.is_empty() && !line.starts_with([' ', '\t']) {
            return Err(
                "debian/changelog top entry carries no trailer; refusing to stamp".to_owned(),
            );
        }
    }
    let Some(trailer) = trailer else {
        return Err("debian/changelog top entry carries no trailer; refusing to stamp".to_owned());
    };
    let Some((maintainer, date)) = trailer[4..].rsplit_once("  ") else {
        return Err(
            "debian/changelog top entry trailer is malformed; refusing to stamp".to_owned(),
        );
    };
    if maintainer.trim().is_empty() || parse_rfc2822(date.trim()).is_none() {
        return Err(
            "debian/changelog top entry trailer date does not parse; refusing to stamp".to_owned(),
        );
    }
    Ok(())
}

fn deb_stamp(
    root: &Path,
    extracted: &PosixPath,
    source: &str,
    version: &str,
    stamped: &str,
) -> Result<StepOutcome, String> {
    let extracted_dir = under_dir(root, extracted)?;
    let changelog = join_under(&extracted_dir, "debian/changelog")?;
    contained(root, &changelog)?;
    if !is_plain_file(&changelog) {
        return Err(format!(
            "debian/changelog {} is not a regular file; refusing to stamp",
            changelog.display()
        ));
    }
    let text = read_text(&changelog)?;
    validate_changelog_identity(&text, source, version)?;
    let prefix = format!("{source} ({version})");
    let rest = text
        .strip_prefix(&prefix)
        .expect("identity validated the prefix");
    let rewritten = format!("{source} ({stamped}){rest}");
    validate_changelog_identity(&rewritten, source, stamped)?;
    write_plain(&changelog, rewritten.as_bytes(), file_mode(&changelog))?;
    // Verify the stamped result as written before
    // proceeding: a short or swapped write must not
    // ride into the build as the stamped changelog.
    let written = read_text(&changelog)?;
    if written != rewritten {
        return Err("debian/changelog stamp did not land as written; refusing".to_owned());
    }
    validate_changelog_identity(&written, source, stamped)?;
    Ok(record_outcome(serde_json::json!({
        "record": "deb-release-stamp",
        "source": source,
        "version": version,
        "stamped": stamped,
        "applied": true,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        exclusive_temp_dir(&std::env::temp_dir(), name).unwrap()
    }

    #[test]
    fn rfc2822_round_trip_and_changelog_epoch() {
        for epoch in [0, 1_700_000_000, 1_767_225_600] {
            assert_eq!(parse_rfc2822(&format_rfc2822(epoch)), Some(epoch));
        }
        assert_eq!(format_rfc2822(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        let changelog = "hello (1.0-1) unstable; urgency=medium\n\n  * x\n\n -- A U Thor <a@example.org>  Thu, 01 Jan 1970 00:00:00 +0000\n";
        assert_eq!(changelog_epoch(changelog), Some(0));
        assert_eq!(changelog_epoch("no trailer\n"), None);
    }

    #[test]
    fn build_date_pin_rewrites_and_recomputes() {
        let root = temp_root("date-pin");
        let source = root.join("src");
        std::fs::create_dir_all(source.join("debian")).unwrap();
        std::fs::write(
            source.join("debian/changelog"),
            "hello (1.0-1) unstable; urgency=medium\n\n -- A <a@e>  Thu, 01 Jan 1970 00:00:10 +0000\n",
        )
        .unwrap();
        std::fs::write(
            root.join("hello_1.0-1_amd64.buildinfo"),
            "Format: 1.0\nBuild-Date: Wed, 31 Dec 2025 23:59:59 +0000\nEnvironment:\n SOURCE_DATE_EPOCH=\"10\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("hello_1.0-1_amd64.changes"),
            "Format: 1.8\nChecksums-Sha256:\n 0000 1 hello_1.0-1_amd64.buildinfo\nFiles:\n 0000 1 misc optional hello_1.0-1_amd64.buildinfo\n",
        )
        .unwrap();
        let outcome = deb_build_date_pin(
            &root,
            &PosixPath::new("/src").unwrap(),
            &PosixPath::new("/src/debian/changelog").unwrap(),
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            outcome
                .output
                .contains("\"pinned\":\"hello_1.0-1_amd64.buildinfo\"")
        );
        let buildinfo = std::fs::read_to_string(root.join("hello_1.0-1_amd64.buildinfo")).unwrap();
        assert!(buildinfo.contains("Build-Date: Thu, 01 Jan 1970 00:00:10 +0000"));
        let changes = std::fs::read_to_string(root.join("hello_1.0-1_amd64.changes")).unwrap();
        let size = buildinfo.len();
        assert!(changes.contains(&format!(
            " {} {size} hello_1.0-1_amd64.buildinfo\n",
            digest_hex("sha256", buildinfo.as_bytes())
        )));
        assert!(changes.contains(&format!(
            " {} {size} misc optional hello_1.0-1_amd64.buildinfo\n",
            digest_hex("md5", buildinfo.as_bytes())
        )));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn build_date_pin_pair_policy() {
        // Required (dpkg-buildpackage): the pair must be
        // present whole. Optional (build.script): neither
        // is fine, a partial pair never is.
        for (required, files, ok) in [
            (true, vec![], false),
            (true, vec!["a.buildinfo"], false),
            (true, vec!["a.changes"], false),
            (false, vec![], true),
            (false, vec!["a.buildinfo"], false),
            (false, vec!["a.changes"], false),
            (
                false,
                vec!["a.buildinfo", "b.buildinfo", "a.changes"],
                false,
            ),
        ] {
            let root = temp_root("date-pin-policy");
            std::fs::create_dir_all(root.join("src/debian")).unwrap();
            std::fs::write(
                root.join("src/debian/changelog"),
                "hello (1.0-1) unstable; urgency=medium\n\n -- A <a@e>  Thu, 01 Jan 1970 00:00:10 +0000\n",
            )
            .unwrap();
            for file in &files {
                std::fs::write(root.join(file), "x\n").unwrap();
            }
            let result = deb_build_date_pin(
                &root,
                &PosixPath::new("/src").unwrap(),
                &PosixPath::new("/src/debian/changelog").unwrap(),
                required,
                &BTreeMap::new(),
            );
            assert_eq!(result.is_ok(), ok, "{required} {files:?}: {result:?}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn deb_epoch_digest_and_pin_rows_are_exact() {
        // Known-answer digests pin every algorithm arm.
        assert_eq!(
            digest_hex("md5", b"abc"),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            digest_hex("sha1", b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            digest_hex("sha256", b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(digest_hex("other", b"abc"), digest_hex("sha256", b"abc"));

        let root = temp_root("epoch-pin-exact");
        std::fs::create_dir_all(root.join("src/debian")).unwrap();
        std::fs::write(
            root.join("src/debian/changelog"),
            "hello (1.0-1) unstable; urgency=medium\n\n -- A <a@e>  Thu, 01 Jan 1970 00:00:10 +0000\n",
        )
        .unwrap();
        let changelog = PosixPath::new("/src/debian/changelog").unwrap();
        let outcome = deb_epoch(&root, &changelog, &BTreeMap::new()).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("\"record\":\"deb-epoch\""));
        assert!(outcome.output.contains("\"epoch\":10"));
        assert_eq!(
            outcome
                .exported_env
                .get("SOURCE_DATE_EPOCH")
                .map(String::as_str),
            Some("10")
        );
        // A declared epoch wins over the changelog and the
        // disagreement is recorded, not hidden.
        let declared = BTreeMap::from([("SOURCE_DATE_EPOCH".to_owned(), "42".to_owned())]);
        let outcome = deb_epoch(&root, &changelog, &declared).unwrap();
        assert!(outcome.output.contains("\"epoch\":42"));
        assert!(outcome.output.contains("\"epoch_agrees\":false"));
        assert_eq!(
            outcome
                .exported_env
                .get("SOURCE_DATE_EPOCH")
                .map(String::as_str),
            Some("42")
        );

        // A failed op is a recorded step failure: exit 1
        // with the failed record, never a silent success.
        let mut step = Step::new(
            "pin",
            crate::contract::Stage::Build,
            crate::backend::BuildCommand::new("true", Vec::new()).unwrap(),
        );
        step.op = Some(StepOp::DebBuildDatePin {
            source_dir: PosixPath::new("/src").unwrap(),
            changelog: changelog.clone(),
            required: true,
        });
        let outcome = run_op(&step, &root, &BTreeMap::new(), None).unwrap();
        assert_eq!(outcome.exit_code, Some(1));
        assert!(outcome.output.contains("\"status\":\"failed\""));
        assert!(outcome.output.contains("found 0 .buildinfo and 0 .changes"));

        // Pinning recomputes every checksum field as found,
        // counts the rows, leaves short/foreign rows alone,
        // and ignores directories wearing pair suffixes.
        std::fs::create_dir_all(root.join("zzz.buildinfo")).unwrap();
        std::fs::create_dir_all(root.join("zzz.changes")).unwrap();
        std::fs::write(
            root.join("hello.buildinfo"),
            "Format: 1.0\nBuild-Date: Wed, 31 Dec 2025 23:59:59 +0000\n",
        )
        .unwrap();
        std::fs::write(
            root.join("hello.changes"),
            "Format: 1.8\nChecksums-Sha1:\n 0000 1 hello.buildinfo\nChecksums-Sha256:\n comment: pinned\n 0000 1 hello.buildinfo\n 1111 hello.buildinfo\nFiles:\n 0000 1 misc optional hello.buildinfo\n 2222 2 misc optional other.buildinfo\n",
        )
        .unwrap();
        let outcome = deb_build_date_pin(
            &root,
            &PosixPath::new("/src").unwrap(),
            &changelog,
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.output.contains("recomputed 3 checksum rows"));
        let buildinfo = std::fs::read_to_string(root.join("hello.buildinfo")).unwrap();
        let changes = std::fs::read_to_string(root.join("hello.changes")).unwrap();
        // Every rewritten row is exact: recomputed size
        // (not the placeholder 1) and the digest for that
        // field's algorithm (sha1, sha256, md5 for Files).
        let size = buildinfo.len();
        assert_ne!(size, 1);
        // Section-scoped: sha1/sha256 rows share a suffix,
        // so an unscoped contains would survive swapping
        // the field-to-algorithm mapping.
        for (field, algorithm, suffix) in [
            ("Checksums-Sha1", "sha1", "hello.buildinfo"),
            ("Checksums-Sha256", "sha256", "hello.buildinfo"),
            ("Files", "md5", "misc optional hello.buildinfo"),
        ] {
            let row = format!(
                " {} {size} {suffix}\n",
                digest_hex(algorithm, buildinfo.as_bytes())
            );
            let section = changes
                .split(&format!("{field}:\n"))
                .nth(1)
                .unwrap_or_default();
            // Bound at the next field header so each
            // assertion is exact on its own.
            let section = section.split("\nChecksums-").next().unwrap_or_default();
            let section = section.split("\nFiles:").next().unwrap_or_default();
            // Bounding ate the row's trailing newline.
            let section = format!("{section}\n");
            assert!(
                section.starts_with(&row) || section.contains(&format!("\n{row}")),
                "{field} row not exact in:\n{changes}"
            );
        }
        assert!(changes.contains(" comment: pinned\n"));
        assert!(changes.contains(" 1111 hello.buildinfo\n"));
        assert!(changes.contains(" 2222 2 misc optional other.buildinfo\n"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn build_date_pin_no_epoch_pair_policy() {
        // No epoch anywhere: optional+neither and a
        // complete pair (required or not) record the
        // left-as-found note; required+neither or a
        // partial pair fails.
        for (required, files, ok, note) in [
            (
                false,
                vec![],
                true,
                "no epoch declared or derivable; left as found",
            ),
            (
                false,
                vec!["a.buildinfo", "a.changes"],
                true,
                "no epoch declared or derivable; left as found",
            ),
            (
                true,
                vec!["a.buildinfo", "a.changes"],
                true,
                "no epoch declared or derivable; left as found",
            ),
            (true, vec![], false, ""),
            (false, vec!["a.buildinfo"], false, ""),
            (false, vec!["a.changes"], false, ""),
            (true, vec!["a.buildinfo"], false, ""),
            (true, vec!["a.changes"], false, ""),
        ] {
            let root = temp_root("date-pin-no-epoch");
            std::fs::create_dir_all(root.join("src/debian")).unwrap();
            std::fs::write(
                root.join("src/debian/changelog"),
                "hello (1.0-1) unstable\n",
            )
            .unwrap();
            for file in &files {
                std::fs::write(root.join(file), "x\n").unwrap();
            }
            let result = deb_build_date_pin(
                &root,
                &PosixPath::new("/src").unwrap(),
                &PosixPath::new("/src/debian/changelog").unwrap(),
                required,
                &BTreeMap::new(),
            );
            assert_eq!(result.is_ok(), ok, "{required} {files:?}: {result:?}");
            if ok {
                let outcome = result.unwrap();
                assert!(outcome.output.contains(note), "{}", outcome.output);
                assert!(
                    outcome.output.contains("\"pinned\":null"),
                    "{}",
                    outcome.output
                );
                // Left as found means byte-identical.
                for file in &files {
                    assert_eq!(
                        std::fs::read_to_string(root.join(file)).unwrap(),
                        "x\n",
                        "{file} rewritten without an epoch"
                    );
                }
            }
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn write_ar_name_field_boundary() {
        // A 15-byte name carries the `/` terminator; a
        // full-width 16-byte name stands without it.
        let members = [
            ArMember {
                name: "123456789012345".to_owned(),
                mode: 0o100644,
                mtime: 10,
                data: b"x".to_vec(),
            },
            ArMember {
                name: "1234567890123456".to_owned(),
                mode: 0o100644,
                mtime: 10,
                data: b"y".to_vec(),
            },
        ];
        let bytes = write_ar(&members, 10);
        assert_eq!(&bytes[8..24], b"123456789012345/");
        let second = 8 + 60 + 2;
        assert_eq!(&bytes[second..second + 16], b"1234567890123456");
        let parsed = parse_ar(&bytes).unwrap();
        assert_eq!(parsed[0].name, "123456789012345");
        assert_eq!(parsed[1].name, "1234567890123456");
    }

    #[test]
    fn concatenated_gzip_and_tar_members_read_whole() {
        // APK v2 shape: signature, control, and data as
        // separate gzip members, each a tar segment. The
        // payload member must not be dropped.
        let segment = |path: &str, data: &[u8]| {
            write_tar(
                &[TarEntryData {
                    path: path.to_owned(),
                    mode: 0o644,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: data.to_vec(),
                }],
                10,
            )
            .unwrap()
        };
        let mut apk = gzip_bytes(&segment(".SIGN.RSA.key", b"sig"), 9).unwrap();
        apk.extend(gzip_bytes(&segment(".PKGINFO", b"pkgname = hello\n"), 9).unwrap());
        apk.extend(gzip_bytes(&segment("usr/bin/hello", b"payload"), 9).unwrap());
        let plain = gunzip_bytes(&apk).unwrap();
        let entries = read_tar(&plain).unwrap();
        let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, [".SIGN.RSA.key", ".PKGINFO", "usr/bin/hello"]);
        assert_eq!(entries[2].data, b"payload");
        // Expansion is bounded before the whole archive
        // is allocated.
        assert!(gunzip_bytes_bounded(&apk, 16).is_err());
        assert!(gunzip_bytes_bounded(&apk, plain.len() as u64).is_ok());
    }

    #[test]
    fn tar_base256_huge_size_refuses_without_overflow() {
        // A base-256 size at usize::MAX: rounding to
        // 512-byte blocks must refuse as a parse error,
        // never wrap into a small in-bounds length.
        let mut header = [0u8; 512];
        header[..4].copy_from_slice(b"demo");
        header[124] = 0x80;
        header[132..136].copy_from_slice(&[0xff; 4]);
        header[128..132].copy_from_slice(&[0xff; 4]);
        let Err(error) = read_tar(&header) else {
            panic!("huge base-256 size accepted");
        };
        assert!(error.contains("overflows"), "{error}");
    }

    #[test]
    fn deb_stamp_judges_identity_and_verifies() {
        let root = temp_root("deb-stamp");
        std::fs::create_dir_all(root.join("src/debian")).unwrap();
        let changelog = root.join("src/debian/changelog");
        let good = "hello (1.0-1) unstable; urgency=medium\n\n  * x\n\n -- A <a@e>  Thu, 01 Jan 1970 00:00:10 +0000\n";
        std::fs::write(&changelog, good).unwrap();
        // Mismatched source/version refuses, never a
        // successful applied:false.
        assert!(
            deb_stamp(
                &root,
                &PosixPath::new("/src").unwrap(),
                "other",
                "1.0-1",
                "1.0-2"
            )
            .is_err()
        );
        assert!(
            deb_stamp(
                &root,
                &PosixPath::new("/src").unwrap(),
                "hello",
                "9.9",
                "1.0-2"
            )
            .is_err()
        );
        // Matching prefix, malformed rest refuses.
        std::fs::write(&changelog, "hello (1.0-1) unstable\nno trailer\n").unwrap();
        assert!(
            deb_stamp(
                &root,
                &PosixPath::new("/src").unwrap(),
                "hello",
                "1.0-1",
                "1.0-2"
            )
            .is_err()
        );
        // Good identity stamps and verifies as written.
        std::fs::write(&changelog, good).unwrap();
        let outcome = deb_stamp(
            &root,
            &PosixPath::new("/src").unwrap(),
            "hello",
            "1.0-1",
            "1.0-2",
        )
        .unwrap();
        assert!(outcome.output.contains("\"applied\":true"));
        assert!(
            std::fs::read_to_string(&changelog)
                .unwrap()
                .starts_with("hello (1.0-2) unstable; urgency=medium")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deb_transform_format_and_diff_bytes() {
        // Quilt: a conflicting supplied format refuses;
        // a matching one stands. Diff: CRLF, no final
        // newline, and non-UTF-8 bytes round-trip.
        let changelog = "hello (1.0-1) unstable; urgency=medium\n\n  * x\n\n -- A <a@e>  Thu, 01 Jan 1970 00:00:10 +0000\n";
        let make = |format: &str, supplied: Option<&str>, extra: &[u8]| {
            let root = temp_root("deb-transform-bytes");
            let src = root.join("SOURCES");
            let build = root.join("BUILD");
            let out = build.join("deb-transform");
            std::fs::create_dir_all(&src).unwrap();
            std::fs::create_dir_all(&out).unwrap();
            let mut entries = vec![
                TarEntryData {
                    path: "hello-1.0/debian/changelog".to_owned(),
                    mode: 0o644,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: changelog.as_bytes().to_vec(),
                },
                TarEntryData {
                    path: "hello-1.0/debian/control".to_owned(),
                    mode: 0o644,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: b"Source: hello\n".to_vec(),
                },
                TarEntryData {
                    path: "hello-1.0/data.bin".to_owned(),
                    mode: 0o644,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: extra.to_vec(),
                },
            ];
            if let Some(supplied) = supplied {
                entries.push(TarEntryData {
                    path: "hello-1.0/debian/source/format".to_owned(),
                    mode: 0o644,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: supplied.as_bytes().to_vec(),
                });
            }
            let tar = write_tar(&entries, 10).unwrap();
            std::fs::write(src.join("hello.tar.gz"), gzip_bytes(&tar, 9).unwrap()).unwrap();
            std::fs::write(
                out.join("manifest"),
                format!(
                    "format\t{format}\nsource\thello\nversion\t1.0-1\ntar\thello.tar.gz\norig\thello_1.0.orig.tar.gz\nartifact\thello_1.0-1.diff.gz\ndsc\thello_1.0-1.dsc\nchangelog\tnone\n"
                ),
            )
            .unwrap();
            std::fs::write(out.join("hello_1.0-1.dsc"), "Format: 1.0\nSource: hello\n").unwrap();
            (root, out)
        };
        let run = |root: &Path| {
            deb_transform(
                root,
                &PosixPath::new("/SOURCES").unwrap(),
                &PosixPath::new("/BUILD").unwrap(),
                &BTreeMap::new(),
            )
        };
        let (root, _out) = make("quilt", Some("1.0\n"), b"x\n");
        let error = run(&root).unwrap_err();
        assert!(error.contains("conflicts"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
        let (root, _out) = make("quilt", Some("3.0 (quilt)\n"), b"x\n");
        assert!(run(&root).is_ok());
        let _ = std::fs::remove_dir_all(&root);
        // The 1.0 diff carries the exact bytes: applying
        // its +/- lines reproduces CRLF, the missing
        // final newline marker, and non-UTF-8 content.
        let payload: &[u8] = b"line one\r\n\xff\xfe binary\r\nlast no newline";
        let (root, out) = make("diff", None, b"old\r\n");
        // Orig tree differs from staging only through
        // the changelog rewrite; plant the payload as a
        // provided file so the diff must carry it whole.
        std::fs::write(root.join("SOURCES/data.bin"), payload).unwrap();
        let manifest = std::fs::read_to_string(out.join("manifest")).unwrap();
        std::fs::write(out.join("manifest"), format!("{manifest}file\tdata.bin\n")).unwrap();
        run(&root).unwrap();
        let diff = gunzip_bytes(&std::fs::read(out.join("hello_1.0-1.diff.gz")).unwrap()).unwrap();
        assert!(
            diff.windows(b"+line one\r\n".len())
                .any(|window| window == b"+line one\r\n")
                && diff
                    .windows(b"+\xff\xfe binary\r\n".len())
                    .any(|window| window == b"+\xff\xfe binary\r\n")
                && diff
                    .windows(b"+last no newline".len())
                    .any(|window| window == b"+last no newline"),
            "diff lost exact bytes: {:?}",
            String::from_utf8_lossy(&diff)
        );
        assert!(
            diff.windows(b"No newline at end of file".len())
                .any(|window| window == b"No newline at end of file"),
            "diff lacks the no-newline marker"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deb_linked_sources_preserve_mtime() {
        let root = temp_root("linked-sources");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("out")).unwrap();
        let dsc = root.join("src/hello_1.0-1.dsc");
        std::fs::write(&dsc, "Format: 3.0 (quilt)\n").unwrap();
        let fixed = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_234_567);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&dsc)
            .unwrap()
            .set_modified(fixed)
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dsc, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        deb_linked_sources(
            &root,
            &PosixPath::new("/src").unwrap(),
            &PosixPath::new("/out").unwrap(),
            &["hello_1.0-1.dsc".to_owned()],
        )
        .unwrap();
        let copied = std::fs::metadata(root.join("out/hello_1.0-1.dsc"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(copied, fixed);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn baselibs_repackages_control() {
        let root = temp_root("baselibs");
        std::fs::create_dir_all(root.join("src/debian")).unwrap();
        std::fs::write(
            root.join("src/debian/changelog"),
            "hello (1.0-1) unstable; urgency=medium\n\n -- A <a@e>  Thu, 01 Jan 1970 00:00:10 +0000\n",
        )
        .unwrap();
        let control = write_tar(
            &[
                TarEntryData {
                    path: "./control".to_owned(),
                    mode: 0o644,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: b"Package: libhello-devel\nVersion: 1.0-1\nArchitecture: amd64\nDepends: libc6\nDescription: x\n".to_vec(),
                },
                TarEntryData {
                    path: "./postinst".to_owned(),
                    mode: 0o755,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: b"#!/bin/sh\n".to_vec(),
                },
            ],
            10,
        )
        .unwrap();
        let deb = write_ar(
            &[
                ArMember {
                    name: "debian-binary".to_owned(),
                    mode: 0o100644,
                    mtime: 5,
                    data: b"2.0\n".to_vec(),
                },
                ArMember {
                    name: "control.tar.gz".to_owned(),
                    mode: 0o100644,
                    mtime: 5,
                    data: gzip_bytes(&control, 9).unwrap(),
                },
                ArMember {
                    name: "data.tar.gz".to_owned(),
                    mode: 0o100644,
                    mtime: 5,
                    data: gzip_bytes(&write_tar(&[], 10).unwrap(), 9).unwrap(),
                },
            ],
            10,
        );
        std::fs::write(root.join("libhello-devel_1.0-1_amd64.deb"), deb).unwrap();
        let outcome = deb_baselibs(
            &root,
            &PosixPath::root(),
            &PosixPath::new("/src/debian/changelog").unwrap(),
            &[crate::install::BaselibsPairOp {
                package: "libhello-devel".to_owned(),
                arch: "amd64".to_owned(),
                targetarch: "i386".to_owned(),
                targettype: "32bit".to_owned(),
            }],
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            outcome.output.contains("\"status\":\"generated\""),
            "{}",
            outcome.output
        );
        let generated = std::fs::read(root.join("libhello-devel-32bit_1.0-1_i386.deb")).unwrap();
        let members = parse_ar(&generated).unwrap();
        let control = members
            .iter()
            .find(|member| member.name.starts_with("control.tar"))
            .unwrap();
        let entries = read_tar(&gunzip_bytes(&control.data).unwrap()).unwrap();
        assert!(
            entries
                .iter()
                .all(|entry| !entry.path.ends_with("postinst"))
        );
        let text = String::from_utf8_lossy(
            &entries
                .iter()
                .find(|entry| entry.path.ends_with("control"))
                .unwrap()
                .data,
        )
        .into_owned();
        assert!(text.contains("Package: libhello-devel-32bit"));
        assert!(text.contains("Architecture: i386"));
        assert!(text.contains("Depends: libhello-devel = 1.0-1"));
        assert!(!text.contains("libc6"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn apk_record_refuses_overrides_and_pigz() {
        let root = temp_root("apk-record");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::write(root.join("etc/abuild.conf"), "TZ=Europe/Prague\n").unwrap();
        std::fs::write(root.join("usr/bin/pigz"), b"x").unwrap();
        let env = BTreeMap::from([
            ("SOURCE_DATE_EPOCH".to_owned(), "10".to_owned()),
            ("TZ".to_owned(), "UTC".to_owned()),
        ]);
        let error = apk_repro_record(&root, &PosixPath::root(), &env).unwrap_err();
        assert!(error.contains("TZ=Europe/Prague"), "{error}");
        std::fs::write(root.join("etc/abuild.conf"), "TZ=UTC\n").unwrap();
        let error = apk_repro_record(&root, &PosixPath::root(), &env).unwrap_err();
        assert!(error.contains("pigz"), "{error}");
        std::fs::remove_file(root.join("usr/bin/pigz")).unwrap();
        let outcome = apk_repro_record(&root, &PosixPath::root(), &env).unwrap();
        assert!(outcome.output.contains("\"agrees\":true"));
        assert!(
            outcome.output.contains("\"pigz\":null"),
            "{}",
            outcome.output
        );
        // Non-UTF-8 config beside absent optional configs refuses.
        std::fs::write(root.join("etc/abuild.conf"), b"TZ=Europe/Prague\n# \xff\n").unwrap();
        let error = apk_repro_record(&root, &PosixPath::root(), &env).unwrap_err();
        assert!(error.contains("cannot read"), "{error}");
        assert!(error.contains("abuild.conf"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn baselibs_missing_declared_pair_records_missing_by_name() {
        let root = temp_root("baselibs-missing");
        std::fs::create_dir_all(root.join("src/debian")).unwrap();
        std::fs::write(
            root.join("src/debian/changelog"),
            "hello (1.0-1) unstable; urgency=medium\n\n -- A <a@e>  Thu, 01 Jan 1970 00:00:10 +0000\n",
        )
        .unwrap();
        let outcome = deb_baselibs(
            &root,
            &PosixPath::root(),
            &PosixPath::new("/src/debian/changelog").unwrap(),
            &[crate::install::BaselibsPairOp {
                package: "libhello".to_owned(),
                arch: "amd64".to_owned(),
                targetarch: "i386".to_owned(),
                targettype: "32bit".to_owned(),
            }],
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            outcome.output.contains("\"status\":\"missing\""),
            "{}",
            outcome.output
        );
        assert!(
            outcome.output.contains("libhello_*_amd64.deb"),
            "{}",
            outcome.output
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn origtar_failure_preserves_the_only_copy() {
        let root = temp_root("origtar-preserve");
        let source = root.join("src");
        std::fs::create_dir_all(source.join("build.origtar")).unwrap();
        std::fs::write(source.join("build.origtar/hello.tar"), b"tar").unwrap();
        // Output already exists: export fails, the
        // directory and its tarball stay.
        std::fs::write(root.join("hello.tar.gz"), b"old").unwrap();
        let outcome = deb_origtar(
            &root,
            &PosixPath::new("/src").unwrap(),
            &[crate::install::OrigtarEntryOp {
                tar: "hello.tar".to_owned(),
                delta: None,
                output: "hello.tar.gz".to_owned(),
            }],
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(outcome.output.contains("failed:"), "{}", outcome.output);
        assert!(
            outcome.output.contains("\"build_origtar_removed\":false"),
            "{}",
            outcome.output
        );
        assert!(source.join("build.origtar/hello.tar").is_file());
        assert_eq!(std::fs::read(root.join("hello.tar.gz")).unwrap(), b"old");
        // A declared tarball that is absent records
        // missing by name and also preserves.
        let outcome = deb_origtar(
            &root,
            &PosixPath::new("/src").unwrap(),
            &[crate::install::OrigtarEntryOp {
                tar: "absent.tar".to_owned(),
                delta: Some("absent.tar.gz.delta".to_owned()),
                output: "absent.tar.gz".to_owned(),
            }],
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            outcome
                .output
                .contains("declared tarball absent.tar is missing"),
            "{}",
            outcome.output
        );
        assert!(source.join("build.origtar/hello.tar").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tar_extraction_records_divergence() {
        let root = temp_root("tar-divergence");
        let dest = root.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let entry = |path: &str, kind: tar::EntryType, mode: u32| TarEntryData {
            path: path.to_owned(),
            mode,
            mtime: 5,
            kind,
            link: None,
            data: b"x".to_vec(),
        };
        let entries = vec![
            entry("plain", tar::EntryType::Regular, 0o644),
            entry("plain", tar::EntryType::Regular, 0o644),
            entry("../escape", tar::EntryType::Regular, 0o644),
            entry("/absolute", tar::EntryType::Regular, 0o644),
            entry("fifo", tar::EntryType::Fifo, 0o644),
            entry("suid", tar::EntryType::Regular, 0o4755),
        ];
        // Bootstrap shape: skip and record. Deb shape:
        // the same escape refuses naming the divergence.
        assert!(
            extract_tar_entries(&entries, &dest)
                .unwrap_err()
                .contains("escapes the destination")
        );
        let (extracted, notes) = extract_tar_entries_mode(&entries, &dest, true, false).unwrap();
        assert_eq!(extracted, 3);
        let joined = notes.join("\n");
        assert!(joined.contains("duplicate member plain"), "{joined}");
        assert!(joined.contains("../escape"), "{joined}");
        assert!(joined.contains("/absolute"), "{joined}");
        assert!(joined.contains("special member fifo"), "{joined}");
        assert!(joined.contains("special mode 4000 stripped"), "{joined}");
        assert!(!root.join("escape").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn tar_recreation_preserves_mtimes_and_hardlinks() {
        let root = temp_root("tar-faithful");
        let dest = root.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let entry = |path: &str,
                     kind: tar::EntryType,
                     mode: u32,
                     mtime: u64,
                     link: Option<&str>,
                     data: &[u8]| TarEntryData {
            path: path.to_owned(),
            mode,
            mtime,
            kind,
            link: link.map(str::to_owned),
            data: data.to_vec(),
        };
        let entries = vec![
            entry("top/", tar::EntryType::Directory, 0o755, 100, None, b""),
            entry(
                "top/file",
                tar::EntryType::Regular,
                0o644,
                200,
                None,
                b"data",
            ),
            entry(
                "top/alias",
                tar::EntryType::Link,
                0o644,
                200,
                Some("top/file"),
                b"",
            ),
            entry(
                "top/link",
                tar::EntryType::Symlink,
                0o777,
                300,
                Some("file"),
                b"",
            ),
        ];
        let (extracted, notes) = extract_tar_entries(&entries, &dest).unwrap();
        assert_eq!(extracted, 4);
        assert!(notes.is_empty(), "{notes:?}");
        // The recreated set carries the member mtimes
        // and the hardlink as a link member naming the
        // first file, not a second copy.
        let mut recreated = Vec::new();
        collect_tree(&dest.join("top"), Path::new("top"), &mut recreated).unwrap();
        let by_path: BTreeMap<&str, &TarEntryData> = recreated
            .iter()
            .map(|entry| (entry.path.as_str(), entry))
            .collect();
        assert_eq!(by_path["top/file"].mtime, 200);
        assert_eq!(by_path["top/alias"].mtime, 200);
        // One name collects as the regular member, the
        // other as a link naming it; which is first is
        // the walk's order, the shared inode is not.
        let links: Vec<(&str, &str)> = recreated
            .iter()
            .filter(|entry| entry.kind == tar::EntryType::Link)
            .map(|entry| (entry.path.as_str(), entry.link.as_deref().unwrap()))
            .collect();
        assert_eq!(links.len(), 1, "{links:?}");
        assert!(
            links[0] == ("top/alias", "top/file") || links[0] == ("top/file", "top/alias"),
            "{links:?}"
        );
        assert_eq!(by_path["top/link"].kind, tar::EntryType::Symlink);
        assert_eq!(by_path["top/link"].mtime, 300);
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(dest.join("top")).unwrap().mtime(),
            100,
            "directory mtime stamped after its children landed"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn obscpio_archive_removed_records_what_happened() {
        let root = temp_root("obscpio-removed");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("out")).unwrap();
        // One regular member plus the trailer, newc shape.
        let member = |name: &str, mode: u32, data: &[u8]| {
            let mut bytes = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1,
                mode,
                0,
                0,
                1,
                0,
                data.len(),
                0,
                0,
                0,
                0,
                name.len() + 1,
                0
            )
            .into_bytes();
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
            while bytes.len() % 4 != 0 {
                bytes.push(0);
            }
            bytes.extend_from_slice(data);
            while bytes.len() % 4 != 0 {
                bytes.push(0);
            }
            bytes
        };
        let mut archive = member("debian/control", 0o100644, b"Source: x\n");
        archive.extend(member("TRAILER!!!", 0, b""));
        // A symlinked archive is not a plain file: the
        // declared removal does not happen and the
        // record says so instead of echoing the flag.
        std::fs::write(root.join("real.obscpio"), &archive).unwrap();
        std::os::unix::fs::symlink(root.join("real.obscpio"), root.join("src/debian.obscpio"))
            .unwrap();
        let error = deb_obscpio(
            &root,
            &PosixPath::new("/src").unwrap(),
            &PosixPath::new("/out").unwrap(),
            true,
        )
        .unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
        assert!(root.join("src/debian.obscpio").exists());
        // A plain archive removes and records true.
        std::fs::remove_file(root.join("src/debian.obscpio")).unwrap();
        std::fs::write(root.join("src/debian.obscpio"), &archive).unwrap();
        let outcome = deb_obscpio(
            &root,
            &PosixPath::new("/src").unwrap(),
            &PosixPath::new("/out").unwrap(),
            true,
        )
        .unwrap();
        assert!(
            outcome.output.contains("\"archive_removed\":true"),
            "{}",
            outcome.output
        );
        assert!(!root.join("src/debian.obscpio").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn ar_full_width_name_keeps_header_sixty_bytes() {
        let members = vec![
            ArMember {
                name: "1234567890123456".to_owned(),
                mode: 0o100644,
                mtime: 42,
                data: b"data".to_vec(),
            },
            ArMember {
                name: "short".to_owned(),
                mode: 0o100644,
                mtime: 42,
                data: b"x".to_vec(),
            },
        ];
        let bytes = write_ar(&members, 100);
        // Global magic plus a 60-byte header per member.
        assert_eq!(&bytes[8 + 16..8 + 28], b"42          ");
        assert_eq!(&bytes[8 + 58..8 + 60], b"`\n");
        let parsed = parse_ar(&bytes).unwrap();
        assert_eq!(parsed.len(), 2);
        // Zero mtime round-trips: no epoch clamp lifts
        // it to 1, with or without a declared epoch.
        let zero = vec![ArMember {
            name: "debian-binary".to_owned(),
            mode: 0o100644,
            mtime: 0,
            data: b"2.0\n".to_vec(),
        }];
        for clamp in [u64::MAX, 100] {
            let parsed = parse_ar(&write_ar(&zero, clamp)).unwrap();
            assert_eq!(parsed[0].mtime, 0, "clamp {clamp}");
        }
        assert_eq!(parsed[0].name, "1234567890123456");
        assert_eq!(parsed[0].data, b"data");
        assert_eq!(parsed[1].name, "short");
        assert_eq!(parsed[1].data, b"x");
    }

    #[test]
    fn tar_top_directories_normalize_dot_slash() {
        let member = |path: &str| TarEntryData {
            path: path.to_owned(),
            mode: 0o644,
            mtime: 0,
            kind: tar::EntryType::Regular,
            link: None,
            data: Vec::new(),
        };
        let members = vec![member("./pkg-1.0/file"), member("./pkg-1.0/other")];
        assert_eq!(tar_top_directories(&members), BTreeSet::from(["pkg-1.0"]));
    }

    #[cfg(unix)]
    #[test]
    fn tool_decompress_streams_past_capture_bound() {
        // A member expanding past the 64 MiB diagnostic
        // capture bound decompresses through the file
        // sink, judged against the archive bound.
        if std::process::Command::new("xz")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .status()
            .is_err()
        {
            return;
        }
        let plain = vec![0u8; 65 * 1024 * 1024];
        let mut child = std::process::Command::new("xz")
            .args(["-c", "-0"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write as _;
            child.stdin.take().unwrap().write_all(&plain).unwrap();
        }
        let compressed = child.wait_with_output().unwrap().stdout;
        let expanded = tool_decompress("xz", &compressed, &BTreeMap::new()).unwrap();
        assert_eq!(expanded.len(), plain.len());
    }

    #[cfg(unix)]
    #[test]
    fn write_plain_replaces_symlink_never_writes_through() {
        let root = temp_root("write-symlink");
        let outside = root.join("outside");
        std::fs::write(&outside, b"old").unwrap();
        let dest = root.join("dest");
        std::os::unix::fs::symlink(&outside, &dest).unwrap();
        write_plain(&dest, b"new", 0o644).unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"old");
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert!(
            !std::fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn deb_transform_stale_artifact_is_never_generated() {
        // An empty diff writes no artifact: a planted
        // symlink at the artifact name (and a stale plain
        // copy beside the build tree) is not claimed,
        // checksummed, or copied as this run's output.
        let root = temp_root("deb-stale-artifact");
        let outside = temp_root("deb-stale-outside");
        std::fs::write(outside.join("secret"), b"outside").unwrap();
        let src = root.join("SOURCES");
        let build = root.join("BUILD");
        let out = build.join("deb-transform");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        let changelog = "hello (1.0-1) unstable; urgency=medium\n\n  * x\n\n -- A <a@e>  Thu, 01 Jan 1970 00:00:10 +0000\n";
        let tar = write_tar(
            &[
                TarEntryData {
                    path: "hello-1.0/debian/changelog".to_owned(),
                    mode: 0o644,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: changelog.as_bytes().to_vec(),
                },
                TarEntryData {
                    path: "hello-1.0/debian/control".to_owned(),
                    mode: 0o644,
                    mtime: 5,
                    kind: tar::EntryType::Regular,
                    link: None,
                    data: b"Source: hello\n".to_vec(),
                },
            ],
            10,
        )
        .unwrap();
        std::fs::write(src.join("hello.tar.gz"), gzip_bytes(&tar, 9).unwrap()).unwrap();
        std::fs::write(
            out.join("manifest"),
            "format\tdiff\nsource\thello\nversion\t1.0-1\ntar\thello.tar.gz\norig\thello_1.0.orig.tar.gz\nartifact\thello_1.0-1.diff.gz\ndsc\thello_1.0-1.dsc\nchangelog\tnone\n",
        )
        .unwrap();
        std::fs::write(out.join("hello_1.0-1.dsc"), "Format: 1.0\nSource: hello\n").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), out.join("hello_1.0-1.diff.gz"))
            .unwrap();
        std::fs::write(build.join("hello_1.0-1.diff.gz"), b"stale").unwrap();
        let outcome = deb_transform(
            &root,
            &PosixPath::new("/SOURCES").unwrap(),
            &PosixPath::new("/BUILD").unwrap(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            outcome
                .output
                .contains("\"generated\":[\"hello_1.0.orig.tar.gz\"]"),
            "{}",
            outcome.output
        );
        let dsc = std::fs::read_to_string(out.join("hello_1.0-1.dsc")).unwrap();
        assert!(!dsc.contains("diff.gz"), "{dsc}");
        assert!(dsc.contains("hello_1.0.orig.tar.gz"), "{dsc}");
        assert!(!out.join("hello_1.0-1.diff.gz").exists());
        assert!(!build.join("hello_1.0-1.diff.gz").exists());
        assert!(build.join("hello_1.0.orig.tar.gz").is_file());
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"outside");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn final_component_directory_symlink_escapes_refuse() {
        let root = temp_root("final-link");
        let outside = temp_root("final-link-outside");
        std::fs::write(outside.join("secret"), b"outside").unwrap();
        // Tar destination is a directory symlink out.
        let tar = write_tar(
            &[TarEntryData {
                path: "plain".to_owned(),
                mode: 0o644,
                mtime: 5,
                kind: tar::EntryType::Regular,
                link: None,
                data: b"x".to_vec(),
            }],
            10,
        )
        .unwrap();
        std::fs::write(root.join("a.tar"), tar).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("dest")).unwrap();
        let error = tar_extract(
            &root,
            "test",
            &PosixPath::new("/a.tar").unwrap(),
            &PosixPath::new("/dest").unwrap(),
            &[],
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(error.contains("resolves outside"), "{error}");
        assert!(!outside.join("plain").exists());
        // Obscpio extracted tree is a directory symlink out.
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/debian.obscpio"), b"070701").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("tree")).unwrap();
        let error = deb_obscpio(
            &root,
            &PosixPath::new("/src").unwrap(),
            &PosixPath::new("/tree").unwrap(),
            false,
        )
        .unwrap_err();
        assert!(error.contains("resolves outside"), "{error}");
        // Apk config symlink out is unjudged: refused,
        // never read through.
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(outside.join("abuild.conf"), "TZ=Outside/Zone\n").unwrap();
        std::os::unix::fs::symlink(outside.join("abuild.conf"), root.join("etc/abuild.conf"))
            .unwrap();
        std::fs::create_dir_all(root.join("recipe")).unwrap();
        let error = apk_repro_record(&root, &PosixPath::new("/recipe").unwrap(), &BTreeMap::new())
            .unwrap_err();
        assert!(!error.contains("Outside/Zone"), "{error}");
        assert!(error.contains("unjudged"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn tar_extract_bad_second_segment_preserves_destination() {
        let root = temp_root("tar-bad-second");
        let dest = root.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("keep.txt"), b"old").unwrap();
        let member = |path: &str, data: &[u8]| TarEntryData {
            path: path.to_owned(),
            mode: 0o644,
            mtime: 5,
            kind: tar::EntryType::Regular,
            link: None,
            data: data.to_vec(),
        };
        // Valid first segment, then a second segment
        // whose header checksum no longer matches its
        // contents: the archive is malformed as a whole
        // and nothing from the first segment may land.
        let mut archive =
            write_tar(&[member("keep.txt", b"new"), member("added.txt", b"x")], 10).unwrap();
        let mut second = write_tar(&[member("later.txt", b"y")], 10).unwrap();
        second[0] ^= 0xff;
        archive.extend(second);
        std::fs::write(root.join("a.tar"), archive).unwrap();
        let error = tar_extract(
            &root,
            "test",
            &PosixPath::new("/a.tar").unwrap(),
            &PosixPath::new("/dest").unwrap(),
            &[],
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert!(!error.is_empty(), "{error}");
        assert_eq!(std::fs::read(dest.join("keep.txt")).unwrap(), b"old");
        assert!(!dest.join("added.txt").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn beside_source_at_root_stays_in_root() {
        let root = temp_root("beside-root");
        std::fs::create_dir_all(root.join("build.origtar")).unwrap();
        std::fs::write(root.join("build.origtar/hello.tar"), b"tar").unwrap();
        let outcome = deb_origtar(
            &root,
            &PosixPath::root(),
            &[crate::install::OrigtarEntryOp {
                tar: "hello.tar".to_owned(),
                delta: None,
                output: "hello.tar.gz".to_owned(),
            }],
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            outcome.output.contains("exported gzipped"),
            "{}",
            outcome.output
        );
        assert!(root.join("hello.tar.gz").is_file());
        assert!(!root.parent().unwrap().join("hello.tar.gz").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn origtar_zero_and_undeclared_preserve() {
        let root = temp_root("origtar-undeclared");
        let source = root.join("src");
        std::fs::create_dir_all(source.join("build.origtar")).unwrap();
        std::fs::write(source.join("build.origtar/hello.tar"), b"tar").unwrap();
        std::fs::write(source.join("build.origtar/extra.tar"), b"extra").unwrap();
        // Zero declared entries delete nothing.
        let outcome = deb_origtar(
            &root,
            &PosixPath::new("/src").unwrap(),
            &[],
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            outcome.output.contains("\"build_origtar_removed\":false"),
            "{}",
            outcome.output
        );
        assert!(source.join("build.origtar/hello.tar").is_file());
        // A successful declared export still preserves
        // the undeclared file beside it.
        let outcome = deb_origtar(
            &root,
            &PosixPath::new("/src").unwrap(),
            &[crate::install::OrigtarEntryOp {
                tar: "hello.tar".to_owned(),
                delta: None,
                output: "hello.tar.gz".to_owned(),
            }],
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(
            outcome.output.contains("exported gzipped"),
            "{}",
            outcome.output
        );
        assert!(
            outcome
                .output
                .contains("\"build_origtar_undeclared\":[\"extra.tar\"]"),
            "{}",
            outcome.output
        );
        assert!(source.join("build.origtar/extra.tar").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cpio_zero_name_size_refuses_without_panic() {
        let root = temp_root("cpio-zero-name");
        // newc header with name_size 0.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"070701");
        for field in [0u32, 0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0] {
            bytes.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        assert_eq!(bytes.len(), 110);
        let error = extract_newc(&bytes, &root).unwrap_err();
        assert!(error.contains("name size 0"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn zip_extraction_contains_members() {
        fn zip_bytes(members: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            let options = zip::write::SimpleFileOptions::default();
            for (name, link, data) in members {
                if let Some(target) = link {
                    writer.add_symlink(*name, *target, options).unwrap();
                } else {
                    writer.start_file(*name, options).unwrap();
                    writer.write_all(data).unwrap();
                }
            }
            writer.finish().unwrap().into_inner()
        }
        let root = temp_root("zip-contains");
        let outside = temp_root("zip-outside");
        // Escape member refuses.
        let bytes = zip_bytes(&[("../escape", None, b"x")]);
        assert!(extract_zip(&bytes, &root).is_err());
        assert!(!root.parent().unwrap().join("escape").exists());
        // Symlink member then a file through it refuses
        // and writes nothing outside.
        let bytes = zip_bytes(&[
            ("link", Some(outside.to_str().unwrap()), b""),
            ("link/planted", None, b"x"),
        ]);
        let error = extract_zip(&bytes, &root).unwrap_err();
        assert!(error.contains("traverses a symlink"), "{error}");
        assert!(!outside.join("planted").exists());
        // Plain members extract.
        let bytes = zip_bytes(&[("tree/file", None, b"data")]);
        extract_zip(&bytes, &root).unwrap();
        assert_eq!(std::fs::read(root.join("tree/file")).unwrap(), b"data");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn zip_and_cpio_extraction_preserve_member_mtimes() {
        use std::os::unix::fs::MetadataExt;
        // 2020-01-02 12:00:00 UTC.
        let epoch = 1_577_966_400i64;
        let root = temp_root("zip-mtime");
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .last_modified_time(zip::DateTime::from_date_and_time(2020, 1, 2, 12, 0, 0).unwrap());
        writer.add_directory("tree/", options).unwrap();
        writer.start_file("tree/old.txt", options).unwrap();
        writer.write_all(b"old\n").unwrap();
        writer.add_symlink("tree/link", "old.txt", options).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        extract_zip(&bytes, &root).unwrap();
        for member in ["tree", "tree/old.txt", "tree/link"] {
            assert_eq!(
                std::fs::symlink_metadata(root.join(member))
                    .unwrap()
                    .mtime(),
                epoch,
                "zip member {member} mtime"
            );
        }
        let _ = std::fs::remove_dir_all(&root);

        // The extended timestamp extra field (epoch
        // seconds) wins over the DOS date/time.
        let root = temp_root("zip-mtime-extended");
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let mut options = zip::write::FullFileOptions::default()
            .last_modified_time(zip::DateTime::from_date_and_time(2026, 12, 28, 12, 0, 0).unwrap());
        let mut extra = vec![1u8];
        extra.extend_from_slice(&(epoch as u32).to_le_bytes());
        options.add_extra_field(0x5455, &extra, false).unwrap();
        writer.start_file("old.txt", options).unwrap();
        writer.write_all(b"old\n").unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        extract_zip(&bytes, &root).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(root.join("old.txt"))
                .unwrap()
                .mtime(),
            epoch,
            "extended timestamp wins over DOS date/time"
        );
        let _ = std::fs::remove_dir_all(&root);

        let root = temp_root("cpio-mtime");
        let member = |name: &str, mode: u32, data: &[u8]| {
            let mut bytes = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                1,
                mode,
                0,
                0,
                1,
                epoch,
                data.len(),
                0,
                0,
                0,
                0,
                name.len() + 1,
                0
            )
            .into_bytes();
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
            while bytes.len() % 4 != 0 {
                bytes.push(0);
            }
            bytes.extend_from_slice(data);
            while bytes.len() % 4 != 0 {
                bytes.push(0);
            }
            bytes
        };
        let mut archive = member("debian", 0o040755, b"");
        archive.extend(member("debian/control", 0o100644, b"Source: x\n"));
        archive.extend(member("TRAILER!!!", 0, b""));
        let (names, notes) = extract_newc(&archive, &root).unwrap();
        assert_eq!(names, ["debian/control"]);
        assert!(notes.is_empty(), "{notes:?}");
        for member in ["debian", "debian/control"] {
            assert_eq!(
                std::fs::symlink_metadata(root.join(member))
                    .unwrap()
                    .mtime(),
                epoch,
                "cpio member {member} mtime"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }
    #[cfg(unix)]
    #[test]
    fn stamp_does_not_write_through_replaced_parent() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // A file member, then a symlink member replacing
        // its parent directory: the deferred stamp for
        // the file must not land on the outside file the
        // link now names, and the queued directory stamp
        // must not restamp the link (or chmod through
        // it). Strict extraction refuses; the bootstrap
        // shape skips the stale stamp and records it.
        let outside = temp_root("stamp-escape-outside");
        std::fs::write(outside.join("x"), b"outside").unwrap();
        set_member_mtime(&outside.join("x"), 1_700_000_000).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o700)).unwrap();
        let outside_mtime = || {
            std::fs::symlink_metadata(outside.join("x"))
                .unwrap()
                .mtime()
        };
        let outside_mode = || {
            std::fs::symlink_metadata(&outside)
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };

        let root = temp_root("stamp-escape-zip");
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .last_modified_time(zip::DateTime::from_date_and_time(2020, 1, 2, 12, 0, 0).unwrap());
        let link_options = zip::write::SimpleFileOptions::default()
            .last_modified_time(zip::DateTime::from_date_and_time(2021, 1, 1, 0, 0, 0).unwrap());
        writer.add_directory("tree/", options).unwrap();
        writer.start_file("tree/x", options).unwrap();
        writer.write_all(b"inside").unwrap();
        writer
            .add_symlink("tree", outside.to_str().unwrap(), link_options)
            .unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let error = extract_zip(&bytes, &root).unwrap_err();
        assert!(error.contains("traverses a symlink"), "{error}");
        assert_eq!(outside_mtime(), 1_700_000_000, "zip stamp escaped");
        assert_eq!(
            std::fs::symlink_metadata(root.join("tree"))
                .unwrap()
                .mtime(),
            1_609_459_200,
            "directory stamp restamped the link"
        );
        let _ = std::fs::remove_dir_all(&root);

        let entry =
            |path: &str, kind: tar::EntryType, mode: u32, mtime: u64, link: Option<&str>| {
                TarEntryData {
                    path: path.to_owned(),
                    mode,
                    mtime,
                    kind,
                    link: link.map(str::to_owned),
                    data: b"inside".to_vec(),
                }
            };
        let entries = vec![
            entry("tree/", tar::EntryType::Directory, 0o755, 100, None),
            entry("tree/x", tar::EntryType::Regular, 0o644, 200, None),
            entry(
                "tree",
                tar::EntryType::Symlink,
                0o777,
                300,
                Some(outside.to_str().unwrap()),
            ),
        ];
        let root = temp_root("stamp-escape-tar");
        let error = extract_tar_entries(&entries, &root).unwrap_err();
        assert!(error.contains("traverses a symlink"), "{error}");
        assert_eq!(outside_mtime(), 1_700_000_000, "tar stamp escaped");
        assert_eq!(outside_mode(), 0o700, "tar directory mode escaped");
        assert_eq!(
            std::fs::symlink_metadata(root.join("tree"))
                .unwrap()
                .mtime(),
            300,
            "directory stamp restamped the link"
        );
        let _ = std::fs::remove_dir_all(&root);

        let root = temp_root("stamp-escape-tar-bootstrap");
        let (_, notes) = extract_tar_entries_mode(&entries, &root, true, false).unwrap();
        assert!(
            notes.join("\n").contains("traverses a symlink"),
            "{notes:?}"
        );
        assert_eq!(outside_mtime(), 1_700_000_000, "tar stamp escaped");
        assert_eq!(outside_mode(), 0o700, "tar directory mode escaped");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn zip_member_mtime_edges() {
        use std::os::unix::fs::MetadataExt as _;
        // 2020-01-02 12:00:00 UTC and 2021-01-01 UTC.
        let epoch = 1_577_966_400i64;
        let later = 1_609_459_200i64;
        let dos = |year: u16, month: u8, day: u8, hour: u8| {
            zip::write::FullFileOptions::default().last_modified_time(
                zip::DateTime::from_date_and_time(year, month, day, hour, 0, 0).unwrap(),
            )
        };
        let one_file = |options: zip::write::FullFileOptions| {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer.start_file("old.txt", options).unwrap();
            writer.write_all(b"old\n").unwrap();
            writer.finish().unwrap().into_inner()
        };
        let extracted_mtime = |bytes: &[u8], label: &str| {
            let root = temp_root(label);
            extract_zip(bytes, &root).unwrap();
            let mtime = std::fs::symlink_metadata(root.join("old.txt"))
                .unwrap()
                .mtime();
            let _ = std::fs::remove_dir_all(&root);
            mtime
        };
        let ntfs_ticks = |unix: i64| ((unix + 11_644_473_600) as u64) * 10_000_000;

        // The NTFS extra field wins over the DOS date.
        let mut options = dos(2026, 12, 28, 12);
        options = options.with_ntfs_times(ntfs_ticks(epoch), 0, 0).unwrap();
        assert_eq!(
            extracted_mtime(&one_file(options), "zip-mtime-ntfs"),
            epoch,
            "NTFS timestamp wins over DOS date/time"
        );
        // A zero NTFS time declares nothing; DOS stands.
        let mut options = dos(2020, 1, 2, 12);
        options = options.with_ntfs_times(0, 0, 0).unwrap();
        assert_eq!(
            extracted_mtime(&one_file(options), "zip-mtime-ntfs-zero"),
            epoch,
            "zero NTFS timestamp falls back to DOS"
        );
        // A pre-epoch NTFS time clamps to the epoch, as
        // tar members clamp, instead of falling back.
        let mut options = dos(2020, 1, 2, 12);
        options = options
            .with_ntfs_times(ntfs_ticks(-315_619_200), 0, 0)
            .unwrap();
        assert_eq!(
            extracted_mtime(&one_file(options), "zip-mtime-ntfs-pre-epoch"),
            0,
            "pre-epoch NTFS timestamp clamps to the epoch"
        );
        // An extended field without a modification time
        // falls through to NTFS, then to DOS.
        let mut options = dos(2026, 12, 28, 12);
        // Flags only: the central directory carries no
        // modification time in this field.
        let extra = vec![2u8];
        options.add_extra_field(0x5455, &extra, false).unwrap();
        options = options.with_ntfs_times(ntfs_ticks(epoch), 0, 0).unwrap();
        assert_eq!(
            extracted_mtime(&one_file(options), "zip-mtime-extended-no-mod"),
            epoch,
            "extended field without mod_time falls through to NTFS"
        );
        let mut options = dos(2020, 1, 2, 12);
        options.add_extra_field(0x5455, &extra, false).unwrap();
        assert_eq!(
            extracted_mtime(&one_file(options), "zip-mtime-extended-no-mod-dos"),
            epoch,
            "extended field without mod_time falls through to DOS"
        );
        // A zero DOS date/time declares no mtime: the
        // file keeps its extraction time.
        let mut bytes = one_file(dos(2020, 1, 2, 12));
        bytes[10..14].fill(0);
        let central = bytes
            .windows(4)
            .position(|window| window == b"PK\x01\x02")
            .unwrap();
        bytes[central + 12..central + 16].fill(0);
        assert!(
            extracted_mtime(&bytes, "zip-mtime-invalid-dos") > 1_700_000_000,
            "invalid DOS date declares no mtime"
        );
        // Duplicate members extract as found; the last
        // member's stamp wins.
        let root = temp_root("zip-mtime-duplicate");
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer.start_file("dup.txt", dos(2020, 1, 2, 12)).unwrap();
        writer.write_all(b"first").unwrap();
        // The writer refuses duplicate names; rename
        // the second member in place (same length).
        writer.start_file("dup2txt", dos(2021, 1, 1, 0)).unwrap();
        writer.write_all(b"second").unwrap();
        let mut bytes = writer.finish().unwrap().into_inner();
        let mut index = 0;
        while index + 7 <= bytes.len() {
            if &bytes[index..index + 7] == b"dup2txt" {
                bytes[index..index + 7].copy_from_slice(b"dup.txt");
                index += 7;
            } else {
                index += 1;
            }
        }
        extract_zip(&bytes, &root).unwrap();
        assert_eq!(std::fs::read(root.join("dup.txt")).unwrap(), b"second");
        assert_eq!(
            std::fs::symlink_metadata(root.join("dup.txt"))
                .unwrap()
                .mtime(),
            later,
            "duplicate member last stamp wins"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
