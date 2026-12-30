//! Typed step operations: engine logic that used to be
//! embedded shell in backend plans, run in Rust by the
//! executor against the prepared root. Each op emits one
//! machine JSON record line; findings are recorded and
//! the build proceeds as-is, never refused by an op's
//! validation. A genuine inability to produce the op's
//! output (unreadable input, unwritable destination, a
//! format tool failing) is a step failure naming it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::install::{ExecutorError, Step, StepOp, StepOutcome};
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
        } => deb_build_date_pin(root, source_dir, changelog, env),
        StepOp::DebBaselibs {
            artifact_dir,
            changelog,
            pairs,
        } => deb_baselibs(root, artifact_dir, changelog, pairs, env),
        StepOp::DebOrigtar {
            source_dir,
            entries,
        } => deb_origtar(root, source_dir, entries),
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
        } => tar_extract(root, label, archive, dest, excludes),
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
    StepOutcome {
        exit_code: Some(0),
        output: format!("{record}\n"),
        ..StepOutcome::default()
    }
}

fn under(root: &Path, path: &PosixPath) -> PathBuf {
    root.join(path.relative())
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// Write `bytes` to `path` at `mode`, replacing the name
/// through a sibling temp file so a planted symlink at
/// the destination is replaced, never written through.
fn write_plain(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("buildcrab-tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let write = (|| -> std::io::Result<()> {
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(error) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {error}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    }
    std::fs::rename(&tmp, path)
        .map_err(|error| format!("cannot publish {}: {error}", path.display()))
}

fn copy_plain(source: &Path, destination: &Path, mode: u32) -> Result<(), String> {
    let bytes = std::fs::read(source)
        .map_err(|error| format!("cannot read {}: {error}", source.display()))?;
    write_plain(destination, &bytes, mode)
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
    // Days since 1970-01-01, civil calendar arithmetic.
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year.rem_euclid(400);
    let month_prime = (month + 9).rem_euclid(12);
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second
        - sign * (zone_hour * 3600 + zone_minute * 60);
    u64::try_from(seconds).ok()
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
    let (epoch, fields) = effective_epoch(&under(root, changelog), env);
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
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    let (epoch, fields) = effective_epoch(&under(root, changelog), env);
    let beside = under(root, source_dir)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.to_path_buf());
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
        (None, _, _) => notes.push("no epoch declared or derivable; left as found".to_owned()),
        (_, buildinfos, changes_files) => notes.push(format!(
            "found {} .buildinfo and {} .changes beside the source; left as found",
            buildinfos.len(),
            changes_files.len()
        )),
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
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8o}{:<10}`\n",
            format!("{}/", member.name),
            epoch.min(member.mtime.max(1)),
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
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .map_err(|error| format!("gunzip failed: {error}"))?;
    Ok(out)
}

/// Decompress a control/data tar member by name suffix.
/// xz/bzip2 members go through the host tool as typed
/// argv; the record names the tool when it is absent.
fn decompress_member(name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    if name.ends_with(".gz") {
        gunzip_bytes(data)
    } else if name.ends_with(".zst") {
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(data)
            .map_err(|error| format!("zstd decode failed: {error}"))?;
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|error| format!("zstd decode failed: {error}"))?;
        Ok(out)
    } else if name.ends_with(".xz") {
        tool_decompress("xz", data)
    } else if name.ends_with(".bz2") {
        tool_decompress("bzip2", data)
    } else {
        Ok(data.to_vec())
    }
}

fn tool_decompress(program: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Write as _;
    let mut child = std::process::Command::new(program)
        .args(["-dc"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| format!("host {program} cannot run: {error}"))?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let input = data.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let mut out = Vec::new();
    let read = child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_end(&mut out);
    let _ = writer.join();
    let status = child
        .wait()
        .map_err(|error| format!("host {program} failed: {error}"))?;
    read.map_err(|error| format!("host {program} output unreadable: {error}"))?;
    if status.success() {
        Ok(out)
    } else {
        Err(format!("host {program} exited with {status}"))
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
    let (epoch, fields) = effective_epoch(&under(root, changelog), env);
    let epoch = epoch.unwrap_or(0);
    let dir = under(root, artifact_dir);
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
        let [deb] = candidates.as_slice() else {
            generated.push(note(
                "skipped",
                format!("found {} candidate .deb files", candidates.len()),
            ));
            continue;
        };
        match repackage_baselibs(deb, &dir, pair, epoch) {
            Ok(output) => generated.push(note("generated", output)),
            Err(error) => generated.push(note("skipped", error)),
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-baselibs",
        "epoch": epoch,
        "inputs": fields,
        "pairs": generated,
    })))
}

fn repackage_baselibs(
    deb: &Path,
    dir: &Path,
    pair: &crate::install::BaselibsPairOp,
    epoch: u64,
) -> Result<String, String> {
    let bytes =
        std::fs::read(deb).map_err(|error| format!("cannot read {}: {error}", deb.display()))?;
    let members = parse_ar(&bytes)?;
    let control = members
        .iter()
        .find(|member| member.name.starts_with("control.tar"))
        .ok_or_else(|| "no control.tar member".to_owned())?;
    let control_tar = decompress_member(&control.name, &control.data)?;
    let mut entries = read_tar(&control_tar)?;
    let control_entry = entries
        .iter()
        .find(|entry| entry.path.trim_start_matches("./") == "control" && entry.kind.is_file())
        .ok_or_else(|| "no control file in control.tar".to_owned())?;
    let control_text = String::from_utf8_lossy(&control_entry.data).into_owned();
    let version = control_text
        .lines()
        .find_map(|line| line.strip_prefix("Version: "))
        .map(|value| value.trim().to_owned())
        .ok_or_else(|| "control carries no Version".to_owned())?;
    let output = format!(
        "{}-{}_{}_{}.deb",
        pair.package, pair.targettype, version, pair.targetarch
    );
    if dir.join(&output).exists() {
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
            mtime: epoch,
            kind: tar::EntryType::Regular,
            link: None,
            data: b"#!/bin/sh".to_vec(),
        });
    }
    let new_control = gzip_bytes(&write_tar(&entries, epoch)?, 9)?;
    let mut out_members: Vec<ArMember> = Vec::new();
    for member in &members {
        if member.name.starts_with("control.tar") {
            out_members.push(ArMember {
                name: "control.tar.gz".to_owned(),
                mode: member.mode,
                mtime: epoch,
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
    write_plain(&dir.join(&output), &write_ar(&out_members, epoch), 0o644)?;
    Ok(output)
}

fn deb_origtar(
    root: &Path,
    source_dir: &PosixPath,
    entries: &[crate::install::OrigtarEntryOp],
) -> Result<StepOutcome, String> {
    let source = under(root, source_dir);
    let beside = source
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.to_path_buf());
    let mut exported: Vec<serde_json::Value> = Vec::new();
    for entry in entries {
        let tar_path = source.join("build.origtar").join(&entry.tar);
        let output_path = beside.join(&entry.output);
        let status = if output_path.exists() {
            "skipped: output already exists beside the source root".to_owned()
        } else if !is_plain_file(&tar_path) {
            "skipped: tarball is not a regular file".to_owned()
        } else {
            match export_origtar(&source, &tar_path, entry, &output_path) {
                Ok(how) => how,
                Err(error) => format!("skipped: {error}"),
            }
        };
        exported.push(serde_json::json!({
            "tar": entry.tar,
            "delta": entry.delta,
            "output": entry.output,
            "status": status,
        }));
    }
    // The directory leaves the tree so the source build
    // does not carry it, as stock removes it.
    let _ = std::fs::remove_dir_all(source.join("build.origtar"));
    Ok(record_outcome(serde_json::json!({
        "record": "deb-origtar",
        "exports": exported,
    })))
}

fn export_origtar(
    source: &Path,
    tar_path: &Path,
    entry: &crate::install::OrigtarEntryOp,
    output_path: &Path,
) -> Result<String, String> {
    let Some(delta) = &entry.delta else {
        let bytes = std::fs::read(tar_path)
            .map_err(|error| format!("cannot read {}: {error}", tar_path.display()))?;
        write_plain(output_path, &gzip_bytes(&bytes, 9)?, 0o644)?;
        return Ok("exported gzipped".to_owned());
    };
    // Delta form: recreate the tarball from its single
    // top directory, then pristine-tar gentar as typed
    // argv. A host without pristine-tar records the skip
    // and exports the gzipped tarball as found.
    let delta_path = source.join("build.origtar").join(delta);
    let bytes = std::fs::read(tar_path)
        .map_err(|error| format!("cannot read {}: {error}", tar_path.display()))?;
    let members = read_tar(&bytes)?;
    let tops: BTreeSet<&str> = members
        .iter()
        .filter_map(|member| member.path.split('/').next())
        .filter(|top| !top.is_empty() && *top != ".")
        .collect();
    if tops.len() != 1 {
        write_plain(output_path, &gzip_bytes(&bytes, 9)?, 0o644)?;
        return Ok(format!(
            "exported gzipped; tarball carries {} top directories, delta not applied",
            tops.len()
        ));
    }
    let tmp = source.join(format!(".buildcrab-origtar-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)
        .map_err(|error| format!("cannot create {}: {error}", tmp.display()))?;
    let recreated = tmp.join("recreated.tar");
    let result = (|| -> Result<String, String> {
        extract_tar_entries(&members, &tmp)?;
        let top = tops.iter().next().expect("one top");
        let mut top_entries = Vec::new();
        collect_tree(&tmp.join(top), Path::new(top), &mut top_entries)?;
        write_plain(&recreated, &write_tar(&top_entries, u64::MAX)?, 0o644)?;
        let status = std::process::Command::new("pristine-tar")
            .arg("gentar")
            .arg(&delta_path)
            .arg(output_path)
            .current_dir(&tmp)
            .env("PRISTINE_TAR_TMP", &tmp)
            .status();
        match status {
            Ok(status) if status.success() && output_path.exists() => {
                Ok("exported through pristine-tar delta".to_owned())
            }
            Ok(status) => {
                write_plain(output_path, &gzip_bytes(&bytes, 9)?, 0o644)?;
                Ok(format!(
                    "exported gzipped; pristine-tar exited with {status}"
                ))
            }
            Err(error) => {
                write_plain(output_path, &gzip_bytes(&bytes, 9)?, 0o644)?;
                Ok(format!(
                    "exported gzipped; host pristine-tar cannot run: {error}"
                ))
            }
        }
    })();
    let _ = std::fs::remove_dir_all(&tmp);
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

/// Extract tar entries below `destination`, refusing
/// only entries that would write outside it. Device,
/// fifo, and other special members are skipped; hardlink
/// members link to their resolved target inside the
/// destination; special mode bits strip.
fn extract_tar_entries(entries: &[TarEntryData], destination: &Path) -> Result<(), String> {
    extract_tar_entries_mode(entries, destination, false)
}

fn extract_tar_entries_mode(
    entries: &[TarEntryData],
    destination: &Path,
    resolve_symlinks: bool,
) -> Result<(), String> {
    for entry in entries {
        let relative = entry.path.trim_start_matches("./");
        if relative.is_empty() {
            continue;
        }
        if relative.starts_with('/') {
            return Err(format!("tar member {} escapes the destination", entry.path));
        }
        if !resolve_symlinks && traverses_symlink(destination, relative) {
            return Err(format!(
                "tar member {} traverses symlink member",
                entry.path
            ));
        }
        let resolved = resolve_member(destination, relative)
            .map_err(|_| format!("tar member {} traverses symlink member", entry.path))?;
        if resolved.is_empty() {
            continue;
        }
        let target = destination.join(&resolved);
        match entry.kind {
            tar::EntryType::Directory => {
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| !metadata.is_dir() || metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    let _ = std::fs::remove_file(&target);
                }
                std::fs::create_dir_all(&target)
                    .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = std::fs::set_permissions(
                        &target,
                        std::fs::Permissions::from_mode(entry.mode & 0o777),
                    );
                }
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
                if let Some(link) = &entry.link {
                    std::os::unix::fs::symlink(link, &target)
                        .map_err(|error| format!("cannot link {}: {error}", target.display()))?;
                }
            }
            tar::EntryType::Link => {
                let Some(link) = &entry.link else {
                    return Err(format!("tar member {} hardlink has no target", entry.path));
                };
                let link_relative = link.trim_start_matches("./");
                if link_relative.starts_with('/') {
                    return Err(format!("tar member {} escapes the destination", entry.path));
                }
                let source_resolved = resolve_member(destination, link_relative)
                    .map_err(|_| format!("tar member {} traverses symlink member", entry.path))?;
                let source = destination.join(&source_resolved);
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
            }
            kind if kind.is_file() => {
                if std::fs::symlink_metadata(&target)
                    .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    std::fs::remove_dir_all(&target)
                        .map_err(|error| format!("cannot replace {}: {error}", target.display()))?;
                }
                write_plain(&target, &entry.data, entry.mode & 0o777)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Extract a staged bootstrap/runtime tarball as found,
/// recording member shapes. A member that cannot extract
/// inside the destination is skipped and recorded; the
/// rest of the archive still extracts.
fn tar_extract(
    root: &Path,
    label: &str,
    archive: &PosixPath,
    dest: &PosixPath,
    excludes: &[String],
) -> Result<StepOutcome, String> {
    let archive_path = under(root, archive);
    let dest_path = under(root, dest);
    let bytes = std::fs::read(&archive_path).map_err(|error| {
        format!(
            "cannot read {label} archive {}: {error}",
            archive_path.display()
        )
    })?;
    let plain = decompress_archive(archive.as_str(), &bytes)?;
    let entries = read_tar(&plain)?;
    std::fs::create_dir_all(&dest_path)
        .map_err(|error| format!("cannot create {}: {error}", dest_path.display()))?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut notes: Vec<String> = Vec::new();
    let mut excluded = 0usize;
    let mut extracted = 0usize;
    for entry in &entries {
        let relative = entry.path.trim_start_matches("./").trim_end_matches('/');
        if excludes.iter().any(|exclude| exclude == relative) {
            excluded += 1;
            continue;
        }
        let kind = match entry.kind {
            tar::EntryType::Directory => "directory",
            tar::EntryType::Symlink => "symlink",
            tar::EntryType::Link => "hardlink",
            kind if kind.is_file() => "file",
            _ => "special",
        };
        *counts.entry(kind.to_owned()).or_default() += 1;
        if kind != "directory" && !seen.insert(relative.to_owned()) {
            notes.push(format!("duplicate member {relative} extracted as found"));
        }
        if entry.mode & 0o7000 != 0 {
            notes.push(format!(
                "member {relative} special mode {:o} stripped",
                entry.mode & 0o7000
            ));
        }
        if kind == "special" {
            notes.push(format!("special member {relative} skipped"));
            continue;
        }
        match extract_tar_entries_mode(std::slice::from_ref(entry), &dest_path, true) {
            Ok(()) => extracted += 1,
            Err(error) => notes.push(format!("member {relative} skipped: {error}")),
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "tar-extract",
        "label": label,
        "archive": archive.as_str(),
        "dest": dest.as_str(),
        "members": entries.len(),
        "extracted": extracted,
        "excluded": excluded,
        "kinds": counts,
        "notes": notes,
    })))
}

/// Decompress a staged tarball by magic, falling back to
/// the name suffix; plain tar passes through.
fn decompress_archive(name: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        gunzip_bytes(bytes)
    } else if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        decompress_member("archive.zst", bytes)
    } else if bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        tool_decompress("xz", bytes)
    } else if bytes.starts_with(b"BZh") {
        tool_decompress("bzip2", bytes)
    } else {
        decompress_member(name, bytes)
    }
}

/// Collect a tree as tar entries under `prefix`.
fn collect_tree(dir: &Path, prefix: &Path, entries: &mut Vec<TarEntryData>) -> Result<(), String> {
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
            collect_tree(&child, &relative, entries)?;
        } else if metadata.is_file() {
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
    Ok(())
}

fn apk_repro_record(
    root: &Path,
    recipe_dir: &PosixPath,
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    // Profile keys abuild configuration can override.
    let profile_keys = [
        "SOURCE_DATE_EPOCH",
        "TZ",
        "LC_ALL",
        "LANG",
        "HOSTNAME",
        "PYTHONHASHSEED",
        "PERL_HASH_SEED",
        "PERL_PERTURB_KEYS",
        "ZERO_AR_DATE",
    ];
    let mut configs: Vec<PathBuf> = vec![
        root.join("usr/share/abuild/default.conf"),
        root.join("etc/abuild.conf"),
    ];
    if let Some(userdir) = env.get("ABUILD_USERDIR") {
        // Resolved against the root by the executor; a
        // value still naming the in-root path joins here.
        let userdir = Path::new(userdir);
        let userdir = if userdir.starts_with(root) {
            userdir.to_path_buf()
        } else {
            root.join(userdir.strip_prefix("/").unwrap_or(userdir))
        };
        configs.push(userdir.join("abuild.conf"));
    }
    configs.push(under(root, recipe_dir).join(".abuild"));
    let mut assignments: Vec<serde_json::Value> = Vec::new();
    for config in &configs {
        let Ok(text) = std::fs::read_to_string(config) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            let line = line.strip_prefix("export ").unwrap_or(line);
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if profile_keys.contains(&key) {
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
    let pigz = ["usr/bin/pigz", "bin/pigz", "usr/local/bin/pigz"]
        .into_iter()
        .find(|path| root.join(path).exists());
    let gzip_target = std::fs::read_link(root.join("usr/bin/gzip"))
        .ok()
        .map(|target| target.to_string_lossy().into_owned());
    Ok(record_outcome(serde_json::json!({
        "record": "apk-repro-record",
        "epoch": env.get("SOURCE_DATE_EPOCH"),
        "config_assignments": assignments,
        "pigz": pigz,
        "gzip_symlink_target": gzip_target,
    })))
}

fn install_helper(
    root: &Path,
    destination: &PosixPath,
    helper: Option<&Path>,
) -> Result<StepOutcome, String> {
    let helper =
        helper.ok_or_else(|| "executor knows no engine helper binary to install".to_owned())?;
    let target = under(root, destination);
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

/// Extract a newc cpio archive below `destination`.
fn extract_newc(bytes: &[u8], destination: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let mut offset = 0usize;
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
        let size = field(54)?;
        let name_size = field(94)?;
        let name_start = offset + 110;
        let name_end = name_start
            .checked_add(name_size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| "truncated cpio name".to_owned())?;
        let name =
            String::from_utf8_lossy(&bytes[name_start..name_end.saturating_sub(1)]).into_owned();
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
        if relative.is_empty()
            || relative.starts_with('/')
            || relative.split('/').any(|component| component == "..")
        {
            continue;
        }
        if traverses_symlink(destination, relative) {
            continue;
        }
        let target = destination.join(relative);
        match mode & 0o170000 {
            0o040000 => {
                std::fs::create_dir_all(&target)
                    .map_err(|error| format!("cannot create {}: {error}", target.display()))?;
            }
            0o100000 => {
                write_plain(&target, &bytes[data_start..data_end], mode & 0o777)?;
                names.push(relative.to_owned());
            }
            _ => {}
        }
    }
    Ok(names)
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

fn deb_transform(
    root: &Path,
    sources_dir: &PosixPath,
    build_dir: &PosixPath,
    env: &BTreeMap<String, String>,
) -> Result<StepOutcome, String> {
    let src = under(root, sources_dir);
    let build = under(root, build_dir);
    let out = build.join("deb-transform");
    let staging = build.join("deb-debian");
    let origtree = build.join("deb-orig");
    let manifest_text = read_text(&out.join("manifest"))?;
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
        let _ = std::fs::remove_dir_all(dir);
    }
    std::fs::create_dir_all(staging.join("debian"))
        .and_then(|()| std::fs::create_dir_all(&origtree))
        .and_then(|()| std::fs::create_dir_all(&out))
        .map_err(|error| format!("cannot create transform directories: {error}"))?;

    // The orig tarball, converted to gzip as stock
    // converts it. A zstd archive arrives as base64 plain
    // tar converted at declaration.
    let mut zip_tree: Option<PathBuf> = None;
    let orig_bytes: Vec<u8> = if let Some(converted) = manifest.get("tar-converted") {
        let plain = base64_decode(&read_text(&out.join(converted))?)?;
        gzip_bytes(&plain, 9)?
    } else if tarfile.ends_with(".tar.gz") || tarfile.ends_with(".tgz") {
        std::fs::read(src.join(&tarfile))
            .map_err(|error| format!("cannot read {tarfile}: {error}"))?
    } else if tarfile.ends_with(".zip") {
        let tmp = build.join("deb-zip-tmp");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)
            .map_err(|error| format!("cannot create {}: {error}", tmp.display()))?;
        let status = std::process::Command::new("unzip")
            .args(["-q", "-o", "-d"])
            .arg(&tmp)
            .arg("--")
            .arg(src.join(&tarfile))
            .status()
            .map_err(|error| format!("host unzip cannot run: {error}"))?;
        if !status.success() {
            return Err(format!(
                "cannot extract {tarfile}: unzip exited with {status}"
            ));
        }
        let mut entries = Vec::new();
        collect_tree(&tmp, Path::new("."), &mut entries)?;
        zip_tree = Some(tmp);
        gzip_bytes(&write_tar(&entries, u64::MAX)?, 9)?
    } else {
        let raw = std::fs::read(src.join(&tarfile))
            .map_err(|error| format!("cannot read {tarfile}: {error}"))?;
        let plain = if tarfile.ends_with(".tar.bz2") {
            tool_decompress("bzip2", &raw)?
        } else if tarfile.ends_with(".tar.xz") {
            tool_decompress("xz", &raw)?
        } else {
            raw
        };
        gzip_bytes(&plain, 9)?
    };
    write_plain(&out.join(&orig), &orig_bytes, 0o644)?;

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
        .filter(|top| !top.is_empty())
        .collect();
    notes.push(format!(
        "orig archive: {} members, top directories {:?}",
        orig_entries.len(),
        tops
    ));
    extract_tar_entries(&orig_entries, &origtree)?;
    let top = tops.iter().next().cloned().unwrap_or_default();
    let origroot = origtree.join(&top);

    let mut debtar_files: BTreeSet<String> = BTreeSet::new();
    let mut provided_files: BTreeSet<String> = BTreeSet::new();
    if quilt && origroot.join("debian").is_dir() {
        copy_tree(&origroot.join("debian"), &staging.join("debian"))?;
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
            Some(converted) => base64_decode(&read_text(&out.join(converted))?)?,
            None => {
                let raw = std::fs::read(src.join(name))
                    .map_err(|error| format!("cannot read {name}: {error}"))?;
                if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
                    gunzip_bytes(&raw)?
                } else if name.ends_with(".tar.bz2") {
                    tool_decompress("bzip2", &raw)?
                } else if name.ends_with(".tar.xz") {
                    tool_decompress("xz", &raw)?
                } else if name.ends_with(".tar.zst") {
                    decompress_member(name, &raw)?
                } else {
                    raw
                }
            }
        };
        let entries = read_tar(&archive_bytes)?;
        notes.push(format!("debian archive {name}: {} members", entries.len()));
        let tmp = build.join("deb-debtar-tmp");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)
            .map_err(|error| format!("cannot create {}: {error}", tmp.display()))?;
        extract_tar_entries(&entries, &tmp)?;
        let (from, prefix) = if tmp.join("debian").is_dir() {
            (tmp.join("debian"), "debian")
        } else {
            (tmp.clone(), "debian")
        };
        let mut files = Vec::new();
        collect_tree(&from, Path::new(prefix), &mut files)?;
        for file in &files {
            if file.kind.is_file() {
                debtar_files.insert(file.path.clone());
            }
        }
        copy_tree(&from, &staging.join("debian"))?;
        let _ = std::fs::remove_dir_all(&tmp);
    }
    if manifest.get("obscpio").is_some() {
        let bytes = std::fs::read(src.join("debian.obscpio"))
            .map_err(|error| format!("cannot read debian.obscpio: {error}"))?;
        for name in extract_newc(&bytes, &staging)? {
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
        copy_plain(
            &src.join(name),
            &staging.join("debian").join(suffix),
            file_mode(&src.join(name)),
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
        copy_plain(
            &src.join(name),
            &staging.join(name),
            file_mode(&src.join(name)),
        )?;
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
        copy_plain(&out.join("generated-changelog"), &changelog_path, 0o644)?;
    }
    if !changelog_path.exists() && origroot.join("debian/changelog").exists() {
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
    let epoch = epoch.unwrap_or(0);
    if let Some(tmp) = &zip_tree {
        let mut entries = Vec::new();
        collect_tree(tmp, Path::new("."), &mut entries)?;
        write_plain(
            &out.join(&orig),
            &gzip_bytes(&write_tar(&entries, epoch)?, 9)?,
            0o644,
        )?;
        let _ = std::fs::remove_dir_all(tmp);
    }
    let changelog_text = read_text(&changelog_path)?;
    let rewritten_changelog = rewrite_changelog(&changelog_text, &source, &version, epoch);
    write_plain(&changelog_path, rewritten_changelog.as_bytes(), 0o644)?;
    if !staging.join("debian/control").exists() && !origroot.join("debian/control").exists() {
        notes.push("no debian/control from overlay or tarball".to_owned());
    }

    if quilt {
        std::fs::create_dir_all(staging.join("debian/source"))
            .map_err(|error| format!("cannot create debian/source: {error}"))?;
        write_plain(
            &staging.join("debian/source/format"),
            b"3.0 (quilt)\n",
            0o644,
        )?;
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
            copy_plain(
                &src.join(patch_source),
                &staging.join("debian/patches").join(patch),
                file_mode(&src.join(patch_source)),
            )?;
            provided_files.insert(format!("debian/patches/{patch}"));
        }
        if out.join("generated-series").exists() {
            copy_plain(
                &out.join("generated-series"),
                &staging.join("debian/patches/series"),
                0o644,
            )?;
        }
        let mut entries = Vec::new();
        collect_tree(&staging, Path::new("."), &mut entries)?;
        write_plain(
            &out.join(&artifact),
            &gzip_bytes(&write_tar(&entries, epoch)?, 9)?,
            0o644,
        )?;
    } else {
        let mut diff = String::new();
        let mut staging_entries = Vec::new();
        collect_tree(&staging, Path::new("."), &mut staging_entries)?;
        let mut files: Vec<&TarEntryData> = staging_entries
            .iter()
            .filter(|entry| entry.kind.is_file())
            .collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        for file in files {
            let relative = file.path.trim_start_matches("./");
            let old_path = origroot.join(relative);
            let old = std::fs::read(&old_path).ok();
            if old.as_deref() == Some(file.data.as_slice()) {
                continue;
            }
            let old_text = old
                .as_deref()
                .map(String::from_utf8_lossy)
                .unwrap_or_default()
                .into_owned();
            let new_text = String::from_utf8_lossy(&file.data).into_owned();
            let old_lines: Vec<&str> = old_text.lines().collect();
            let new_lines: Vec<&str> = new_text.lines().collect();
            diff.push_str(&format!(
                "--- {top}.orig/{relative}\n+++ {top}/{relative}\n@@ -{},{old_count} +{},{new_count} @@\n",
                if old_lines.is_empty() { 0 } else { 1 },
                if new_lines.is_empty() { 0 } else { 1 },
                old_count = old_lines.len(),
                new_count = new_lines.len()
            ));
            for line in &old_lines {
                diff.push_str(&format!("-{line}\n"));
            }
            for line in &new_lines {
                diff.push_str(&format!("+{line}\n"));
            }
        }
        for row in manifest.rows("patch") {
            // level, patch name (diff form)
            let (Some(level), Some(patch)) = (row.first(), row.get(1)) else {
                continue;
            };
            let level: usize = level.parse().unwrap_or(1);
            let text = read_text(&src.join(patch))?;
            diff.push_str(&rewrite_patch_headers(&text, level, &top));
        }
        if !diff.is_empty() {
            write_plain(
                &out.join(&artifact),
                &gzip_bytes(diff.as_bytes(), 9)?,
                0o644,
            )?;
        }
    }

    // Append checksum fields for the generated files to
    // the .dsc skeleton and place orig/artifact beside
    // the extracted tree.
    let mut generated = vec![orig.clone()];
    if out.join(&artifact).exists() {
        generated.push(artifact.clone());
    }
    let mut dsc_text = read_text(&out.join(&dsc))?;
    for (field, algorithm) in [
        ("Checksums-Sha1", "sha1"),
        ("Checksums-Sha256", "sha256"),
        ("Files", "md5"),
    ] {
        dsc_text.push_str(&format!("{field}:\n"));
        for file in &generated {
            let bytes = std::fs::read(out.join(file))
                .map_err(|error| format!("cannot read {file}: {error}"))?;
            dsc_text.push_str(&format!(
                " {} {} {file}\n",
                digest_hex(algorithm, &bytes),
                bytes.len()
            ));
        }
    }
    write_plain(&out.join(&dsc), dsc_text.as_bytes(), 0o644)?;
    copy_plain(&out.join(&orig), &build.join(&orig), 0o644)?;
    if out.join(&artifact).exists() {
        copy_plain(&out.join(&artifact), &build.join(&artifact), 0o644)?;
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
    outcome
        .exported_env
        .insert("SOURCE_DATE_EPOCH".to_owned(), epoch.to_string());
    Ok(outcome)
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir_all(to)
        .map_err(|error| format!("cannot create {}: {error}", to.display()))?;
    let entries = std::fs::read_dir(from)
        .map_err(|error| format!("cannot read {}: {error}", from.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", from.display()))?;
        let source = entry.path();
        let destination = to.join(entry.file_name());
        let metadata = std::fs::symlink_metadata(&source)
            .map_err(|error| format!("cannot stat {}: {error}", source.display()))?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            copy_tree(&source, &destination)?;
        } else if metadata.is_file() && !metadata.file_type().is_symlink() {
            copy_plain(&source, &destination, file_mode(&source))?;
        }
    }
    Ok(())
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
    let dir = under(root, source_dir);
    let mut moved = Vec::new();
    for name in overlays {
        let suffix = name.strip_prefix("debian.").unwrap_or(name);
        let from = dir.join(name);
        let to = dir.join("debian").join(suffix);
        if is_plain_file(&from) {
            copy_plain(&from, &to, file_mode(&from))?;
            let _ = std::fs::remove_file(&from);
            moved.push(name.clone());
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-overlay",
        "moved": moved,
    })))
}

fn deb_linked_sources(
    root: &Path,
    sources_dir: &PosixPath,
    artifact_dir: &PosixPath,
    files: &[String],
) -> Result<StepOutcome, String> {
    let src = under(root, sources_dir);
    let dest = under(root, artifact_dir);
    let mut linked = Vec::new();
    for name in files {
        let from = src.join(name);
        let to = dest.join(name);
        if is_plain_file(&from) && !to.exists() {
            copy_plain(&from, &to, file_mode(&from))?;
            linked.push(name.clone());
        }
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-linked-sources",
        "linked": linked,
    })))
}

fn deb_obscpio(
    root: &Path,
    archive_dir: &PosixPath,
    extracted: &PosixPath,
    remove_archive: bool,
) -> Result<StepOutcome, String> {
    let archive = under(root, archive_dir).join("debian.obscpio");
    let bytes = std::fs::read(&archive)
        .map_err(|error| format!("cannot read {}: {error}", archive.display()))?;
    let names = extract_newc(&bytes, &under(root, extracted))?;
    if remove_archive {
        let _ = std::fs::remove_file(&archive);
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-obscpio-overlay",
        "files": names,
        "archive_removed": remove_archive,
    })))
}

fn deb_stamp(
    root: &Path,
    extracted: &PosixPath,
    source: &str,
    version: &str,
    stamped: &str,
) -> Result<StepOutcome, String> {
    let changelog = under(root, extracted).join("debian/changelog");
    let text = read_text(&changelog)?;
    let prefix = format!("{source} ({version})");
    let (rewritten, applied) = match text.strip_prefix(&prefix) {
        Some(rest) => (format!("{source} ({stamped}){rest}"), true),
        None => (text, false),
    };
    if applied {
        write_plain(&changelog, rewritten.as_bytes(), file_mode(&changelog))?;
    }
    Ok(record_outcome(serde_json::json!({
        "record": "deb-release-stamp",
        "source": source,
        "version": version,
        "stamped": stamped,
        "applied": applied,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("buildcrab-step-op-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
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
        assert!(changes.contains(&digest_hex("sha256", buildinfo.as_bytes())));
        assert!(changes.contains(&digest_hex("md5", buildinfo.as_bytes())));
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
    fn apk_record_names_overrides_and_pigz() {
        let root = temp_root("apk-record");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::write(root.join("etc/abuild.conf"), "TZ=Europe/Prague\n").unwrap();
        std::fs::write(root.join("usr/bin/pigz"), b"x").unwrap();
        let env = BTreeMap::from([
            ("SOURCE_DATE_EPOCH".to_owned(), "10".to_owned()),
            ("TZ".to_owned(), "UTC".to_owned()),
        ]);
        let outcome = apk_repro_record(&root, &PosixPath::root(), &env).unwrap();
        assert!(outcome.output.contains("\"key\":\"TZ\""));
        assert!(outcome.output.contains("\"agrees\":false"));
        assert!(outcome.output.contains("\"pigz\":\"usr/bin/pigz\""));
        let _ = std::fs::remove_dir_all(&root);
    }
}
