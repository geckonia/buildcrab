//! Rpmlint log writer contract.
//!
//! `OTHER/rpmlint.log` is a declared output, so the step
//! always writes the log: no binary packages and absent
//! rpmlint are noted in the log (exit 0), and a lint run
//! preserves rpmlint's exit status. The log is a
//! writer-owned artifact like the modulemd stamp and the generated-buildreqs set: it
//! carries canonical metadata on every write path, mode
//! 0644 regardless of ambient umask or a pre-existing
//! file's mode, and under a declared epoch (the step
//! environment carries `SOURCE_DATE_EPOCH` /
//! `SOURCE_DATE_EPOCH_MTIME` beside rpmbuild and
//! baselibs) the mtime clamp instead of wall time. The
//! epoch environment validates (both variables when
//! present, leading zeros decimal, never octal) and a
//! symlinked / non-regular pre-existing log refuses,
//! both before anything is written; a pin failure fails
//! the step instead of publishing ambient metadata.
//! Publication and the report replay are bound to the
//! validated log directory and the temp file created in
//! it: a parent swapped while rpmlint runs refuses
//! before the report is read back, the log is removed,
//! or anything is published, never redirecting the
//! report into the new directory.

/// In-root rpmlint script. Arguments: log path, log
/// directory, then the packages to lint.
pub const RPMLINT_SCRIPT: &str = r#"log=$1; dir=$2; shift 2
# Validate the epoch environment and the log shape
# before writing anything: both epoch variables
# validate when present, leading zeros are decimal
# (strip them, never octal arithmetic), and the mtime
# clamp is SOURCE_DATE_EPOCH_MTIME when set, else
# epoch+1.
epoch_mtime=
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
  case "$SOURCE_DATE_EPOCH" in *[!0-9]*) echo "rpmlint: SOURCE_DATE_EPOCH is not numeric: $SOURCE_DATE_EPOCH" >&2; exit 1;; esac
  epoch=$SOURCE_DATE_EPOCH
  while case "$epoch" in 0?*) true;; *) false;; esac; do epoch=${epoch#0}; done
  [ "${#epoch}" -gt 10 ] && { echo "rpmlint: SOURCE_DATE_EPOCH is out of range: $SOURCE_DATE_EPOCH" >&2; exit 1; }
  epoch_mtime=$((epoch + 1))
fi
if [ -n "${SOURCE_DATE_EPOCH_MTIME:-}" ]; then
  case "$SOURCE_DATE_EPOCH_MTIME" in *[!0-9]*) echo "rpmlint: SOURCE_DATE_EPOCH_MTIME is not numeric: $SOURCE_DATE_EPOCH_MTIME" >&2; exit 1;; esac
  epoch_mtime=$SOURCE_DATE_EPOCH_MTIME
  while case "$epoch_mtime" in 0?*) true;; *) false;; esac; do epoch_mtime=${epoch_mtime#0}; done
  [ "${#epoch_mtime}" -gt 10 ] && { echo "rpmlint: SOURCE_DATE_EPOCH_MTIME is out of range: $SOURCE_DATE_EPOCH_MTIME" >&2; exit 1; }
fi
[ -L "$log" ] && { echo "rpmlint: log is a symlink: $log" >&2; exit 1; }
[ -e "$log" ] && [ ! -f "$log" ] && { echo "rpmlint: log is not a regular file: $log" >&2; exit 1; }
rpmlint=/opt/testing/bin/rpmlint
[ -x "$rpmlint" ] || rpmlint=/usr/bin/rpmlint
while case "$dir" in */) true;; *) false;; esac; do dir=${dir%/}; done
[ -n "$dir" ] || dir=/
[ -L "$dir" ] && { echo "rpmlint: log directory is a symlink: $dir" >&2; exit 1; }
mkdir -p "$dir" || exit 1
[ -L "$dir" ] && { echo "rpmlint: log directory is a symlink: $dir" >&2; exit 1; }
# The validated path identity publication binds to:
# device and inode, by GNU or BSD stat spelling.
inode_id() {
  id=$(stat -c '%d:%i' "$1" 2>/dev/null) || id=$(stat -f '%d:%i' "$1" 2>/dev/null) || return 1
  case "$id" in *[!0-9:]*|:*|*:|*:*:*) return 1;; esac
  printf '%s' "$id"
}
validated_dir=$(inode_id "$dir") || { echo "rpmlint: cannot identify log directory: $dir" >&2; exit 1; }
case "$log" in
  "$dir"/*) leaf=${log#"$dir"/} ;;
  /*) if [ "$dir" = / ]; then leaf=${log#/}; else leaf=; fi ;;
  */*) leaf= ;;
  *) if [ "$dir" = . ]; then leaf=$log; else leaf=; fi ;;
esac
case "$leaf" in
  ''|*/*) echo "rpmlint: log is not in log directory: $log" >&2; exit 1 ;;
esac
# The report lands in a private temp first and publishes
# exclusively afterwards: rpmlint runs recipe-adjacent
# tooling, so a symlink planted at the log meanwhile must
# never be written through or lose the report to an
# unlinked inode.
tmp=$(mktemp "$dir/.rpmlint.log.XXXXXX") || exit 1
# The cleanup trap installs before the temp is
# identified, so a stat failure cannot leak it.
parent_changed=
trap 'if [ -z "$parent_changed" ]; then rm -f "$tmp"; fi' EXIT
tmp_id=$(inode_id "$tmp") || exit 1
# A legacyversion baselibs artifact reaches the step as
# its dated-release glob pattern; expand pattern
# arguments in-root, leaving an unmatched pattern literal
# so rpmlint fails naming it. IFS is emptied for the
# expansion so a space in the pattern's directory does
# not field-split it before the glob runs.
n=$#; i=0
while [ "$i" -lt "$n" ]; do
  arg=$1; shift
  case "$arg" in
    *'*'*) oldifs=$IFS; IFS=; set -- "$@" $arg; IFS=$oldifs ;;
    *) set -- "$@" "$arg" ;;
  esac
  i=$((i + 1))
done
linted=
if [ $# -eq 0 ]; then
  echo 'no binary packages to lint' > "$tmp" || exit 1
  ret=0
elif [ ! -x "$rpmlint" ]; then
  echo 'rpmlint not installed in build root; skipping rpmlint' > "$tmp" || exit 1
  ret=0
else
  echo; echo "RPMLINT report:"; echo "==============="
  "$rpmlint" --info "$@" > "$tmp" 2>&1; ret=$?
  linted=1
fi
# Pin canonical metadata on every write path, preserving
# the lint verdict: a pin failure fails the step, it
# never replaces a lint failure with success or the
# reverse.
pin=0
# Refuse a changed parent before replaying the report
# or removing or publishing the log: the directory path
# must still name the validated inode, and replay and
# publication then run inside that directory by leaf
# name, so a swap after the check cannot redirect the
# report or the log either. A failed cd leaves the
# path unbound, so the trap must not remove by it.
if [ -L "$dir" ] || [ "$(inode_id "$dir")" != "$validated_dir" ]; then
  parent_changed=1
  echo "rpmlint: log directory changed while rpmlint ran: $dir" >&2
  pin=1
elif ! cd "$dir"; then
  parent_changed=1
  pin=1
elif [ "$(inode_id .)" != "$validated_dir" ]; then
  parent_changed=1
  echo "rpmlint: log directory changed while rpmlint ran: $dir" >&2
  pin=1
else
  tmp="./${tmp##*/}"
  log="./$leaf"
fi
# The temp leaf inside the validated directory must
# still be the file mktemp created, never a planted
# replacement read back or published in its place.
if [ $pin -eq 0 ] && { [ -L "$tmp" ] || [ ! -f "$tmp" ] || [ "$(inode_id "$tmp")" != "$tmp_id" ]; }; then
  pin=1
fi
if [ $pin -eq 0 ]; then
  cat "$tmp" || pin=1
  [ -n "$linted" ] && echo
fi
if [ $pin -eq 0 ]; then
  rm -f "$log" || pin=1
fi
if [ $pin -eq 0 ]; then
  (set -C; cat "$tmp" > "$log") || pin=1
fi
if [ $pin -eq 0 ] && { [ ! -f "$log" ] || [ -L "$log" ]; }; then
  pin=1
fi
if [ $pin -eq 0 ]; then
  chmod 644 "$log" || pin=1
fi
if [ $pin -eq 0 ] && [ -n "$epoch_mtime" ]; then
  # GNU touch takes @epoch; BSD touch takes an ISO
  # timestamp, which BSD date derives from the epoch.
  touch -d "@$epoch_mtime" "$log" 2>/dev/null || {
    # BSD touch clamps past 9223372036 instead of
    # refusing; the roundtrip keeps a GNU date (where
    # -r names a reference file) from pinning wrong.
    [ "$epoch_mtime" -le 9223372036 ] &&
    iso=$(date -u -r "$epoch_mtime" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) &&
    [ "$(date -u -j -f %Y-%m-%dT%H:%M:%SZ "$iso" +%s 2>/dev/null)" = "$epoch_mtime" ] &&
    touch -d "$iso" "$log"
  } || pin=1
fi
if [ $pin -ne 0 ]; then
  echo "rpmlint: cannot pin log mode/mtime: $log" >&2
  exit 1
fi
exit $ret
"#;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Run {
        code: Option<i32>,
        stdout: String,
        stderr: String,
        log: Option<String>,
        log_is_symlink: bool,
        metadata: Option<(u32, u64)>,
    }

    // Run the script with the stock rpmlint paths replaced
    // by a stub (or an absent path): the replacement must
    // land, so a script that stops naming the stock paths
    // fails here instead of silently linting with the
    // host rpmlint.
    fn run_script(
        case: &str,
        stub_ret: Option<i32>,
        packages: &[&str],
        epoch: &str,
        epoch_mtime: &str,
        setup: impl Fn(&std::path::Path),
    ) -> Run {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpmlint-{case}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let other = dir.join("OTHER");
        std::fs::create_dir_all(&other).unwrap();
        let rpmlint = match stub_ret {
            Some(ret) => {
                let stub = dir.join("rpmlint-stub");
                std::fs::write(
                    &stub,
                    format!(
                        "#!/bin/sh\nif [ -e {0}/plant-parent ]; then mv {0}/OTHER {0}/OTHER-moved; mkdir {0}/OTHER; printf 'planted\\n' > {0}/OTHER/rpmlint.log; printf 'planted-report\\n' > {0}/target.log; for f in {0}/OTHER-moved/.rpmlint.log.*; do ln -s {0}/target.log \"{0}/OTHER/${{f##*/}}\"; done; fi\nif [ -e {0}/plant ]; then printf 'stale\\n' > {0}/target.log; rm -f {0}/OTHER/rpmlint.log; ln -s {0}/target.log {0}/OTHER/rpmlint.log; fi\necho \"stub rpmlint output: $@\"\nexit {ret}\n",
                        dir.display()
                    ),
                )
                .unwrap();
                std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
                stub
            }
            None => dir.join("rpmlint-absent"),
        };
        let script = RPMLINT_SCRIPT
            .replace("/opt/testing/bin/rpmlint", &rpmlint.to_string_lossy())
            .replace("/usr/bin/rpmlint", &rpmlint.to_string_lossy());
        assert!(
            !script.contains("/opt/testing/bin/rpmlint") && !script.contains("/usr/bin/rpmlint"),
            "stock rpmlint paths must be replaceable: {script}"
        );
        let log = other.join("rpmlint.log");
        setup(&log);
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .arg("buildcrab-rpmlint")
            .arg(&log)
            .arg(&other)
            .args(packages)
            .env("SOURCE_DATE_EPOCH", epoch)
            .env("SOURCE_DATE_EPOCH_MTIME", epoch_mtime)
            .output()
            .unwrap();
        let run = Run {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            log: std::fs::read_to_string(&log).ok(),
            log_is_symlink: std::fs::symlink_metadata(&log)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false),
            metadata: std::fs::metadata(&log).ok().map(|metadata| {
                (
                    metadata.permissions().mode() & 0o777,
                    metadata
                        .modified()
                        .unwrap()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                )
            }),
        };
        let _ = std::fs::remove_dir_all(&dir);
        run
    }

    fn stale_0600(log: &std::path::Path) {
        std::fs::write(log, "stale\n").unwrap();
        std::fs::set_permissions(log, std::fs::Permissions::from_mode(0o600)).unwrap();
        // GNU touch takes @epoch; BSD touch takes the ISO
        // spelling of the same instant.
        let mut status = std::process::Command::new("touch")
            .args(["-d", "@1234567890"])
            .stderr(std::process::Stdio::null())
            .arg(log)
            .status()
            .unwrap();
        if !status.success() {
            status = std::process::Command::new("touch")
                .args(["-d", "2009-02-13T23:31:30Z"])
                .arg(log)
                .status()
                .unwrap();
        }
        assert!(status.success());
    }

    #[test]
    fn glob_package_arguments_expand_in_root() {
        // A legacyversion baselibs artifact pattern expands
        // to the dated-release file present; an unmatched
        // pattern stays literal for rpmlint to fail naming.
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpmlint-glob-{}", std::process::id()));
        let pattern = dir
            .join("OTHER/demo-32bit-0.9-*.x86_64.rpm")
            .to_string_lossy()
            .into_owned();
        let run = run_script("glob", Some(0), &[&pattern], "", "", |log| {
            std::fs::write(
                log.parent()
                    .unwrap()
                    .join("demo-32bit-0.9-202612280506.x86_64.rpm"),
                "rpm",
            )
            .unwrap();
        });
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        let log = run.log.expect("log written");
        assert!(
            log.contains("demo-32bit-0.9-202612280506.x86_64.rpm"),
            "{log}"
        );
        assert!(!log.contains('*'), "{log}");
        // A space in the pattern's directory does not
        // field-split the pattern before it expands.
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-rpmlint-glob-space-{}",
            std::process::id()
        ));
        let pattern = dir
            .join("OTHER dir/demo-32bit-0.9-*.x86_64.rpm")
            .to_string_lossy()
            .into_owned();
        let run = run_script("glob-space", Some(0), &[&pattern], "", "", |log| {
            let other_dir = log.parent().unwrap().parent().unwrap().join("OTHER dir");
            std::fs::create_dir_all(&other_dir).unwrap();
            std::fs::write(
                other_dir.join("demo-32bit-0.9-202612280506.x86_64.rpm"),
                "rpm",
            )
            .unwrap();
        });
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        let log = run.log.expect("log written");
        assert!(
            log.contains("OTHER dir/demo-32bit-0.9-202612280506.x86_64.rpm"),
            "{log}"
        );
        assert!(!log.contains('*'), "{log}");
    }

    #[test]
    fn log_pins_mode_and_mtime_on_every_write_path() {
        // No packages: noted in the log, exit 0, pinned.
        let run = run_script(
            "no-packages",
            Some(0),
            &[],
            "1765972800",
            "1765972801",
            stale_0600,
        );
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(run.log.as_deref(), Some("no binary packages to lint\n"));
        assert!(run.stdout.contains("no binary packages"), "{}", run.stdout);
        assert_eq!(run.metadata, Some((0o644, 1_765_972_801)));
        // Absent rpmlint: noted in the log, exit 0,
        // log still written and pinned.
        let run = run_script(
            "absent",
            None,
            &["demo.rpm"],
            "1765972800",
            "1765972801",
            stale_0600,
        );
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(
            run.log.as_deref(),
            Some("rpmlint not installed in build root; skipping rpmlint\n")
        );
        assert_eq!(run.metadata, Some((0o644, 1_765_972_801)));
        // Lint run: rpmlint's exit status and output are
        // preserved, epoch alone derives the epoch+1 clamp.
        let run = run_script(
            "lint-fails",
            Some(7),
            &["demo.rpm"],
            "1765972800",
            "",
            stale_0600,
        );
        assert_eq!(run.code, Some(7), "{}", run.stderr);
        assert_eq!(
            run.log.as_deref(),
            Some("stub rpmlint output: --info demo.rpm\n")
        );
        assert!(run.stdout.contains("RPMLINT report:"), "{}", run.stdout);
        assert!(run.stdout.contains("stub rpmlint output"), "{}", run.stdout);
        assert_eq!(run.metadata, Some((0o644, 1_765_972_801)));
        // Epoch-less lint success: mode still canonical.
        let run = run_script("lint-ok", Some(0), &["demo.rpm"], "", "", stale_0600);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(run.metadata.map(|(mode, _)| mode), Some(0o644));
        // A bare log name in the current directory
        // publishes by leaf name in the validated dir.
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpmlint-dot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(RPMLINT_SCRIPT)
            .arg("buildcrab-rpmlint")
            .arg("rpmlint.log")
            .arg(".")
            .current_dir(&dir)
            .env("SOURCE_DATE_EPOCH", "")
            .env("SOURCE_DATE_EPOCH_MTIME", "")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("rpmlint.log")).unwrap(),
            "no binary packages to lint\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
        // Leading zeros are decimal, never octal.
        for (case, epoch, mtime) in [("leading-zero", "010", 11), ("octal-digit", "08", 9)] {
            let run = run_script(case, Some(0), &[], epoch, "", |_| {});
            assert_eq!(run.code, Some(0), "{case}: {}", run.stderr);
            assert_eq!(run.metadata, Some((0o644, mtime)), "{case}");
        }
    }

    #[test]
    fn log_refuses_bad_epoch_and_symlink_before_writing() {
        // Both epoch variables validate when present, and
        // refusal precedes the write: the pre-existing log
        // keeps content, mode, and mtime.
        for (case, epoch, epoch_mtime) in [
            ("bad-epoch", "notanepoch", ""),
            ("bad-epoch-valid-mtime", "notanepoch", "1765972801"),
            ("bad-mtime", "1765972800", "08x"),
        ] {
            let run = run_script(case, Some(0), &[], epoch, epoch_mtime, stale_0600);
            assert_eq!(run.code, Some(1), "{case}: {}", run.stderr);
            assert!(
                run.stderr.contains("SOURCE_DATE_EPOCH"),
                "{case}: {}",
                run.stderr
            );
            assert_eq!(run.log.as_deref(), Some("stale\n"), "{case}");
            assert_eq!(run.metadata, Some((0o600, 1_234_567_890)), "{case}");
        }
        // A symlinked or non-regular log is never written
        // through.
        let run = run_script(
            "symlinked-log",
            Some(0),
            &[],
            "1765972800",
            "1765972801",
            |log| {
                let target = log.parent().unwrap().join("target.log");
                std::fs::write(&target, "stale\n").unwrap();
                std::os::unix::fs::symlink(&target, log).unwrap();
            },
        );
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains("symlink"), "{}", run.stderr);
        assert_eq!(run.log.as_deref(), Some("stale\n"));
        // A symlink planted at the log while rpmlint runs
        // is never written through: publish replaces it
        // exclusively, the log carries the report, and the
        // target keeps its stale content (read back via
        // the log path only if the symlink survived).
        let run = run_script(
            "replanted-log",
            Some(0),
            &["demo.rpm"],
            "1765972800",
            "1765972801",
            |log| {
                std::fs::write(log.parent().unwrap().parent().unwrap().join("plant"), "").unwrap();
            },
        );
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(
            run.log.as_deref(),
            Some("stub rpmlint output: --info demo.rpm\n")
        );
        assert_eq!(run.metadata, Some((0o644, 1_765_972_801)));
        assert!(
            !run.log_is_symlink,
            "planted symlink must not survive publish"
        );
        // A parent directory swapped while rpmlint runs
        // refuses publication: the planted log in the new
        // directory is never removed or written.
        let run = run_script(
            "changed-parent",
            Some(0),
            &["demo.rpm"],
            "1765972800",
            "1765972801",
            |log| {
                std::fs::write(
                    log.parent().unwrap().parent().unwrap().join("plant-parent"),
                    "",
                )
                .unwrap();
            },
        );
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains("changed"), "{}", run.stderr);
        assert_eq!(run.log.as_deref(), Some("planted\n"));
        assert!(!run.log_is_symlink);
        // The report replay binds to the validated
        // directory too: a temp leaf planted in the new
        // directory is never read back by path.
        assert!(!run.stdout.contains("planted-report"), "{}", run.stdout);
        let run = run_script("directory-log", Some(0), &[], "", "", |log| {
            std::fs::create_dir_all(log).unwrap();
        });
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert!(run.stderr.contains("not a regular file"), "{}", run.stderr);
    }
}
