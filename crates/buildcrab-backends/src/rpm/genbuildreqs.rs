//! Dynamic build-requires (`%generate_buildrequires`) contract.
//!
//! Stock obs-build runs `rpmbuild -br`, diffs the generated
//! requires against the static ones with `sort | uniq -u`, and
//! exits 9 when the build then fails for missing generated
//! dependencies. The symmetric difference drops a generated
//! requirement that duplicates a static name regardless of its
//! version constraint, and exit 9/11 are undocumented. Here the
//! baseline is the rpm-expanded, target-applicable static set
//! (`rpmspec --requires` in the root), the difference is exact
//! name-plus-constraint equality, and the outcome is a typed
//! verdict error kind; only the OBS adapter renders it as the
//! stock exit 9 bs_worker expects. The generated-buildreqs
//! artifact carries canonical metadata like the modulemd
//! stamp: mode 0644 regardless of ambient umask, and under
//! a declared epoch (the probe inherits the rpmbuild step
//! environment) the mtime clamp instead of wall time, on
//! both the diffed and empty-set paths. The epoch
//! environment validates (both variables when present,
//! leading zeros decimal, never octal) before the probe
//! runs or the output is touched. Publication is bound
//! to the validated output directory: a parent swapped
//! while the static or probe command runs refuses
//! instead of redirecting the output, the static set
//! files are checked regular and non-symlink before
//! each read across a tool invocation, and the static
//! baseline's identity and content are verified across
//! the probe (dev:inode alone can be reused by a
//! remove-and-recreate replacement).
//! A grep filter's output creation is checked separately
//! from grep's own status, so a failed redirection
//! (status 1, like a no-match grep) never reads as an
//! empty result, and the zero-status empty set is
//! created after the probe succeeds, never published
//! from a temp file the probe could have replaced.

/// Probe script run in the prepared root before the build.
/// Arguments: output path, SRPMS directory, static-command
/// count, probe-command count, static command argv, probe
/// command argv. Every stage writes a temp file and its exit
/// status is checked; no pipeline masks a failure into an
/// empty generated set. Probe output is captured to a temp
/// log, never the build log: `rpmbuild -br` prints the
/// %generate_buildrequires section and a Wrote line for the
/// temporary buildreqs nosrc rpm, and the build that
/// follows repeats the section, so a leaked probe breaks
/// the log contract (duplicated section, unmodelled Wrote).
/// On failure the captured diagnostics replay to stderr.
/// A failure of a stage the probe itself owns — its temp
/// files, its grep/sort diff, a `-br` exit 11 with no
/// buildreqs package, an unreadable probe package — is a
/// tool-contract failure, never the recipe's: the script
/// ends the replay with the [`PROBE_CONTRACT_PREFIX`]
/// diagnostic, which classification maps to the engine
/// verdict kind. The static and probe commands keep their
/// own diagnostics: they judge the recipe.
pub const PROBE_SCRIPT: &str = "out=$1; srpms=$2; nstatic=$3; nprobe=$4; shift 4; \
    outdir=$(dirname \"$out\"); outleaf=$(basename \"$out\"); \
    run_slice() { skip=$1; n=$2; extra=$3; shift 3; i=0; \
    for a in \"$@\"; do i=$((i+1)); \
    if [ $i -gt $skip ] && [ $i -le $((skip+n)) ]; then set -- \"$@\" \"$a\"; fi; \
    shift; done; \
    if [ -n \"$extra\" ]; then \"$@\" \"$extra\"; else \"$@\"; fi; }; \
    contract() { printf '\\n' >&2; \
    echo \"error: buildcrab genbuildreqs probe contract failure: $1\" >&2; }; \
    inode_id() { id=$(stat -c '%d:%i' \"$1\" 2>/dev/null) \
    || id=$(stat -f '%d:%i' \"$1\" 2>/dev/null) || return 1; \
    case \"$id\" in *[!0-9:]*|:*|*:|*:*:*) return 1;; esac; \
    printf '%s' \"$id\"; }; \
    check_dirs() { [ ! -L \"$outdir\" ] \
    && [ \"$(inode_id \"$outdir\")\" = \"$outdir_id\" ] \
    && [ ! -L \"$srpms\" ] \
    && [ \"$(inode_id \"$srpms\")\" = \"$srpms_id\" ] \
    || { contract 'probe output directory changed while probing'; exit 1; }; }; \
    pin() { [ -f \"$out\" ] && [ ! -L \"$out\" ] \
    || { contract 'cannot pin the generated-buildreqs output mode'; exit 1; }; \
    chmod 644 \"$out\" \
    || { contract 'cannot pin the generated-buildreqs output mode'; exit 1; }; \
    if [ -n \"$epoch_mtime\" ]; then \
    touch -d \"@$epoch_mtime\" \"$out\" 2>/dev/null \
    || { [ \"$epoch_mtime\" -le 9223372036 ] \
    && iso=$(date -u -r \"$epoch_mtime\" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) \
    && [ \"$(date -u -j -f %Y-%m-%dT%H:%M:%SZ \"$iso\" +%s 2>/dev/null)\" = \"$epoch_mtime\" ] \
    && touch -d \"$iso\" \"$out\"; } \
    || { contract 'cannot pin the generated-buildreqs output mtime'; exit 1; }; \
    fi; }; \
    epoch_mtime=; \
    if [ -n \"${SOURCE_DATE_EPOCH:-}\" ]; then \
    case \"$SOURCE_DATE_EPOCH\" in *[!0-9]*) \
    contract 'epoch environment is not numeric'; exit 1;; esac; \
    epoch=$SOURCE_DATE_EPOCH; \
    while case \"$epoch\" in 0?*) true;; *) false;; esac; \
    do epoch=${epoch#0}; done; \
    [ \"${#epoch}\" -gt 10 ] \
    && { contract 'epoch environment is out of range'; exit 1; }; \
    epoch_mtime=$((epoch + 1)); fi; \
    if [ -n \"${SOURCE_DATE_EPOCH_MTIME:-}\" ]; then \
    case \"$SOURCE_DATE_EPOCH_MTIME\" in *[!0-9]*) \
    contract 'epoch environment is not numeric'; exit 1;; esac; \
    epoch_mtime=$SOURCE_DATE_EPOCH_MTIME; \
    while case \"$epoch_mtime\" in 0?*) true;; *) false;; esac; \
    do epoch_mtime=${epoch_mtime#0}; done; \
    [ \"${#epoch_mtime}\" -gt 10 ] \
    && { contract 'epoch environment is out of range'; exit 1; }; fi; \
    [ -L \"$outdir\" ] || [ -L \"$srpms\" ] \
    && { contract 'cannot create the probe output directories'; exit 1; }; \
    mkdir -p \"$outdir\" \"$srpms\" \
    || { contract 'cannot create the probe output directories'; exit 1; }; \
    [ -L \"$outdir\" ] || [ -L \"$srpms\" ] \
    && { contract 'cannot create the probe output directories'; exit 1; }; \
    outdir_id=$(inode_id \"$outdir\") \
    || { contract 'cannot create the probe output directories'; exit 1; }; \
    srpms_id=$(inode_id \"$srpms\") \
    || { contract 'cannot create the probe output directories'; exit 1; }; \
    [ -L \"$out\" ] \
    && { contract 'generated-buildreqs output is a symlink'; exit 1; }; \
    [ -e \"$out\" ] && [ ! -f \"$out\" ] \
    && { contract 'generated-buildreqs output is not a regular file'; exit 1; }; \
    rm -f \"$out\" \
    && (set -C; : > \"$out\") \
    || { contract 'cannot write the generated-buildreqs output'; exit 1; }; \
    rm -f \"$srpms\"/*.buildreqs.nosrc.rpm \
    || { contract 'cannot remove stale buildreqs packages'; exit 1; }; \
    static=$(mktemp \"${TMPDIR:-/tmp}/buildcrab-genbuildreqs.XXXXXX\") || { contract 'cannot create a probe temp file'; exit 1; }; \
    gen=$(mktemp \"${TMPDIR:-/tmp}/buildcrab-genbuildreqs.XXXXXX\") || { contract 'cannot create a probe temp file'; exit 1; }; \
    probelog=$(mktemp \"${TMPDIR:-/tmp}/buildcrab-genbuildreqs.XXXXXX\") || { contract 'cannot create a probe temp file'; exit 1; }; \
    staticlog=$(mktemp \"${TMPDIR:-/tmp}/buildcrab-genbuildreqs.XXXXXX\") || { contract 'cannot create a probe temp file'; exit 1; }; \
    trap 'rm -f \"$static\" \"$static.raw\" \"$static.filtered\" \"$static.filtered.status\" \"$gen\" \"$gen.raw\" \"$gen.filtered\" \"$gen.filtered.status\" \"$gen.diff\" \"$gen.diff.status\" \"$gen.empty\" \"$probelog\" \"$staticlog\"' EXIT; \
    replay() { for f in \"$staticlog\" \"$probelog\"; do \
    [ -f \"$f\" ] && [ ! -L \"$f\" ] && cat \"$f\" >&2; done; }; \
    publish() { src=$1; case \"$src\" in /*) ;; *) src=$PWD/$src;; esac; \
    [ -f \"$src\" ] && [ ! -L \"$src\" ] \
    || { contract 'cannot write the generated-buildreqs output'; exit 1; }; \
    check_dirs; \
    cd \"$outdir\" \
    || { contract 'cannot write the generated-buildreqs output'; exit 1; }; \
    [ \"$(inode_id .)\" = \"$outdir_id\" ] \
    || { contract 'probe output directory changed while probing'; exit 1; }; \
    rm -f \"./$outleaf\" \
    && (set -C; cat \"$src\" > \"./$outleaf\") \
    && [ -f \"./$outleaf\" ] && [ ! -L \"./$outleaf\" ] \
    || { contract 'cannot write the generated-buildreqs output'; exit 1; }; \
    out=\"./$outleaf\"; }; \
    grep_to() { dest=$1; shift; rm -f \"$dest\" \"$dest.status\"; \
    (set -C; { grep \"$@\"; printf '%s' \"$?\" > \"$dest.status\"; } \
    > \"$dest\"); \
    [ -f \"$dest\" ] && [ ! -L \"$dest\" ] \
    && [ -f \"$dest.status\" ] && [ ! -L \"$dest.status\" ] || return 2; \
    gst=$(cat \"$dest.status\"); rm -f \"$dest.status\"; \
    case \"$gst\" in 0|1) return 0;; *[!0-9]*|'') return 2;; \
    *) return \"$gst\";; esac; }; \
    rm -f \"$static.raw\" \"$staticlog\"; \
    (set -C; run_slice 0 \"$nstatic\" '' \"$@\" > \"$static.raw\" 2>\"$staticlog\"); st=$?; \
    if [ $st -ne 0 ]; then replay; exit $st; fi; \
    [ -f \"$static.raw\" ] && [ ! -L \"$static.raw\" ] \
    || { replay; contract 'probe temp file was replaced'; exit 1; }; \
    grep_to \"$static.filtered\" -v '^rpmlib(' \"$static.raw\"; st=$?; \
    if [ $st -ne 0 ]; then replay; \
    contract 'cannot filter the static requirements'; exit $st; fi; \
    rm -f \"$static\"; \
    (set -C; sort -u \"$static.filtered\" > \"$static\"); st=$?; \
    if [ $st -ne 0 ]; then replay; \
    contract 'cannot sort the static requirements'; exit $st; fi; \
    [ -f \"$static\" ] && [ ! -L \"$static\" ] \
    || { replay; contract 'probe temp file was replaced'; exit 1; }; \
    static_id=$(inode_id \"$static\") \
    || { replay; contract 'probe temp file was replaced'; exit 1; }; \
    static_ck=$(cksum < \"$static\") \
    || { replay; contract 'probe temp file was replaced'; exit 1; }; \
    check_dirs; \
    rm -f \"$probelog\"; \
    (set -C; run_slice \"$nstatic\" \"$nprobe\" --nodeps \"$@\" >\"$probelog\" 2>&1); st=$?; \
    if [ $st -eq 0 ]; then check_dirs; \
    [ -f \"$static\" ] && [ ! -L \"$static\" ] \
    && [ \"$(inode_id \"$static\")\" = \"$static_id\" ] \
    && [ \"$(cksum < \"$static\")\" = \"$static_ck\" ] \
    || { replay; contract 'probe temp file was replaced'; exit 1; }; \
    rm -f \"$srpms\"/*.buildreqs.nosrc.rpm \
    || { replay; contract 'cannot remove the probe buildreqs package'; exit 1; }; \
    rm -f \"$gen.empty\" \
    && (set -C; : > \"$gen.empty\") \
    && [ -f \"$gen.empty\" ] && [ ! -L \"$gen.empty\" ] \
    || { replay; contract 'cannot write the generated-buildreqs output'; exit 1; }; \
    publish \"$gen.empty\"; pin; exit 0; fi; \
    if [ $st -ne 11 ]; then replay; exit $st; fi; \
    check_dirs; \
    reqs=; for f in \"$srpms\"/*.buildreqs.nosrc.rpm; do \
    [ -f \"$f\" ] && [ ! -L \"$f\" ] && reqs=$f; done; \
    if [ -z \"$reqs\" ]; then replay; \
    contract 'rpmbuild -br exited 11 without writing a buildreqs.nosrc.rpm'; \
    exit 1; fi; \
    [ -f \"$probelog\" ] && [ ! -L \"$probelog\" ] \
    || { contract 'probe temp file was replaced'; exit 1; }; \
    rm -f \"$gen.raw\"; \
    (set -C; rpm -qp --requires \"$reqs\" > \"$gen.raw\" 2>>\"$probelog\"); st=$?; \
    rm -f \"$srpms\"/*.buildreqs.nosrc.rpm; rmst=$?; \
    if [ $st -ne 0 ]; then replay; \
    contract 'cannot read the buildreqs.nosrc.rpm written by rpmbuild -br'; \
    exit $st; fi; \
    if [ $rmst -ne 0 ]; then replay; \
    contract 'cannot remove the probe buildreqs package'; exit $rmst; fi; \
    grep_to \"$gen.filtered\" -v '^rpmlib(' \"$gen.raw\"; st=$?; \
    if [ $st -ne 0 ]; then replay; \
    contract 'cannot filter the generated requirements'; exit $st; fi; \
    rm -f \"$gen\"; \
    (set -C; sort -u \"$gen.filtered\" > \"$gen\"); st=$?; \
    if [ $st -ne 0 ]; then replay; \
    contract 'cannot sort the generated requirements'; exit $st; fi; \
    [ -f \"$static\" ] && [ ! -L \"$static\" ] \
    && [ \"$(inode_id \"$static\")\" = \"$static_id\" ] \
    && [ \"$(cksum < \"$static\")\" = \"$static_ck\" ] \
    || { replay; contract 'probe temp file was replaced'; exit 1; }; \
    grep_to \"$gen.diff\" -vxF -f \"$static\" \"$gen\"; st=$?; \
    if [ $st -ne 0 ]; then replay; \
    contract 'cannot diff the generated requirements against the static set'; \
    exit $st; fi; publish \"$gen.diff\"; pin; exit 0";

/// Diagnostic prefix (after `error: `) the probe script
/// ends a tool-contract failure with.
pub const PROBE_CONTRACT_PREFIX: &str = "buildcrab genbuildreqs probe contract failure:";

/// Every message the probe script ends a tool-contract
/// failure with, after [`PROBE_CONTRACT_PREFIX`].
/// Classification anchors on the final error line being
/// exactly one of these: a copy printed by the recipe is
/// followed by rpmbuild's own error line — glued onto an
/// unterminated copy or on its own line — and neither
/// form equals a known message, so neither claims the
/// engine verdict.
pub const PROBE_CONTRACT_MESSAGES: &[&str] = &[
    "cannot create the probe output directories",
    "cannot write the generated-buildreqs output",
    "cannot remove stale buildreqs packages",
    "cannot create a probe temp file",
    "cannot filter the static requirements",
    "cannot sort the static requirements",
    "cannot remove the probe buildreqs package",
    "rpmbuild -br exited 11 without writing a buildreqs.nosrc.rpm",
    "cannot read the buildreqs.nosrc.rpm written by rpmbuild -br",
    "cannot filter the generated requirements",
    "cannot sort the generated requirements",
    "cannot diff the generated requirements against the static set",
    "generated-buildreqs output is a symlink",
    "generated-buildreqs output is not a regular file",
    "cannot pin the generated-buildreqs output mode",
    "cannot pin the generated-buildreqs output mtime",
    "epoch environment is not numeric",
    "epoch environment is out of range",
    "probe temp file was replaced",
    "probe output directory changed while probing",
];

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Run the probe script against fake static/probe/rpm
    /// commands: the diff is constraint-aware, a corrupt
    /// buildreqs package fails instead of writing an empty
    /// set, and a zero-status probe writes an empty set.
    /// Every stub records its argv, so the slice boundaries
    /// and the appended `--nodeps` are pinned: a stub that
    /// ignores its arguments would let the probe invocation
    /// drift unnoticed.
    #[test]
    fn probe_script_diffs_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-genbuildreqs-probe-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("SRPMS")).unwrap();
        std::fs::create_dir_all(dir.join("OTHER")).unwrap();
        std::fs::create_dir_all(dir.join("tmp")).unwrap();
        let write = |name: &str, body: &str| {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            path
        };
        // Static baseline: bash unconstrained, gcc >= 12.
        let static_cmd = write(
            "static",
            &format!(
                "#!/bin/sh\nif [ -e {0}/plant-probelog ]; then printf 'stale\\n' > {0}/target; for f in {0}/tmp/*; do rm -f \"$f\"; ln -s {0}/target \"$f\"; done; fi\nif [ -e {0}/plant-static-filtered-dir ]; then for f in {0}/tmp/*; do mkdir \"$f.filtered\"; done; fi\nprintf '%s\\n' \"$@\" > {0}/static.argv\necho 'static diagnostic' >&2\nif [ -e {0}/static-rpmlib-only ]; then printf 'rpmlib(Foo) <= 1\\n'; else printf 'bash\\ngcc >= 12\\n'; fi\n",
                dir.display()
            ),
        );
        // Probe: emits the rpmbuild stage markers a real
        // `rpmbuild -br` prints (Executing + Wrote nosrc),
        // writes a buildreqs package, then exits 11
        // (generated set written), 0 when $PROBE_ZERO is
        // set (nothing generated), or 3 when $PROBE_FAIL is
        // set. The markers are the probe's, not the build's:
        // a successful probe must not leak them into the
        // build log, where the build repeats the section
        // and the temporary nosrc Wrote line is unmodelled.
        let probe_cmd = write(
            "probe",
            &format!(
                "#!/bin/sh\nif [ -e {0}/plant-static-regular ]; then for f in {0}/tmp/*; do if [ \"$(cat \"$f\")\" = \"$(printf 'bash\\ngcc >= 12')\" ]; then rm -f \"$f\"; printf 'poison\\n' > \"$f\"; fi; done; fi\nif [ -e {0}/plant-gen-regular ]; then for f in {0}/tmp/*; do if [ ! -s \"$f\" ]; then rm -f \"$f\"; printf 'poison\\n' > \"$f\"; fi; done; fi\nif [ -e {0}/plant-gen-filtered-dir ]; then for f in {0}/tmp/*; do mkdir \"$f.filtered\"; done; fi\nif [ -e {0}/plant-diff-dir ]; then for f in {0}/tmp/*; do mkdir \"$f.diff\"; done; fi\nif [ -e {0}/plant-parent ]; then mv {0}/OTHER {0}/OTHER-moved; mkdir {0}/OTHER; printf 'planted\\n' > {0}/OTHER/_generated_buildreqs; fi\nif [ -e {0}/plant-static ]; then for f in {0}/tmp/*; do if [ \"$(cat \"$f\")\" = \"$(printf 'bash\\ngcc >= 12')\" ]; then printf 'poison\\n' > {0}/target; rm -f \"$f\"; ln -s {0}/target \"$f\"; fi; done; fi\nif [ -e {0}/plant ]; then printf 'stale\\n' > {0}/target; rm -f {0}/OTHER/_generated_buildreqs; ln -s {0}/target {0}/OTHER/_generated_buildreqs; fi\nprintf '%s\\n' \"$@\" > {0}/probe.argv\necho 'Executing(%generate_buildrequires): /bin/sh -e /var/tmp/rpm-tmp.0'\necho 'Wrote: {0}/SRPMS/demo-1-1.buildreqs.nosrc.rpm'\necho 'probe diagnostic' >&2\nif [ -z \"$PROBE_NOSRC\" ]; then : > {0}/SRPMS/demo-1-1.buildreqs.nosrc.rpm; else printf 'unterminated probe tail'; fi\nif [ -n \"$PROBE_FAIL\" ]; then exit 3; fi\nif [ -n \"$PROBE_ZERO\" ]; then exit 0; fi\nexit 11\n",
                dir.display()
            ),
        );
        // rpm -qp: generated set, or corrupt when $CORRUPT set.
        let rpm_cmd = write(
            "rpm",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > {0}/rpm.argv\nif [ -n \"$CORRUPT\" ]; then echo 'error: not an rpm' >&2; exit 1; fi\nif [ -e {0}/gen-same ]; then printf 'bash\\ngcc >= 12\\n'; exit 0; fi\nif [ -e {0}/gen-rpmlib-only ]; then printf 'rpmlib(DynamicBuildRequires) <= 4.15.0-1\\n'; exit 0; fi\nprintf 'bash\\nbash >= 1\\ngcc >= 12\\nmake\\nrpmlib(DynamicBuildRequires) <= 4.15.0-1\\n'\n",
                dir.display()
            ),
        );
        // rm: pass-through, or failing when $RM_FAIL set,
        // so a probe-owned removal stage can break.
        let _rm_cmd = write(
            "rm",
            "#!/bin/sh\nif [ -n \"$RM_FAIL\" ]; then echo 'rm: cannot remove' >&2; exit 1; fi\nPATH=/usr/bin:/bin exec rm \"$@\"\n",
        );
        let out = dir.join("OTHER/_generated_buildreqs");
        // Multi-argument static and probe commands, so the
        // recorded argv pins the slice boundaries: the
        // static command gets exactly its arguments, the
        // probe its arguments plus the appended --nodeps
        // that forces generation for satisfied requirements.
        let run = |corrupt: bool,
                   probe_zero: bool,
                   probe_fail: bool,
                   probe_nosrc: bool,
                   rm_fail: bool,
                   epoch: &str,
                   epoch_mtime: &str| {
            for name in ["static.argv", "probe.argv", "rpm.argv"] {
                let _ = std::fs::remove_file(dir.join(name));
            }
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(PROBE_SCRIPT)
                .arg("buildcrab-genbuildreqs")
                .arg(&out)
                .arg(dir.join("SRPMS"))
                .arg("3")
                .arg("3")
                .arg(&static_cmd)
                .arg("-q")
                .arg("--requires")
                .arg(&probe_cmd)
                .arg("-br")
                .arg("demo.spec")
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        dir.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .env("CORRUPT", if corrupt { "1" } else { "" })
                .env("PROBE_ZERO", if probe_zero { "1" } else { "" })
                .env("PROBE_FAIL", if probe_fail { "1" } else { "" })
                .env("PROBE_NOSRC", if probe_nosrc { "1" } else { "" })
                .env("RM_FAIL", if rm_fail { "1" } else { "" })
                .env("TMPDIR", dir.join("tmp"))
                .env("SOURCE_DATE_EPOCH", epoch)
                .env("SOURCE_DATE_EPOCH_MTIME", epoch_mtime)
                .output()
                .unwrap()
        };
        let recorded = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        let assert_invocations = || {
            assert_eq!(recorded("static.argv"), "-q\n--requires\n");
            assert_eq!(recorded("probe.argv"), "-br\ndemo.spec\n--nodeps\n");
        };
        let _ = rpm_cmd;
        // The contract diagnostic is the final error line
        // and classifies as the tool-contract kind.
        let assert_contract_failure = |output: &std::process::Output| {
            let logged = String::from_utf8_lossy(&output.stderr);
            let last_error = logged
                .lines()
                .map(str::trim)
                .rev()
                .find(|line| line.starts_with("error:"))
                .unwrap_or_default();
            assert!(
                last_error.starts_with(&format!("error: {PROBE_CONTRACT_PREFIX}")),
                "contract diagnostic must end the replay: {logged}"
            );
            match super::super::failure::classify_rpmbuild(output.status.code(), &logged) {
                super::super::failure::RpmbuildOutcome::Failed(failure) => {
                    assert_eq!(
                        failure.kind,
                        super::super::failure::FailureKind::ToolContract
                    )
                }
                super::super::failure::RpmbuildOutcome::Success => {
                    panic!("contract failure classified as success")
                }
            }
        };
        assert!(PROBE_SCRIPT.contains(PROBE_CONTRACT_PREFIX));
        for message in PROBE_CONTRACT_MESSAGES {
            assert!(
                PROBE_SCRIPT.contains(message),
                "script lost contract message {message:?}"
            );
        }
        let output = run(false, false, false, false, false, "", "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // Successful probe output is captured, not logged:
        // neither stage marker nor diagnostic reaches the
        // build log.
        let logged = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !logged.contains("Executing(%generate_buildrequires)")
                && !logged.contains("buildreqs.nosrc.rpm")
                && !logged.contains("probe diagnostic")
                && !logged.contains("static diagnostic"),
            "probe output leaked into the build log: {logged}"
        );
        assert_invocations();
        assert_eq!(
            recorded("rpm.argv"),
            format!(
                "-qp\n--requires\n{}/SRPMS/demo-1-1.buildreqs.nosrc.rpm\n",
                dir.display()
            )
        );
        // bash >= 1 is additional beside static bash; exact
        // duplicates and rpmlib lines are dropped.
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "bash >= 1\nmake\n");
        // An unreadable probe package is a tool-contract
        // failure: diagnostics replay, the contract
        // diagnostic ends them, and classification gives
        // the engine-mapped kind, never the recipe's.
        let output = run(true, false, false, false, false, "", "");
        assert!(!output.status.success(), "corrupt reqs must fail");
        let logged = String::from_utf8_lossy(&output.stderr);
        assert!(
            logged.contains("probe diagnostic") && logged.contains("error: not an rpm"),
            "failure must replay probe diagnostics: {logged}"
        );
        assert_contract_failure(&output);
        assert_invocations();
        // Exit 11 with no buildreqs package written breaks
        // the same contract: rpm is never queried and the
        // verdict is the engine's, not the recipe's.
        // The probe log ends unterminated here: the
        // contract diagnostic must still start its own
        // line or the final-error-line anchor misses it.
        let output = run(false, false, false, true, false, "", "");
        assert_eq!(output.status.code(), Some(1));
        assert_contract_failure(&output);
        assert_invocations();
        assert!(
            !dir.join("rpm.argv").exists(),
            "missing buildreqs package must not query rpm"
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
        // A failed stale-package removal is a probe-owned
        // stage: contract failure before anything runs,
        // never a stale set silently diffed.
        let output = run(false, false, false, false, true, "", "");
        assert_eq!(output.status.code(), Some(1));
        assert_contract_failure(&output);
        assert!(
            !dir.join("static.argv").exists(),
            "failed removal must stop the probe before the static command"
        );
        // A failing probe replays its captured output and
        // keeps its exit status.
        let output = run(false, false, true, false, false, "", "");
        assert_eq!(output.status.code(), Some(3));
        let logged = String::from_utf8_lossy(&output.stderr);
        assert!(
            logged.contains("Executing(%generate_buildrequires)")
                && logged.contains("probe diagnostic")
                && logged.contains("static diagnostic"),
            "failing probe must replay diagnostics: {logged}"
        );
        assert_invocations();
        // Zero-status probe: nothing generated, so the set
        // is empty, the buildreqs package the probe wrote
        // is removed, and rpm is never queried.
        let output = run(false, true, false, false, false, "", "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_invocations();
        let logged = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !logged.contains("Executing(%generate_buildrequires)")
                && !logged.contains("probe diagnostic"),
            "zero-status probe output leaked: {logged}"
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
        assert!(
            !dir.join("SRPMS/demo-1-1.buildreqs.nosrc.rpm").exists(),
            "zero-status probe must not leave a buildreqs package"
        );
        assert!(
            !dir.join("rpm.argv").exists(),
            "zero-status probe must not query rpm"
        );
        // Declared epoch: the generated-buildreqs artifact
        // carries canonical mode and the epoch mtime clamp,
        // not the ambient umask/wall time or a pre-existing
        // file's mode, on both the diffed and the
        // zero-status (empty set) paths. A non-numeric epoch
        // environment refuses as a contract failure instead
        // of stamping wall time.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for probe_zero in [false, true] {
                std::fs::write(&out, "stale\n").unwrap();
                std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
                let output = run(false, probe_zero, false, false, false, "", "1765972801");
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let metadata = std::fs::metadata(&out).unwrap();
                assert_eq!(
                    metadata.permissions().mode() & 0o777,
                    0o644,
                    "probe_zero={probe_zero}"
                );
                assert_eq!(
                    metadata
                        .modified()
                        .unwrap()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    1_765_972_801,
                    "probe_zero={probe_zero}"
                );
            }
            let output = run(false, false, false, false, false, "", "notanepoch");
            assert!(!output.status.success(), "non-numeric epoch must refuse");
            assert_contract_failure(&output);
            // Both variables validate when present, before
            // probing: a non-numeric epoch beside a valid
            // mtime (and the reverse) refuses as a contract
            // failure with the probe never run and a
            // pre-existing output untouched.
            for (epoch, epoch_mtime) in [("notanepoch", "1765972801"), ("1765972800", "08x")] {
                std::fs::write(&out, "stale\n").unwrap();
                std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
                let output = run(false, false, false, false, false, epoch, epoch_mtime);
                assert!(
                    !output.status.success(),
                    "epoch={epoch} mtime={epoch_mtime} must refuse"
                );
                assert_contract_failure(&output);
                assert!(
                    !dir.join("static.argv").exists(),
                    "epoch validation must precede the probe"
                );
                assert_eq!(std::fs::read_to_string(&out).unwrap(), "stale\n");
                assert_eq!(
                    std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            // Leading zeros are decimal, never octal.
            for (epoch, mtime) in [("010", 11), ("08", 9), ("0000000008", 9)] {
                let output = run(false, false, false, false, false, epoch, "");
                assert!(
                    output.status.success(),
                    "epoch={epoch}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let metadata = std::fs::metadata(&out).unwrap();
                assert_eq!(
                    metadata.permissions().mode() & 0o777,
                    0o644,
                    "epoch={epoch}"
                );
                assert_eq!(
                    metadata
                        .modified()
                        .unwrap()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    mtime,
                    "epoch={epoch}"
                );
            }
        }
        // A symlink planted at the output while the probe
        // runs is never diffed through: publish replaces
        // it exclusively and the target is intact.
        std::fs::write(dir.join("plant"), "").unwrap();
        let output = run(false, false, false, false, false, "", "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "bash >= 1\nmake\n");
        assert!(
            !std::fs::symlink_metadata(&out)
                .unwrap()
                .file_type()
                .is_symlink(),
            "planted symlink must not survive publish"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("target")).unwrap(),
            "stale\n"
        );
        let _ = std::fs::remove_file(dir.join("plant"));
        // Temp files swapped for symlinks during the
        // static slice (spec macro expansion can run
        // shell) are never read through: static.raw is
        // checked before filtering, the run refuses as a
        // contract failure before the probe, and the
        // target is intact.
        std::fs::write(dir.join("plant-probelog"), "").unwrap();
        let output = run(false, false, false, false, false, "", "");
        assert_eq!(output.status.code(), Some(1));
        assert_contract_failure(&output);
        assert!(
            !dir.join("probe.argv").exists(),
            "replaced static.raw must stop the probe"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("target")).unwrap(),
            "stale\n"
        );
        let _ = std::fs::remove_file(dir.join("plant-probelog"));
        // The static set swapped for a symlink while the
        // probe runs is never read by the diff grep: the
        // run refuses as a contract failure and nothing
        // publishes.
        std::fs::write(dir.join("plant-static"), "").unwrap();
        let output = run(false, false, false, false, false, "", "");
        assert_eq!(output.status.code(), Some(1));
        assert_contract_failure(&output);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
        let _ = std::fs::remove_file(dir.join("plant-static"));
        // A grep filter whose output cannot be created
        // fails as a contract failure naming the filter
        // stage: a failed redirection exits 1 like a
        // no-match grep, and must never read as an empty
        // result. The destination is planted as a
        // directory the removal cannot clear. The same
        // distinction covers the generated filter and
        // the final diff, where a redirect failure must
        // stop publication.
        for (marker, message) in [
            (
                "plant-static-filtered-dir",
                "cannot filter the static requirements",
            ),
            (
                "plant-gen-filtered-dir",
                "cannot filter the generated requirements",
            ),
            (
                "plant-diff-dir",
                "cannot diff the generated requirements against the static set",
            ),
        ] {
            std::fs::write(dir.join(marker), "").unwrap();
            let output = run(false, false, false, false, false, "", "");
            assert!(!output.status.success(), "{marker} must fail");
            assert_contract_failure(&output);
            let logged = String::from_utf8_lossy(&output.stderr);
            assert!(logged.contains(message), "{marker}: {logged}");
            let _ = std::fs::remove_file(dir.join(marker));
            // Clear planted directories for the next case.
            for entry in std::fs::read_dir(dir.join("tmp")).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    let _ = std::fs::remove_dir_all(&path);
                }
            }
        }
        // Legitimate no-match greps still succeed: an
        // all-rpmlib static set, an all-rpmlib generated
        // set, and an empty diff each publish the empty
        // or full generated set as judged.
        std::fs::write(dir.join("static-rpmlib-only"), "").unwrap();
        let output = run(false, false, false, false, false, "", "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "bash\nbash >= 1\ngcc >= 12\nmake\n"
        );
        let _ = std::fs::remove_file(dir.join("static-rpmlib-only"));
        std::fs::write(dir.join("gen-rpmlib-only"), "").unwrap();
        let output = run(false, false, false, false, false, "", "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
        let _ = std::fs::remove_file(dir.join("gen-rpmlib-only"));
        std::fs::write(dir.join("gen-same"), "").unwrap();
        let output = run(false, false, false, false, false, "", "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
        let _ = std::fs::remove_file(dir.join("gen-same"));
        // The static baseline replaced by a regular file
        // while the probe runs refuses by identity, on
        // both the diffed and zero-status paths: a
        // regular-file check alone would diff against
        // the planted baseline or publish past it.
        for probe_zero in [false, true] {
            std::fs::write(dir.join("plant-static-regular"), "").unwrap();
            let output = run(false, probe_zero, false, false, false, "", "");
            assert_eq!(output.status.code(), Some(1), "probe_zero={probe_zero}");
            assert_contract_failure(&output);
            assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
            let _ = std::fs::remove_file(dir.join("plant-static-regular"));
        }
        // The pre-created empty temp replaced by a
        // regular file with content while a zero-status
        // probe runs never publishes: the empty set is
        // created after the probe succeeds.
        std::fs::write(dir.join("plant-gen-regular"), "").unwrap();
        let output = run(false, true, false, false, false, "", "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "");
        let _ = std::fs::remove_file(dir.join("plant-gen-regular"));
        // A parent directory swapped while the probe runs
        // refuses publication: the planted output in the
        // new directory is never removed or written.
        std::fs::write(dir.join("plant-parent"), "").unwrap();
        let output = run(false, false, false, false, false, "", "");
        assert_eq!(output.status.code(), Some(1));
        assert_contract_failure(&output);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "planted\n");
        let _ = std::fs::remove_file(dir.join("plant-parent"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
