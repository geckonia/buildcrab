#!/usr/bin/env python3
"""Post-build-checks and brp verdict judging for dual-run logs.

The inventory and classification live in post-build-checks.md
beside this module. System tools run the checks; this module
judges the verdict evidence in each arm's build log, which
the stage-marker comparison otherwise waives as log text.

A finding is (check, kind, subject): kind is "fail" for a
check verdict against the package, "unknown" for an infra
failure that stopped a check running, so the verdict is
not evidence either way, and "opt-out" for evidence a
declared opt-out suppressed upstream (the dangling-link
error NO_BRP_STALE_LINK_ERROR prints before suppressing
the failure, a kernel BuildID mismatch the
IGNORE_BUILDID_MISMATCH line then ignores). Subjects are
normalized across the scheduler release incarnation (a
scriptlet warning names name-version-release.arch; the
finding names the package), so the same failure in both
arms is one finding at differing incarnations.

Judging, per arm and across arms:

- unknown diffs in either arm, whatever the result and
  however identical both arms are: a check that never ran
  is not a pass.
- fail in a succeeded arm diffs: a failure the upstream
  scripts ignore (a %posttrans scriptlet warning) is not
  ignored here.
- fail sets must match across arms, counts included: a
  matched failure in two failed arms is parity, a failure
  in one arm only is a difference naming the check.
- opt-out evidence is not a failure in a succeeded arm:
  the package declared the choice and the payload
  comparison judges its effect. Brp opt-out sets must
  still match across arms, because brp and
  post-build-checks both run in both arms: an opt-out
  seen in one arm only is a difference. Mutation opt-out
  skipping lines (NO_BRP_PERMISSIONS, NO_BRP_STRIP_DEBUG,
  NO_BRP_AR) carry no finding; the payload judges them.

Presence is judged where the arm runs the checks by
definition. Both arms run post-build-checks (the engine
as its post-build-checks step), so a succeeded arm in
either role must carry the post-build-checks bracket
(00-check-install-rpms and 99-check-remove-rpms running)
and the judged brp calls (brp-25-symlink,
brp-50-generate-fips-hmac): silent absence is Unknown,
never a pass. A failed arm may have failed before either
section, so absence there does not diff.
Warning-only upstream checks (core files, lanana, libtool
deps) are rpmcrab-lint or no-merit in the inventory and
carry no finding here.
"""

import re
from collections import Counter, namedtuple

Finding = namedtuple("Finding", ["check", "kind", "subject"])

ELAPSED_RE = re.compile(r"^\[\s*[0-9]+s\]\s?")
RUNNING_RE = re.compile(r"^\.\.\. running (\S+)$")
BRP_CALL_RE = re.compile(
    r"^calling /usr/lib/rpm/brp-suse\.d/(brp-[A-Za-z0-9-]+)$"
)
SCRIPTLET_RE = re.compile(
    r"^(?:warning|error): %([a-z]+)\(([^)]+)\) scriptlet failed"
)
DEVFD_RE = re.compile(
    r"(brp-[A-Za-z0-9-]+)(?:: line [0-9]+)?: /dev/fd/[0-9]+: "
    r"No such file or directory"
)
VERIFY_ROW_RE = re.compile(
    r"^(?:[SM5DLUGTP?.]{9}|missing)\s+(?:c\s+)?(/\S+)$"
)
# The debuginfo/debugsource half of 50-check-invalid-requires:
# a header per package, then rpm --whatprovides evidence.
DEPENDENCY_CHECK_RE = re.compile(
    r"^dependency check for (\S+):$"
)
WHATPROVIDES_FAIL_RES = (
    re.compile(r"^package (.+) is not installed$"),
    re.compile(r"^no package provides (.+)$"),
)
# A whatprovides success line is the provider package
# alone, name-version-release.arch: the only line shape
# the dependency-check scope consumes as success evidence.
PROVIDER_RE = re.compile(
    r"^[^\s/:]+-[^\s/:]+-[^\s/:]+\.[^\s/:]+$"
)
# A shell exec failure names the check script path, then
# the error, with or without a shell prefix: any such
# suffix means the check never ran, whatever the errno
# spelling.
CHECK_MISSING_RE = re.compile(
    r"/usr/lib/(?:rpm/brp-suse\.d/(brp-[A-Za-z0-9-]+)"
    r"|build/checks/([0-9]+-check-[a-z-]+))"
    r"(?:: line [0-9]+)?: \S"
)
CHECK_DIED_RE = re.compile(
    r"Died at /usr/lib/build/checks/([0-9]+-check-[a-z-]+)"
)
# Pathless findfileconflicts die/warn shapes: the message
# omits the script path, so the shape itself is the
# marker-independent evidence.
FINDCONFLICTS_DIE_RE = re.compile(
    r"^(?:close failed|Usage: findfileconflicts"
    r"|open (?:-|\S*RPMS\S*): \S)"
)
RPM_WARN_RE = re.compile(r"^(\S+\.rpm): \S")
BAD_RPM_RE = re.compile(
    r"^(?:Bad rpm (\S+)|(\S+): missing rpm tags)$"
)
KERNEL_IGNORING = (
    "... Ignoring BuildID mismatch "
    "(IGNORE_BUILDID_MISMATCH exists in kernel source dir)"
)

# Presence brackets for a succeeded arm: the post-build
# checks stock runs first and last, and the judged brp
# scripts rpmbuild calls in both arms.
POSTCHECK_BRACKET = (
    "00-check-install-rpms", "99-check-remove-rpms",
)
BRP_JUDGED = ("brp-25-symlink", "brp-50-generate-fips-hmac")

# Runtime fatal shapes: a check that dies this way never
# produced a verdict, whatever script it was running.
_FATAL_WORDS = (
    r"Killed|Terminated|Hangup|Quit|Segmentation fault"
    r"|Aborted|Bus error|Illegal instruction"
    r"|Floating point exception|Alarm clock"
    r"|CPU time limit exceeded|File size limit exceeded"
    r"|Virtual timer expired|Profiling timer expired"
    r"|User defined signal [12]"
)
FATAL_RE = re.compile(
    r"^(?:Out of memory!|Cannot allocate memory|panic:.*"
    r"|(?:" + _FATAL_WORDS + r")(?: \(core dumped\))?)$"
    r"|:\s*\d+\s+(?:" + _FATAL_WORDS + r")\b"
)

# Judge checks with no scriptlet chatter in scope: output
# that is neither a modelled verdict nor known benign
# framing is Unknown, never waived. Install/remove and
# installtest run package scriptlets, whose arbitrary
# output is not verdict evidence, so they carry only the
# fatal-shape rule above.
CATCHALL_BENIGN = {
    # Unowned-directory list lines are detail consumed
    # only under their header (detail_list in findings);
    # any other filelist output is Unknown.
    "50-check-filelist": re.compile(r"(?!)"),
    "50-check-gconf-scriptlets": re.compile(
        r"^See /etc/rpm/macros\.gconf2"),
    "50-check-invalid-provides": re.compile(
        r"^(?:Remove it, self-provides"
        r"|If you don't understand)"),
    "50-check-invalid-requires": re.compile(r"(?!)"),
    "50-check-kernel-build-id": re.compile(r"^\.\.\. "),
    "50-check-permissions": re.compile(
        r"^(?:-{10,}|Please add '%verify"
        r"|--- |\+\+\+ |@@ |[-+]\S)"),
    "brp-25-symlink": re.compile(
        r"^(?:INFO: relinking|You might want"
        r"|skip the files|Add the package providing"
        r"|\S+ -> \S+$)"),
    "brp-50-generate-fips-hmac": re.compile(r"(?!)"),
}

# (check, pattern, subject group or None) for fail findings
# whose line shape is the whole signature. Patterns anchor
# on the upstream scripts' own output; the inventory names
# the file and line each signature comes from.
FAIL_SIGNATURES = (
    ("00-check-install-rpms",
     re.compile(r"^failed to install rpms, aborting build$"), None),
    ("99-check-remove-rpms",
     re.compile(r"^failed to remove rpms, aborting build$"), None),
    ("50-check-installtest",
     re.compile(
         r"^(?:preinstall|postinstall|preuninstall|"
         r"postuninstall) script of (\S+) failed$"), 1),
    ("50-check-installtest",
     re.compile(
         r"^pre/postinstall/uninstall script of (\S+) "
         r"modifies filelist!$"), 1),
    ("50-check-gconf-scriptlets",
     re.compile(
         r"^ERROR: (\S+): Missing or incorrect schemas "
         r"installation for (\S+)$"), 2),
    ("50-check-gconf-scriptlets",
     re.compile(
         r"^ERROR: Missing or incorrectly used "
         r"%gconf_schemas_prereq$"), None),
    ("50-check-invalid-requires",
     re.compile(r'^"([^"]+)" is not allowed as Requires\.$'), 1),
    ("50-check-kernel-build-id",
     re.compile(r"^(?:\.\.\. )?BuildID Mismatch ([^=\s]+)="), 1),
    ("50-check-packaged-twice",
     re.compile(r"^found conflict of (\S+) with (\S+):$"), 1),
    ("50-check-permissions",
     re.compile(
         r"^ERROR: chkstat --level (?:secure|paranoid) "
         r"modified package (\S+)$"), 1),
    ("50-check-permissions",
     re.compile(r"^ERROR: expected permission level"), None),
    ("brp-25-symlink",
     re.compile(r"^ERROR: (\S+) points to itself"), 1),
    ("brp-25-symlink",
     re.compile(r"^ERROR: Link (\S+) -> \S+ points inside "
                r"build root!$"), 1),
    ("brp-25-symlink",
     re.compile(r"^ERROR: link target (\S+) points into "
                r"automake directory$"), 1),
    ("brp-50-generate-fips-hmac",
     re.compile(r"^brp-50-generate-fips-hmac .* failed$"), None),
    ("brp-50-generate-fips-hmac",
     re.compile(r"^fipshmac \((\S+)\) is not executable$"), 1),
)

# Postcheck section headers, for logs without the
# "... running <check>" lines: the header names its check.
POSTCHECK_HEADERS = {
    "... installing all built rpms": "00-check-install-rpms",
    "... removing all built rpms": "99-check-remove-rpms",
    "... checking filelist": "50-check-filelist",
    "... testing GConf scriptlet presence":
        "50-check-gconf-scriptlets",
    "... testing for pre/postinstall scripts that are not "
    "idempotent": "50-check-installtest",
    "... testing for modified permissions":
        "50-check-permissions",
    "... testing for empty debuginfo packages":
        "50-check-debuginfo",
    "... testing devel dependencies required by libtool "
    ".la files": "50-check-libtool-deps",
}

SKIPPED_PREFIXES = (
    "skipping installation due to cross_sysroot being set.",
    "skipping pre/post install checks, install was skipped",
    "skipping removal of rpms, install was skipped",
)


def package_name(nevra):
    """Package name of a name-version-release.arch string.

    Version and release carry no hyphen and arch no dot
    beyond its separator, so stripping the arch and the
    last two hyphen fields names the package at any
    scheduler incarnation. A string without that shape is
    its own subject.
    """
    text = nevra.removesuffix(".rpm")
    stem, dot, _arch = text.rpartition(".")
    if dot:
        text = stem
    parts = text.rsplit("-", 2)
    return parts[0] if len(parts) == 3 and parts[0] else text


def findings(log_text):
    """[Finding] judged from one arm's build log, in order."""
    found = []
    lines = []
    for raw in log_text.splitlines():
        prefix = ELAPSED_RE.match(raw)
        lines.append((raw[prefix.end():] if prefix else raw).strip())
    current_check = None
    current_brp = None
    last_error_path = None
    dependency_check = False
    detail_list = False
    provides_pending = 0
    kernel_mismatches = []

    def adopt(check):
        # A unique verdict shape names its check: scope
        # follows the evidence, so its detail lines judge
        # under that check with or without a running
        # marker, and any dependency-check scope ends.
        nonlocal current_check, current_brp, dependency_check
        dependency_check = False
        if check.startswith("brp-"):
            current_brp = check
            current_check = None
        else:
            current_check = check
            current_brp = None
    for index, line in enumerate(lines):
        running = RUNNING_RE.match(line)
        if running:
            current_check = running.group(1)
            current_brp = None
            dependency_check = False
            detail_list = False
            provides_pending = 0
            continue
        header = POSTCHECK_HEADERS.get(line)
        if header is not None:
            current_check = header
            current_brp = None
            dependency_check = False
            detail_list = False
            provides_pending = 0
            continue
        brp_call = BRP_CALL_RE.match(line)
        if brp_call:
            current_brp = brp_call.group(1)
            dependency_check = False
            detail_list = False
            provides_pending = 0
            continue
        if line.startswith("RPMLINT report:") or \
                line.startswith("... creating baselibs"):
            current_check = None
            current_brp = None
            dependency_check = False
            detail_list = False
            provides_pending = 0
            continue
        if line.startswith(("Processing files:", "Wrote:",
                            "Executing(", 'finished "',
                            'failed "', 'started "',
                            "----- building ")):
            # A build-log section boundary ends any check
            # scope: following lines are not check output.
            current_check = None
            current_brp = None
            dependency_check = False
            detail_list = False
            provides_pending = 0
            continue
        dependency = DEPENDENCY_CHECK_RE.match(line)
        if dependency:
            # The header names its check where the running
            # line is absent; whatprovides evidence follows.
            current_check = "50-check-invalid-requires"
            current_brp = None
            dependency_check = True
            detail_list = False
            provides_pending = 0
            continue
        if line == KERNEL_IGNORING:
            # The declared opt-out resets the mismatch
            # upstream: the mismatch evidence is an opt-out
            # finding, not a failure.
            for at in kernel_mismatches:
                finding = found[at]
                found[at] = Finding(
                    finding.check, "opt-out", finding.subject)
            kernel_mismatches = []
            continue

        if line and not line.startswith("- "):
            detail_list = False
        # Scriptlet warnings judge only in the postcheck
        # section, where the built rpms install and remove:
        # dependency-install scriptlets in the base system
        # warn in both arms and are not the built package's
        # verdict.
        scriptlet = SCRIPTLET_RE.match(line)
        if scriptlet and current_check is not None:
            found.append(Finding(
                "scriptlet", "fail",
                f"%{scriptlet.group(1)} "
                f"{package_name(scriptlet.group(2))}",
            ))
            continue
        devfd = DEVFD_RE.search(line)
        if devfd or (current_brp and "/dev/fd/" in line and
                     "No such file or directory" in line):
            check = devfd.group(1) if devfd else current_brp
            adopt(check)
            found.append(Finding(check, "unknown", "/dev/fd"))
            continue
        if line == "proc is not mounted":
            found.append(Finding(
                current_check or "post-build-checks",
                "unknown", "/proc",
            ))
            continue
        if line.startswith(SKIPPED_PREFIXES):
            found.append(Finding(
                current_check or "post-build-checks",
                "unknown", "skipped",
            ))
            continue
        if "brp-symlink" in line and (
                "Segmentation fault" in line or
                "segfault" in line.lower()):
            found.append(Finding(
                "brp-25-symlink", "unknown", "brp-symlink.prg",
            ))
            continue
        if current_brp and "Segmentation fault" in line:
            found.append(Finding(
                current_brp, "unknown", "segfault",
            ))
            continue
        check_missing = CHECK_MISSING_RE.search(line)
        check_died = CHECK_DIED_RE.search(line)
        if check_missing or check_died or \
                "brp-symlink.prg:" in line:
            # The check script never ran: Unknown, not a
            # package failure and not a silent pass.
            check = (
                (check_missing.group(1)
                 or check_missing.group(2))
                if check_missing else
                check_died.group(1) if check_died
                else "brp-25-symlink"
            )
            adopt(check)
            found.append(Finding(
                check, "unknown", "check script missing",
            ))
            continue
        if "checks-data/findfileconflicts" in line or \
                FINDCONFLICTS_DIE_RE.match(line):
            # A findfileconflicts die/load error is output
            # packaged-twice exits 1 on, marker or no marker.
            adopt("50-check-packaged-twice")
            found.append(Finding(
                "50-check-packaged-twice", "fail", line[:200],
            ))
            continue
        rpm_warn = RPM_WARN_RE.match(line)
        if rpm_warn and not line.endswith(
                "directories not owned by a package:"):
            # findfileconflicts warns "<rpm>: <error>" and
            # counts a bad rpm; that shape is its evidence,
            # marker or no marker.
            adopt("50-check-packaged-twice")
            found.append(Finding(
                "50-check-packaged-twice", "fail",
                package_name(
                    rpm_warn.group(1).rsplit("/", 1)[-1]),
            ))
            continue
        if "checks-data/checkdirs" in line:
            adopt("50-check-filelist")
            found.append(Finding(
                "50-check-filelist", "unknown", line[:200],
            ))
            continue
        bad_rpm = BAD_RPM_RE.match(line)
        if bad_rpm:
            # Unique findfileconflicts verdict shapes,
            # modelled with or without the running marker
            # like the conflict header itself.
            adopt("50-check-packaged-twice")
            found.append(Finding(
                "50-check-packaged-twice", "fail",
                package_name(
                    (bad_rpm.group(1) or bad_rpm.group(2))
                    .rsplit("/", 1)[-1]),
            ))
            continue
        if line and FATAL_RE.search(line) and (
                current_check is not None
                or current_brp is not None
                or dependency_check):
            # A runtime fatal is Unknown in every scope,
            # never provider success or a package failure
            # that identical arms can parity-pass.
            found.append(Finding(
                current_check or current_brp
                or "50-check-invalid-requires",
                "unknown", line[:200],
            ))
            continue
        if dependency_check:
            # rpm --whatprovides per debuginfo requirement:
            # a provider name is success evidence, the
            # not-installed shapes are the failure verdict,
            # an rpm error is Unknown. The scope consumes
            # only that evidence: any other line ends it
            # and falls through to normal judging, so a
            # verdict shape of another check after the
            # header is never swallowed for want of an
            # intervening running marker.
            if not line:
                continue
            whatprovides = None
            for pattern in WHATPROVIDES_FAIL_RES:
                whatprovides = pattern.match(line)
                if whatprovides:
                    break
            if whatprovides:
                found.append(Finding(
                    "50-check-invalid-requires", "fail",
                    whatprovides.group(1),
                ))
                continue
            if line.startswith("error:"):
                found.append(Finding(
                    "50-check-invalid-requires", "unknown",
                    line[:200],
                ))
                continue
            if PROVIDER_RE.match(line):
                continue
            dependency_check = False
        if current_check == "50-check-packaged-twice" and line:
            # Any findfileconflicts output exits 1 upstream:
            # the conflict header is modelled below, its
            # file list is detail, and every other line
            # (Bad rpm, missing rpm tags, a die) is the
            # failure evidence itself.
            if re.match(r"^found conflict of \S+ with \S+:$",
                        line):
                pass
            elif line.startswith("- ") and detail_list:
                continue
            else:
                found.append(Finding(
                    "50-check-packaged-twice", "fail",
                    line[:200],
                ))
                continue
        if line.startswith("rpm pipe"):
            # checkdirs died opening its rpm pipe: the
            # filelist check never completed. The shape is
            # unique, marker or no marker.
            adopt("50-check-filelist")
            found.append(Finding(
                "50-check-filelist", "unknown", "rpm pipe",
            ))
            continue
        if line == "Giving up" and (
                current_check is not None or (
                    index > 0
                    and lines[index - 1].startswith("... "))):
            adopt("50-check-kernel-build-id")
            found.append(Finding(
                "50-check-kernel-build-id", "unknown",
                "giving up",
            ))
            continue
        if line.startswith(
                "... Unable to verify BuildID") or \
                line.startswith("... No valid build arch"):
            adopt("50-check-kernel-build-id")
            found.append(Finding(
                "50-check-kernel-build-id", "unknown",
                line[4:][:200],
            ))
            continue

        matched = False
        for check, pattern, group in FAIL_SIGNATURES:
            match = pattern.match(line)
            if match:
                subject = ""
                if group is not None:
                    subject = match.group(group)
                    if check == "50-check-installtest":
                        subject = package_name(subject)
                    elif check == "50-check-packaged-twice":
                        subject = (
                            f"{package_name(subject)} "
                            f"{package_name(match.group(2))}"
                        )
                if check == "50-check-kernel-build-id":
                    kernel_mismatches.append(len(found))
                adopt(check)
                if check == "50-check-packaged-twice":
                    detail_list = True
                found.append(Finding(check, "fail", subject))
                matched = True
                break
        if matched:
            continue
        if line == ("ERROR: link target doesn't exist (neither "
                    "in build root nor in installed system):"):
            subject = ""
            if index + 1 < len(lines):
                target = re.match(
                    r"^(\S+) -> \S+$", lines[index + 1])
                if target:
                    subject = target.group(1)
            # The error prints whether or not
            # NO_BRP_STALE_LINK_ERROR suppresses the
            # failure: opt-out evidence, judged by set
            # match across arms, never a succeeded-arm
            # failure on its own.
            adopt("brp-25-symlink")
            found.append(Finding(
                "brp-25-symlink", "opt-out", subject))
            continue
        if line.endswith("directories not owned by a package:"):
            subjects = []
            for following in lines[index + 1:]:
                owned = re.match(r"^- (.+)$", following)
                if not owned:
                    break
                subjects.append(owned.group(1))
            adopt("50-check-filelist")
            detail_list = True
            for subject in subjects or [""]:
                found.append(Finding(
                    "50-check-filelist", "fail", subject))
            continue
        if "has an unversioned self-provide" in line:
            adopt("50-check-invalid-provides")
            if provides_pending:
                # The ERROR header already carried this
                # finding; this line is its detail.
                provides_pending -= 1
                continue
            subject = (
                package_name(last_error_path.rsplit("/", 1)[-1])
                if last_error_path else ""
            )
            found.append(Finding(
                "50-check-invalid-provides", "fail", subject))
            continue
        verify_header = {
            "filelist diff:": "50-check-installtest",
            "diff for both runs of rpm -V:":
                "50-check-permissions",
        }.get(line)
        if verify_header is not None:
            # Each header names its own check: the
            # permissions rpm -V diff keeps the permissions
            # catch-all for its detail, the installtest
            # filelist diff keeps scriptlet scope.
            adopt(verify_header)
            found.append(Finding("rpm-verify", "fail", ""))
            continue
        if current_check is not None:
            verify = VERIFY_ROW_RE.match(line)
            if verify:
                found.append(Finding(
                    "rpm-verify", "fail", verify.group(1)))
                continue
        if line.startswith("ERROR:"):
            # The invalid-provides header names the rpm on
            # its own ERROR line; the finding line follows.
            last_error_path = line[len("ERROR:"):].strip()
            if re.fullmatch(r"\S+\.rpm", last_error_path):
                # The invalid-provides header naming the
                # rpm is verdict evidence itself; the
                # unversioned line that follows is detail.
                adopt("50-check-invalid-provides")
                provides_pending += 1
                found.append(Finding(
                    "50-check-invalid-provides", "fail",
                    package_name(
                        last_error_path.rsplit("/", 1)[-1]),
                ))
                continue
            if current_check is not None or current_brp is not None:
                found.append(Finding(
                    current_check or current_brp or
                    "post-build-checks",
                    "fail", last_error_path[:200],
                ))
            continue
        if line.startswith("- ") and detail_list:
            # Conflict/unowned list detail; the header
            # already carried the finding.
            continue
        scope = current_check or current_brp
        benign = CATCHALL_BENIGN.get(scope)
        if line and benign is not None and \
                not benign.match(line) and not re.match(
                    r"^(?:RPM build errors:"
                    r"|error: Bad exit status"
                    # Log framing after a check failure:
                    # the bs_worker terminal line and the
                    # engine's step-failure lines are not
                    # check verdict evidence.
                    r"|\S+ (?:failed|finished) \"build \S+\" at "
                    r"|partial artifact collection: "
                    r"|build failed stage )", line):
            found.append(Finding(
                scope, "unknown", line[:200],
            ))
    return found


def _shown(counter):
    # Check and subject are log-derived: repr both, so a
    # control character in either cannot reach the
    # verdict line raw.
    return ", ".join(sorted(
        f"{check!r} {subject!r}" if count == 1
        else f"{check!r} {subject!r} x{count}"
        for (check, subject), count in counter.items()
    ))


def _presence(log_text):
    """(postcheck checks seen, brp scripts called) in a log."""
    checks = set()
    brp = set()
    for raw in log_text.splitlines():
        prefix = ELAPSED_RE.match(raw)
        line = (raw[prefix.end():] if prefix else raw).strip()
        running = RUNNING_RE.match(line)
        if running:
            checks.add(running.group(1))
        header = POSTCHECK_HEADERS.get(line)
        if header is not None:
            checks.add(header)
        brp_call = BRP_CALL_RE.match(line)
        if brp_call:
            brp.add(brp_call.group(1))
    return checks, brp


def diffs(stock_log, stock_result, engine_log, engine_result):
    """Verdict differences for the two arms' logs/results."""
    out = []
    fail_sets = {}
    opt_out_sets = {}
    for label, log, result in (
            ("stock", stock_log, stock_result),
            ("engine", engine_log, engine_result)):
        arm = findings(log)
        fail_sets[label] = Counter(
            (finding.check, finding.subject)
            for finding in arm if finding.kind == "fail"
        )
        # Brp and post-build-checks run in both arms, so
        # opt-out evidence must match across arms.
        opt_out_sets[label] = Counter(
            (finding.check, finding.subject)
            for finding in arm
            if finding.kind == "opt-out"
        )
        if result == "succeeded":
            checks, brp = _presence(log)
            missing = [
                check for check in POSTCHECK_BRACKET
                if check not in checks
            ]
            if missing:
                out.append(
                    f"{label} succeeded but post-build-checks "
                    "section absent/incomplete (unknown): "
                    f"missing {', '.join(missing)}"
                )
            missing = [
                script for script in BRP_JUDGED
                if script not in brp
            ]
            if missing:
                out.append(
                    f"{label} succeeded but brp section "
                    "absent/incomplete (unknown): "
                    f"missing {', '.join(missing)}"
                )
        # One verdict line per distinct finding, counted:
        # a log repeating one failure is one finding with a
        # count, not a verdict line per repetition.
        counted = Counter(arm)
        for finding in dict.fromkeys(arm):
            count = counted[finding]
            suffix = f" x{count}" if count > 1 else ""
            if finding.kind == "unknown":
                out.append(
                    f"{label} post-build/brp check verdict "
                    f"unknown (infra): {finding.check!r} "
                    f"{finding.subject!r}{suffix}"
                )
            elif finding.kind == "fail" and \
                    result == "succeeded":
                out.append(
                    f"{label} succeeded but post-build/brp "
                    f"check failed: {finding.check!r} "
                    f"{finding.subject!r}{suffix}"
                )
            elif finding.kind == "fail" and \
                    result == "unresolvable":
                out.append(
                    f"{label} unresolvable but post-build/brp "
                    f"check failed: {finding.check!r} "
                    f"{finding.subject!r}{suffix}"
                )
    if fail_sets["stock"] != fail_sets["engine"]:
        out.append(
            "post-build/brp findings differ: "
            f"stock [{_shown(fail_sets['stock'])}] "
            f"engine [{_shown(fail_sets['engine'])}]"
        )
    if opt_out_sets["stock"] != opt_out_sets["engine"]:
        out.append(
            "post-build/brp opt-out findings differ: "
            f"stock [{_shown(opt_out_sets['stock'])}] "
            f"engine [{_shown(opt_out_sets['engine'])}]"
        )
    return out
