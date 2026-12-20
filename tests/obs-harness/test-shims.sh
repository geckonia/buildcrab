#!/usr/bin/env bash
# Unit checks for the harness shims and driver that do not need a
# live OBS: capture-shim delegation/recording/redaction,
# mknod-bind-shim argument forms, and run-harness.sh dual-run
# arm selection/freshness/capture correlation/comparison
# against stubbed stand-up and OBS responses. The live path is
# proven by stand-up.sh against a real instance. CI runs this
# before the stack stand-up.
set -euo pipefail

HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'chmod -R u+rwx "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

fail_test() {
    echo "test-shims: $*" >&2
    exit 1
}

# Fake stock engine: echoes argv, exits 7.
cat > "$tmp/stock" <<'EOF'
#!/usr/bin/env bash
printf 'stock:%s\n' "$*"
exit 7
EOF
chmod +x "$tmp/stock"
mkdir -p "$tmp/root"
echo config > "$tmp/root/.build.config"
echo recipe > "$tmp/recipe.spec"

set +e
CAPTURE_DIR="$tmp/captures" STOCK_ENGINE="$tmp/stock" \
    TEST_SECRET="$(printf 'leak-secret-first\nleak-secret-second')" \
    TEST_PASSWD=leak-passwd \
    MY_API_KEY=leak-api-key \
    PRIVATE_THING=leak-private \
    SESSION_ID=leak-session \
    SESSION_COOKIE=leak-cookie \
    DB_DSN=leak-dsn \
    AUTH_HEADER=leak-auth \
    DB_PWD=leak-pwd \
    MYSQL_PASS=leak-mysql-pass \
    DATABASE_URL=leak-database-url \
    PLAIN_VALUE=visible-value \
    PLAIN_MULTILINE="$(printf 'visible-first\nvisible-second')" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" --arch x86_64 "$tmp/recipe.spec" \
        > "$tmp/out"
code=$?
set -e
[ "$code" -eq 7 ] || fail_test "capture-shim exit $code, want 7"
grep -q "stock:--root $tmp/root --arch x86_64 $tmp/recipe.spec" "$tmp/out"
capture="$(echo "$tmp"/captures/*)"
[ "$(cat "$capture/exit-code")" = "7" ]
grep -qx -- "--root" "$capture/argv"
grep -qx "x86_64" "$capture/argv"
# Every secret-looking key is redacted as a whole record: neither
# line of a multiline value, and no widened-key value, survives.
for key in TEST_SECRET TEST_PASSWD MY_API_KEY PRIVATE_THING \
        SESSION_ID SESSION_COOKIE DB_DSN AUTH_HEADER DB_PWD \
        MYSQL_PASS DATABASE_URL; do
    grep -qx "$key=<redacted>" "$capture/env" \
        || fail_test "capture-shim did not redact $key"
done
for leak in leak-secret-first leak-secret-second leak-passwd \
        leak-api-key leak-private leak-session leak-cookie \
        leak-dsn leak-auth leak-pwd leak-mysql-pass \
        leak-database-url; do
    if grep -q "$leak" "$capture/env"; then
        fail_test "capture-shim leaked $leak into env"
    fi
done
grep -qx "PLAIN_VALUE=visible-value" "$capture/env"
grep -qx 'PLAIN_MULTILINE=visible-first\\nvisible-second' "$capture/env"
[ "$(cat "$capture/inputs/.build.config")" = "config" ]
[ "$(cat "$capture/inputs/recipe.spec")" = "recipe" ]

# Capture recording failure fails closed on a build the stock
# engine accepted, preserves a stock failure verbatim, and
# never blocks lifecycle cleanup. CAPTURE_DIR under a regular
# file makes every recording step fail.
cat > "$tmp/stock0" <<'EOF'
#!/usr/bin/env bash
printf 'stock0:%s\n' "$*"
exit 0
EOF
chmod +x "$tmp/stock0"
touch "$tmp/not-a-dir"
set +e
CAPTURE_DIR="$tmp/not-a-dir/captures" STOCK_ENGINE="$tmp/stock0" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" "$tmp/recipe.spec" > "$tmp/out0" 2>/dev/null
code=$?
set -e
[ "$code" -eq 1 ] \
    || fail_test "capture-shim recording failure exited $code, want 1"
grep -q "stock0:--root $tmp/root $tmp/recipe.spec" "$tmp/out0" \
    || fail_test "capture-shim did not delegate on recording failure"
set +e
CAPTURE_DIR="$tmp/not-a-dir/captures" STOCK_ENGINE="$tmp/stock" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" "$tmp/recipe.spec" > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 7 ] \
    || fail_test "capture-shim recording failure masked stock exit 7 with $code"
set +e
CAPTURE_DIR="$tmp/not-a-dir/captures" STOCK_ENGINE="$tmp/stock0" \
    bash "$HARNESS_DIR/capture-shim.sh" --kill > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 0 ] \
    || fail_test "capture-shim lifecycle recording failure exited $code, want 0"
# Unchanged (2) is an accepted build: recording failure still
# fails closed rather than passing on partial evidence.
sed 's/exit 0/exit 2/' "$tmp/stock0" > "$tmp/stock2"
chmod +x "$tmp/stock2"
set +e
CAPTURE_DIR="$tmp/not-a-dir/captures" STOCK_ENGINE="$tmp/stock2" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" "$tmp/recipe.spec" > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 1 ] \
    || fail_test "capture-shim unchanged+recording failure exited $code, want 1"
# Missing recipe or build root at entry is incomplete evidence.
set +e
CAPTURE_DIR="$tmp/captures2" STOCK_ENGINE="$tmp/stock0" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" "$tmp/no-such.spec" > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 1 ] \
    || fail_test "capture-shim missing recipe exited $code, want 1"
set +e
CAPTURE_DIR="$tmp/captures3" STOCK_ENGINE="$tmp/stock0" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/no-such-root" "$tmp/recipe.spec" > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 1 ] \
    || fail_test "capture-shim missing build root exited $code, want 1"
# A failing env producer is recording failure, not an empty env.
mkdir -p "$tmp/fakebin"
printf '#!/usr/bin/env bash\nexit 1\n' > "$tmp/fakebin/env"
chmod +x "$tmp/fakebin/env"
set +e
PATH="$tmp/fakebin:$PATH" CAPTURE_DIR="$tmp/captures4" \
    STOCK_ENGINE="$tmp/stock0" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" "$tmp/recipe.spec" > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 1 ] \
    || fail_test "capture-shim env producer failure exited $code, want 1"
rm "$tmp/fakebin/env"
# Same for each step around it: the redaction pipeline status,
# the raw-env temp creation, and its removal.
for tool in sort mktemp rm; do
    printf '#!/usr/bin/env bash\nexit 3\n' > "$tmp/fakebin/$tool"
    chmod +x "$tmp/fakebin/$tool"
    set +e
    PATH="$tmp/fakebin:$PATH" TMPDIR="$tmp" \
        CAPTURE_DIR="$tmp/captures-$tool" \
        STOCK_ENGINE="$tmp/stock0" \
        bash "$HARNESS_DIR/capture-shim.sh" \
            --root "$tmp/root" "$tmp/recipe.spec" > /dev/null 2>&1
    code=$?
    set -e
    [ "$code" -eq 1 ] \
        || fail_test "capture-shim $tool failure exited $code, want 1"
    rm "$tmp/fakebin/$tool"
done

# ENGINE_TARGET selects the delegation target (the engine arm);
# the capture records which engine ran. A missing target fails
# closed with a recorded exit 1, never a shell 127.
set +e
CAPTURE_DIR="$tmp/captures-engine" ENGINE_TARGET="$tmp/stock0" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" "$tmp/recipe.spec" > "$tmp/out-engine"
code=$?
set -e
[ "$code" -eq 0 ] || fail_test "capture-shim ENGINE_TARGET exit $code, want 0"
grep -q "stock0:--root $tmp/root $tmp/recipe.spec" "$tmp/out-engine" \
    || fail_test "capture-shim did not delegate to ENGINE_TARGET"
capture="$(echo "$tmp"/captures-engine/*)"
[ "$(cat "$capture/target")" = "$tmp/stock0" ] \
    || fail_test "capture-shim did not record the engine target"
set +e
CAPTURE_DIR="$tmp/captures-missing" ENGINE_TARGET="$tmp/no-such-engine" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" "$tmp/recipe.spec" > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 1 ] \
    || fail_test "capture-shim missing target exited $code, want 1"
capture="$(echo "$tmp"/captures-missing/*)"
[ "$(cat "$capture/exit-code")" = "1" ] \
    || fail_test "capture-shim missing target exit not recorded as 1"

# mknod fallback: no container device -> plain file, exit 0, in
# every argument form create_devs or a caller may use.
mkdir -p "$tmp/dev"
bash "$HARNESS_DIR/mknod-bind-shim.sh" -m 640 "$tmp/dev/loop99" b 7 99 2>"$tmp/mknod.log"
[ -f "$tmp/dev/loop99" ]
grep -q "plain file" "$tmp/mknod.log"
bash "$HARNESS_DIR/mknod-bind-shim.sh" --mode 640 "$tmp/dev/loop98" b 7 98 2>/dev/null
[ -f "$tmp/dev/loop98" ] || fail_test "mknod --mode separate-arg form lost the target"
[ "$(stat -c %a "$tmp/dev/loop98")" = "640" ] \
    || fail_test "mknod --mode 640 did not apply the mode"
bash "$HARNESS_DIR/mknod-bind-shim.sh" --mode=600 "$tmp/dev/loop97" b 7 97 2>/dev/null
[ "$(stat -c %a "$tmp/dev/loop97")" = "600" ] \
    || fail_test "mknod --mode=600 did not apply the mode"
bash "$HARNESS_DIR/mknod-bind-shim.sh" -m640 -- "$tmp/dev/loop96" b 7 96 2>/dev/null
[ -f "$tmp/dev/loop96" ] || fail_test "mknod target after -- lost"
bash "$HARNESS_DIR/mknod-bind-shim.sh" -- "$tmp/dev/loop95" b 7 95 2>/dev/null
[ -f "$tmp/dev/loop95" ] || fail_test "mknod bare -- target lost"

# Negative mknod cases: creation and requested chmod failures
# exit nonzero, never 0 without the target in place.
touch "$tmp/dev/regular"
set +e
bash "$HARNESS_DIR/mknod-bind-shim.sh" -m 640 \
    "$tmp/dev/regular/review-no-device" b 7 99 2>"$tmp/mknod-neg.log"
code=$?
set -e
[ "$code" -ne 0 ] \
    || fail_test "mknod fallback under a regular file exited 0"
[ ! -e "$tmp/dev/regular/review-no-device" ]
grep -q "cannot create" "$tmp/mknod-neg.log"
set +e
bash "$HARNESS_DIR/mknod-bind-shim.sh" \
    "$tmp/dev/regular/null" c 1 3 2>/dev/null
code=$?
set -e
[ "$code" -ne 0 ] \
    || fail_test "mknod bind target under a regular file exited 0"
set +e
bash "$HARNESS_DIR/mknod-bind-shim.sh" -m 9999 \
    "$tmp/dev/loop94" b 7 94 2>/dev/null
code=$?
set -e
[ "$code" -ne 0 ] || fail_test "mknod invalid mode exited 0"
mkdir -p "$tmp/dev/loop93"
set +e
bash "$HARNESS_DIR/mknod-bind-shim.sh" "$tmp/dev/loop93" b 7 93 2>/dev/null
code=$?
set -e
[ "$code" -ne 0 ] || fail_test "mknod directory target exited 0"
# Invalid mode is rejected in the bind branch too, where chmod
# cannot be applied to the shared container device.
set +e
bash "$HARNESS_DIR/mknod-bind-shim.sh" -m 9999 \
    "$tmp/dev/null" c 1 3 2>/dev/null
code=$?
set -e
[ "$code" -ne 0 ] || fail_test "mknod invalid mode in bind branch exited 0"
# Read-only parent reaches the touch step in both branches.
if [ "$(id -u)" -ne 0 ]; then
    mkdir -p "$tmp/ro"
    chmod 555 "$tmp/ro"
    set +e
    bash "$HARNESS_DIR/mknod-bind-shim.sh" "$tmp/ro/loop92" b 7 92 2>/dev/null
    code=$?
    set -e
    [ "$code" -ne 0 ] \
        || fail_test "mknod fallback touch in read-only dir exited 0"
    set +e
    bash "$HARNESS_DIR/mknod-bind-shim.sh" "$tmp/ro/null" c 1 3 2>/dev/null
    code=$?
    set -e
    [ "$code" -ne 0 ] \
        || fail_test "mknod bind touch in read-only dir exited 0"
    chmod 755 "$tmp/ro"
fi
# Rerun on an already bind-mounted target succeeds (the correct
# device is in place) and a mode the device does not carry is
# announced. Needs a user+mount namespace; skipped where the
# host forbids one.
if unshare -rm true 2>/dev/null; then
    mkdir -p "$tmp/binddev"
    # shellcheck disable=SC2016 # $1/$2 are the inner script parameters
    unshare -rm bash -c '
        set -e
        bash "$1" -m 640 "$2/null" c 1 3 2>"$2/first.log"
        [ -c "$2/null" ]
        bash "$1" -m 640 "$2/null" c 1 3 2>"$2/rerun.log"
        [ -c "$2/null" ]
        # Symbolic mode the device does not carry is announced.
        bash "$1" -m u=rw,go= "$2/zero" c 1 5 2>"$2/symbolic.log"
        [ -c "$2/zero" ]
        # Wrong device bound on the target is unmounted and
        # recreated as the requested device.
        touch "$2/full"
        mount --bind /dev/zero "$2/full"
        bash "$1" "$2/full" c 1 7 2>"$2/wrong.log"
        [ "$(stat -c %t:%T "$2/full")" = "$(stat -c %t:%T /dev/full)" ]
    ' _ "$HARNESS_DIR/mknod-bind-shim.sh" "$tmp/binddev" \
        || fail_test "mknod bind rerun on mounted target failed"
    grep -q "keeps device mode" "$tmp/binddev/first.log" \
        || fail_test "mknod bind mode mismatch not announced"
    grep -q "keeps device mode" "$tmp/binddev/rerun.log" \
        || fail_test "mknod bind rerun mode mismatch not announced"
    grep -q "keeps device mode" "$tmp/binddev/symbolic.log" \
        || fail_test "mknod bind symbolic mode mismatch not announced"
fi

# Buildinfo resolution evidence: only a complete buildinfo
# document with bdeps and no error element resolves; a
# truncated prefix containing a bdep must not.
sed -n '/^buildinfo_resolved() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" > "$tmp/buildinfo-resolved.sh"
# shellcheck disable=SC1091
. "$tmp/buildinfo-resolved.sh"
printf '%s' '<buildinfo><bdep name="gcc"/></buildinfo>' > "$tmp/bi-ok"
[ "$(buildinfo_resolved "$tmp/bi-ok")" = "1" ] \
    || fail_test "complete buildinfo did not resolve"
printf '%s' '<buildinfo><bdep name="gcc"/>' > "$tmp/bi-truncated"
if buildinfo_resolved "$tmp/bi-truncated" >/dev/null; then
    fail_test "truncated buildinfo resolved"
fi
printf '%s' '<buildinfo><bdep name="gcc"/><error>missing</error></buildinfo>' \
    > "$tmp/bi-error"
if buildinfo_resolved "$tmp/bi-error" >/dev/null; then
    fail_test "buildinfo with error element resolved"
fi
printf '%s' '<buildinfo/>' > "$tmp/bi-empty"
if buildinfo_resolved "$tmp/bi-empty" >/dev/null; then
    fail_test "buildinfo without bdeps resolved"
fi

# Driver checks: stub stand-up.sh, curl, rpm, and the engine
# binary, run the real run-harness.sh. The stub OBS reports
# per-package result/job state that only a rebuild advances;
# each rebuild also records a capture for the package's recipe
# under the current arm's engine target, mirroring the shim.
# Modes: happy, unchanged, engine-failed, metadata-diff,
# stock-failed, wrong-spec, pre-rebuild, stale-{stock,engine},
# empty-history, snapshot-fail-{stock,engine},
# snapshot-{garbage,truncated,bare}-engine,
# snapshot-{truncated-entry,malformed}-stock,
# result-truncated-stock, binaries-truncated-stock,
# captures-snapshot-fail, wrong-target, standup-fail-engine,
# binaries-unicode-stock, capture-unreadable-unresolvable,
# unresolvable-dispatched, and the unresolvable buildinfo
# shapes. A failed snapshot must fail that package before its
# rebuild request, never baseline at 0 and accept the
# previous arm's job; every per-package failure is recorded
# and the corpus, comparison, and report still cover every
# package, so one blocker cannot hide the rest.
# Job-history lookups in smoke order: stock hello snapshot/wait,
# stock failing snapshot/wait, engine hello snapshot/wait, ...
run_driver_case() {
    local mode="$1" want_exit="$2" want_text="$3" tier="${4:-smoke}"
    local dir="$tmp/driver-$mode"
    mkdir -p "$dir/harness/captures" "$dir/bin" "$dir/state"
    cp "$HARNESS_DIR/run-harness.sh" "$HARNESS_DIR/dualrun-compare.py" \
        "$HARNESS_DIR/corpus.sh" "$dir/harness/"
    echo 0 > "$dir/state/rebuilds"
    echo 0 > "$dir/state/histcalls"
    echo stock > "$dir/state/arm"
    local pkg
    for pkg in buildcrab-hello buildcrab-c buildcrab-python \
        buildcrab-failing buildcrab-unresolvable; do
        echo $(( $(date +%s) - 1000 )) > "$dir/state/jobend-$pkg"
        echo 0 > "$dir/state/rebuilt-$pkg"
        case "$pkg" in
            buildcrab-failing)
                echo failed > "$dir/state/result-$pkg"
                echo failed > "$dir/state/jobcode-$pkg"
                ;;
            buildcrab-unresolvable)
                echo unresolvable > "$dir/state/result-$pkg"
                echo none > "$dir/state/jobcode-$pkg"
                ;;
            *)
                echo succeeded > "$dir/state/result-$pkg"
                echo succeeded > "$dir/state/jobcode-$pkg"
                ;;
        esac
    done
    cat > "$dir/harness/stand-up.sh" <<EOF
#!/usr/bin/env bash
echo "BUILD_ENGINE=[\${BUILD_ENGINE-<unset>}] ENGINE_TARGET=[\${ENGINE_TARGET-<unset>}]" >> "$dir/engines"
if [ "\${ENGINE_TARGET:-}" = "/harness/buildcrab" ]; then
    echo engine > "$dir/state/arm"
else
    echo stock > "$dir/state/arm"
fi
if [ "\${ENGINE_TARGET:-}" = "/harness/buildcrab" ] && [ "$mode" = "standup-fail-engine" ]; then
    echo "stub stand-up failure" >&2
    exit 1
fi
if [ "\${ENGINE_TARGET:-}" = "/harness/buildcrab" ] && [ "$mode" = "captures-snapshot-fail" ]; then
    rm -rf "$dir/harness/captures"
fi
if [ "\${ENGINE_TARGET:-}" = "/harness/buildcrab" ] && [ "$mode" = "pre-rebuild" ]; then
    mkdir -p "$dir/harness/captures/pre1/inputs"
    printf -- '--root\n/tmp/root\nbuildcrab-hello.spec\n' > "$dir/harness/captures/pre1/argv"
    echo /harness/buildcrab > "$dir/harness/captures/pre1/target"
    echo 0 > "$dir/harness/captures/pre1/exit-code"
    echo x > "$dir/harness/captures/pre1/inputs/.build.config"
    echo x > "$dir/harness/captures/pre1/inputs/.build.rpmlist"
fi
EOF
    # Prebuilt engine binary stub: answers the info surface.
    cat > "$dir/bin/buildcrab-stub" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "info" ]; then
    printf '{"backends":[{"id":"rpm","claimed":[]}]}\n' > "$2"
    exit 0
fi
exit 0
EOF
    chmod +x "$dir/bin/buildcrab-stub"
    # rpm stub: metadata evidence is the identity block the
    # real query format leads with (parsed from the binary
    # filename, as the comparator requires it to match)
    # plus the file content, and payload evidence is one
    # valid --dump row, so identical downloads compare clean
    # and a content change diffs as metadata.
    cat > "$dir/bin/rpm" <<'EOF'
#!/usr/bin/env bash
for last; do :; done
base="$(basename "$last")"
stem="${base%.rpm}"
arch="${stem##*.}"
rest="${stem%.*}"
release="${rest##*-}"
rest="${rest%-*}"
version="${rest##*-}"
name="${rest%-*}"
case " $* " in
    *" --dump "*)
        printf '/usr/share/%s/hello.txt 3 1766000000 %s 0100644 root root 0 0 0 X\n' \
            "$name" \
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ;;
    *" --queryformat "*)
        printf 'NAME %s\nVERSION %s\nRELEASE %s\nARCH %s\n' \
            "$name" "$version" "$release" "$arch"
        cat "$last"
        ;;
    *)
        cat "$last"
        ;;
esac
EOF
    chmod +x "$dir/bin/rpm"
    cat > "$dir/bin/curl" <<EOF
#!/usr/bin/env bash
url="\${@: -1}"
state="$dir/state"
arm="\$(cat "\$state/arm")"
binaries_for() {
    case "\$1:\$arm:$mode" in
        buildcrab-hello:engine:engine-failed)
            printf '%s\n' _buildenv _statistics
            ;;
        buildcrab-hello:*)
            printf '%s\n' _buildenv _statistics \\
                buildcrab-hello-1.0-1.noarch.rpm \\
                buildcrab-hello-1.0-1.src.rpm
            ;;
        buildcrab-c:*)
            printf '%s\n' _buildenv _statistics \\
                buildcrab-c-1.0-1.src.rpm \\
                buildcrab-c-1.0-1.x86_64.rpm \\
                buildcrab-c-debuginfo-1.0-1.x86_64.rpm \\
                buildcrab-c-devel-1.0-1.x86_64.rpm
            ;;
        buildcrab-python:*)
            printf '%s\n' _buildenv _statistics \\
                buildcrab-python-1.0-1.noarch.rpm \\
                buildcrab-python-1.0-1.src.rpm
            ;;
        buildcrab-failing:*)
            printf '%s\n' _buildenv _statistics
            ;;
        *)
            ;;
    esac
}
content_for() {
    # $1 = package, $2 = filename; the download body, whose
    # length the binary list must name as its size.
    case "\$2" in
        _statistics)
            printf '<buildstatistics><times><total><time unit="s">6</time></total></times><info><workerid>%s</workerid></info></buildstatistics>\n' "\$arm"
            ;;
        _buildenv)
            printf 'build host %s\n' "\$arm"
            ;;
        *.rpm)
            printf 'rpm content %s\n' "\$2"
            if [ "$mode" = "metadata-diff" ] && [ "\$arm" = engine ]; then
                printf 'engine difference\n'
            fi
            ;;
        *)
            printf 'content %s %s\n' "\$1" "\$2"
            ;;
    esac
}
log_for() {
    local pkg="\$1" result
    result="\$(cat "\$state/result-\$pkg")"
    if [ "\$pkg" = buildcrab-unresolvable ]; then
        exit 22
    fi
    echo "[    0s] started \\"build \$pkg.spec\\" at Thu Dec 20 00:00:00 UTC 2026"
    echo "[    1s] ----- building \$pkg.spec (user abuild)"
    if [ "\$arm:$mode" = "engine:engine-failed" ] && [ "\$pkg" = buildcrab-hello ]; then
        echo "[    2s] recipe type spec is not claimed by any backend; refusing"
        echo "[    2s] failed \\"build \$pkg.spec\\" at Thu Dec 20 00:00:02 UTC 2026"
        return
    fi
    echo "[    2s] Executing(%prep): /bin/sh -e /var/tmp/rpm-tmp.1"
    echo "[    3s] Executing(%build): /bin/sh -e /var/tmp/rpm-tmp.2"
    if [ "\$pkg" = buildcrab-failing ]; then
        echo "buildcrab harness deliberate failure"
        echo "[    4s] RPM build errors:"
        echo "[    4s] failed \\"build \$pkg.spec\\" at Thu Dec 20 00:00:04 UTC 2026"
        return
    fi
    echo "[    4s] Executing(%install): /bin/sh -e /var/tmp/rpm-tmp.3"
    binaries_for "\$pkg" | while IFS= read -r name; do
        case "\$name" in
            *.rpm) echo "[    5s] Wrote: /usr/src/packages/RPMS/\$name" ;;
        esac
    done
    if [ "\$result" = failed ]; then
        echo "[    6s] failed \\"build \$pkg.spec\\" at Thu Dec 20 00:00:06 UTC 2026"
    else
        echo "[    6s] finished \\"build \$pkg.spec\\" at Thu Dec 20 00:00:06 UTC 2026"
    fi
}
case "\$url" in
    *cmd=rebuild*)
        pkg="\${url##*package=}"
        pkg="\${pkg%%&*}"
        n=\$((\$(cat "\$state/rebuilds") + 1))
        echo "\$n" > "\$state/rebuilds"
        echo 1 > "\$state/rebuilt-\$pkg"
        if [ "\$pkg" = buildcrab-unresolvable ]; then
            if [ "$mode" = "unresolvable-dispatched" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n/inputs"
                printf -- '--root\n/tmp/root\n%s.spec\n' "\$pkg" > "$dir/harness/captures/cap-\$n/argv"
                echo 1 > "$dir/harness/captures/cap-\$n/exit-code"
            fi
            if [ "$mode" = "capture-unreadable-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                printf -- '--root\n/tmp/root\n%s.spec\n' "\$pkg" > "$dir/harness/captures/cap-\$n/argv"
                chmod 000 "$dir/harness/captures/cap-\$n"
            fi
            if [ "$mode" = "capture-argv-unreadable-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                printf -- '--root\n/tmp/root\n%s.spec\n' "\$pkg" > "$dir/harness/captures/cap-\$n/argv"
                chmod 000 "$dir/harness/captures/cap-\$n/argv"
            fi
            exit 0
        fi
        case "$mode:\$arm" in
            stale-stock:stock|stale-engine:engine) ;;
            *)
                old_end="\$(cat "\$state/jobend-\$pkg")"
                now_end="\$(date +%s)"
                if [ "\$now_end" -le "\$old_end" ]; then
                    now_end=\$((old_end + 1))
                fi
                echo "\$now_end" > "\$state/jobend-\$pkg"
                ;;
        esac
        exit_code=0
        case "\$pkg" in
            buildcrab-failing) exit_code=1 ;;
        esac
        case "$mode:\$arm:\$pkg" in
            engine-failed:engine:buildcrab-hello)
                echo failed > "\$state/result-\$pkg"
                echo failed > "\$state/jobcode-\$pkg"
                exit_code=1
                ;;
            stock-failed:stock:buildcrab-hello)
                echo failed > "\$state/result-\$pkg"
                echo failed > "\$state/jobcode-\$pkg"
                exit_code=1
                ;;
            unchanged:engine:buildcrab-hello)
                echo unchanged > "\$state/jobcode-\$pkg"
                exit_code=2
                ;;
        esac
        if [ "$mode" = "pre-rebuild" ] && [ "\$arm" = engine ]; then
            exit 0
        fi
        recipe="\$pkg.spec"
        if [ "$mode" = "wrong-spec" ] && [ "\$arm" = engine ]; then
            recipe=buildcrab-c.spec
        fi
        if [ "$mode" = "wrong-target" ] && [ "\$arm" = engine ] && [ "\$pkg" = buildcrab-hello ]; then
            mkdir -p "$dir/harness/captures/cap-wrong-\$n/inputs"
            printf -- '--root\n/tmp/root\n%s.spec\n' "\$pkg" > "$dir/harness/captures/cap-wrong-\$n/argv"
            echo /usr/lib/build/build > "$dir/harness/captures/cap-wrong-\$n/target"
            echo 0 > "$dir/harness/captures/cap-wrong-\$n/exit-code"
            echo x > "$dir/harness/captures/cap-wrong-\$n/inputs/.build.config"
            echo x > "$dir/harness/captures/cap-wrong-\$n/inputs/.build.rpmlist"
        fi
        mkdir -p "$dir/harness/captures/cap-\$n/inputs"
        printf -- '--root\n/tmp/root\n%s\n' "\$recipe" > "$dir/harness/captures/cap-\$n/argv"
        if [ "\$arm" = engine ]; then
            echo /harness/buildcrab > "$dir/harness/captures/cap-\$n/target"
        else
            echo /usr/lib/build/build > "$dir/harness/captures/cap-\$n/target"
        fi
        echo "\$exit_code" > "$dir/harness/captures/cap-\$n/exit-code"
        echo x > "$dir/harness/captures/cap-\$n/inputs/.build.config"
        echo x > "$dir/harness/captures/cap-\$n/inputs/.build.rpmlist"
        ;;
    *_jobhistory*)
        c=\$((\$(cat "\$state/histcalls") + 1))
        echo "\$c" > "\$state/histcalls"
        case "$mode:\$c" in
            snapshot-fail-stock:1|snapshot-fail-engine:5) exit 28 ;;
            snapshot-garbage-engine:5)
                echo 'error <jobhistlist unavailable'
                exit 0
                ;;
            snapshot-truncated-engine:5)
                echo '<jobhistlist>'
                exit 0
                ;;
            snapshot-truncated-entry-stock:1)
                echo "<jobhistlist><jobhist package='buildcrab-hello' endtime='100' code='succeeded'/>"
                exit 0
                ;;
            snapshot-bare-engine:5)
                echo '<jobhistlist><jobhist/></jobhistlist>'
                exit 0
                ;;
            snapshot-malformed-stock:1)
                echo "<jobhistlist><jobhist package='buildcrab-hello'/></jobhistlist>"
                exit 0
                ;;
        esac
        pkg="\${url##*package=}"
        pkg="\${pkg%%&*}"
        if [ "$mode" = "empty-history" ] \\
            && [ "\$(cat "\$state/rebuilt-\$pkg")" -eq 0 ]; then
            echo '<jobhistlist/>'
            exit 0
        fi
        echo "<?xml version=\\"1.0\\" encoding=\\"UTF-8\\"?><jobhistlist><jobhist package='\$pkg' endtime='\$(cat "\$state/jobend-\$pkg")' code='\$(cat "\$state/jobcode-\$pkg")'/></jobhistlist>"
        ;;
    *_result)
        if [ "$mode" = "result-truncated-stock" ] && [ "\$arm" = stock ]; then
            echo '<resultlist><result><status package="buildcrab-hello" code="succeeded"/>'
        else
            printf '<resultlist><result>'
            for p in buildcrab-hello buildcrab-c buildcrab-python buildcrab-failing buildcrab-unresolvable; do
                printf '<status package="%s" code="%s"/>' "\$p" "\$(cat "\$state/result-\$p")"
            done
            printf '</result></resultlist>\n'
        fi
        ;;
    *_buildinfo)
        case "$mode" in
            unresolvable-truncated)
                echo '<buildinfo><error>nothing provides buildcrab-nonexistent-dependency'
                ;;
            unresolvable-unrelated)
                echo '<buildinfo><error>nothing provides some-other-dependency</error></buildinfo>'
                ;;
            unresolvable-outside-error)
                echo '<buildinfo><bdep name="buildcrab-nonexistent-dependency"/><error>nothing provides some-other-dependency</error></buildinfo>'
                ;;
            unresolvable-suffix)
                echo '<buildinfo><error>nothing provides buildcrab-nonexistent-dependency-devel</error></buildinfo>'
                ;;
            unresolvable-dependent)
                echo '<buildinfo><error>nothing provides libfoo needed by buildcrab-nonexistent-dependency</error></buildinfo>'
                ;;
            unresolvable-extra-error)
                echo '<buildinfo><error>nothing provides buildcrab-nonexistent-dependency</error><error>nothing provides some-other-dependency</error></buildinfo>'
                ;;
            unresolvable-needed-by)
                echo '<buildinfo><error>nothing provides buildcrab-nonexistent-dependency needed by buildcrab-unresolvable</error></buildinfo>'
                ;;
            *)
                echo '<buildinfo><error>nothing provides buildcrab-nonexistent-dependency</error></buildinfo>'
                ;;
        esac
        ;;
    */_log)
        pkg="\${url%/_log}"
        pkg="\${pkg##*/}"
        log_for "\$pkg"
        ;;
    */buildcrab-hello|*/buildcrab-c|*/buildcrab-python|*/buildcrab-failing|*/buildcrab-unresolvable)
        pkg="\${url##*/}"
        if [ "$mode" = "binaries-unicode-stock" ] && [ "\$arm" = stock ]; then
            printf '<binarylist><binary filename="_buildenv" size="\\xc2\\xb2" mtime="1"/></binarylist>\\n'
        elif [ "$mode" = "binaries-wrong-tag-stock" ] && [ "\$arm" = stock ]; then
            echo '<binarylist><notbinary filename="_buildenv" size="1" mtime="1"/></binarylist>'
        elif [ "$mode" = "binaries-truncated-stock" ] && [ "\$arm" = stock ]; then
            echo '<binarylist><binary filename="_buildenv" size="1" mtime="1"/><binary filename="_statistics" size="1" mtime="1"/><binary filename="x.rpm" size="1" mtime="1"/>'
        else
            printf '<binarylist>'
            binaries_for "\$pkg" | while IFS= read -r name; do
                size="\$(content_for "\$pkg" "\$name" | wc -c)"
                printf '<binary filename="%s" size="%s" mtime="%s"/>' "\$name" "\${size// /}" "\$(date +%s)"
            done
            printf '</binarylist>\n'
        fi
        ;;
    *)
        # Binary download: .../<package>/<filename>
        name="\${url##*/}"
        rest="\${url%/*}"
        pkg="\${rest##*/}"
        content_for "\$pkg" "\$name"
        ;;
esac
EOF
    chmod +x "$dir/bin/curl"
    set +e
    PATH="$dir/bin:$PATH" BUILD_ENGINE=/harness/capture-shim.sh \
        ENGINE_TARGET=/harness/buildcrab \
        BUILDCRAB_BIN="$dir/bin/buildcrab-stub" \
        COMPOSE="true compose" WAIT_TIMEOUT_SECONDS=3 \
        WAIT_POLL_SECONDS=1 \
        bash "$dir/harness/run-harness.sh" "$tier" > "$dir/out" 2>&1
    local code=$?
    set -e
    if [ "$want_exit" = "pass" ] && [ "$code" -ne 0 ]; then
        cat "$dir/out" >&2
        fail_test "driver case $mode exited $code, want pass"
    fi
    if [ "$want_exit" = "fail" ] && [ "$code" -eq 0 ]; then
        cat "$dir/out" >&2
        fail_test "driver case $mode passed, want failure"
    fi
    grep -q "$want_text" "$dir/out" || {
        cat "$dir/out" >&2
        fail_test "driver case $mode output lacks '$want_text'"
    }
    # Every case, pass or fail, assembles the diff report
    # with its summary: a per-package failure records and
    # continues, it never aborts before the report.
    grep -q "packages with differences:" \
        "$dir/harness/dualrun/dualrun-report.txt" || {
        cat "$dir/out" >&2
        fail_test "driver case $mode assembled no diff report"
    }
    # A failed snapshot fails that package before its rebuild
    # request; the rest of the corpus still runs (smoke tier:
    # 3 rebuilds per arm when every package is attempted).
    case "$mode" in
        snapshot-*-stock|snapshot-*-engine)
            # Hello is not attempted in one arm; failing and
            # unresolvable rebuild in both: 5, never 6.
            [ "$(cat "$dir/state/rebuilds")" -eq 5 ] \
                || fail_test "driver case $mode rebuilds $(cat "$dir/state/rebuilds"), want 5 (failed package not rebuilt, corpus continued)"
            ;;
        result-*-stock)
            # No stock package has a result; only the engine
            # arm rebuilds: 3.
            [ "$(cat "$dir/state/rebuilds")" -eq 3 ] \
                || fail_test "driver case $mode rebuilds $(cat "$dir/state/rebuilds"), want 3"
            ;;
        captures-snapshot-fail)
            # The engine captures dir is gone, so no engine
            # package is attempted; stock rebuilds: 3.
            [ "$(cat "$dir/state/rebuilds")" -eq 3 ] \
                || fail_test "driver case $mode rebuilds $(cat "$dir/state/rebuilds"), want 3"
            ;;
    esac
    # Inherited BUILD_ENGINE/ENGINE_TARGET must not leak into
    # either arm: stock delegates to the stock engine, engine
    # to the copied buildcrab binary, both behind the shim.
    [ "$(sed -n 1p "$dir/engines")" = "BUILD_ENGINE=[/harness/capture-shim.sh] ENGINE_TARGET=[/usr/lib/build/build]" ] \
        || fail_test "driver case $mode stock arm engine: $(sed -n 1p "$dir/engines")"
    if [ "$(wc -l < "$dir/engines")" -ge 2 ]; then
        [ "$(sed -n 2p "$dir/engines")" = "BUILD_ENGINE=[/harness/capture-shim.sh] ENGINE_TARGET=[/harness/buildcrab]" ] \
            || fail_test "driver case $mode engine arm engine: $(sed -n 2p "$dir/engines")"
    fi
}

run_driver_case happy pass "dual-run clean"
run_driver_case unchanged pass "dual-run clean"
run_driver_case engine-failed fail "dualrun: buildcrab-hello: result differs"
run_driver_case metadata-diff fail "rpm meta differs"
run_driver_case stock-failed fail "stock buildcrab-hello reached failed, expected succeeded"
run_driver_case wrong-spec fail "no new buildcrab-hello.spec capture"
run_driver_case pre-rebuild fail "no new buildcrab-hello.spec capture"
run_driver_case stale-stock fail "no fresh job"
run_driver_case stale-engine fail "no fresh job"
run_driver_case empty-history pass "dual-run clean"
run_driver_case snapshot-fail-stock fail "job-history snapshot failed"
run_driver_case snapshot-fail-engine fail "job-history snapshot failed"
run_driver_case snapshot-garbage-engine fail "job-history snapshot failed"
run_driver_case snapshot-truncated-engine fail "job-history snapshot failed"
run_driver_case snapshot-truncated-entry-stock fail "job-history snapshot failed"
run_driver_case result-truncated-stock fail "has no build result"
run_driver_case binaries-truncated-stock fail "binaries lack _buildenv"
run_driver_case binaries-wrong-tag-stock fail "binaries lack _buildenv"
run_driver_case binaries-unicode-stock fail "binaries lack _buildenv"
run_driver_case snapshot-malformed-stock fail "job-history snapshot failed"
run_driver_case snapshot-bare-engine fail "job-history snapshot failed"
run_driver_case captures-snapshot-fail fail "capture snapshot failed"
run_driver_case wrong-target fail "package step failures: 1"
run_driver_case standup-fail-engine fail "stand-up failed"
# Full tier: the whole corpus dual-runs, including the failing
# shape and the unresolvable control. The unresolvable proof is
# a complete buildinfo document whose error field names the
# exact missing capability. A truncated body, an unrelated
# error, the dependency named outside the error field, a
# different dependency sharing its name as a prefix, or the
# dependency named as the dependent package is not that
# evidence. The scheduler's "needed by" form naming it as the
# missing capability is. A dispatched unresolvable package
# fails as a dispatch, in either arm.
run_driver_case full-happy pass "dual-run clean" full
run_driver_case unresolvable-dispatched fail "dispatched in this arm" full
if [ "$(id -u)" -ne 0 ]; then
    run_driver_case capture-unreadable-unresolvable fail "dispatch cannot be disproven" full
    run_driver_case capture-argv-unreadable-unresolvable fail "dispatch cannot be disproven" full
fi
run_driver_case unresolvable-truncated fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-unrelated fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-outside-error fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-suffix fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-dependent fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-extra-error fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-needed-by pass "dual-run clean" full


# Backend dimension: corpus.sh single-sources backend x tier
# lists, projects, recipes, and upload files; apk is parked
# and refused by name by corpus, driver, and provisioner.
(
    # shellcheck disable=SC1091 # corpus.sh under test
    . "$HARNESS_DIR/corpus.sh"
    [ "$(backend_status rpm)" = ok ]
    [ "$(backend_status deb)" = ok ]
    [ "$(backend_status arch)" = ok ]
    [ "$(backend_status flatpak)" = ok ]
    [ "$(backend_status apk)" = parked ]
    [ "$(backend_status bogus)" = unknown ]
    tier_packages rpm smoke
    [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-failing buildcrab-unresolvable" ]
    tier_packages rpm full
    [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-c buildcrab-python buildcrab-failing buildcrab-unresolvable" ]
    for backend in deb arch flatpak; do
        tier_packages "$backend" smoke
        [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-failing buildcrab-unresolvable" ]
        tier_packages "$backend" full
        [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-extra buildcrab-failing buildcrab-unresolvable" ]
        [ "$(backend_project "$backend")" = "buildcrab:stage2-$backend" ]
        # Every upload file the provisioner would send exists.
        for pkg in "${PACKAGES[@]}"; do
            FILES=()
            package_files "$backend" "$pkg"
            for file in "${FILES[@]}"; do
                [ -f "$HARNESS_DIR/corpus/$backend/$pkg/$file" ] || {
                    echo "corpus file missing: $backend/$pkg/$file" >&2
                    exit 1
                }
            done
        done
        [ -f "$HARNESS_DIR/corpus/$backend.conf" ]
    done
    [ "$(backend_project rpm)" = "buildcrab:stage2" ]
    [ "$(backend_recipe rpm buildcrab-hello)" = "buildcrab-hello.spec" ]
    [ "$(backend_recipe deb buildcrab-hello)" = "buildcrab-hello_1.0.dsc" ]
    [ "$(backend_recipe arch buildcrab-hello)" = "PKGBUILD" ]
    [ "$(backend_recipe flatpak buildcrab-hello)" = "flatpak.yaml" ]
    ! tier_packages apk smoke
    ! tier_packages rpm bogus
    [ "$(corpus_expected_result buildcrab-extra)" = succeeded ]
    [ "$(corpus_expected_result buildcrab-unresolvable)" = unresolvable ]
) || fail_test "corpus backend dimension checks failed"
# The checked-in deb .dsc/tarball pairs match their source trees.
python3 "$HARNESS_DIR/corpus/deb/make-dsc.py" --check \
    || fail_test "deb corpus .dsc pairs are stale"
# The arch PKGBUILD/.SRCINFO pairs agree: the scheduler reads
# deps/arch from .SRCINFO, the build reads PKGBUILD, and a
# drifted pair provisions a different corpus than reviewed.
python3 "$HARNESS_DIR/corpus/arch/check-srcinfo.py" --check \
    || fail_test "arch corpus PKGBUILD/.SRCINFO pairs drifted"
# Drift in either direction is caught by name, on a copy.
mkdir -p "$tmp/arch-drift"
cp "$HARNESS_DIR/corpus/arch/check-srcinfo.py" "$tmp/arch-drift/"
cp -R "$HARNESS_DIR/corpus/arch/buildcrab-unresolvable" "$tmp/arch-drift/"
sed -i "s/buildcrab-nonexistent-dependency/other-dep/" \
    "$tmp/arch-drift/buildcrab-unresolvable/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted PKGBUILD makedepends drift"
fi
grep -q "makedepends drift" "$tmp/drift.out" \
    || fail_test "check-srcinfo drift does not name the field"
cp "$HARNESS_DIR/corpus/arch/buildcrab-unresolvable/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-unresolvable/PKGBUILD"
sed -i "s/pkgver = 1.0/pkgver = 2.0/" \
    "$tmp/arch-drift/buildcrab-unresolvable/.SRCINFO"
if python3 "$tmp/arch-drift/check-srcinfo.py" >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted .SRCINFO pkgver drift"
fi
grep -q "pkgver drift" "$tmp/drift.out" \
    || fail_test "check-srcinfo .SRCINFO drift does not name the field"
# The whole PKGBUILD is read, as makepkg sources it: an
# assignment after the first function overrides the header
# and drifts against a stale .SRCINFO; a depends override
# inside package() is per-package metadata the .SRCINFO
# section must carry; the same assignment in build()
# refuses by name instead of passing unread.
cp -R "$HARNESS_DIR/corpus/arch/buildcrab-hello" "$tmp/arch-drift/"
printf 'pkgver=9.9\n' >> "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted pkgver assignment after package()"
fi
grep -q "pkgver drift" "$tmp/drift.out" \
    || fail_test "check-srcinfo after-function drift unnamed"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i "s/^package() {/package() {\n  depends=('buildcrab-extra-dep')/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted package() depends .SRCINFO omits"
fi
grep -q "depends drift" "$tmp/drift.out" \
    || fail_test "check-srcinfo package() depends drift unnamed"
printf '\tdepends = buildcrab-extra-dep\n' \
    >> "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused modelled package() depends: $(cat "$tmp/drift.out")"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
printf 'build() {\n  depends=(evil)\n}\n' \
    >> "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted depends assignment in build()"
fi
grep -q "depends assignment inside build" "$tmp/drift.out" \
    || fail_test "check-srcinfo build() refusal unnamed"
# Corpus package arguments are names, never paths.
if python3 "$HARNESS_DIR/corpus/deb/make-dsc.py" --check ../arch \
    >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted a path as a package name"
fi
grep -q "not a corpus package name" "$tmp/drift.out" \
    || fail_test "make-dsc path refusal unnamed"
if python3 "$HARNESS_DIR/corpus/arch/check-srcinfo.py" ../deb \
    >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted a path as a package name"
fi
# Apk refusal reaches the driver and provisioner entry points,
# before any OBS or engine work.
if bash "$HARNESS_DIR/run-harness.sh" smoke apk >"$tmp/apk-driver.out" 2>&1; then
    fail_test "run-harness accepted the parked apk backend"
fi
grep -q "parked" "$tmp/apk-driver.out" \
    || fail_test "run-harness apk refusal does not name the park"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=apk bash "$HARNESS_DIR/provision-fixture.sh" \
    >"$tmp/apk-provision.out" 2>&1; then
    fail_test "provision-fixture accepted the parked apk backend"
fi
grep -q "parked" "$tmp/apk-provision.out" \
    || fail_test "provision-fixture apk refusal does not name the park"
# Stand-up refuses apk, a bogus backend, and a bogus tier
# before provisioning anything: no state directory is even
# created, and the refusal names the park.
for spec in "apk parked" "bogus FIXTURE_BACKEND" "rpm FIXTURE_TIER"; do
    read -r backend want <<<"$spec"
    set -- "$backend" "$want"
    rm -rf "$tmp/standup-state"
    if GEECTL_DIR=/nonexistent HARNESS_STATE="$tmp/standup-state" \
        FIXTURE_BACKEND="$1" \
        FIXTURE_TIER="$([ "$1" = rpm ] && echo bogus || echo smoke)" \
        bash "$HARNESS_DIR/stand-up.sh" >"$tmp/standup.out" 2>&1; then
        fail_test "stand-up accepted FIXTURE_BACKEND=$1 tier case $2"
    fi
    grep -q "$2" "$tmp/standup.out" \
        || fail_test "stand-up refusal for $1 does not name '$2': $(cat "$tmp/standup.out")"
    [ ! -e "$tmp/standup-state" ] \
        || fail_test "stand-up provisioned state before refusing $1"
done
# Driver tool preflight: a deb run without zstd aborts as
# tooling before package evidence, like arch. PATH carries
# every system tool except zstd.
if command -v zstd >/dev/null; then
    mkdir -p "$tmp/no-zstd-bin"
    for tool in /usr/bin/* /bin/*; do
        [ "$(basename "$tool")" = zstd ] && continue
        ln -sf "$tool" "$tmp/no-zstd-bin/$(basename "$tool")" 2>/dev/null || true
    done
    rm -f "$tmp/no-zstd-bin/zstd"
    if PATH="$tmp/no-zstd-bin" bash "$HARNESS_DIR/run-harness.sh" \
        smoke deb >"$tmp/deb-zstd.out" 2>&1; then
        fail_test "run-harness deb accepted a PATH without zstd"
    fi
    grep -q "zstd not found" "$tmp/deb-zstd.out" \
        || fail_test "run-harness deb zstd preflight missing: $(cat "$tmp/deb-zstd.out")"
fi
# Provisioner preflight fails closed before creating
# anything: empty config, XML-unsafe DOD_URL, unvalidated
# timeout, and a corpus file missing from the tree.
: > "$tmp/empty.conf"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb FIXTURE_CONF="$tmp/empty.conf" \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/prov.out" 2>&1; then
    fail_test "provision-fixture accepted an empty fixture config"
fi
grep -q "not found or empty" "$tmp/prov.out" \
    || fail_test "provision-fixture empty-config refusal unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb DOD_URL='https://example.invalid/debian?a=1&b=2' \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/prov.out" 2>&1; then
    fail_test "provision-fixture accepted an ampersand DOD_URL"
fi
grep -q "DOD_URL must not contain" "$tmp/prov.out" \
    || fail_test "provision-fixture DOD_URL refusal unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb FIXTURE_POLL_TIMEOUT_SECONDS=bogus \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/prov.out" 2>&1; then
    fail_test "provision-fixture accepted a bogus poll timeout"
fi
grep -q "FIXTURE_POLL_TIMEOUT_SECONDS must be a positive integer" \
    "$tmp/prov.out" \
    || fail_test "provision-fixture timeout refusal unnamed"
# Canonical timeout spellings only: leading-zero, zero,
# and unbounded digit runs refuse at preflight in the
# provisioner and the driver, never collapse or wrap a
# deadline mid-run.
for timeout_value in 00 08 0 999999999999999999999 86401; do
    if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=deb \
        FIXTURE_POLL_TIMEOUT_SECONDS="$timeout_value" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        >"$tmp/prov.out" 2>&1; then
        fail_test "provision-fixture accepted timeout $timeout_value"
    fi
    grep -q "must be a positive integer" "$tmp/prov.out" \
        || fail_test "provision-fixture timeout $timeout_value refusal unnamed: $(cat "$tmp/prov.out")"
    if WAIT_TIMEOUT_SECONDS="$timeout_value" \
        bash "$HARNESS_DIR/run-harness.sh" smoke rpm \
        >"$tmp/prov.out" 2>&1; then
        fail_test "run-harness accepted WAIT_TIMEOUT_SECONDS=$timeout_value"
    fi
    grep -q "WAIT_TIMEOUT_SECONDS must be a positive integer" \
        "$tmp/prov.out" \
        || fail_test "run-harness timeout $timeout_value refusal unnamed: $(cat "$tmp/prov.out")"
done
if WAIT_POLL_SECONDS=0 bash "$HARNESS_DIR/run-harness.sh" \
    smoke rpm >"$tmp/prov.out" 2>&1; then
    fail_test "run-harness accepted WAIT_POLL_SECONDS=0"
fi
grep -q "WAIT_POLL_SECONDS must be a positive integer" "$tmp/prov.out" \
    || fail_test "run-harness poll refusal unnamed"
# Every control character refuses in DOD_URL, not only
# newline/carriage-return/tab; a directory is not a
# fixture config.
for ctrl in '\001' '\037' '\177'; do
    if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=deb \
        DOD_URL="$(printf 'https://example.invalid/deb%bian' "$ctrl")" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        >"$tmp/prov.out" 2>&1; then
        fail_test "provision-fixture accepted DOD_URL control $ctrl"
    fi
    grep -q "DOD_URL must not contain" "$tmp/prov.out" \
        || fail_test "provision-fixture DOD_URL control refusal unnamed"
done
mkdir -p "$tmp/conf-dir"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb FIXTURE_CONF="$tmp/conf-dir" \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/prov.out" 2>&1; then
    fail_test "provision-fixture accepted a directory fixture config"
fi
grep -q "not a regular file" "$tmp/prov.out" \
    || fail_test "provision-fixture directory-config refusal unnamed"
mkdir -p "$tmp/prov-tree/corpus"
cp "$HARNESS_DIR/provision-fixture.sh" "$HARNESS_DIR/corpus.sh" \
    "$tmp/prov-tree/"
cp "$HARNESS_DIR/corpus/deb.conf" "$tmp/prov-tree/corpus/"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    bash "$tmp/prov-tree/provision-fixture.sh" >"$tmp/prov.out" 2>&1; then
    fail_test "provision-fixture accepted a missing corpus file"
fi
grep -q "corpus file missing" "$tmp/prov.out" \
    || fail_test "provision-fixture missing-corpus refusal unnamed"
if grep -q "Creating fixture project" "$tmp/prov.out"; then
    fail_test "provision-fixture created the project before corpus check"
fi
# The evidence extractor fails closed on fabricated
# binaries: container-member validation, payload type
# encoding, and the named-error/no-partial-pair contract.
python3 "$HARNESS_DIR/test-snapshot-extract.py" \
    || fail_test "snapshot-extract fabricated-binary checks failed"

echo "shim tests passed"
