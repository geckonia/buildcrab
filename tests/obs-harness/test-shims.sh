#!/usr/bin/env bash
# Unit checks for the harness shims and driver that do not need a
# live OBS: capture-shim delegation/recording/redaction,
# mknod-bind-shim argument forms, and run-harness.sh arm
# selection/freshness/capture correlation against stubbed
# stand-up and OBS responses. The live path is proven by
# stand-up.sh against a real instance. CI runs this before the
# stack stand-up.
set -euo pipefail

HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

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

# Driver checks: stub stand-up.sh and curl, run the real
# run-harness.sh smoke tier. The stub OBS always reports a stale
# succeeded result; only a rebuild that records a newer
# job-history entry (and, for the capture arm, a new
# buildcrab-hello.spec capture after stand-up) may pass.
# Modes: happy, unchanged, fresh-failed, wrong-spec,
# pre-rebuild, stale-stock, stale-capture, empty-history,
# snapshot-fail-{stock,capture}, snapshot-garbage-capture,
# snapshot-truncated-capture, snapshot-truncated-entry-stock,
# snapshot-malformed-stock, snapshot-bare-capture,
# result-truncated-stock, binaries-truncated-stock, and
# captures-snapshot-fail: a failed snapshot (transport,
# non-history body, unparsable or bare entry, unreadable
# captures dir) must fail before that arm's rebuild request,
# never baseline at 0 and accept the previous job.
# Job-history lookups in order: stock snapshot, stock wait
# poll, capture snapshot, capture wait poll.
run_driver_case() {
    local mode="$1" want_exit="$2" want_text="$3" tier="${4:-smoke}"
    local dir="$tmp/driver-$mode"
    mkdir -p "$dir/harness/captures" "$dir/bin"
    cp "$HARNESS_DIR/run-harness.sh" "$dir/harness/"
    echo 100 > "$dir/jobend"
    echo 0 > "$dir/rebuilds"
    echo 0 > "$dir/histcalls"
    cat > "$dir/harness/stand-up.sh" <<EOF
#!/usr/bin/env bash
echo "BUILD_ENGINE=[\${BUILD_ENGINE-<unset>}]" >> "$dir/engines"
if [ "\${BUILD_ENGINE:-}" = "/harness/capture-shim.sh" ] && [ "$mode" = "captures-snapshot-fail" ]; then
    rmdir "$dir/harness/captures"
fi
if [ "\${BUILD_ENGINE:-}" = "/harness/capture-shim.sh" ] && [ "$mode" = "pre-rebuild" ]; then
    mkdir -p "$dir/harness/captures/pre1/inputs"
    printf -- '--root\n/tmp/root\nbuildcrab-hello.spec\n' > "$dir/harness/captures/pre1/argv"
    echo 0 > "$dir/harness/captures/pre1/exit-code"
    echo x > "$dir/harness/captures/pre1/inputs/.build.config"
    echo x > "$dir/harness/captures/pre1/inputs/.build.rpmlist"
fi
EOF
    cat > "$dir/bin/curl" <<EOF
#!/usr/bin/env bash
url="\${@: -1}"
case "\$url" in
    *cmd=rebuild*)
        n=\$((\$(cat "$dir/rebuilds") + 1))
        echo "\$n" > "$dir/rebuilds"
        case "$mode" in
            stale-stock) ;;
            stale-capture|snapshot-truncated-capture)
                if [ "\$n" -eq 1 ]; then
                    echo 200 > "$dir/jobend"
                fi
                ;;
            *)
                echo \$((\$(cat "$dir/jobend") + 100)) > "$dir/jobend"
                ;;
        esac
        if [ "\$n" -ge 2 ]; then
            recipe=
            case "\$url" in
                *package=buildcrab-hello*)
                    case "$mode" in
                        wrong-spec) recipe=buildcrab-c.spec ;;
                        pre-rebuild) recipe= ;;
                        *) recipe=buildcrab-hello.spec ;;
                    esac
                    ;;
            esac
            if [ -n "\$recipe" ]; then
                mkdir -p "$dir/harness/captures/new1/inputs"
                printf -- '--root\n/tmp/root\n%s\n' "\$recipe" > "$dir/harness/captures/new1/argv"
                if [ "$mode" = "unchanged" ]; then
                    echo 2 > "$dir/harness/captures/new1/exit-code"
                else
                    echo 0 > "$dir/harness/captures/new1/exit-code"
                fi
                echo x > "$dir/harness/captures/new1/inputs/.build.config"
                echo x > "$dir/harness/captures/new1/inputs/.build.rpmlist"
            fi
        fi
        ;;
    *_jobhistory*)
        c=\$((\$(cat "$dir/histcalls") + 1))
        echo "\$c" > "$dir/histcalls"
        case "$mode:\$c" in
            snapshot-fail-stock:1|snapshot-fail-capture:3) exit 28 ;;
            snapshot-garbage-capture:3)
                echo 'error <jobhistlist unavailable'
                exit 0
                ;;
            snapshot-truncated-capture:3)
                echo '<jobhistlist>'
                exit 0
                ;;
            snapshot-truncated-entry-stock:1)
                echo "<jobhistlist><jobhist package='buildcrab-hello' endtime='100' code='succeeded'/>"
                exit 0
                ;;
            snapshot-bare-capture:3)
                echo '<jobhistlist><jobhist/></jobhistlist>'
                exit 0
                ;;
            snapshot-malformed-stock:1)
                echo "<jobhistlist><jobhist package='buildcrab-hello'/></jobhistlist>"
                exit 0
                ;;
        esac
        if [ "$mode" = "empty-history" ] \
            && [ "\$(cat "$dir/rebuilds")" -eq 0 ]; then
            echo '<jobhistlist/>'
            exit 0
        fi
        pkg=\${url##*package=}
        pkg=\${pkg%%&*}
        case "$mode:\$pkg" in
            unchanged:*) jcode=unchanged ;;
            fresh-failed:*|*:buildcrab-failing) jcode=failed ;;
            *) jcode=succeeded ;;
        esac
        echo "<?xml version=\"1.0\" encoding=\"UTF-8\"?><jobhistlist><jobhist package='\$pkg' endtime='\$(cat "$dir/jobend")' code='\$jcode'/></jobhistlist>"
        ;;
    *_result)
        if [ "$mode" = "result-truncated-stock" ]; then
            echo '<resultlist><result><status package="buildcrab-hello" code="succeeded"/>'
        else
            echo '<resultlist><result><status package="buildcrab-hello" code="succeeded"/><status package="buildcrab-c" code="succeeded"/><status package="buildcrab-python" code="succeeded"/><status package="buildcrab-failing" code="failed"/><status package="buildcrab-unresolvable" code="unresolvable"/></result></resultlist>'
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
            unresolvable-needed-by)
                echo '<buildinfo><error>nothing provides buildcrab-nonexistent-dependency needed by buildcrab-unresolvable</error></buildinfo>'
                ;;
            *)
                echo '<buildinfo><error>nothing provides buildcrab-nonexistent-dependency</error></buildinfo>'
                ;;
        esac
        ;;
    *_log) echo "build log" ;;
    *)
        if [ "$mode" = "binaries-truncated-stock" ]; then
            echo '<binarylist><binary filename="_buildenv"/><binary filename="_statistics"/><binary filename="x.rpm"/>'
        else
            echo '<binarylist><binary filename="_buildenv"/><binary filename="_statistics"/><binary filename="x.rpm"/></binarylist>'
        fi
        ;;
esac
EOF
    chmod +x "$dir/bin/curl"
    set +e
    PATH="$dir/bin:$PATH" BUILD_ENGINE=/harness/capture-shim.sh \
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
    # A failed snapshot fails before that arm's rebuild request:
    # no rebuild at all for the stock arm, only the stock
    # rebuild for the capture arm.
    case "$mode" in
        snapshot-*-stock|result-*-stock)
            [ "$(cat "$dir/rebuilds")" -eq 0 ] \
                || fail_test "driver case $mode requested a rebuild after a failed snapshot"
            ;;
        snapshot-*-capture|captures-snapshot-fail)
            [ "$(cat "$dir/rebuilds")" -eq 1 ] \
                || fail_test "driver case $mode requested the capture rebuild after a failed snapshot"
            ;;
    esac
    # Inherited BUILD_ENGINE must not leak into the stock arm.
    [ "$(sed -n 1p "$dir/engines")" = "BUILD_ENGINE=[]" ] \
        || fail_test "driver case $mode stock arm engine: $(sed -n 1p "$dir/engines")"
    if [ "$(wc -l < "$dir/engines")" -ge 2 ]; then
        [ "$(sed -n 2p "$dir/engines")" = "BUILD_ENGINE=[/harness/capture-shim.sh]" ] \
            || fail_test "driver case $mode capture arm engine: $(sed -n 2p "$dir/engines")"
    fi
}

run_driver_case happy pass "smoke tier passed"
run_driver_case unchanged pass "smoke tier passed"
run_driver_case fresh-failed fail "fresh job ended 'failed'"
run_driver_case wrong-spec fail "no new buildcrab-hello.spec capture"
run_driver_case pre-rebuild fail "no new buildcrab-hello.spec capture"
run_driver_case stale-stock fail "no fresh job"
run_driver_case stale-capture fail "no fresh job"
run_driver_case empty-history pass "smoke tier passed"
run_driver_case snapshot-fail-stock fail "job-history snapshot failed"
run_driver_case snapshot-fail-capture fail "job-history snapshot failed"
run_driver_case snapshot-garbage-capture fail "job-history snapshot failed"
run_driver_case snapshot-truncated-capture fail "job-history snapshot failed"
run_driver_case snapshot-truncated-entry-stock fail "job-history snapshot failed"
run_driver_case result-truncated-stock fail "has no build result"
run_driver_case binaries-truncated-stock fail "binaries"
run_driver_case snapshot-malformed-stock fail "job-history snapshot failed"
run_driver_case snapshot-bare-capture fail "job-history snapshot failed"
run_driver_case captures-snapshot-fail fail "capture snapshot failed"
# Full tier: the unresolvable proof is a complete buildinfo
# document whose error field names the exact missing
# capability. A truncated body, an unrelated error, the
# dependency named outside the error field, a different
# dependency sharing its name as a prefix, or the dependency
# named as the dependent package is not that evidence. The
# scheduler's "needed by" form naming it as the missing
# capability is.
run_driver_case full-happy pass "full tier passed" full
run_driver_case unresolvable-truncated fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-unrelated fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-outside-error fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-suffix fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-dependent fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-needed-by pass "full tier passed" full

echo "shim tests passed"
