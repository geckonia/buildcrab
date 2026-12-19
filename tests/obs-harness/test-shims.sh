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

# Driver checks: stub stand-up.sh and curl, run the real
# run-harness.sh smoke tier. The stub OBS always reports a stale
# succeeded result; only a rebuild that records a newer
# job-history entry (and, for the capture arm, a new
# buildcrab-hello.spec capture after stand-up) may pass.
# Modes: happy, unchanged, fresh-failed, wrong-spec,
# pre-rebuild, stale-stock, stale-capture.
run_driver_case() {
    local mode="$1" want_exit="$2" want_text="$3"
    local dir="$tmp/driver-$mode"
    mkdir -p "$dir/harness/captures" "$dir/bin"
    cp "$HARNESS_DIR/run-harness.sh" "$dir/harness/"
    echo 100 > "$dir/jobend"
    echo 0 > "$dir/rebuilds"
    cat > "$dir/harness/stand-up.sh" <<EOF
#!/usr/bin/env bash
echo "BUILD_ENGINE=[\${BUILD_ENGINE-<unset>}]" >> "$dir/engines"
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
            stale-capture)
                if [ "\$n" -eq 1 ]; then
                    echo 200 > "$dir/jobend"
                fi
                ;;
            *)
                echo \$((\$(cat "$dir/jobend") + 100)) > "$dir/jobend"
                ;;
        esac
        if [ "\$n" -ge 2 ]; then
            case "$mode" in
                wrong-spec) recipe=buildcrab-c.spec ;;
                pre-rebuild) recipe= ;;
                *) recipe=buildcrab-hello.spec ;;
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
        case "$mode" in
            unchanged) jcode=unchanged ;;
            fresh-failed) jcode=failed ;;
            *) jcode=succeeded ;;
        esac
        echo "<jobhistlist><jobhist package='buildcrab-hello' endtime='\$(cat "$dir/jobend")' code='\$jcode'/></jobhistlist>"
        ;;
    *_result)
        echo '<resultlist><result><status package="buildcrab-hello" code="succeeded"/></result></resultlist>'
        ;;
    *_log) echo "build log" ;;
    *)
        echo '<binarylist><binary filename="_buildenv"/><binary filename="_statistics"/><binary filename="x.rpm"/></binarylist>'
        ;;
esac
EOF
    chmod +x "$dir/bin/curl"
    set +e
    PATH="$dir/bin:$PATH" BUILD_ENGINE=/harness/capture-shim.sh \
        COMPOSE="true compose" WAIT_TIMEOUT_SECONDS=3 \
        WAIT_POLL_SECONDS=1 \
        bash "$dir/harness/run-harness.sh" smoke > "$dir/out" 2>&1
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

echo "shim tests passed"
