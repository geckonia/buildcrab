#!/usr/bin/env bash
# Unit checks for the harness shims that do not need a live OBS:
# capture-shim delegation/recording/redaction and
# mknod-bind-shim argument forms. The live path is proven by
# stand-up.sh against a real instance.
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

echo "shim tests passed"
