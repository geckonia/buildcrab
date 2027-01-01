#!/usr/bin/env bash
# Unit checks for the harness shims and driver that do not need a
# live OBS: capture-shim delegation/recording/redaction,
# mknod-bind-shim argument forms, and run-harness.sh dual-run
# arm selection/freshness/capture correlation/comparison
# against stubbed stand-up and OBS responses. CI runs this
# before the stack stand-up.
set -euo pipefail

# Stubbed waits at fixture pace, not live-tier pace:
# reduces stubbed-wait cost; suite still exceeds dev bound.
export WAIT_POLL_SECONDS="${WAIT_POLL_SECONDS:-1}"
export WAIT_TIMEOUT_SECONDS="${WAIT_TIMEOUT_SECONDS:-10}"

HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'chmod -R u+rwx "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

fail_test() {
    echo "test-shims: $*" >&2
    exit 1
}

# The binary rpm stub compresses with zstd unconditionally.
command -v zstd >/dev/null 2>&1 \
    || fail_test "zstd is required but not installed"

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


# Repro uid/gid rewrite: verbatim without REPRO_UID_GID
# (argv-delegated equals argv above), rewritten build argv
# with it, lifecycle and malformed values untouched.
cmp -s "$capture/argv" "$capture/argv-delegated" \
    || fail_test "capture-shim delegated argv differs without repro"
set +e
CAPTURE_DIR="$tmp/captures-uid-add" STOCK_ENGINE="$tmp/stock" \
    REPRO_UID_GID=1000:1000 \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" --norootforbuild "$tmp/recipe.spec" \
        > "$tmp/out-uid-add"
code=$?
set -e
[ "$code" -eq 7 ] || fail_test "capture-shim uid-add exit $code, want 7"
grep -qx "stock:--root $tmp/root --uid 1000:1000 $tmp/recipe.spec" \
    "$tmp/out-uid-add" \
    || fail_test "capture-shim did not add --uid and strip --norootforbuild"
capture_uid="$(echo "$tmp"/captures-uid-add/*)"
printf '%s\n' --root "$tmp/root" --norootforbuild "$tmp/recipe.spec" \
    > "$tmp/argv-want"
cmp -s "$tmp/argv-want" "$capture_uid/argv" \
    || fail_test "capture-shim argv is not the received argv verbatim"
printf '%s\n' --root "$tmp/root" --uid 1000:1000 "$tmp/recipe.spec" \
    > "$tmp/argv-delegated-want"
cmp -s "$tmp/argv-delegated-want" "$capture_uid/argv-delegated" \
    || fail_test "capture-shim argv-delegated is not the rewritten argv"
for uid_form in "--uid 399:399" "--uid=399:399" "-uid 399:399"; do
    set +e
    # shellcheck disable=SC2086 # uid_form is two tokens by design
    CAPTURE_DIR="$tmp/captures-uid-rewrite" STOCK_ENGINE="$tmp/stock" \
        REPRO_UID_GID=1000:1000 \
        bash "$HARNESS_DIR/capture-shim.sh" \
            --root "$tmp/root" $uid_form "$tmp/recipe.spec" \
            > "$tmp/out-uid-rewrite"
    code=$?
    set -e
    [ "$code" -eq 7 ] \
        || fail_test "capture-shim uid-rewrite exit $code, want 7"
    case "$uid_form" in
        *=*) want="stock:--root $tmp/root --uid=1000:1000 $tmp/recipe.spec" ;;
        -uid*) want="stock:--root $tmp/root -uid 1000:1000 $tmp/recipe.spec" ;;
        *) want="stock:--root $tmp/root --uid 1000:1000 $tmp/recipe.spec" ;;
    esac
    grep -qx "$want" "$tmp/out-uid-rewrite" \
        || fail_test "capture-shim did not rewrite $uid_form"
    rm -rf "$tmp/captures-uid-rewrite"
done
# A --kiwi-parameter value is verbatim, never stripped as
# the flag it spells.
set +e
CAPTURE_DIR="$tmp/captures-uid-kiwi" STOCK_ENGINE="$tmp/stock" \
    REPRO_UID_GID=1000:1000 \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" --kiwi-parameter --norootforbuild \
        "$tmp/recipe.spec" > "$tmp/out-uid-kiwi"
code=$?
set -e
[ "$code" -eq 7 ] || fail_test "capture-shim uid-kiwi exit $code, want 7"
grep -qx "stock:--root $tmp/root --kiwi-parameter --norootforbuild --uid 1000:1000 $tmp/recipe.spec" \
    "$tmp/out-uid-kiwi" \
    || fail_test "capture-shim stripped a kiwi-parameter value"
set +e
CAPTURE_DIR="$tmp/captures-uid-lifecycle" STOCK_ENGINE="$tmp/stock" \
    REPRO_UID_GID=1000:1000 \
    bash "$HARNESS_DIR/capture-shim.sh" --kill \
        > "$tmp/out-uid-lifecycle"
code=$?
set -e
[ "$code" -eq 7 ] \
    || fail_test "capture-shim uid-lifecycle exit $code, want 7"
grep -qx "stock:--kill" "$tmp/out-uid-lifecycle" \
    || fail_test "capture-shim rewrote a lifecycle call"
capture_uid_lifecycle="$(echo "$tmp"/captures-uid-lifecycle/*)"
cmp -s "$capture_uid_lifecycle/argv" \
    "$capture_uid_lifecycle/argv-delegated" \
    || fail_test "capture-shim lifecycle argv-delegated differs"
# Malformed REPRO_UID_GID delegates verbatim and fails
# recording closed on an accepted build.
sed 's/exit 7/exit 0/' "$tmp/stock" > "$tmp/stock-uid0"
chmod +x "$tmp/stock-uid0"
set +e
CAPTURE_DIR="$tmp/captures-uid-bad" STOCK_ENGINE="$tmp/stock-uid0" \
    REPRO_UID_GID=0:0 \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" --norootforbuild "$tmp/recipe.spec" \
        > "$tmp/out-uid-bad" 2>/dev/null
code=$?
set -e
[ "$code" -eq 1 ] \
    || fail_test "capture-shim malformed REPRO_UID_GID exited $code, want 1"
grep -qx "stock:--root $tmp/root --norootforbuild $tmp/recipe.spec" \
    "$tmp/out-uid-bad" \
    || fail_test "capture-shim malformed REPRO_UID_GID did not delegate verbatim"

# The declared pair is verified against the delegated
# argv, not asserted: run-harness judges every build
# capture in repro mode with verify_delegated_uid_gid.
# Every --uid token (all spellings) must carry exactly
# the declared pair, at least one must be present, and
# no --norootforbuild may survive outside a
# --kiwi-parameter value, which is verbatim kiwi-ng
# spelling and never an engine flag.
sed -n '/^verify_delegated_uid_gid() {/,/^}/p' \
    "$HARNESS_DIR/run-harness.sh" > "$tmp/verify-delegated.sh"
[ -s "$tmp/verify-delegated.sh" ] \
    || fail_test "run-harness lacks verify_delegated_uid_gid"
# shellcheck disable=SC1091
. "$tmp/verify-delegated.sh"
delegated_case() {
    # $1 = label, $2 = want (0 accept, 1 refuse),
    # $3 = declared pair, rest = delegated tokens.
    local label="$1" want="$2" declared="$3" got
    shift 3
    printf '%s\n' "$@" > "$tmp/argv-delegated-case"
    if verify_delegated_uid_gid \
        "$tmp/argv-delegated-case" "$declared"; then
        got=0
    else
        got=1
    fi
    [ "$got" -eq "$want" ] \
        || fail_test "verify_delegated_uid_gid $label: got $got, want $want"
}
delegated_case declared-differs-from-delegated 1 1000:1000 \
    --root /root --uid 399:399 recipe.spec
delegated_case declared-carried 0 1000:1000 \
    --root /root --uid 1000:1000 recipe.spec
delegated_case inline-carried 0 1000:1000 \
    --root /root --uid=1000:1000 recipe.spec
delegated_case single-dash-carried 0 1000:1000 \
    --root /root -uid 1000:1000 recipe.spec
delegated_case uid-absent 1 1000:1000 \
    --root /root recipe.spec
delegated_case second-uid-differs 1 1000:1000 \
    --root /root --uid 1000:1000 --uid=399:399 recipe.spec
delegated_case noroot-beside-uid 1 1000:1000 \
    --root /root --norootforbuild --uid 1000:1000 recipe.spec
delegated_case noroot-kiwi-value 0 1000:1000 \
    --root /root --kiwi-parameter --norootforbuild \
    --uid 1000:1000 image.kiwi
delegated_case uid-kiwi-value 0 1000:1000 \
    --root /root --kiwi-parameter --uid=399:399 \
    --uid 1000:1000 image.kiwi
delegated_case kiwi-value-missing 1 1000:1000 \
    --root /root --uid 1000:1000 --kiwi-parameter
if verify_delegated_uid_gid \
    "$tmp/argv-delegated-absent" 1000:1000; then
    fail_test "verify_delegated_uid_gid accepted a missing argv-delegated"
fi
ln -s "$tmp/argv-delegated-case" "$tmp/argv-delegated-link"
if verify_delegated_uid_gid \
    "$tmp/argv-delegated-link" 1000:1000; then
    fail_test "verify_delegated_uid_gid accepted a symlinked argv-delegated"
fi

# The payload directory order declaration is judged
# against the capture's recorded engine environment:
# exactly one BUILDCRAB_PAYLOAD_DIR_ORDER line carrying
# exactly the declared value.
sed -n '/^verify_capture_payload_dir_order() {/,/^}/p' \
    "$HARNESS_DIR/run-harness.sh" > "$tmp/verify-payload-order.sh"
[ -s "$tmp/verify-payload-order.sh" ] \
    || fail_test "run-harness lacks verify_capture_payload_dir_order"
# shellcheck disable=SC1091
. "$tmp/verify-payload-order.sh"
payload_order_case() {
    # $1 = label, $2 = want (0 accept, 1 refuse),
    # $3 = declared value, rest = recorded env lines.
    local label="$1" want="$2" declared="$3" got
    shift 3
    printf '%s\n' "$@" > "$tmp/capture-env-case"
    if verify_capture_payload_dir_order \
        "$tmp/capture-env-case" "$declared"; then
        got=0
    else
        got=1
    fi
    [ "$got" -eq "$want" ] \
        || fail_test "verify_capture_payload_dir_order $label: got $got, want $want"
}
payload_order_case declared-carried 0 reverse \
    BUILDCRAB_PAYLOAD_DIR_ORDER=reverse HOME=/root
payload_order_case stock-carried 0 stock \
    BUILDCRAB_PAYLOAD_DIR_ORDER=stock
payload_order_case declared-differs 1 reverse \
    BUILDCRAB_PAYLOAD_DIR_ORDER=stock
payload_order_case absent 1 reverse HOME=/root
payload_order_case duplicated 1 reverse \
    BUILDCRAB_PAYLOAD_DIR_ORDER=reverse \
    BUILDCRAB_PAYLOAD_DIR_ORDER=reverse
payload_order_case empty-value 1 reverse \
    BUILDCRAB_PAYLOAD_DIR_ORDER=
payload_order_case prefix-only 1 reverse \
    BUILDCRAB_PAYLOAD_DIR_ORDER_EXTRA=reverse
if verify_capture_payload_dir_order \
    "$tmp/capture-env-absent" reverse; then
    fail_test "verify_capture_payload_dir_order accepted a missing env"
fi
ln -s "$tmp/capture-env-case" "$tmp/capture-env-link"
if verify_capture_payload_dir_order \
    "$tmp/capture-env-link" reverse; then
    fail_test "verify_capture_payload_dir_order accepted a symlinked env"
fi

# The rewrite touches only a well-formed build shape:
# no lifecycle verb and exactly one recipe. A verb
# beside a recipe, no recipe, and two recipes all
# delegate verbatim, and a malformed pair beside such
# a shape does not fail its recording either.
uid_verbatim_case() {
    # $1 = label, rest = received argv.
    local label="$1" capture_verbatim
    shift
    set +e
    CAPTURE_DIR="$tmp/captures-uid-verbatim" \
        STOCK_ENGINE="$tmp/stock" REPRO_UID_GID=1000:1000 \
        bash "$HARNESS_DIR/capture-shim.sh" "$@" \
        > "$tmp/out-uid-verbatim" 2>/dev/null
    code=$?
    set -e
    [ "$code" -eq 7 ] \
        || fail_test "capture-shim $label exit $code, want 7"
    capture_verbatim="$(echo "$tmp"/captures-uid-verbatim/*)"
    cmp -s "$capture_verbatim/argv" \
        "$capture_verbatim/argv-delegated" \
        || fail_test "capture-shim rewrote $label argv"
    rm -rf "$tmp/captures-uid-verbatim"
}
uid_verbatim_case verb-beside-recipe \
    --root "$tmp/root" --kill "$tmp/recipe.spec"
uid_verbatim_case no-recipe \
    --root "$tmp/root" --norootforbuild
uid_verbatim_case two-recipes \
    --root "$tmp/root" "$tmp/other.spec" "$tmp/recipe.spec"
set +e
CAPTURE_DIR="$tmp/captures-uid-bad-shape" \
    STOCK_ENGINE="$tmp/stock-uid0" REPRO_UID_GID=0:0 \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" --kill "$tmp/recipe.spec" \
        > "$tmp/out-uid-bad-shape" 2>/dev/null
code=$?
set -e
[ "$code" -eq 0 ] \
    || fail_test "capture-shim malformed REPRO_UID_GID failed a verb-beside-recipe invocation with $code"
grep -qx "stock:--root $tmp/root --kill $tmp/recipe.spec" \
    "$tmp/out-uid-bad-shape" \
    || fail_test "capture-shim malformed REPRO_UID_GID rewrote a verb-beside-recipe invocation"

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
set +e
CAPTURE_DIR="$tmp/not-a-dir/captures" STOCK_ENGINE="$tmp/stock0" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" --kill > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 0 ] \
    || fail_test "capture-shim root-first lifecycle recording failure exited $code, want 0"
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
# A directory target satisfies -x (searchable) but is not an
# executable file: the documented invalid-target status 1,
# never the shell's 126 for executing a directory.
set +e
CAPTURE_DIR="$tmp/captures-dir-target" ENGINE_TARGET="$tmp/root" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/root" "$tmp/recipe.spec" > /dev/null 2>&1
code=$?
set -e
[ "$code" -eq 1 ] \
    || fail_test "capture-shim directory target exited $code, want 1"
capture="$(echo "$tmp"/captures-dir-target/*)"
[ "$(cat "$capture/exit-code")" = "1" ] \
    || fail_test "capture-shim directory target exit not recorded as 1"

# init_buildsystem shim: stock init runs unchanged, then the
# dev/fd symlinks create_devs would make are restored; a
# failing init keeps its exit code and repairs nothing.
mkdir -p "$tmp/initroot/dev"
# shellcheck disable=SC2016 # stub expands its own $* and code
printf '#!/usr/bin/env bash\necho "init $*" >> "%s/init-args"\nexit "${INIT_STUB_CODE:-0}"\n' "$tmp" > "$tmp/init-stub"
chmod +x "$tmp/init-stub"
BUILD_ROOT="$tmp/initroot" INIT_BUILDSYSTEM_REAL="$tmp/init-stub" \
    bash "$HARNESS_DIR/init-buildsystem-shim.sh" --clean demo.spec
[ "$(readlink "$tmp/initroot/dev/fd")" = "/proc/self/fd" ] \
    || fail_test "init shim did not restore dev/fd"
[ "$(readlink "$tmp/initroot/dev/stdin")" = "fd/0" ] \
    || fail_test "init shim did not restore dev/stdin"
grep -q "init --clean demo.spec" "$tmp/init-args" \
    || fail_test "init shim did not delegate argv verbatim"
rm "$tmp/initroot/dev/fd"
set +e
BUILD_ROOT="$tmp/initroot" INIT_BUILDSYSTEM_REAL="$tmp/init-stub" \
    INIT_STUB_CODE=3 bash "$HARNESS_DIR/init-buildsystem-shim.sh" --clean
code=$?
set -e
[ "$code" -eq 3 ] || fail_test "init shim exit $code, want stock 3"
[ ! -e "$tmp/initroot/dev/fd" ] \
    || fail_test "init shim repaired after a failed init"
# dev/fd as a directory: the repair cannot happen, so the shim
# fails loudly naming the path instead of linking inside it.
mkdir -p "$tmp/initroot/dev/fd"
set +e
BUILD_ROOT="$tmp/initroot" INIT_BUILDSYSTEM_REAL="$tmp/init-stub" \
    bash "$HARNESS_DIR/init-buildsystem-shim.sh" --clean \
    > "$tmp/init-dir.out" 2>&1
code=$?
set -e
[ "$code" -eq 1 ] || fail_test "init shim dev/fd directory exited $code, want 1"
grep -Fq "$tmp/initroot/dev/fd" "$tmp/init-dir.out" \
    || fail_test "init shim dev/fd directory failure does not name the path"
[ ! -e "$tmp/initroot/dev/fd/fd" ] \
    || fail_test "init shim linked inside the dev/fd directory"
rmdir "$tmp/initroot/dev/fd"
# A non-fd conflict is the same loud failure: a directory at
# dev/stdout is named, never linked inside.
rm -f "$tmp/initroot/dev/stdout"
mkdir -p "$tmp/initroot/dev/stdout"
set +e
BUILD_ROOT="$tmp/initroot" INIT_BUILDSYSTEM_REAL="$tmp/init-stub" \
    bash "$HARNESS_DIR/init-buildsystem-shim.sh" --clean \
    > "$tmp/init-stdout.out" 2>&1
code=$?
set -e
[ "$code" -eq 1 ] || fail_test "init shim dev/stdout directory exited $code, want 1"
grep -Fq "$tmp/initroot/dev/stdout" "$tmp/init-stdout.out" \
    || fail_test "init shim dev/stdout directory failure does not name the path"
[ ! -e "$tmp/initroot/dev/stdout/stdout" ] \
    || fail_test "init shim linked inside the dev/stdout directory"
rmdir "$tmp/initroot/dev/stdout"
# Missing dev after a successful stock init is a loud failure,
# never a silent skip; same for an unset BUILD_ROOT.
mkdir -p "$tmp/initroot-nodev"
set +e
BUILD_ROOT="$tmp/initroot-nodev" INIT_BUILDSYSTEM_REAL="$tmp/init-stub" \
    bash "$HARNESS_DIR/init-buildsystem-shim.sh" --clean \
    > "$tmp/init-nodev.out" 2>&1
code=$?
set -e
[ "$code" -eq 1 ] || fail_test "init shim missing dev exited $code, want 1"
grep -Fq "$tmp/initroot-nodev/dev" "$tmp/init-nodev.out" \
    || fail_test "init shim missing dev failure does not name the path"
set +e
env -u BUILD_ROOT INIT_BUILDSYSTEM_REAL="$tmp/init-stub" \
    bash "$HARNESS_DIR/init-buildsystem-shim.sh" --clean \
    > "$tmp/init-noroot.out" 2>&1
code=$?
set -e
[ "$code" -eq 1 ] || fail_test "init shim unset BUILD_ROOT exited $code, want 1"
grep -q "BUILD_ROOT" "$tmp/init-noroot.out" \
    || fail_test "init shim unset BUILD_ROOT failure does not name it"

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

# Worker container marker: obs-build only bind-mounts and
# unmounts buildroot devices when /run/.containerenv exists
# (podman writes it, docker does not); without it the binds
# survive clean_build_root, the next sequential build skips
# create_devs, loses dev/fd, and brp fails on /dev/fd/63.
# worker-entry must create the marker when absent and never
# overwrite the runtime's own file.
sed -n '/^ensure_container_marker() {/,/^}/p' \
    "$HARNESS_DIR/worker-entry.sh" > "$tmp/container-marker.sh"
[ -s "$tmp/container-marker.sh" ] \
    || fail_test "worker-entry has no ensure_container_marker"
# shellcheck disable=SC1091
. "$tmp/container-marker.sh"
ensure_container_marker "$tmp/containerenv" \
    || fail_test "ensure_container_marker failed on absent marker"
[ -f "$tmp/containerenv" ] \
    || fail_test "ensure_container_marker did not create the marker"
echo runtime-owned > "$tmp/containerenv"
ensure_container_marker "$tmp/containerenv" \
    || fail_test "ensure_container_marker failed on existing marker"
[ "$(cat "$tmp/containerenv")" = runtime-owned ] \
    || fail_test "ensure_container_marker overwrote the runtime marker"
# shellcheck disable=SC2016 # literal worker-entry line
grep -q '^ensure_container_marker "${WORKER_CONTAINER_MARKER:-/run/.containerenv}"$' \
    "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry does not ensure /run/.containerenv"

# Worker-entry re-run guard: a second run in the same mount
# namespace must not copy the bound shim over the preserved
# stock call-flatpak-builder or stack another bind (the
# shim would exec itself). The mount table decides.
sed -n '/^call_flatpak_builder_bound() {/,/^}/p' \
    "$HARNESS_DIR/worker-entry.sh" > "$tmp/call-flatpak-bound.sh"
[ -s "$tmp/call-flatpak-bound.sh" ] \
    || fail_test "worker-entry has no call_flatpak_builder_bound"
# shellcheck disable=SC1091
. "$tmp/call-flatpak-bound.sh"
printf '1 2 0:1 / /usr/lib/build/call-flatpak-builder rw - ext4 /dev/root rw\n' \
    > "$tmp/mountinfo-bound"
call_flatpak_builder_bound /usr/lib/build/call-flatpak-builder \
    "$tmp/mountinfo-bound" \
    || fail_test "call_flatpak_builder_bound missed a bound target"
printf '1 2 0:1 / /usr/lib/build rw - ext4 /dev/root rw\n' \
    > "$tmp/mountinfo-unbound"
if call_flatpak_builder_bound /usr/lib/build/call-flatpak-builder \
        "$tmp/mountinfo-unbound"; then
    fail_test "call_flatpak_builder_bound claimed an unbound target"
fi
grep -q 'call-flatpak-builder shim already bound' \
    "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry does not guard the shim install/bind"
# The install/bind sits in the unbound branch only: an
# inverted if/else would copy the shim over the stock
# binary on re-run while the helper test still passed.
bound_line=$(grep -n 'already bound; stock copy preserved' \
    "$HARNESS_DIR/worker-entry.sh" | cut -d: -f1)
# shellcheck disable=SC2016 # literal worker-entry line
install_line=$(grep -n 'install -D -m 0755 "$2" "$3"' \
    "$HARNESS_DIR/worker-entry.sh" | cut -d: -f1)
[ -n "$bound_line" ] && [ -n "$install_line" ] \
    && [ "$bound_line" -lt "$install_line" ] \
    || fail_test "worker-entry shim install is not in the unbound branch"

# The call-flatpak-builder helper is a flatpak-only
# startup prerequisite: rpm/deb/arch/apk/kiwi/preinstallimage
# install nothing
# (a missing helper cannot abort those workers), the
# flatpak leg installs and binds, a failing install
# fails that leg, and an unknown backend refuses.
sed -n '/^install_call_flatpak_builder_shim() {/,/^}/p' \
    "$HARNESS_DIR/worker-entry.sh" > "$tmp/call-flatpak-install.sh"
[ -s "$tmp/call-flatpak-install.sh" ] \
    || fail_test "worker-entry has no install_call_flatpak_builder_shim"
# shellcheck disable=SC1091
. "$tmp/call-flatpak-install.sh"
flatpak_calls="$tmp/call-flatpak-calls"
: > "$flatpak_calls"
# shellcheck disable=SC2329 # invoked by the extracted shim installer
install() { echo "install $*" >> "$flatpak_calls"; }
# shellcheck disable=SC2329 # invoked by the extracted shim installer
mount() { echo "mount $*" >> "$flatpak_calls"; }
for backend in rpm deb arch apk kiwi preinstallimage; do
    install_call_flatpak_builder_shim "$backend" \
        "$tmp/missing-call-flatpak-builder" "$tmp/stock-copy" \
        "$tmp/shim" "$tmp/mountinfo-unbound" >"$tmp/flatpak.out" 2>&1 \
        || fail_test "worker-entry $backend leg failed without flatpak helper: $(cat "$tmp/flatpak.out")"
done
[ ! -s "$flatpak_calls" ] \
    || fail_test "worker-entry installed flatpak helper on a non-flatpak leg: $(cat "$flatpak_calls")"
install_call_flatpak_builder_shim flatpak \
    /usr/lib/build/call-flatpak-builder "$tmp/stock-copy" \
    "$tmp/shim" "$tmp/mountinfo-unbound" >"$tmp/flatpak.out" 2>&1 \
    || fail_test "worker-entry flatpak leg failed: $(cat "$tmp/flatpak.out")"
grep -q "^install -D -m 0755 /usr/lib/build/call-flatpak-builder $tmp/stock-copy$" \
    "$flatpak_calls" \
    || fail_test "worker-entry flatpak leg did not install stock copy"
grep -q "^mount --bind $tmp/shim /usr/lib/build/call-flatpak-builder$" \
    "$flatpak_calls" \
    || fail_test "worker-entry flatpak leg did not bind shim"
# shellcheck disable=SC2329 # invoked by the extracted shim installer
install() { return 1; }
if install_call_flatpak_builder_shim flatpak \
        "$tmp/missing-call-flatpak-builder" "$tmp/stock-copy" \
        "$tmp/shim" "$tmp/mountinfo-unbound" >"$tmp/flatpak.out" 2>&1; then
    fail_test "worker-entry flatpak leg accepted a missing helper"
fi
if install_call_flatpak_builder_shim bogus \
        /usr/lib/build/call-flatpak-builder "$tmp/stock-copy" \
        "$tmp/shim" "$tmp/mountinfo-unbound" >"$tmp/flatpak.out" 2>&1; then
    fail_test "worker-entry accepted an unknown backend"
fi
grep -q "unknown backend bogus" "$tmp/flatpak.out" \
    || fail_test "worker-entry unknown-backend refusal unnamed"
unset -f install mount
# shellcheck disable=SC2016 # literal compose interpolation
grep -q 'FIXTURE_BACKEND: ${FIXTURE_BACKEND:-rpm}' \
    "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose does not pass FIXTURE_BACKEND"
grep -q '^export FIXTURE_BACKEND$' "$HARNESS_DIR/stand-up.sh" \
    || fail_test "stand-up does not export FIXTURE_BACKEND to compose"
# shellcheck disable=SC2016 # literal compose interpolation
grep -q 'FIXTURE_VARIANT: ${FIXTURE_VARIANT:-tumbleweed}' \
    "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose does not pass FIXTURE_VARIANT"
# shellcheck disable=SC2016 # literal compose interpolation
grep -q 'FIXTURE_ARCH: ${FIXTURE_ARCH:-}' \
    "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose does not pass FIXTURE_ARCH"
# The binfmt bind rides only the emulated leg: the worker
# compose carries no host binfmt mount, the overlay does,
# and stand-up selects it only for an emulated fixture
# on a foreign host.
if grep -q 'host-binfmt-misc' \
        "$HARNESS_DIR/docker-compose.worker.yml"; then
    fail_test "worker compose binds host binfmt for native legs"
fi
grep -q '/proc/sys/fs/binfmt_misc:/host-binfmt-misc:ro' \
    "$HARNESS_DIR/docker-compose.worker-binfmt.yml" \
    || fail_test "binfmt overlay lacks the host binfmt bind"
sed -n '/^worker_binfmt_overlay() {/,/^}/p' \
    "$HARNESS_DIR/stand-up.sh" > "$tmp/binfmt-overlay.sh"
[ -s "$tmp/binfmt-overlay.sh" ] \
    || fail_test "worker_binfmt_overlay not found in stand-up.sh"
binfmt_overlay_case() {
    # $1 fixture arch, $2 host arch
    HARNESS_DIR="$HARNESS_DIR" bash -c \
        '. "$1"; worker_binfmt_overlay "$2" "$3"' \
        _ "$tmp/binfmt-overlay.sh" "$1" "$2"
}
[ "$(binfmt_overlay_case aarch64 x86_64)" \
    = "$HARNESS_DIR/docker-compose.worker-binfmt.yml" ] \
    || fail_test "emulated leg gets no binfmt overlay"
[ -z "$(binfmt_overlay_case aarch64 aarch64)" ] \
    || fail_test "native aarch64 leg gets the binfmt overlay"
[ -z "$(binfmt_overlay_case aarch64 arm64)" ] \
    || fail_test "native aarch64 leg on a macOS arm64 host gets the binfmt overlay"
[ "$(binfmt_overlay_case x86_64 arm64)" \
    = "$HARNESS_DIR/docker-compose.worker-binfmt.yml" ] \
    || fail_test "emulated x86_64 leg on a macOS arm64 host gets no binfmt overlay"
[ -z "$(binfmt_overlay_case x86_64 x86_64)" ] \
    || fail_test "native x86_64 leg gets the binfmt overlay"
for emulated in ppc64le s390x riscv64; do
    [ "$(binfmt_overlay_case "$emulated" x86_64)" \
        = "$HARNESS_DIR/docker-compose.worker-binfmt.yml" ] \
        || fail_test "emulated $emulated leg gets no binfmt overlay"
    [ "$(binfmt_overlay_case "$emulated" aarch64)" \
        = "$HARNESS_DIR/docker-compose.worker-binfmt.yml" ] \
        || fail_test "emulated $emulated leg on aarch64 gets no binfmt overlay"
    [ -z "$(binfmt_overlay_case "$emulated" "$emulated")" ] \
        || fail_test "native $emulated leg gets the binfmt overlay"
done
[ "$(binfmt_overlay_case x86_64 aarch64)" \
    = "$HARNESS_DIR/docker-compose.worker-binfmt.yml" ] \
    || fail_test "emulated x86_64 leg on aarch64 gets no binfmt overlay"
[ -z "$(binfmt_overlay_case i586 x86_64)" ] \
    || fail_test "native-compat i586 leg gets the binfmt overlay"
# i586 has no emulation shape, so a foreign host
# refuses by name through the shared corpus.sh
# decision instead of standing up an undispatchable
# leg; every entry point that can start the fixture
# or worker consumes that decision.
fixture_host_case() {
    # $1 fixture arch, $2 host arch
    bash -c '. "$1/corpus.sh"; require_fixture_host_arch test "$2" "$3"' \
        _ "$HARNESS_DIR" "$1" "$2"
}
fixture_host_case i586 x86_64 \
    || fail_test "native-compat i586 leg refused on x86_64"
for foreign_host in aarch64 arm64 ppc64le s390x riscv64; do
    if fixture_host_case i586 "$foreign_host" \
            >"$tmp/i586-host.out" 2>&1; then
        fail_test "i586 leg accepted on foreign host $foreign_host"
    fi
    grep -q "i586 fixture requires an x86_64 host (host is $foreign_host)" \
        "$tmp/i586-host.out" \
        || fail_test "i586 foreign-host refusal unnamed for $foreign_host"
done
# shellcheck disable=SC2016 # literal call-site text
grep -q 'require_fixture_host_arch stand-up "$ARCH" "$(uname -m)"' \
    "$HARNESS_DIR/stand-up.sh" \
    || fail_test "stand-up does not refuse i586 on a foreign host"
# shellcheck disable=SC2016 # literal call-site text
grep -q 'require_fixture_host_arch run-harness "$ARCH" "$(uname -m)"' \
    "$HARNESS_DIR/run-harness.sh" \
    || fail_test "run-harness does not refuse i586 on a foreign host"
# shellcheck disable=SC2016 # literal call-site text
grep -q 'require_fixture_host_arch worker-entry "$FIXTURE_ARCH"' \
    "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry does not refuse i586 on a foreign host"
# shellcheck disable=SC2016 # literal call-site text
grep -q 'require_fixture_host_arch provision-fixture "$ARCH"' \
    "$HARNESS_DIR/provision-fixture.sh" \
    || fail_test "provision-fixture does not refuse i586 on a foreign host"
# The worker-entry registration set must equal the
# overlay set, or an emulated leg loads the binfmt bind
# yet never registers its hostarch and hangs.
grep -q 'aarch64|ppc64le|s390x|riscv64|x86_64)' \
    "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry arch set drifts from the binfmt overlay set"
# The emulated ppc64le leg presents a POWER9 cpuinfo:
# bs_worker derives cpu flags from /proc/cpuinfo and
# the Factory config constrains ppc64le to power8, so
# host flags would leave every job undispatchable.
grep -q 'mount --bind /tmp/cpuinfo-ppc64le /proc/cpuinfo' \
    "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry does not present POWER9 cpuinfo for ppc64le"
grep -q 'POWER9 (architected)' \
    "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry cpuinfo does not name POWER9"
grep -q 'FIXTURE_ARCH" = ppc64le' \
    "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry cpuinfo guard does not name ppc64le"
grep -q 'uname -m)" != ppc64le' \
    "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry cpuinfo guard is not emulated-only"

# Worker setup final targets: the stock symlink loop must
# not overwrite the shims. Run the extracted setup against
# a fake stock dir carrying its own init_buildsystem/build
# and check where every link finally points.
sed -n '/^setup_build_dir() {/,/^}/p' \
    "$HARNESS_DIR/worker-entry.sh" > "$tmp/setup-build-dir.sh"
[ -s "$tmp/setup-build-dir.sh" ] \
    || fail_test "worker-entry has no setup_build_dir"
# shellcheck disable=SC1091
. "$tmp/setup-build-dir.sh"
mkdir -p "$tmp/stockbuild" "$tmp/workerstate"
for stock_file in build init_buildsystem Build.pm; do
    echo stock > "$tmp/stockbuild/$stock_file"
done
BUILD_ENGINE="$tmp/stock0" setup_build_dir \
    "$tmp/workerstate" "$tmp/stockbuild" "$HARNESS_DIR"
[ "$(readlink "$tmp/workerstate/build/init_buildsystem")" \
    = "$HARNESS_DIR/init-buildsystem-shim.sh" ] \
    || fail_test "worker setup final init_buildsystem is not the shim: $(readlink "$tmp/workerstate/build/init_buildsystem")"
[ "$(readlink "$tmp/workerstate/build/mknod")" \
    = "$HARNESS_DIR/mknod-bind-shim.sh" ] \
    || fail_test "worker setup final mknod is not the shim"
[ "$(readlink "$tmp/workerstate/build/build")" = "$tmp/stock0" ] \
    || fail_test "worker setup final build is not BUILD_ENGINE"
[ "$(readlink "$tmp/workerstate/build/Build.pm")" \
    = "$tmp/stockbuild/Build.pm" ] \
    || fail_test "worker setup lost the stock Build.pm link"
# Without BUILD_ENGINE the stock build link stands, and the
# shims still win over the stock loop.
# shellcheck disable=SC2016 # $1..$4 are the inner bash's
env -u BUILD_ENGINE bash -c '
    . "$1"
    setup_build_dir "$2" "$3" "$4"
' _ "$tmp/setup-build-dir.sh" "$tmp/workerstate" \
    "$tmp/stockbuild" "$HARNESS_DIR"
[ "$(readlink "$tmp/workerstate/build/build")" \
    = "$tmp/stockbuild/build" ] \
    || fail_test "worker setup without BUILD_ENGINE lost stock build"
[ "$(readlink "$tmp/workerstate/build/init_buildsystem")" \
    = "$HARNESS_DIR/init-buildsystem-shim.sh" ] \
    || fail_test "worker setup without BUILD_ENGINE lost the init shim"

# Buildinfo resolution evidence: only a complete buildinfo
# document with bdeps and no error element resolves; a
# truncated prefix containing a bdep must not. The extracted
# parsers judge through the shared obs_model.py beside the
# harness scripts and draw from the aggregate budget, so the
# budget and the model directory are set before first use.
# The expected project/repository/arch/package identity the
# parsers thread through is set the same way the harness
# scripts set it; every document below must carry it exactly
# unless the case is the identity defect itself.
export PROJECT=buildcrab:stage2
export REPO=standard
export ARCH=x86_64
export PACKAGE=buildcrab-hello
export BACKEND=rpm
export FIXTURE_BACKEND=rpm
# shellcheck disable=SC1091
. "$HARNESS_DIR/budget.sh"
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 3600 ))
export SCRIPT_DIR="$HARNESS_DIR"
sed -n '/^buildinfo_resolved() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" > "$tmp/buildinfo-resolved.sh"
# shellcheck disable=SC1091
. "$tmp/buildinfo-resolved.sh"
printf '%s' '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc"/></buildinfo>' > "$tmp/bi-ok"
[ "$(buildinfo_resolved "$tmp/bi-ok")" = "1" ] \
    || fail_test "complete buildinfo did not resolve"
printf '%s' '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc"/>' > "$tmp/bi-truncated"
if buildinfo_resolved "$tmp/bi-truncated" >/dev/null; then
    fail_test "truncated buildinfo resolved"
fi
printf '%s' '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc"/><error>missing</error></buildinfo>' \
    > "$tmp/bi-error"
if buildinfo_resolved "$tmp/bi-error" >/dev/null; then
    fail_test "buildinfo with error element resolved"
fi
printf '%s' '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch></buildinfo>' > "$tmp/bi-empty"
if buildinfo_resolved "$tmp/bi-empty" >/dev/null; then
    fail_test "buildinfo without bdeps resolved"
fi
printf '%s' '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep/></buildinfo>' > "$tmp/bi-nameless"
if buildinfo_resolved "$tmp/bi-nameless" >/dev/null; then
    fail_test "buildinfo with nameless bdep resolved"
fi
printf '%s' '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc"><bdep name="make"/></bdep></buildinfo>' \
    > "$tmp/bi-nested"
if buildinfo_resolved "$tmp/bi-nested" >/dev/null; then
    fail_test "buildinfo with nested bdep resolved"
fi
printf '%s' '<buildinfo project="buildcrab:stage2" repository="standard" package="other"><arch>x86_64</arch><bdep name="gcc"/></buildinfo>' \
    > "$tmp/bi-other"
if PACKAGE=buildcrab-hello buildinfo_resolved "$tmp/bi-other" >/dev/null; then
    fail_test "buildinfo for another package resolved"
fi
for bad_identity_bi in \
    '<buildinfo><arch>x86_64</arch><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard"><arch>x86_64</arch><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="other:proj" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="other" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>aarch64</arch><bdep name="gcc"/></buildinfo>' \
    ; do
    printf '%s' "$bad_identity_bi" > "$tmp/bi-bad-identity"
    if buildinfo_resolved "$tmp/bi-bad-identity" >/dev/null; then
        fail_test "buildinfo with absent/wrong identity resolved: $bad_identity_bi"
    fi
done
if PROJECT='' buildinfo_resolved "$tmp/bi-ok" >/dev/null; then
    fail_test "buildinfo resolved with an empty project expectation"
fi

# The real resolved shape (stock _buildenv snapshot): root
# naming project/repository/package, arch/srcmd5/verifymd5/
# versrel/bcnt/release/config beside fully attributed bdeps
# and a path tail. Every modelled field is domain-checked;
# unknown fields, duplicates and out-of-domain values are
# schema drift and must not resolve.
printf '%s' '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><srcmd5>2f3cc7d08e0398ba9ab787286da73135</srcmd5><verifymd5>2f3cc7d08e0398ba9ab787286da73135</verifymd5><versrel>1.0-1</versrel><bcnt>1</bcnt><release>1.1</release><config>%define _project buildcrab:stage2</config><bdep name="aaa_base" version="84.87+git20261216.dc344c1" release="1.1" arch="x86_64" hdrmd5="411531d59e8b0ae3553dfd5a28ce3109" project="buildcrab:stage2" repository="standard"/><path project="buildcrab:stage2" repository="standard"/></buildinfo>' \
    > "$tmp/bi-real"
[ "$(PACKAGE=buildcrab-hello buildinfo_resolved "$tmp/bi-real")" = "1" ] \
    || fail_test "real resolved buildinfo shape did not resolve"
for bad_bi in \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc"/><mystery>1</mystery></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><arch>aarch64</arch><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><srcmd5>not-a-md5</srcmd5><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><debuginfo>2</debuginfo><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc" hdrmd5="xyz"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc" mystery="1"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc" arch="x86_64"/><bdep name="gcc" arch="x86_64"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><config><error>missing</error></config><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc"/><path project="buildcrab:stage2"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello" mystery="1"><arch>x86_64</arch><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>garbagearch</arch><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><hostarch>garbagearch</hostarch><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bcnt>99999999999999999999</bcnt><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bcnt>01</bcnt><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><release>garbage</release><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><versrel>garbage</versrel><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><versrel>1.0-garbage</versrel><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc" arch="garbagearch"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc" repoarch="garbagearch"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc" version="garbage"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc" release="garbage"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><bdep name="gcc" epoch="01"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><dep>???</dep><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><pdep>???</pdep><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><preinstallimage/><bdep name="gcc"/></buildinfo>' \
    '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-hello"><arch>x86_64</arch><preinstallimage project="buildcrab:stage2"></preinstallimage><bdep name="gcc"/></buildinfo>' \
    ; do
    printf '%s' "$bad_bi" > "$tmp/bi-bad"
    if buildinfo_resolved "$tmp/bi-bad" >/dev/null; then
        fail_test "unmodelled buildinfo resolved: $bad_bi"
    fi
done

# Wait-budget model: positive-integer contract (zero refuses),
# aggregate deadline caps every wait, bounded curl refuses an
# exhausted budget instead of blocking past it.
# shellcheck disable=SC1091
. "$HARNESS_DIR/budget.sh"
budget_positive_int TEST 5 || fail_test "budget_positive_int rejected 5"
if budget_positive_int TEST 0 2>/dev/null; then
    fail_test "budget_positive_int accepted 0"
fi
if budget_positive_int TEST abc 2>/dev/null; then
    fail_test "budget_positive_int accepted abc"
fi
# Controlled clock: the epoch is fixed, so remaining-budget
# assertions are exact instead of racing SECONDS ticks and
# scheduler delays between setting a deadline and reading it.
# shellcheck disable=SC2329 # invoked indirectly by budget.sh
date() { echo 2000000000; }
export HARNESS_DEADLINE_EPOCH=2000000010
# Bounds measured around the call: SECONDS is real even
# under the controlled epoch clock; retry so a scheduler
# stall between the call and the read cannot flake it.
deadline_ok=0
for _ in 1 2 3; do
    deadline="$(budget_deadline 600)"
    deadline_span=$((deadline - SECONDS))
    if [ "$deadline_span" -ge 9 ] && [ "$deadline_span" -le 10 ]; then
        deadline_ok=1
        break
    fi
done
[ "$deadline_ok" -eq 1 ] \
    || fail_test "budget_deadline span $deadline_span, want 9..10"
# The production bound calculation: cap clamped to the
# remaining budget, smaller cap kept, exhausted refused.
[ "$(budget_bound_seconds 600)" = "10" ] \
    || fail_test "budget_bound_seconds did not clamp to remaining"
[ "$(budget_bound_seconds 3)" = "3" ] \
    || fail_test "budget_bound_seconds did not keep the smaller cap"
# The enclosing wait deadline caps a bounded call the same
# way: a probe starting with 2s left in its wait never gets
# a fresh per-call cap past the wait, a smaller cap is
# kept, an exhausted or malformed wait deadline refuses,
# and a nested wait deadline draws from the enclosing one.
wait_bound_ok=0
for _ in 1 2 3; do
    BUDGET_WAIT_DEADLINE=$((SECONDS + 2))
    if [ "$(budget_bound_seconds 30)" = "2" ]; then
        wait_bound_ok=1
        break
    fi
done
[ "$wait_bound_ok" -eq 1 ] \
    || fail_test "budget_bound_seconds did not clamp to the wait deadline"
BUDGET_WAIT_DEADLINE=$((SECONDS + 5))
[ "$(budget_bound_seconds 1)" = "1" ] \
    || fail_test "budget_bound_seconds did not keep the smaller cap inside a wait"
nested_deadline="$(budget_deadline 600)"
[ $((nested_deadline - SECONDS)) -le 5 ] \
    || fail_test "budget_deadline outlived the enclosing wait deadline"
BUDGET_WAIT_DEADLINE=$SECONDS
if budget_bound_seconds 5 2>/dev/null; then
    fail_test "budget_bound_seconds granted an exhausted wait deadline"
fi
for bad_wait in 010 abc 99999999999; do
    BUDGET_WAIT_DEADLINE="$bad_wait"
    if budget_bound_seconds 5 2>/dev/null; then
        fail_test "budget_bound_seconds accepted wait deadline $bad_wait"
    fi
done
unset BUDGET_WAIT_DEADLINE
# Every wait loop sets the wait deadline: stand-up
# (backend restart, daemon absent, daemon wait, plus the
# two diagnostic clears), the driver (result, settled,
# terminal, unresolvable, capture grace and its final scan, plus the
# diagnostic clear), and provision (auxiliary, dod
# recheck, buildinfo, payload). Pin the assignment count
# per file so a wait losing its deadline fails here.
[ "$(grep -c 'BUDGET_WAIT_DEADLINE=' "$HARNESS_DIR/stand-up.sh")" = "5" ] \
    || fail_test "stand-up wait loops lost a BUDGET_WAIT_DEADLINE assignment"
[ "$(grep -c 'BUDGET_WAIT_DEADLINE=' "$HARNESS_DIR/run-harness.sh")" = "7" ] \
    || fail_test "driver wait loops lost a BUDGET_WAIT_DEADLINE assignment"
[ "$(grep -c 'BUDGET_WAIT_DEADLINE=' "$HARNESS_DIR/provision-fixture.sh")" = "4" ] \
    || fail_test "provision wait loops lost a BUDGET_WAIT_DEADLINE assignment"
if budget_bound_seconds 0 2>/dev/null; then
    fail_test "budget_bound_seconds accepted cap 0"
fi
# curl_bounded never honours a proxy from the
# environment: the loopback admin requests go direct.
mkdir -p "$tmp/noproxy-bin"
cat >"$tmp/noproxy-bin/curl" <<'STUB'
#!/bin/sh
printf '%s\n' "$@" >"$CURL_ARGV_FILE"
STUB
chmod +x "$tmp/noproxy-bin/curl"
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 3600 ))
saved_path="$PATH"
PATH="$tmp/noproxy-bin:$PATH"
CURL_ARGV_FILE="$tmp/curl-argv" \
    curl_bounded 5 -fsS http://127.0.0.1:9/ \
    || fail_test "curl_bounded stub run failed"
PATH="$saved_path"
# The argument after --noproxy must be exactly '*':
# independent greps would pass with another option
# separating the flag from its value.
awk 'prev == "--noproxy" { seen = 1; if ($0 != "*") bad = 1 }
     { prev = $0 }
     END { exit !(seen && !bad) }' "$tmp/curl-argv" \
    || fail_test "curl_bounded --noproxy is not followed by exactly '*'"
export HARNESS_DEADLINE_EPOCH=1999999995
if budget_bound_seconds 5 2>/dev/null; then
    fail_test "budget_bound_seconds granted an exhausted budget"
fi
if curl_bounded 5 -fsS http://127.0.0.1:1/ 2>/dev/null; then
    fail_test "curl_bounded ran with an exhausted budget"
fi
unset HARNESS_DEADLINE_EPOCH
# Arch provisioning identity: a foreign arch, a DOD_URL
# naming another arch, and a config override without
# clean Type/Binarytype: arch proof each refuse before any provisioning.
printf "Type: dsc\nBinarytype: arch\n" > "$tmp/arch-hybrid-type.conf"
printf "Type: arch\nBinarytype: deb\n" > "$tmp/arch-hybrid-binary.conf"
printf "Type: arch\nType: arch\n" > "$tmp/arch-dup-type.conf"
printf "Binarytype: arch\nBinarytype: arch\n" \
    > "$tmp/arch-dup-binary.conf"
printf "%%ifarch x86_64\nType: arch\n%%endif\n" \
    > "$tmp/arch-conditional.conf"
printf "Macros:\nType: arch\n:Macros\n" \
    > "$tmp/arch-macros.conf"
# Each case pins its own diagnostic fragment: an unrelated
# earlier refusal must not satisfy the case. A third
# argument pins a fragment that must not appear: a
# present-but-invalid directive is never also missing.
arch_identity_case() {
    if env GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=arch "$1" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/arch-identity.out" 2>&1; then
        fail_test "provision-fixture accepted arch identity case $1"
    fi
    grep -qF "$2" "$tmp/arch-identity.out" \
        || fail_test "arch identity refusal for $1 lacks '$2': $(cat "$tmp/arch-identity.out")"
    if [ -n "${3:-}" ] && grep -qF "$3" "$tmp/arch-identity.out"; then
        fail_test "arch identity refusal for $1 also claims '$3': $(cat "$tmp/arch-identity.out")"
    fi
}
# The fixture base URL names the loopback instance the
# bootstrap admin drives: a remote host, a userinfo
# trick naming one, and an integer spelling of a
# loopback address all refuse before any request, and
# the refused value (which may carry credentials) is
# never echoed. A loopback URL passes the gate and
# reaches the next identity refusal.
loopback_url_case() {
    if env "GEECTL_LIVE_URL=$1" BACKEND_CONTAINER=none \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/loopback-url.out" 2>&1; then
        fail_test "provision-fixture accepted base URL case $1"
    fi
    grep -qF "provision-fixture (GEECTL_LIVE_URL): base URL is not a loopback http(s) URL; refusing" \
        "$tmp/loopback-url.out" \
        || fail_test "loopback refusal for $1 unnamed: $(cat "$tmp/loopback-url.out")"
    if grep -qF "$2" "$tmp/loopback-url.out"; then
        fail_test "loopback refusal echoed the refused value $2"
    fi
}
loopback_url_case "http://obs.example.invalid:3000" "obs.example.invalid"
loopback_url_case "http://127.0.0.1:3000@obs.example.invalid" \
    "obs.example.invalid"
loopback_url_case "http://Admin:opensuse@127.0.0.1:3000" "opensuse"
loopback_url_case "http://2130706433:3000" "2130706433"
loopback_url_case "ftp://127.0.0.1:3000" "ftp"
# Separate branches: bracketed IPv6 loopback (short and
# expanded), a dotted 127/8 address, and localhost pass;
# a non-loopback IPv6 host, out-of-range or leading-zero
# octets, and out-of-range, empty, or overlong ports
# refuse, never echoing the refused value.
loopback_url_case "http://[::2]:3000" "::2"
loopback_url_case "http://[::1x]:3000" "::1x"
loopback_url_case "http://[fe80::1]:3000" "fe80"
loopback_url_case "http://127.0.0.256:3000" "127.0.0.256"
loopback_url_case "http://127.999.0.1:3000" "127.999.0.1"
loopback_url_case "http://127.00.0.1:3000" "127.00.0.1"
loopback_url_case "http://127.0.0.1:0" "127.0.0.1:0"
loopback_url_case "http://127.0.0.1:65536" "65536"
loopback_url_case "http://127.0.0.1:123456" "123456"
loopback_url_case "http://[::1]:65536" "65536"
loopback_url_case "http://127.0.0.1:" "127.0.0.1:"
loopback_url_case "http://[::1]:" "[::1]:"
loopback_url_case "http://localhost:0" "localhost:0"
# The provisioning validator itself, not the fixture
# fetch (which strips the path before validating): a
# nonempty path, query, or fragment and a
# percent-encoded authority refuse, never echoing the
# refused value; a lone trailing slash passes below.
loopback_url_case "http://127.0.0.1:3000/provision-path" \
    "provision-path"
loopback_url_case "http://127.0.0.1:3000?provision-query" \
    "provision-query"
loopback_url_case "http://127.0.0.1:3000#provision-fragment" \
    "provision-fragment"
loopback_url_case "http://%6cocalhost:3000" "%6cocalhost"
loopback_url_case "http://127.0.0.1%3a3000" "%3a3000"
loopback_accept_case() {
    if env "GEECTL_LIVE_URL=$1" BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=arch FIXTURE_ARCH=aarch64 \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/loopback-url.out" 2>&1; then
        fail_test "provision-fixture accepted the arch identity case for $1"
    fi
    grep -qF "is not the claimed arch entry arch x86_64" \
        "$tmp/loopback-url.out" \
        || fail_test "loopback URL $1 did not reach the identity refusal: $(cat "$tmp/loopback-url.out")"
}
loopback_accept_case "https://localhost:9"
loopback_accept_case "http://[::1]:3000"
loopback_accept_case "http://[0:0:0:0:0:0:0:1]:3000"
loopback_accept_case "http://127.0.0.2:3000"
loopback_accept_case "http://127.255.255.254:65535"
loopback_accept_case "http://127.0.0.1:3000/"
# Without python3 a bracketed IPv6 base URL cannot be
# judged: a valid ::1 refuses naming the missing
# interpreter, never as a non-loopback URL, and the
# refused value stays out of the diagnostic. The
# restricted PATH carries only the tools
# provision-fixture.sh reaches before the loopback
# gate (dirname, tr).
mkdir -p "$tmp/no-python-bin"
for tool in dirname tr; do
    ln -s "$(command -v "$tool")" "$tmp/no-python-bin/$tool"
done
if env PATH="$tmp/no-python-bin" \
    "GEECTL_LIVE_URL=http://[::1]:3000" \
    BACKEND_CONTAINER=none \
    "$(command -v bash)" "$HARNESS_DIR/provision-fixture.sh" \
    > "$tmp/loopback-url.out" 2>&1; then
    fail_test "provision-fixture accepted an IPv6 base URL without python3"
fi
grep -qF "provision-fixture (GEECTL_LIVE_URL): python3 is required to validate an IPv6 loopback base URL; refusing" \
    "$tmp/loopback-url.out" \
    || fail_test "missing-python3 refusal unnamed: $(cat "$tmp/loopback-url.out")"
if grep -qF "is not a loopback" "$tmp/loopback-url.out"; then
    fail_test "missing python3 reported as a non-loopback URL"
fi
if grep -qF "[::1]" "$tmp/loopback-url.out"; then
    fail_test "missing-python3 refusal echoed the refused value"
fi
# A python3 that fails to start (exit 1, e.g. a broken
# PYTHONHOME) must not alias the invalid-address case:
# a valid ::1 refuses naming the interpreter failure,
# never as a non-loopback URL, without echoing it.
mkdir -p "$tmp/failing-python-bin"
for tool in dirname tr; do
    ln -s "$(command -v "$tool")" "$tmp/failing-python-bin/$tool"
done
cat >"$tmp/failing-python-bin/python3" <<'STUB'
#!/bin/sh
exit 1
STUB
chmod +x "$tmp/failing-python-bin/python3"
if env PATH="$tmp/failing-python-bin" \
    "GEECTL_LIVE_URL=http://[::1]:3000" \
    BACKEND_CONTAINER=none \
    "$(command -v bash)" "$HARNESS_DIR/provision-fixture.sh" \
    > "$tmp/loopback-url.out" 2>&1; then
    fail_test "provision-fixture accepted an IPv6 base URL with a failing python3"
fi
grep -qF "provision-fixture (GEECTL_LIVE_URL): python3 failed to validate an IPv6 loopback base URL; refusing" \
    "$tmp/loopback-url.out" \
    || fail_test "failing-python3 refusal unnamed: $(cat "$tmp/loopback-url.out")"
if grep -qF "is not a loopback" "$tmp/loopback-url.out"; then
    fail_test "failing python3 reported as a non-loopback URL"
fi
if grep -qF "[::1]" "$tmp/loopback-url.out"; then
    fail_test "failing-python3 refusal echoed the refused value"
fi
# A python3 wrapper or startup hook that prints must not
# prefix the captured BASE_URL: the IPv6 check is judged
# by exit status only, so both streams are discarded.
# The stub prints on both streams, exits 0 for ::1 and
# 3 (invalid address) for any other host.
mkdir -p "$tmp/noisy-python-bin"
ln -s "$(command -v bash)" "$tmp/noisy-python-bin/bash"
ln -s "$(command -v tr)" "$tmp/noisy-python-bin/tr"
cat >"$tmp/noisy-python-bin/python3" <<'STUB'
#!/bin/sh
printf '%s\n' "noisy-python-stdout"
printf '%s\n' "noisy-python-stderr" >&2
case "$3" in
    ::1) exit 0 ;;
    *) exit 3 ;;
esac
STUB
chmod +x "$tmp/noisy-python-bin/python3"
noisy_loopback_case() {
    # $1 base URL, judged under the noisy python3 PATH
    bash -c '. "$1/corpus.sh"; require_loopback_base_url test "$2"' \
        _ "$HARNESS_DIR" "$1"
}
noisy_base_url="$(PATH="$tmp/noisy-python-bin" \
    noisy_loopback_case "http://[::1]:3000" \
    2>"$tmp/noisy-python.err")" \
    || fail_test "noisy python3 refused a valid ::1 base URL"
[ "$noisy_base_url" = "http://[::1]:3000" ] \
    || fail_test "noisy python3 prefixed the captured base URL: $noisy_base_url"
[ ! -s "$tmp/noisy-python.err" ] \
    || fail_test "noisy python3 stderr leaked: $(cat "$tmp/noisy-python.err")"
if PATH="$tmp/noisy-python-bin" \
    noisy_loopback_case "http://[::2]:3000" \
    >"$tmp/noisy-python.out" 2>"$tmp/noisy-python.err"; then
    fail_test "noisy python3 accepted a non-loopback IPv6 base URL"
fi
[ ! -s "$tmp/noisy-python.out" ] \
    || fail_test "noisy python3 stdout leaked on refusal: $(cat "$tmp/noisy-python.out")"
grep -qF "test: base URL is not a loopback http(s) URL; refusing" \
    "$tmp/noisy-python.err" \
    || fail_test "noisy python3 refusal unnamed: $(cat "$tmp/noisy-python.err")"
if grep -qF "noisy-python" "$tmp/noisy-python.err"; then
    fail_test "noisy python3 output leaked into the refusal"
fi
# FRONTEND_PORT rides into the same base URL in the
# driver and stand-up: a port value carrying userinfo
# syntax refuses there too, before any request or
# stack mutation.
if env FRONTEND_PORT="3000@obs.example.invalid" \
    FIXTURE_BACKEND=rpm FIXTURE_TIER=smoke \
    bash "$HARNESS_DIR/run-harness.sh" smoke rpm dual \
    > "$tmp/loopback-url.out" 2>&1; then
    fail_test "run-harness accepted a userinfo FRONTEND_PORT"
fi
grep -qF "run-harness (FRONTEND_PORT): base URL is not a loopback http(s) URL; refusing" \
    "$tmp/loopback-url.out" \
    || fail_test "run-harness FRONTEND_PORT refusal unnamed: $(cat "$tmp/loopback-url.out")"
if grep -qF "obs.example.invalid" "$tmp/loopback-url.out"; then
    fail_test "run-harness FRONTEND_PORT refusal echoed the refused value"
fi
if env FRONTEND_PORT="3000@obs.example.invalid" \
    FIXTURE_BACKEND=rpm FIXTURE_TIER=smoke \
    GEECTL_DIR="$tmp" \
    bash "$HARNESS_DIR/stand-up.sh" \
    > "$tmp/loopback-url.out" 2>&1; then
    fail_test "stand-up accepted a userinfo FRONTEND_PORT"
fi
grep -qF "stand-up (FRONTEND_PORT): base URL is not a loopback http(s) URL; refusing" \
    "$tmp/loopback-url.out" \
    || fail_test "stand-up FRONTEND_PORT refusal unnamed: $(cat "$tmp/loopback-url.out")"
if grep -qF "obs.example.invalid" "$tmp/loopback-url.out"; then
    fail_test "stand-up FRONTEND_PORT refusal echoed the refused value"
fi
arch_identity_case "FIXTURE_ARCH=aarch64" \
    "FIXTURE_ARCH aarch64 is not the claimed arch entry arch x86_64"
arch_identity_case \
    "DOD_URL=https://geo.mirror.pkgbuild.com/core/os/aarch64/" \
    "DOD_URL does not name the arch fixture repository (/core/os/x86_64/)"
# Kiwi leg identity: a foreign arch on either leg and a
# DOD_URL naming the other variant repository refuse
# before provisioning, each naming its diagnostic.
kiwi_identity_case() {
    if env GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        TUMBLEWEED_CONF="$tmp/tumbleweed.conf" \
        FIXTURE_BACKEND=kiwi "$1" "$2" "$3" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/kiwi-identity.out" 2>&1; then
        fail_test "provision-fixture accepted kiwi identity case $1 $2 $3"
    fi
    grep -qF "$4" "$tmp/kiwi-identity.out" \
        || fail_test "kiwi identity refusal for $1 $2 $3 lacks '$4': $(cat "$tmp/kiwi-identity.out")"
}
kiwi_identity_case FIXTURE_VARIANT=tumbleweed FIXTURE_ARCH=aarch64 \
    DOD_URL= \
    "FIXTURE_ARCH aarch64 is not the modelled kiwi tumbleweed leg arch"
kiwi_identity_case FIXTURE_VARIANT=factory-aarch64 FIXTURE_ARCH=x86_64 \
    DOD_URL= \
    "FIXTURE_ARCH x86_64 is not an arch of FIXTURE_VARIANT factory-aarch64"
kiwi_identity_case FIXTURE_VARIANT=factory-aarch64 FIXTURE_ARCH=aarch64 \
    DOD_URL=https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/ \
    "diverges from FIXTURE_VARIANT factory-aarch64 repository"
kiwi_identity_case FIXTURE_VARIANT=tumbleweed FIXTURE_ARCH=x86_64 \
    DOD_URL=https://downloadcontentcdn.opensuse.org/ports/aarch64/tumbleweed/repo/oss/ \
    "diverges from FIXTURE_VARIANT tumbleweed repository"
arch_identity_case "FIXTURE_CONF=$HARNESS_DIR/corpus/deb.conf" \
    "config type: does not name arch"
arch_identity_case "FIXTURE_CONF=$tmp/arch-hybrid-type.conf" \
    "config type: does not name arch"
arch_identity_case "FIXTURE_CONF=$tmp/arch-hybrid-binary.conf" \
    "config binarytype: does not name arch"
arch_identity_case "FIXTURE_CONF=$tmp/arch-dup-type.conf" \
    "duplicate Type: directive"
arch_identity_case "FIXTURE_CONF=$tmp/arch-dup-binary.conf" \
    "duplicate Binarytype: directive"
arch_identity_case "FIXTURE_CONF=$tmp/arch-conditional.conf" \
    "config type: directive is not unconditional" \
    "config carries no Type/Binarytype: arch proof"
arch_identity_case "FIXTURE_CONF=$tmp/arch-macros.conf" \
    "config type: directive is not unconditional" \
    "config carries no Type/Binarytype: arch proof"
# The arch guard imports fixture_model before the model
# self-check below it, so a missing model refuses naming
# the model, never as an import traceback masked as a
# FIXTURE_CONF validation failure; a stub model whose
# arch-identity helper accepts everything refuses the
# same way before it judges the config.
mkdir -p "$tmp/arch-nomodel/corpus"
cp "$HARNESS_DIR/provision-fixture.sh" "$HARNESS_DIR/corpus.sh" \
    "$HARNESS_DIR/budget.sh" "$tmp/arch-nomodel/"
cp "$HARNESS_DIR/corpus/arch.conf" "$tmp/arch-nomodel/corpus/"
if env GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=arch \
    bash "$tmp/arch-nomodel/provision-fixture.sh" \
    > "$tmp/arch-nomodel.out" 2>&1; then
    fail_test "provision-fixture accepted a missing fixture model"
fi
grep -qF "required fixture file for the fixture model" \
    "$tmp/arch-nomodel.out" \
    || fail_test "missing-model refusal unnamed: $(cat "$tmp/arch-nomodel.out")"
grep -qF "$tmp/arch-nomodel/fixture_model.py" \
    "$tmp/arch-nomodel.out" \
    || fail_test "missing-model refusal does not name its path: $(cat "$tmp/arch-nomodel.out")"
if grep -q "Traceback" "$tmp/arch-nomodel.out"; then
    fail_test "missing model produced a traceback: $(cat "$tmp/arch-nomodel.out")"
fi
if grep -q "FIXTURE_CONF" "$tmp/arch-nomodel.out"; then
    fail_test "missing model masked as FIXTURE_CONF failure: $(cat "$tmp/arch-nomodel.out")"
fi
printf "def arch_identity_problems(text): return []\n" \
    > "$tmp/arch-nomodel/fixture_model.py"
if env GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=arch \
    "FIXTURE_CONF=$tmp/arch-hybrid-type.conf" \
    FIXTURE_POLL_TIMEOUT_SECONDS=0 \
    bash "$tmp/arch-nomodel/provision-fixture.sh" \
    > "$tmp/arch-nomodel.out" 2>&1; then
    fail_test "provision-fixture accepted a stub fixture model"
fi
grep -qF "fixture model does not model arch identity whole" \
    "$tmp/arch-nomodel.out" \
    || fail_test "stub-model refusal unnamed: $(cat "$tmp/arch-nomodel.out")"
grep -qF "$tmp/arch-nomodel/fixture_model.py" \
    "$tmp/arch-nomodel.out" \
    || fail_test "stub-model refusal does not name its path: $(cat "$tmp/arch-nomodel.out")"
# The problems contract is the empty list exactly, not
# truthiness: a helper returning diagnostics for invalid
# input but falling through (None) on success refuses
# naming the model at the preflight, never as a TypeError
# iterating the actual result masked as a FIXTURE_CONF
# failure. A probe-aware helper returning None only for
# the actual config refuses the same way, and a stalling
# import is bounded by the model preflight alone, so its
# timeout names fixture_model.py, never the config that
# was never opened.
arch_model_case() {
    # $1 = label; fixture_model.py already written.
    if env -u HARNESS_DEADLINE_EPOCH \
        GEECTL_LIVE_URL=http://127.0.0.1:9 \
        BACKEND_CONTAINER=none FIXTURE_BACKEND=arch \
        bash "$tmp/arch-nomodel/provision-fixture.sh" \
        > "$tmp/arch-nomodel.out" 2>&1; then
        fail_test "provision-fixture accepted $1 fixture model"
    fi
    grep -qF "fixture model does not model arch identity whole" \
        "$tmp/arch-nomodel.out" \
        || fail_test "$1-model refusal unnamed: $(cat "$tmp/arch-nomodel.out")"
    grep -qF "$tmp/arch-nomodel/fixture_model.py" \
        "$tmp/arch-nomodel.out" \
        || fail_test "$1-model refusal does not name its path: $(cat "$tmp/arch-nomodel.out")"
    if grep -q "Traceback" "$tmp/arch-nomodel.out"; then
        fail_test "$1 model produced a traceback: $(cat "$tmp/arch-nomodel.out")"
    fi
    if grep -q "FIXTURE_CONF" "$tmp/arch-nomodel.out"; then
        fail_test "$1 model masked as FIXTURE_CONF failure: $(cat "$tmp/arch-nomodel.out")"
    fi
}
cat > "$tmp/arch-nomodel/fixture_model.py" <<'PYEOF'
def arch_identity_problems(text):
    if "ifarch" in text:
        return ["config type: directive is not "
                "unconditional: 'Type: arch'"]
    if "Type: arch" in text:
        return None
    return ["config carries no Type/Binarytype: arch proof"]
PYEOF
arch_model_case "none-on-success"
cat > "$tmp/arch-nomodel/fixture_model.py" <<'PYEOF'
def arch_identity_problems(text):
    if text == "Type: arch\n":
        return []
    if text == "%ifarch x86_64\nType: arch\n%endif\n":
        return ["config type: directive is not "
                "unconditional: 'Type: arch'"]
    if text == "Prefer: pkg\n":
        return ["config carries no Type/Binarytype: "
                "arch proof"]
    return None
PYEOF
arch_model_case "probe-aware-none"
cat > "$tmp/arch-nomodel/fixture_model.py" <<'PYEOF'
import time

time.sleep(60)


def arch_identity_problems(text):
    return []
PYEOF
if env -u HARNESS_DEADLINE_EPOCH HARNESS_BUDGET_SECONDS=4 \
    GEECTL_LIVE_URL=http://127.0.0.1:9 \
    BACKEND_CONTAINER=none FIXTURE_BACKEND=arch \
    bash "$tmp/arch-nomodel/provision-fixture.sh" \
    > "$tmp/arch-nomodel.out" 2>&1; then
    fail_test "provision-fixture accepted a stalling fixture model"
fi
grep -qF "fixture model does not model arch identity whole" \
    "$tmp/arch-nomodel.out" \
    || fail_test "stalling-model refusal unnamed: $(cat "$tmp/arch-nomodel.out")"
grep -qF "$tmp/arch-nomodel/fixture_model.py" \
    "$tmp/arch-nomodel.out" \
    || fail_test "stalling-model refusal does not name its path: $(cat "$tmp/arch-nomodel.out")"
if grep -q "FIXTURE_CONF" "$tmp/arch-nomodel.out"; then
    fail_test "stalling model masked as FIXTURE_CONF failure: $(cat "$tmp/arch-nomodel.out")"
fi
# The same exact-list contract binds the main model
# self-check and every actual validator result: a model
# delegating to the real one but falling through (None)
# wherever the real result is the empty list refuses at
# the self-check naming the model; a probe-aware model
# returning None only for the actual config refuses at
# the config validator the same way, never as a
# TypeError masked as a config failure. The driver
# preflight judges model_problems exactly too.
cp -R "$HARNESS_DIR" "$tmp/model-none"
cp "$HARNESS_DIR/fixture_model.py" \
    "$tmp/model-none/real_model.py"
cat > "$tmp/model-none/fixture_model.py" <<'PYEOF'
import real_model as _real

MODELLED_ARCHES = _real.MODELLED_ARCHES
validated_arches = _real.validated_arches


def _wrap(fn):
    def call(*args):
        result = fn(*args)
        return None if result == [] else result
    return call


spec_problems = _wrap(_real.spec_problems)
changes_problems = _wrap(_real.changes_problems)
config_problems = _wrap(_real.config_problems)
arch_identity_problems = _wrap(_real.arch_identity_problems)
multibuild_problems = _wrap(_real.multibuild_problems)
model_problems = _wrap(_real.model_problems)
PYEOF
if env -u HARNESS_DEADLINE_EPOCH \
    GEECTL_LIVE_URL=http://127.0.0.1:9 \
    BACKEND_CONTAINER=none FIXTURE_BACKEND=rpm \
    TUMBLEWEED_CONF="$tmp/model-none/corpus/arch.conf" \
    bash "$tmp/model-none/provision-fixture.sh" \
    > "$tmp/model-none.out" 2>&1; then
    fail_test "provision-fixture accepted a none-on-success fixture model"
fi
grep -qF "fixture model does not model fixture content whole" \
    "$tmp/model-none.out" \
    || fail_test "none-on-success self-check refusal unnamed: $(cat "$tmp/model-none.out")"
grep -qF "$tmp/model-none/fixture_model.py" \
    "$tmp/model-none.out" \
    || fail_test "none-on-success self-check refusal does not name its path: $(cat "$tmp/model-none.out")"
if grep -q "Traceback" "$tmp/model-none.out"; then
    fail_test "none-on-success model produced a traceback: $(cat "$tmp/model-none.out")"
fi
cat > "$tmp/model-none/fixture_model.py" <<'PYEOF'
import real_model as _real

MODELLED_ARCHES = _real.MODELLED_ARCHES
validated_arches = _real.validated_arches
spec_problems = _real.spec_problems
changes_problems = _real.changes_problems
arch_identity_problems = _real.arch_identity_problems
multibuild_problems = _real.multibuild_problems
model_problems = _real.model_problems
_PROBES = {
    "Macros:\n%define _x 1\n:Macros\n", "Prefer: pkg\n",
    "garbage!!! not a directive\n", "# only a comment\n",
    "Arch: banana\n", "Prefer: !!! ###\n",
    "Macros:\n%define _x 1\n",
    "%if\nPrefer: pkg\n%endif\n",
    "%if 1\nPrefer: a\n%else\nPrefer: b\n"
    "%else\nPrefer: c\n%endif\n"}


def config_problems(text):
    if text in _PROBES:
        return _real.config_problems(text)
    return None
PYEOF
if env -u HARNESS_DEADLINE_EPOCH \
    GEECTL_LIVE_URL=http://127.0.0.1:9 \
    BACKEND_CONTAINER=none FIXTURE_BACKEND=rpm \
    TUMBLEWEED_CONF="$tmp/model-none/corpus/arch.conf" \
    bash "$tmp/model-none/provision-fixture.sh" \
    > "$tmp/model-none.out" 2>&1; then
    fail_test "provision-fixture accepted a probe-aware none config model"
fi
grep -qF "fixture model does not model config problems whole" \
    "$tmp/model-none.out" \
    || fail_test "probe-aware config refusal unnamed: $(cat "$tmp/model-none.out")"
grep -qF "$tmp/model-none/fixture_model.py" \
    "$tmp/model-none.out" \
    || fail_test "probe-aware config refusal does not name its path: $(cat "$tmp/model-none.out")"
if grep -q "Traceback" "$tmp/model-none.out"; then
    fail_test "probe-aware config model produced a traceback: $(cat "$tmp/model-none.out")"
fi
cat > "$tmp/model-none/fixture_model.py" <<'PYEOF'
import real_model as _real

MODELLED_ARCHES = _real.MODELLED_ARCHES
validated_arches = _real.validated_arches


def model_problems(model, arch):
    return None
PYEOF
if env -u HARNESS_DEADLINE_EPOCH \
    bash "$tmp/model-none/run-harness.sh" smoke arch engine \
    > "$tmp/model-none.out" 2>&1; then
    fail_test "run-harness accepted a none model_problems fixture model"
fi
grep -qF "is not the modelled domain" "$tmp/model-none.out" \
    || fail_test "run-harness none-model refusal unnamed: $(cat "$tmp/model-none.out")"
grep -qF "$tmp/model-none/fixture_model.py" \
    "$tmp/model-none.out" \
    || fail_test "run-harness none-model refusal does not name its path: $(cat "$tmp/model-none.out")"
# A stalling harness model in the driver preflight
# names obs_model.py, never only the fixture model: the
# preflight imports both under one budget, so its
# timeout attribution names both.
cp "$HARNESS_DIR/fixture_model.py" \
    "$tmp/model-none/fixture_model.py"
printf 'import time\ntime.sleep(60)\n' \
    > "$tmp/model-none/obs_model.py"
if env -u HARNESS_DEADLINE_EPOCH HARNESS_BUDGET_SECONDS=4 \
    bash "$tmp/model-none/run-harness.sh" smoke arch engine \
    > "$tmp/model-none.out" 2>&1; then
    fail_test "run-harness accepted a stalling harness model"
fi
grep -qF "$tmp/model-none/obs_model.py" \
    "$tmp/model-none.out" \
    || fail_test "stalling harness-model refusal does not name its path: $(cat "$tmp/model-none.out")"
# A harness model that imports but carries a wrong
# ARCHES or raises under probe refuses naming
# obs_model.py too: judgement failure may be either
# model's defect, never fixture alone.
printf 'ARCHES = {"banana"}\n' \
    > "$tmp/model-none/obs_model.py"
if env -u HARNESS_DEADLINE_EPOCH \
    bash "$tmp/model-none/run-harness.sh" smoke arch engine \
    > "$tmp/model-none.out" 2>&1; then
    fail_test "run-harness accepted a banana-arches harness model"
fi
grep -qF "$tmp/model-none/obs_model.py" \
    "$tmp/model-none.out" \
    || fail_test "banana-arches refusal does not name obs path: $(cat "$tmp/model-none.out")"
cp "$HARNESS_DIR/obs_model.py" \
    "$tmp/model-none/real_obs_model.py"
cat > "$tmp/model-none/obs_model.py" <<'PYEOF'
from real_obs_model import *  # noqa: F401,F403


def buildinfo_modelled(root, expect):
    raise RuntimeError("probe boom")
PYEOF
if env -u HARNESS_DEADLINE_EPOCH \
    bash "$tmp/model-none/run-harness.sh" smoke arch engine \
    > "$tmp/model-none.out" 2>&1; then
    fail_test "run-harness accepted a probe-raising harness model"
fi
grep -qF "$tmp/model-none/obs_model.py" \
    "$tmp/model-none.out" \
    || fail_test "probe-raising refusal does not name obs path: $(cat "$tmp/model-none.out")"
# Malformed obs-model actual results refuse exactly,
# never by truthiness or bare iteration: a falsy
# non-list dod_waiting is not payload-ready, a truthy
# non-True buildinfo_modelled/package_name_ok is not
# modelled, an empty-string result/job/binary list is
# not vacuous evidence, and an empty-string parse
# problem is not a modelled document.
mkdir -p "$tmp/obs-malformed"
cat > "$tmp/obs-malformed/obs_model.py" <<'PYEOF'
import xml.etree.ElementTree as ET

ARCHES = {"x86_64", "noarch"}


def parse_xml_document(data):
    root = ET.Element("buildinfo")
    if b"buildinfo" in data:
        ET.SubElement(root, "bdep", {"name": "pkg"})
    error = ET.SubElement(root, "error")
    error.text = "unresolvable: nothing provides dep"
    return root, None


def dod_waiting(root, packages, expect, allowed=()):
    return ""


def result_modelled(root, expect):
    return ""


def job_history_modelled(root, package, arch, backend):
    return ""


def binary_list_modelled(root):
    return ""


def package_name_ok(name):
    return "yes"


def buildinfo_modelled(root, expect):
    return "yes"
PYEOF
cat > "$tmp/obs-malformed/fixture_model.py" <<'PYEOF'
MODELLED_ARCHES = frozenset({"x86_64", "noarch"})


def validated_arches(value):
    return MODELLED_ARCHES
PYEOF
sed -n -e '/^dod_payload_state() {/,/^}/p' \
    -e '/^aux_packages_state() {/,/^}/p' \
    -e '/^buildinfo_resolved() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" \
    > "$tmp/obs-malformed/provision-obs.sh"
[ -s "$tmp/obs-malformed/provision-obs.sh" ] \
    || fail_test "provision-fixture.sh has no obs actuals"
# shellcheck disable=SC2016 # literal variable rename
sed -n '/^obs_xml() {/,/^}/p' \
    "$HARNESS_DIR/run-harness.sh" \
    | sed 's/\$HARNESS_DIR/$OBS_MALFORMED_DIR/' \
    > "$tmp/obs-malformed/obs-xml.sh"
[ -s "$tmp/obs-malformed/obs-xml.sh" ] \
    || fail_test "run-harness.sh has no obs_xml"
printf '<buildinfo/>' > "$tmp/obs-malformed/body.xml"
(
    # shellcheck disable=SC2034 # read by extracted functions
    SCRIPT_DIR="$tmp/obs-malformed"
    # shellcheck disable=SC2034 # read by extracted functions
    PROJECT=buildcrab:stage2 REPO=standard ARCH=x86_64
    # shellcheck disable=SC2034 # read by extracted functions
    PACKAGE=buildcrab-hello FIXTURE_BACKEND=rpm
    # shellcheck disable=SC2034 # read by extracted functions
    AUX_PROJECT=buildcrab:stage2-aux DOD_ALLOWED_PACKAGES=""
    # shellcheck disable=SC1091
    . "$tmp/obs-malformed/provision-obs.sh"
    if printf '<resultlist/>' \
        | dod_payload_state buildcrab-hello \
        >/dev/null 2>&1; then
        fail_test "dod_payload_state accepted malformed waiting"
    fi
    if printf '<resultlist/>' \
        | aux_packages_state buildcrab-hello \
        >/dev/null 2>&1; then
        fail_test "aux_packages_state accepted malformed results"
    fi
    if buildinfo_resolved "$tmp/obs-malformed/body.xml" \
        >/dev/null 2>&1; then
        fail_test "buildinfo_resolved accepted malformed modelled"
    fi
    # shellcheck disable=SC2034 # read by extracted function
    OBS_MALFORMED_DIR="$tmp/obs-malformed" BACKEND=rpm
    # shellcheck disable=SC1091
    . "$tmp/obs-malformed/obs-xml.sh"
    for obs_mode in result-code latest-job binaries; do
        if printf '<x/>' \
            | obs_xml "$obs_mode" buildcrab-hello \
            >/dev/null 2>&1; then
            fail_test "obs_xml $obs_mode accepted malformed model result"
        fi
    done
    if printf '<x/>' \
        | obs_xml buildinfo-error dep buildcrab-hello \
        >/dev/null 2>&1; then
        fail_test "obs_xml buildinfo-error accepted malformed modelled"
    fi
    sed -i 's/return root, None/return root, ""/' \
        "$tmp/obs-malformed/obs_model.py"
    if printf '<x/>' \
        | obs_xml latest-job buildcrab-hello \
        >/dev/null 2>&1; then
        fail_test "obs_xml accepted empty-string parse problem"
    fi
)
if [ "$(id -u)" -ne 0 ]; then
    printf "Type: arch\n" > "$tmp/arch-unreadable.conf"
    chmod 000 "$tmp/arch-unreadable.conf"
    arch_identity_case "FIXTURE_CONF=$tmp/arch-unreadable.conf" \
        "FIXTURE_CONF could not be read"
    chmod 644 "$tmp/arch-unreadable.conf"
fi
# Accepted arch proofs align with the engine parser:
# Binarytype alone, a lowercase directive, and no space
# after the colon each pass the identity guard (the poll
# timeout refusal after it proves the guard passed).
for arch_proof in "Binarytype: arch" "type: arch" "Type:arch" \
    "$(printf 'Type: arch\nBinarytype: arch')"; do
    printf "%s\n" "$arch_proof" > "$tmp/arch-proof.conf"
    if env GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=arch "FIXTURE_CONF=$tmp/arch-proof.conf" \
        FIXTURE_POLL_TIMEOUT_SECONDS=0 \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/arch-proof.out" 2>&1; then
        fail_test "provision-fixture accepted zero poll timeout ($arch_proof)"
    fi
    grep -q "FIXTURE_POLL_TIMEOUT_SECONDS" "$tmp/arch-proof.out" \
        || fail_test "arch proof $arch_proof refused at identity guard: $(cat "$tmp/arch-proof.out")"
done
# Rpm variant provisioning identity: a DOD_URL naming
# another variant and a config override naming another
# suse_version each refuse before any provisioning.
# Identity validates after config judgement, so the
# wrong-suse_version config is a modelled config
# carrying the tumbleweed suse_version, not a bare
# macro line the config validator would refuse first.
printf 'Macros:\n%%define _x 1\n%%suse_version 1699\n%%is_opensuse 1\n%%leap_version 0\n%%_vendor suse\n:Macros' > "$tmp/tw.conf"
# A second differing suse_version beside the wanted one
# is another identity: the effective value is the last.
cp "$HARNESS_DIR/corpus/leap.conf" "$tmp/leap-tw.conf"
printf '%%define suse_version 1699\n' >> "$tmp/leap-tw.conf"
cp "$HARNESS_DIR/corpus/leap.conf" "$tmp/leap-tw-ws.conf"
printf '%%define\tsuse_version\t1699 \n %%define suse_version 1699 extra\n' \
    >> "$tmp/leap-tw-ws.conf"
cp "$HARNESS_DIR/corpus/leap.conf" "$tmp/leap-global.conf"
printf '%%global suse_version 1699\n' >> "$tmp/leap-global.conf"
cp "$HARNESS_DIR/corpus/leap.conf" "$tmp/leap-undefine.conf"
printf '%%undefine suse_version\n' >> "$tmp/leap-undefine.conf"
cp "$HARNESS_DIR/corpus/leap.conf" "$tmp/leap-paren.conf"
printf 'Macros:\n%%suse_version(x) 1699\n:Macros\n' \
    >> "$tmp/leap-paren.conf"
for rpm_case in \
    "FIXTURE_VARIANT=leap DOD_URL=https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/" \
    "FIXTURE_VARIANT=tumbleweed DOD_URL=https://downloadcontentcdn.opensuse.org/ports/aarch64/tumbleweed/repo/oss/" \
    "FIXTURE_VARIANT=leap FIXTURE_CONF=$tmp/tw.conf" \
    "FIXTURE_VARIANT=leap FIXTURE_CONF=$tmp/leap-tw.conf" \
    "FIXTURE_VARIANT=leap FIXTURE_CONF=$tmp/leap-tw-ws.conf" \
    "FIXTURE_VARIANT=leap FIXTURE_CONF=$tmp/leap-global.conf" \
    "FIXTURE_VARIANT=leap FIXTURE_CONF=$tmp/leap-undefine.conf" \
    "FIXTURE_VARIANT=leap FIXTURE_CONF=$tmp/leap-paren.conf" \
    "FIXTURE_VARIANT=factory-aarch64 FIXTURE_CONF=$HARNESS_DIR/corpus/leap.conf" \
    "FIXTURE_VARIANT=leap-aarch64 DOD_URL=https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/" \
    "FIXTURE_VARIANT=leap-aarch64 DOD_URL=https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/" \
    "FIXTURE_VARIANT=leap-aarch64 FIXTURE_CONF=$tmp/tw.conf" \
    "FIXTURE_VARIANT=leap-aarch64 FIXTURE_ARCH=x86_64"; do
    # shellcheck disable=SC2086 # rpm_case is env assignments
    if env -u HARNESS_DEADLINE_EPOCH \
        GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=rpm TUMBLEWEED_CONF="$tmp/tw.conf" $rpm_case \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/rpm-identity.out" 2>&1; then
        fail_test "provision-fixture accepted rpm identity case $rpm_case"
    fi
    grep -q "refusing" "$tmp/rpm-identity.out" \
        || fail_test "rpm identity refusal unnamed ($rpm_case): $(cat "$tmp/rpm-identity.out")"
done
# Preinstallimage provisioning identity is exact like
# rpm: a DOD_URL naming the other leg's repository
# refuses (the ports repository contains the
# tumbleweed segment, so a segment check cannot tell
# the legs apart), as does a foreign arch on either
# leg.
for pre_case in \
    "FIXTURE_VARIANT=factory-aarch64 DOD_URL=https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/" \
    "FIXTURE_VARIANT=tumbleweed DOD_URL=https://downloadcontentcdn.opensuse.org/ports/aarch64/tumbleweed/repo/oss/" \
    "FIXTURE_VARIANT=tumbleweed FIXTURE_ARCH=aarch64" \
    "FIXTURE_VARIANT=factory-aarch64 FIXTURE_ARCH=x86_64"; do
    # shellcheck disable=SC2086 # pre_case is env assignments
    if env -u HARNESS_DEADLINE_EPOCH \
        GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=preinstallimage \
        TUMBLEWEED_CONF="$tmp/tw.conf" $pre_case \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/pre-identity.out" 2>&1; then
        fail_test "provision-fixture accepted preinstallimage identity case $pre_case"
    fi
    grep -q "refusing" "$tmp/pre-identity.out" \
        || fail_test "preinstallimage identity refusal unnamed ($pre_case): $(cat "$tmp/pre-identity.out")"
done
# Non-rpm provisioning identity is the repository
# segment: deb pins the variant's release segment
# (bookworm on the trixie leg and trixie-backports
# are other identities), and flatpak pins the
# tumbleweed segment (the Leap repository carries
# none).
for nonrpm_case in \
    "deb DOD_URL=https://deb.debian.org/debian/bookworm/main" \
    "deb DOD_URL=https://deb.debian.org/debian/trixie-backports/main" \
    "flatpak DOD_URL=https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/"; do
    read -r backend_case dod_case <<<"$nonrpm_case"
    if env -u HARNESS_DEADLINE_EPOCH \
        GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND="$backend_case" \
        TUMBLEWEED_CONF="$tmp/tw.conf" "$dod_case" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/nonrpm-identity.out" 2>&1; then
        fail_test "provision-fixture accepted $nonrpm_case"
    fi
    grep -q "does not name the $backend_case fixture repository" \
        "$tmp/nonrpm-identity.out" \
        || fail_test "non-rpm identity refusal unnamed ($nonrpm_case): $(cat "$tmp/nonrpm-identity.out")"
done
# The deb release legs pin their own segment exactly:
# another release, a backports suffix, an alias suite,
# and a path naming two releases each refuse on every
# leg, never provision one release under another
# leg's project.
for deb_variant_case in \
    "debian12 https://deb.debian.org/debian/trixie/main" \
    "debian12 https://deb.debian.org/debian/sid/main" \
    "debian12 https://deb.debian.org/debian/bookworm-backports/main" \
    "debian12 https://deb.debian.org/debian/trixie/bookworm/main" \
    "debian-unstable https://deb.debian.org/debian/bookworm/main" \
    "debian-unstable https://deb.debian.org/debian/trixie/main" \
    "debian-unstable https://deb.debian.org/debian/unstable/main" \
    "debian-unstable https://deb.debian.org/debian/sid-backports/main" \
    "debian-unstable https://deb.debian.org/debian/bookworm/sid/main" \
    "tumbleweed https://deb.debian.org/debian/sid/main" \
    "tumbleweed https://deb.debian.org/debian/bookworm/trixie/main" \
    "debian12 https://deb.debian.org/debian/buster/main" \
    "debian12 https://deb.debian.org/debian/bookworm/bookworm-backports/main" \
    "debian12 https://deb.debian.org/debian/bookworm/contrib" \
    "debian-unstable https://deb.debian.org/debian/sid/sid-updates/main" \
    "debian-unstable https://deb.debian.org/debian/sid/non-free-firmware"; do
    read -r deb_variant dod_url_case <<<"$deb_variant_case"
    if env -u HARNESS_DEADLINE_EPOCH \
        GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=deb FIXTURE_VARIANT="$deb_variant" \
        DOD_URL="$dod_url_case" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/deb-variant-identity.out" 2>&1; then
        fail_test "provision-fixture accepted deb variant case $deb_variant_case"
    fi
    grep -q "does not name the deb fixture repository" \
        "$tmp/deb-variant-identity.out" \
        || fail_test "deb variant identity refusal unnamed ($deb_variant_case): $(cat "$tmp/deb-variant-identity.out")"
done
# Deb provisioning identity: a config override without
# the Debian tuple refuses before any provisioning.
# (Foreign arch is not a case on the default leg: deb
# tumbleweed is arch-orthogonal over the modelled
# arches, corpus.sh; a foreign DOD_URL is the non-rpm
# identity loop above.)
if env GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    FIXTURE_CONF="$HARNESS_DIR/corpus/arch.conf" \
    bash "$HARNESS_DIR/provision-fixture.sh" \
    > "$tmp/deb-identity.out" 2>&1; then
    fail_test "provision-fixture accepted deb arch.conf override"
fi
grep -q "does not carry .Type: dsc." "$tmp/deb-identity.out" \
    || fail_test "deb identity refusal unnamed: $(cat "$tmp/deb-identity.out")"
# A deb-shaped config missing or disagreeing any piece
# of the Debian 13 tuple (Repotype, %debian,
# %debian_version) refuses at provision time: a second
# differing definition, an undefine, a parametric form,
# and a Repotype suffix are enumerated like the rpm
# suse_version sibling, never existence-grepped.
cp "$HARNESS_DIR/corpus/deb.conf" "$tmp/deb-second.conf"
printf '%%define debian 12\n' >> "$tmp/deb-second.conf"
cp "$HARNESS_DIR/corpus/deb.conf" "$tmp/deb-undefine.conf"
printf '%%undefine debian\n' >> "$tmp/deb-undefine.conf"
cp "$HARNESS_DIR/corpus/deb.conf" "$tmp/deb-global.conf"
printf '%%global debian_version 1200\n' >> "$tmp/deb-global.conf"
grep -v '^%define debian_version ' \
    "$HARNESS_DIR/corpus/deb.conf" > "$tmp/deb-no-version.conf"
grep -v '^%define debian ' \
    "$HARNESS_DIR/corpus/deb.conf" > "$tmp/deb-no-debian.conf"
sed 's/^Repotype: debian$/Repotype: debian:12/' \
    "$HARNESS_DIR/corpus/deb.conf" > "$tmp/deb-repotype-suffix.conf"
sed 's/^Repotype: debian$/Repotype: ubuntu/' \
    "$HARNESS_DIR/corpus/deb.conf" > "$tmp/deb-repotype-ubuntu.conf"
grep -v '^Repotype: ' \
    "$HARNESS_DIR/corpus/deb.conf" > "$tmp/deb-no-repotype.conf"
cp "$HARNESS_DIR/corpus/deb.conf" "$tmp/deb-paren.conf"
printf 'Macros:\n%%debian(x) 13\n:Macros\n' \
    >> "$tmp/deb-paren.conf"
# The tuple proof is unconditional logical lines, as
# the arch proof: the whole tuple only in a disabled
# branch, Type only in a disabled branch, and a
# conditional differing definition beside the proof
# all refuse naming the conditional line, never pass
# as the Debian 13 identity.
grep -v '^Repotype: ' "$HARNESS_DIR/corpus/deb.conf" \
    | grep -v '^%define debian' > "$tmp/deb-conditional.conf"
printf '%%if 0\nRepotype: debian\n%%define debian 13\n%%define debian_version 1300\n%%endif\n' \
    >> "$tmp/deb-conditional.conf"
grep -v '^Type: ' "$HARNESS_DIR/corpus/deb.conf" \
    > "$tmp/deb-conditional-type.conf"
printf '%%if 0\nType: dsc\n%%endif\n' \
    >> "$tmp/deb-conditional-type.conf"
cp "$HARNESS_DIR/corpus/deb.conf" \
    "$tmp/deb-conditional-second.conf"
printf '%%if 0\n%%define debian 12\n%%endif\n' \
    >> "$tmp/deb-conditional-second.conf"
for deb_case in deb-conditional deb-conditional-type \
    deb-conditional-second; do
    if env -u HARNESS_DEADLINE_EPOCH \
        GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=deb FIXTURE_CONF="$tmp/$deb_case.conf" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/deb-tuple.out" 2>&1; then
        fail_test "provision-fixture accepted deb tuple case $deb_case"
    fi
    grep -q "not unconditional" "$tmp/deb-tuple.out" \
        || fail_test "deb conditional refusal unnamed ($deb_case): $(cat "$tmp/deb-tuple.out")"
    grep -q "Debian 13 dsc tuple" "$tmp/deb-tuple.out" \
        || fail_test "deb tuple refusal unnamed ($deb_case): $(cat "$tmp/deb-tuple.out")"
    if grep -q "carries no" "$tmp/deb-tuple.out"; then
        fail_test "deb conditional refusal also claims missing ($deb_case): $(cat "$tmp/deb-tuple.out")"
    fi
done
for deb_case in deb-second deb-undefine deb-global \
    deb-no-version deb-no-debian deb-repotype-suffix \
    deb-repotype-ubuntu deb-no-repotype deb-paren; do
    if env -u HARNESS_DEADLINE_EPOCH \
        GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=deb FIXTURE_CONF="$tmp/$deb_case.conf" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/deb-tuple.out" 2>&1; then
        fail_test "provision-fixture accepted deb tuple case $deb_case"
    fi
    grep -q "Debian 13 dsc tuple" "$tmp/deb-tuple.out" \
        || fail_test "deb tuple refusal unnamed ($deb_case): $(cat "$tmp/deb-tuple.out")"
done
# The config tuple is the variant's release: another
# leg's config copy refuses on each release leg, never
# provisions one release's macros under another leg.
for deb_leg_case in \
    "debian12 $HARNESS_DIR/corpus/deb.conf 12" \
    "debian12 $HARNESS_DIR/corpus/deb-unstable.conf 12" \
    "debian-unstable $HARNESS_DIR/corpus/deb.conf 14" \
    "debian-unstable $HARNESS_DIR/corpus/deb12.conf 14" \
    "tumbleweed $HARNESS_DIR/corpus/deb12.conf 13"; do
    read -r deb_leg deb_leg_conf deb_leg_release \
        <<<"$deb_leg_case"
    if env -u HARNESS_DEADLINE_EPOCH \
        GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=deb FIXTURE_VARIANT="$deb_leg" \
        FIXTURE_CONF="$deb_leg_conf" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/deb-leg.out" 2>&1; then
        fail_test "provision-fixture accepted deb leg case $deb_leg_case"
    fi
    grep -q "Debian $deb_leg_release dsc tuple" \
        "$tmp/deb-leg.out" \
        || fail_test "deb leg refusal unnamed ($deb_leg_case): $(cat "$tmp/deb-leg.out")"
done
# Flatpak provisioning identity: a foreign arch, a
# DOD_URL naming another repository, and a config
# override without Type: flatpak each refuse first.
printf '%%suse_version 1699\n' > "$tmp/tw.conf"
for flatpak_case in "FIXTURE_ARCH=aarch64" \
    "DOD_URL=https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/" \
    "FIXTURE_CONF=$HARNESS_DIR/corpus/arch.conf"; do
    # shellcheck disable=SC2086 # flatpak_case is one env assignment
    if env GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=flatpak TUMBLEWEED_CONF="$tmp/tw.conf" $flatpak_case \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/flatpak-identity.out" 2>&1; then
        fail_test "provision-fixture accepted flatpak identity case $flatpak_case"
    fi
    grep -q "refusing" "$tmp/flatpak-identity.out" \
        || fail_test "flatpak identity refusal unnamed ($flatpak_case): $(cat "$tmp/flatpak-identity.out")"
done
# Multi-RepoURL apk.conf refuses provisioning: DOD is
# single-repo, a second RepoURL must not make the URL
# multiline and provision a divergent download element.
mkdir -p "$tmp/apk-multi/corpus"
cp "$HARNESS_DIR/provision-fixture.sh" "$HARNESS_DIR/corpus.sh" \
    "$tmp/apk-multi/"
cp "$HARNESS_DIR/corpus/apk.conf" "$tmp/apk-multi/corpus/"
printf 'RepoURL: https://dl-cdn.alpinelinux.org/alpine/v3.20/community/x86_64/\n' \
    >> "$tmp/apk-multi/corpus/apk.conf"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=apk bash "$tmp/apk-multi/provision-fixture.sh" \
    > "$tmp/apk-multi.out" 2>&1; then
    fail_test "provision-fixture accepted multiple RepoURL lines"
fi
grep -q "multiple RepoURL" "$tmp/apk-multi.out" \
    || fail_test "multi-RepoURL refusal unnamed: $(cat "$tmp/apk-multi.out")"
# Apk provisioning identity: the effective FIXTURE_CONF
# RepoURL must name the claimed v3.20 entry (an override
# naming another release diverges from an explicit
# DOD_URL here; a config-only override refuses against
# the v3.20 identity pin in the stubbed case below), and
# a foreign arch refuses before any provisioning.
sed 's|/alpine/v3.20/|/alpine/v3.19/|' "$HARNESS_DIR/corpus/apk.conf" \
    > "$tmp/apk-319.conf"
for apk_case in "FIXTURE_ARCH=aarch64" \
    "FIXTURE_CONF=$tmp/apk-319.conf DOD_URL=https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/" \
    "DOD_URL=https://dl-cdn.alpinelinux.org/alpine/v3.20/main/aarch64/"; do
    # shellcheck disable=SC2086 # apk_case is one env assignment
    if env GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=apk $apk_case \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        > "$tmp/apk-identity.out" 2>&1; then
        fail_test "provision-fixture accepted apk identity case $apk_case"
    fi
    grep -qE "refusing|diverges|disagrees" "$tmp/apk-identity.out" \
        || fail_test "apk identity refusal unnamed ($apk_case): $(cat "$tmp/apk-identity.out")"
done
unset HARNESS_DEADLINE_EPOCH
unset -f date
# The driver refuses a zero wait/budget before any stand-up.
for env_pair in "WAIT_TIMEOUT_SECONDS=0" "WAIT_POLL_SECONDS=0" \
    "HARNESS_BUDGET_SECONDS=0" "WAIT_POLL_SECONDS=00" \
    "WAIT_TIMEOUT_SECONDS=010" "WAIT_POLL_SECONDS=08" \
    "WAIT_TIMEOUT_SECONDS=604801" \
    "HARNESS_BUDGET_SECONDS=99999999999999999999"; do
    set +e
    env "$env_pair" bash "$HARNESS_DIR/run-harness.sh" smoke \
        > "$tmp/budget-refusal.out" 2>&1
    refusal_code=$?
    set -e
    [ "$refusal_code" -ne 0 ] \
        || fail_test "run-harness accepted $env_pair"
    grep -q "must be a positive integer" "$tmp/budget-refusal.out" \
        || fail_test "run-harness $env_pair refusal lacks the contract: $(cat "$tmp/budget-refusal.out")"
done

# Repro mode refusals judge before any stand-up: an
# unmodelled tier/backend, a missing or implausible
# declared epoch, and a dual-mode declaration on a backend
# with no waiver to shrink all refuse by name.
for repro_case in \
    "FIXTURE_REPRO_EPOCH=1765972800|real rpm repro|smoke/full tiers only" \
    "FIXTURE_REPRO_EPOCH=|smoke rpm repro|requires FIXTURE_REPRO_EPOCH" \
    "FIXTURE_REPRO_EPOCH=0123|smoke rpm repro|not a modelled epoch" \
    "FIXTURE_REPRO_EPOCH=1765972800|smoke deb dual|rpm only in dual mode" \
    "FIXTURE_REPRO_EPOCH=1765972800|smoke rpm engine|cannot be honoured in engine mode"; do
    repro_env="${repro_case%%|*}"
    repro_rest="${repro_case#*|}"
    repro_args="${repro_rest%%|*}"
    repro_want="${repro_rest#*|}"
    # shellcheck disable=SC2086 # repro_args is the argument list
    if env "$repro_env" bash "$HARNESS_DIR/run-harness.sh" \
        $repro_args > "$tmp/repro-refusal.out" 2>&1; then
        fail_test "run-harness accepted repro case $repro_case"
    fi
    grep -q "$repro_want" "$tmp/repro-refusal.out" \
        || fail_test "run-harness repro refusal unnamed ($repro_case): $(cat "$tmp/repro-refusal.out")"
done
# The CPU proposal on a host without an affinity API
# (macOS) preserves a single-CPU result instead of
# printing nothing for the caller to report unreadable:
# one CPU proposes the lone 0, two propose 0,1, and an
# unknown count proposes nothing. A fake python3 drops
# the affinity API and pins cpu_count per case, then
# runs the extracted proposal snippet verbatim.
sed -n '/^repro_cpu_proposal() {/,/^}/p' \
    "$HARNESS_DIR/run-harness.sh" > "$tmp/repro-cpu-proposal.sh"
[ -s "$tmp/repro-cpu-proposal.sh" ] \
    || fail_test "repro_cpu_proposal not found in run-harness.sh"
# shellcheck disable=SC2016 # literal call-site text
grep -q 'repro_cpus="$(repro_cpu_proposal)"' \
    "$HARNESS_DIR/run-harness.sh" \
    || fail_test "run_arm does not take the CPU proposal"
mkdir -p "$tmp/fake-python"
cat > "$tmp/fake-python/python3" <<'FAKEEOF'
#!/usr/bin/env bash
# $1 is -c, $2 the proposal snippet. Prepend a prelude
# that removes the affinity API and pins cpu_count from
# FAKE_CPU_COUNT (empty means unknown), then run the
# snippet with the real interpreter.
prelude='import os
if hasattr(os, "sched_getaffinity"):
    del os.sched_getaffinity
_count = os.environ.get("FAKE_CPU_COUNT", "")
os.cpu_count = lambda: int(_count) if _count else None
'
exec "$REAL_PYTHON3" -c "$prelude$2"
FAKEEOF
chmod +x "$tmp/fake-python/python3"
real_python3="$(command -v python3)"
repro_cpu_case() {
    # $1 fake cpu_count (empty = unknown)
    FAKE_CPU_COUNT="$1" REAL_PYTHON3="$real_python3" \
        PATH="$tmp/fake-python:$PATH" bash -c '
            budget_run_bounded() { shift; "$@"; }
            . "$1"
            repro_cpu_proposal
        ' _ "$tmp/repro-cpu-proposal.sh"
}
[ "$(repro_cpu_case 1)" = "0" ] \
    || fail_test "single-CPU proposal is not the lone CPU 0"
[ "$(repro_cpu_case 2)" = "0,1" ] \
    || fail_test "two-CPU proposal is not 0,1"
[ -z "$(repro_cpu_case '')" ] \
    || fail_test "unknown CPU count proposal is not empty"
# The repro wiring is present end to end: snapshot captures
# BUILDHOST/BUILDTIME, the driver gates on repro-gate.py,
# and the worker outer environment carries the
# perturbation with canonical defaults.
grep -q 'BUILDHOST %{BUILDHOST}' "$HARNESS_DIR/run-harness.sh" \
    || fail_test "run-harness snapshot lacks BUILDHOST capture"
grep -q 'repro-gate.py' "$HARNESS_DIR/run-harness.sh" \
    || fail_test "run-harness repro mode lacks the gate"
grep -q 'REPRO_TZ' "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose lacks repro perturbation env"
grep -q 'REPRO_UMASK' "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry lacks repro umask"
grep -q 'REPRO_HOSTNAME' "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose lacks repro hostname"
grep -q 'repro-worker:1' "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry lacks stable repro worker id"
# shellcheck disable=SC2016 # literal worker-entry line
grep -q 'actual_hostname="$(uname -n)"' "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry does not read the kernel hostname"
# shellcheck disable=SC2016 # literal worker-entry line
grep -q 'actual_hostname" != "$REPRO_HOSTNAME' "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry does not verify effective repro hostname"
grep -q 'REPRO_UID_GID' "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose lacks repro uid/gid"
grep -q 'REPRO_UID_GID=399:399' "$HARNESS_DIR/run-harness.sh" \
    || fail_test "run-harness lacks baseline repro uid/gid"
grep -q 'REPRO_UID_GID=1000:1000' "$HARNESS_DIR/run-harness.sh" \
    || fail_test "run-harness lacks perturbed repro uid/gid"
grep -q 'REPRO_PAYLOAD_DIR_ORDER' "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose lacks repro payload directory order"
grep -q 'BUILDCRAB_PAYLOAD_DIR_ORDER' "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose lacks engine payload directory order"
grep -q 'BUILDCRAB_PAYLOAD_DIR_ORDER' "$HARNESS_DIR/worker-entry.sh" \
    || fail_test "worker-entry lacks payload directory order validation"
grep -q 'REPRO_PAYLOAD_DIR_ORDER=stock' "$HARNESS_DIR/run-harness.sh" \
    || fail_test "run-harness lacks baseline repro payload directory order"
grep -q 'REPRO_PAYLOAD_DIR_ORDER=reverse' "$HARNESS_DIR/run-harness.sh" \
    || fail_test "run-harness lacks perturbed repro payload directory order"

# The deb dual-run scripts judge producer status
# before sorting: a pipeline reports only its last
# command, so a failed archive listing would compare
# partial identical listings clean. No producer pipeline
# may return to those scripts.
for deb_proof in deb-overlay-dualrun.sh deb-origtar-dualrun.sh \
    deb-dsc-shapes-dualrun.sh; do
    if grep -E '\| (sort|awk|sed|head|tail|sha256sum|grep|tr)\b' \
        "$HARNESS_DIR/../../scripts/$deb_proof" >/dev/null; then
        fail_test "$deb_proof carries a producer pipeline"
    fi
    grep -q 'producer failed' "$HARNESS_DIR/../../scripts/$deb_proof" \
        || fail_test "$deb_proof lacks producer-status capture"
done

# Canonical bounded integers: leading zeros are octal in
# arithmetic and decimal in sleep/test, and an unbounded
# magnitude wraps int64; both unbound the wait they cap.
for bad_int in 00 000 010 08 01 604801 99999999999999999999 -1 +5 5.0; do
    if budget_positive_int TEST "$bad_int" 2>/dev/null; then
        fail_test "budget_positive_int accepted $bad_int"
    fi
done
budget_positive_int TEST 604800 \
    || fail_test "budget_positive_int rejected the maximum"
if HARNESS_BUDGET_SECONDS=010 budget_init 900 2>/dev/null; then
    fail_test "budget_init accepted a leading-zero budget"
fi
if HARNESS_DEADLINE_EPOCH=99999999999999999999 budget_init 900 2>/dev/null; then
    fail_test "budget_init accepted a wrapping deadline epoch"
fi
if HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 999999 )) budget_init 900 2>/dev/null; then
    fail_test "budget_init accepted a deadline beyond the maximum budget"
fi
# Controlled clock again for the clamp assertions below.
# shellcheck disable=SC2329 # invoked indirectly by budget.sh
date() { echo 2000000000; }
export HARNESS_DEADLINE_EPOCH=2000000010
# curl_bounded validates its cap: cap 0 would emit
# --max-time 0 and disable curl's bound entirely.
# shellcheck disable=SC2329 # invoked indirectly by curl_bounded
curl() { echo "stub-curl:$*"; }
for bad_cap in 0 00 010 08 99999999999999999999 abc; do
    if curl_bounded "$bad_cap" -fsS http://127.0.0.1/ >/dev/null 2>&1; then
        fail_test "curl_bounded accepted cap $bad_cap"
    fi
done
stub_out="$(curl_bounded 60 -fsS http://127.0.0.1/)"
case "$stub_out" in
    *"--max-time 10"*) ;;
    *) fail_test "curl_bounded did not clamp to remaining: $stub_out" ;;
esac
stub_out="$(curl_bounded 3 -fsS http://127.0.0.1/)"
case "$stub_out" in
    *"--connect-timeout 3"*"--max-time 3"*) ;;
    *) fail_test "curl_bounded connect timeout above cap: $stub_out" ;;
esac
# Inside a wait, curl gets the time left to the wait
# deadline, never a fresh per-call cap past it, and an
# exhausted wait deadline refuses the request.
wait_curl_ok=0
for _ in 1 2 3; do
    BUDGET_WAIT_DEADLINE=$((SECONDS + 2))
    stub_out="$(curl_bounded 10 -fsS http://127.0.0.1/)"
    case "$stub_out" in
        *"--connect-timeout 2"*"--max-time 2"*)
            wait_curl_ok=1
            break
            ;;
    esac
done
[ "$wait_curl_ok" -eq 1 ] \
    || fail_test "curl_bounded did not clamp to the wait deadline: $stub_out"
# shellcheck disable=SC2034 # read by budget.sh bounded calls
BUDGET_WAIT_DEADLINE=$SECONDS
if curl_bounded 10 -fsS http://127.0.0.1/ >/dev/null 2>&1; then
    fail_test "curl_bounded ran with an exhausted wait deadline"
fi
unset BUDGET_WAIT_DEADLINE
unset -f curl
if budget_deadline 99999999999999999999 >/dev/null 2>&1; then
    fail_test "budget_deadline accepted a wrapping cap"
fi
if budget_deadline 010 >/dev/null 2>&1; then
    fail_test "budget_deadline accepted a leading-zero cap"
fi
# Poll sleeps clamp to the wait deadline and the aggregate
# remaining, never overshooting by a whole poll interval.
slept=""
# shellcheck disable=SC2329 # invoked indirectly by budget_poll_sleep
sleep() { slept="$1"; }
# Bounds, not exact: a SECONDS tick between computing the
# deadline and the call legitimately shortens the span;
# retry so a scheduler stall cannot flake the assertion.
slept_ok=0
for _ in 1 2 3; do
    slept=""
    if budget_poll_sleep $((SECONDS + 2)) 10; then
        case "$slept" in
            1|2) slept_ok=1; break ;;
        esac
    fi
done
[ "$slept_ok" -eq 1 ] \
    || fail_test "budget_poll_sleep slept $slept, want deadline-capped"
export HARNESS_DEADLINE_EPOCH=2000000003
budget_poll_sleep $((SECONDS + 100)) 10 \
    || fail_test "budget_poll_sleep refused with budget left"
[ "$slept" = "3" ] \
    || fail_test "budget_poll_sleep slept $slept, want 3 (budget-capped)"
if budget_poll_sleep "$SECONDS" 10; then
    fail_test "budget_poll_sleep slept past its deadline"
fi
if budget_poll_sleep $((SECONDS + 5)) 00 2>/dev/null; then
    fail_test "budget_poll_sleep accepted a zero poll interval"
fi
unset -f sleep
unset -f date
# Bounded commands draw from the remaining budget and
# refuse an exhausted one instead of a fresh allowance.
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 1 ))
bounded_started=$SECONDS
if budget_run_bounded 60 sleep 5 2>/dev/null; then
    fail_test "budget_run_bounded let sleep 5 finish inside 1s of budget"
fi
[ $((SECONDS - bounded_started)) -le 3 ] \
    || fail_test "budget_run_bounded overshot the remaining budget"
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 10 ))
if budget_run_bounded 0 true 2>/dev/null; then
    fail_test "budget_run_bounded accepted cap 0"
fi
budget_run_bounded 5 true \
    || fail_test "budget_run_bounded refused a bounded true"
if budget_run_bounded 5 2>/dev/null; then
    fail_test "budget_run_bounded accepted a cap with no command"
fi
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) - 5 ))
if budget_run_bounded 5 true 2>/dev/null; then
    fail_test "budget_run_bounded ran with an exhausted budget"
fi
# Duration/grace split is monotonic in the bound and the
# grace stays inside it.
[ "$(budget_timeout_parts 1)" = "0.5 0.5 5 5" ] \
    || fail_test "budget_timeout_parts 1: $(budget_timeout_parts 1)"
[ "$(budget_timeout_parts 3)" = "2.3 0.7 7 23" ] \
    || fail_test "budget_timeout_parts 3: $(budget_timeout_parts 3)"
[ "$(budget_timeout_parts 10)" = "7.5 2.5 25 75" ] \
    || fail_test "budget_timeout_parts 10: $(budget_timeout_parts 10)"
[ "$(budget_timeout_parts 11)" = "8.3 2.7 27 83" ] \
    || fail_test "budget_timeout_parts 11: $(budget_timeout_parts 11)"
[ "$(budget_timeout_parts 100)" = "95.0 5.0 50 950" ] \
    || fail_test "budget_timeout_parts 100: $(budget_timeout_parts 100)"
# A timed-out shell must not leave its subprocesses working
# on the shared instance: the whole process group is
# signalled, and the grace KILL lands even when the leader
# dies on TERM but a descendant ignores it. The cap, not a
# near deadline, sets the bound, so a stall before the call
# cannot change it.
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 ))
for child_kind in obeying ignoring; do
    rm -f "$tmp/bounded-child.pid"
    if [ "$child_kind" = obeying ]; then
        # shellcheck disable=SC2016 # $1 is the inner shell's argument
        child_script='sleep 30 & echo $! > "$1"; wait'
    else
        # shellcheck disable=SC2016 # $1 is the inner shell's argument
        child_script='bash -c '\''trap "" TERM; while true; do sleep 1; done'\'' & echo $! > "$1"; wait'
    fi
    if budget_run_bounded 3 bash -c "$child_script" _ \
        "$tmp/bounded-child.pid" 2>/dev/null; then
        fail_test "budget_run_bounded let a $child_kind sleep shell finish"
    fi
    [ -s "$tmp/bounded-child.pid" ] \
        || fail_test "budget_run_bounded $child_kind child never recorded its pid"
    bounded_child="$(cat "$tmp/bounded-child.pid")"
    child_dead=0
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if ! kill -0 "$bounded_child" 2>/dev/null; then
            child_dead=1
            break
        fi
        sleep 0.1
    done
    if [ "$child_dead" -ne 1 ]; then
        kill -9 "$bounded_child" 2>/dev/null || true
        fail_test "budget_run_bounded left $child_kind spawned child $bounded_child running"
    fi
done
# Production callers run set -e with plain call sites, where
# errexit inside the function is live: a failing wait must
# not exit the shell before watchdog cleanup, orphaning the
# watchdog (holding the output pipe) and leaking the marker.
mkdir -p "$tmp/bounded-tmp"
run_plain_bounded() {
    TMPDIR="$tmp/bounded-tmp" \
        HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 )) \
        bash -c 'set -euo pipefail; . "$1/budget.sh"; shift; budget_run_bounded "$@"' \
        _ "$HARNESS_DIR" "$@"
}
plain_started=$SECONDS
plain_rc=0
run_plain_bounded 7 bash -c 'exit 3' 2>/dev/null || plain_rc=$?
[ "$plain_rc" -eq 3 ] \
    || fail_test "plain set -e bounded exit-3 returned $plain_rc, want 3"
[ $((SECONDS - plain_started)) -le 4 ] \
    || fail_test "plain set -e bounded exit-3 blocked on the watchdog"
[ -z "$(ls -A "$tmp/bounded-tmp")" ] \
    || fail_test "plain set -e bounded exit-3 leaked its marker"
plain_started=$SECONDS
plain_rc=0
run_plain_bounded 3 sleep 30 2>/dev/null || plain_rc=$?
[ "$plain_rc" -eq 124 ] \
    || fail_test "plain set -e bounded timeout returned $plain_rc, want 124"
[ $((SECONDS - plain_started)) -le 6 ] \
    || fail_test "plain set -e bounded timeout overshot its bound"
[ -z "$(ls -A "$tmp/bounded-tmp")" ] \
    || fail_test "plain set -e bounded timeout leaked its marker"
plain_rc=0
# shellcheck disable=SC2016 # trap is the inner shell's
run_plain_bounded 3 bash -c 'trap "exit 0" TERM; while true; do sleep 1; done' \
    2>/dev/null || plain_rc=$?
[ "$plain_rc" -eq 124 ] \
    || fail_test "plain set -e bounded trap-exit-0 returned $plain_rc, want 124"
[ -z "$(ls -A "$tmp/bounded-tmp")" ] \
    || fail_test "plain set -e bounded trap-exit-0 leaked its marker"
# Traps installed for forwarding do not outlive the call:
# a stale trap would TERM a possibly-reused pgid on a later
# signal. The caller's own traps survive.
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 ))
budget_run_bounded 5 true \
    || fail_test "budget_run_bounded refused a bounded true (trap restore)"
[ -z "$(trap -p INT TERM)" ] \
    || fail_test "budget_run_bounded left INT/TERM traps installed: $(trap -p INT TERM)"
# A leader that exits leaving a descendant in its group does
# not leave it working on the shared instance.
rm -f "$tmp/bounded-child.pid"
# shellcheck disable=SC2016 # $1 is the inner shell's argument
budget_run_bounded 10 bash -c 'sleep 30 & echo $! > "$1"; exit 0' _ \
    "$tmp/bounded-child.pid" \
    || fail_test "budget_run_bounded refused a leader leaving a child"
bounded_child="$(cat "$tmp/bounded-child.pid")"
child_dead=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if ! kill -0 "$bounded_child" 2>/dev/null; then
        child_dead=1
        break
    fi
    sleep 0.1
done
if [ "$child_dead" -ne 1 ]; then
    kill -9 "$bounded_child" 2>/dev/null || true
    fail_test "budget_run_bounded left a natural-exit descendant $bounded_child running"
fi
# A date without %3N prints the literal text: both clock
# samples fall back instead of breaking arithmetic before
# cleanup, on the success path and on timeout alike.
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 ))
# shellcheck disable=SC2329 # invoked indirectly by budget.sh
date() {
    case "$1" in
        *%3N) echo "1234567890%3N" ;;
        *) command date "$@" ;;
    esac
}
budget_run_bounded 5 true \
    || fail_test "budget_run_bounded broke on a literal %3N date"
plain_rc=0
budget_run_bounded 3 sleep 30 2>/dev/null || plain_rc=$?
[ "$plain_rc" -eq 124 ] \
    || fail_test "literal %3N timeout returned $plain_rc, want 124"
unset -f date
# TERM to the supervising shell while it waits: the handler
# exits 143 and reaps the bounded group, including a
# TERM-resistant descendant, instead of orphaning it.
cat > "$tmp/bounded-term-inner.sh" <<'EOF'
#!/usr/bin/env bash
bash -c 'trap "" TERM; while true; do sleep 1; done' &
echo $! > "$1"
echo $$ > "$2"
wait
EOF
cat > "$tmp/bounded-term-supervisor.sh" <<EOF
#!/usr/bin/env bash
. "$HARNESS_DIR/budget.sh"
budget_run_bounded 10 bash "$tmp/bounded-term-inner.sh" \
    "$tmp/bounded-term-child.pid" "$tmp/bounded-term-leader.pid"
EOF
rm -f "$tmp/bounded-term-child.pid" "$tmp/bounded-term-leader.pid"
bash "$tmp/bounded-term-supervisor.sh" 2>/dev/null &
term_supervisor=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 \
    21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 \
    41 42 43 44 45 46 47 48 49 50; do
    [ -s "$tmp/bounded-term-child.pid" ] \
        && [ -s "$tmp/bounded-term-leader.pid" ] && break
    sleep 0.1
done
if [ ! -s "$tmp/bounded-term-child.pid" ]; then
    kill -9 "$term_supervisor" 2>/dev/null || true
    fail_test "TERM-case bounded child never recorded its pid"
fi
term_child="$(cat "$tmp/bounded-term-child.pid")"
term_leader="$(cat "$tmp/bounded-term-leader.pid")"
kill -TERM "$term_supervisor"
plain_rc=0
wait "$term_supervisor" 2>/dev/null || plain_rc=$?
[ "$plain_rc" -eq 143 ] \
    || fail_test "TERM while waiting exited $plain_rc, want 143"
for term_pid in "$term_leader" "$term_child"; do
    child_dead=0
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if ! kill -0 "$term_pid" 2>/dev/null; then
            child_dead=1
            break
        fi
        sleep 0.1
    done
    if [ "$child_dead" -ne 1 ]; then
        kill -9 "$term_pid" 2>/dev/null || true
        fail_test "TERM while waiting left bounded pid $term_pid running"
    fi
done
# The tier budget default is single-sourced: standalone
# full-tier stand-up/provision export the full deadline,
# never smoke's, and an unknown tier refuses.
# shellcheck disable=SC1091
. "$HARNESS_DIR/corpus.sh"
[ "$(tier_budget_seconds smoke)" = "900" ] \
    || fail_test "smoke tier budget is not 900"
[ "$(tier_budget_seconds full)" = "5400" ] \
    || fail_test "full tier budget is not 5400"
if tier_budget_seconds garbage >/dev/null 2>&1; then
    fail_test "tier_budget_seconds accepted an unknown tier"
fi
for tier_script in stand-up.sh provision-fixture.sh run-harness.sh; do
    grep -q 'tier_budget_seconds' "$HARNESS_DIR/$tier_script" \
        || fail_test "$tier_script does not use the shared tier budget"
done
if grep -n 'budget_init 900' "$HARNESS_DIR/stand-up.sh" \
    "$HARNESS_DIR/provision-fixture.sh" \
    "$HARNESS_DIR/run-harness.sh"; then
    fail_test "a harness script hardcodes the smoke budget default"
fi
unset HARNESS_DEADLINE_EPOCH
# No raw poll sleep or unbounded diagnostics call survives
# in the harness shell or the workflow diagnostics.
if grep -nE '^[[:space:]]*sleep ' "$HARNESS_DIR/run-harness.sh" \
    "$HARNESS_DIR/provision-fixture.sh" "$HARNESS_DIR/stand-up.sh"; then
    fail_test "raw sleep outside budget_poll_sleep"
fi
grep -q 'curl_bounded 10' "$HARNESS_DIR/run-harness.sh" \
    || fail_test "driver diagnostics curl is not budget-bounded"
if grep -nE '^[[:space:]]*curl --' "$HARNESS_DIR/run-harness.sh"; then
    fail_test "unbounded curl in run-harness.sh"
fi
grep -q 'curl --connect-timeout 5 --max-time 10' \
    "$HARNESS_DIR/../../.github/workflows/obs-harness.yml" \
    || fail_test "workflow diagnostics curl is unbounded"
# The job timeout covers every step cap on every leg and
# path, so a slow but in-budget run cannot lose its
# evidence steps to job cancellation. Parse the caps from
# the workflow itself: a cap raised without the job limit
# fails here, not in a cancelled CI leg.
python3 - "$HARNESS_DIR/../../.github/workflows/obs-harness.yml" <<'TIMEOUTEOF' || fail_test "obs-harness job timeout does not cover every step cap"
import re, sys
text = open(sys.argv[1]).read()
job = re.findall(r"^    timeout-minutes: (\d+)$", text, re.M)
assert len(job) == 1, f"job timeout lines: {job}"
job_timeout = int(job[0])
steps = re.split(r"^      - ", text, flags=re.M)[1:]
assert steps, "no steps parsed"
# Matrix descriptor rows: one leg per include row, named
# by its label; a step condition on matrix.unit and/or
# matrix.backend selects the union of the matching legs,
# anything else matrix-shaped is unmodelled and fails here.
matrix_rows = []
for row in re.findall(
        r"^          - backend: (\S+)\n"
        r"(?:^            \w+: .*\n)+", text, re.M):
    matrix_rows.append(row)
labels = re.findall(r"^            label: (\S+)$", text, re.M)
units = re.findall(r"^            unit: (\S+)$", text, re.M)
variants = re.findall(r"^            variant: (\S+)$", text, re.M)
evidence = re.findall(r"^            evidence: (.+)$", text, re.M)
assert len(matrix_rows) == len(labels) == len(units) \
    == len(variants) == len(evidence) >= 1, \
    f"matrix rows {matrix_rows} labels {labels} units {units} " \
    f"variants {variants} evidence {evidence}"
# No dead duplicate repository source in the matrix: the
# provisioner selects it per backend/variant.
assert "dod_url:" not in text
assert "matrix.dod_url" not in text
assert len(set(labels)) == len(labels), f"duplicate labels {labels}"
legs_all = tuple(labels)
unit_legs = tuple(
    label for label, unit in zip(labels, units) if unit == "true")
assert len(unit_legs) == 1, f"unit legs {unit_legs}"
backend_legs = {}
for backend, label in zip(matrix_rows, labels):
    backend_legs.setdefault(backend, []).append(label)
totals = {(leg, path): 0 for leg in legs_all
          for path in ("success", "failure")}
for step in steps:
    name = re.search(r"^(?:name|uses): (.+)$", step, re.M).group(1)
    caps = re.findall(r"^        timeout-minutes: (\d+)$", step, re.M)
    assert len(caps) == 1, f"step {name}: timeout caps {caps}"
    cap = int(caps[0])
    cond_match = re.search(r"^        if: (.+)$", step, re.M)
    cond = cond_match.group(1) if cond_match else ""
    backend_cond = re.fullmatch(
        r"(matrix\.unit \|\| )?matrix\.backend == '(\w+)'",
        cond.strip())
    if cond.strip() == "matrix.unit" or backend_cond:
        selected = set(unit_legs) if (
            cond.strip() == "matrix.unit"
            or backend_cond.group(1)) else set()
        if backend_cond:
            backend_selected = backend_legs.get(
                backend_cond.group(2), ())
            assert backend_selected, \
                f"step {name}: no leg for {cond!r}"
            selected.update(backend_selected)
        legs = tuple(leg for leg in legs_all if leg in selected)
    elif "!matrix.gating" in cond:
        raise AssertionError(
            f"step {name}: report-only leg condition {cond!r}")
    elif "matrix" in cond:
        raise AssertionError(
            f"step {name}: unmodelled leg condition {cond!r}")
    else:
        legs = legs_all
    if "failure()" in cond or "harness.outcome == 'failure'" in cond:
        paths = ("failure",)
    else:
        paths = ("success", "failure")
    for leg in legs:
        for path in paths:
            totals[(leg, path)] += cap
for (leg, path), total in sorted(totals.items()):
    print(f"obs-harness caps: {leg} {path} {total} <= job {job_timeout}")
    assert total <= job_timeout, \
        f"{leg} {path} caps sum {total} over job timeout {job_timeout}"
TIMEOUTEOF
# Snapshot rpm queries, the final comparator, the XML
# parsers, and local evidence reads draw from the aggregate
# budget: no raw evidence-read command starts a line in the
# harness shell.
if grep -nE '^[[:space:]]*(rpm|python3|grep|find|cat|tail|head|sort|cut|awk) ' \
    "$HARNESS_DIR/run-harness.sh" \
    "$HARNESS_DIR/provision-fixture.sh" \
    "$HARNESS_DIR/stand-up.sh"; then
    fail_test "unbounded evidence read outside budget_run_bounded"
fi
# The same read inside a command substitution is just as
# unbounded; budget_run_bounded substitutions do not match.
if grep -nE '\$\((rpm|python3|grep|find|cat|tail|head|sort|cut|awk) ' \
    "$HARNESS_DIR/run-harness.sh" \
    "$HARNESS_DIR/provision-fixture.sh" \
    "$HARNESS_DIR/stand-up.sh"; then
    fail_test "unbounded evidence read in command substitution"
fi
grep -q 'budget_run_bounded 60 rpm -qp' "$HARNESS_DIR/run-harness.sh" \
    || fail_test "snapshot rpm queries are not budget-bounded"
grep -q "budget_run_bounded \"\$BUDGET_MAX_SECONDS\" env" \
    "$HARNESS_DIR/run-harness.sh" \
    || fail_test "final comparator is not budget-bounded"
# shellcheck disable=SC2016 # literal driver text under test
grep -q 'FIXTURE_VARIANT="$FIXTURE_VARIANT"' \
    "$HARNESS_DIR/run-harness.sh" \
    || fail_test "final comparator does not thread the variant"
# shellcheck disable=SC2016 # literal driver text under test
grep -q 'FIXTURE_BACKEND="$BACKEND" FIXTURE_VARIANT=' \
    "$HARNESS_DIR/run-harness.sh" \
    || fail_test "final comparator does not thread the backend"
# shellcheck disable=SC2016 # literal driver text under test
grep -q 'FIXTURE_ARCH="$ARCH"' \
    "$HARNESS_DIR/run-harness.sh" \
    || fail_test "final comparator does not thread the arch"
# shellcheck disable=SC2016 # literal driver text under test
grep -q 'FIXTURE_REPRO_EPOCH="$FIXTURE_REPRO_EPOCH" python3' \
    "$HARNESS_DIR/run-harness.sh" \
    || fail_test "final comparator does not thread the repro epoch"

# Unresolvable buildinfo proof is the exact scheduler
# diagnostic: prefixed, exact dependency, needed-by tail
# naming only the dependent package, no second missing
# dependency comma-joined into the same error, no bdeps
# beside the error, no nested error, and the document
# carrying the expected project/repository/arch/package
# identity exactly (absence defeats the expectation).
export HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 3600 ))
sed -n '/^obs_xml() {/,/^}/p' "$HARNESS_DIR/run-harness.sh" \
    > "$tmp/obs-xml.sh"
# shellcheck disable=SC1091
. "$tmp/obs-xml.sh"
dep=buildcrab-nonexistent-dependency
printf '%s' "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    | obs_xml buildinfo-error "$dep" buildcrab-unresolvable >/dev/null \
    || fail_test "exact unresolvable diagnostic refused"
printf '%s' "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides $dep needed by buildcrab-unresolvable</error></buildinfo>" \
    | obs_xml buildinfo-error "$dep" buildcrab-unresolvable >/dev/null \
    || fail_test "needed-by unresolvable diagnostic refused"
# The exact live scheduler shape:
# the error sits among arch/srcmd5/verifymd5/rev/specfile/
# file/versrel/bcnt/release/debuginfo under a root naming
# project/repository/package, with a modelled schema tail
# (subpack/path) after debuginfo. Refusing it waited out
# the full per-wait cap on a correct unresolvable result.
real_bi="<buildinfo project=\"buildcrab:stage2\" repository=\"standard\" package=\"buildcrab-unresolvable\">"
real_bi="$real_bi<arch>x86_64</arch>"
real_bi="$real_bi<error>unresolvable: nothing provides $dep</error>"
real_bi="$real_bi<srcmd5>d0af51e7664ca9bd8f24cf863aa7fd05</srcmd5>"
real_bi="$real_bi<verifymd5>d0af51e7664ca9bd8f24cf863aa7fd05</verifymd5>"
real_bi="$real_bi<rev>1</rev>"
real_bi="$real_bi<specfile>buildcrab-unresolvable.spec</specfile>"
real_bi="$real_bi<file>buildcrab-unresolvable.spec</file>"
real_bi="$real_bi<versrel>1.0-1</versrel><bcnt>1</bcnt>"
real_bi="$real_bi<release>1.1</release><debuginfo>0</debuginfo>"
printf '%s' "$real_bi</buildinfo>" \
    | obs_xml buildinfo-error "$dep" buildcrab-unresolvable >/dev/null \
    || fail_test "real unresolvable buildinfo shape refused"
printf '%s' "$real_bi<subpack>buildcrab-unresolvable</subpack><path project=\"buildcrab:stage2\" repository=\"standard\"/></buildinfo>" \
    | obs_xml buildinfo-error "$dep" buildcrab-unresolvable >/dev/null \
    || fail_test "real unresolvable shape with schema tail refused"
# A resolved deb buildinfo is modelled evidence: bdep
# arch amd64/all and a Debian upstream version carrying a
# hyphen are in domain, or provision waits out its cap on
# a resolved document. Arch bdeps carry any the same way,
# and apk bdeps carry hyphenated/no-release native versions.
python3 - "$HARNESS_DIR" <<'MODELEOF' || fail_test "deb/arch/apk buildinfo shape refused by obs_model"
import sys
sys.path.insert(0, sys.argv[1])
import obs_model
body = (
    "<buildinfo project='buildcrab:stage2-deb' "
    "repository='standard' package='buildcrab-hello'>"
    "<arch>x86_64</arch><rev>2</rev>"
    "<specfile>buildcrab-hello_1.0.dsc</specfile>"
    "<versrel>1.0-2</versrel><bcnt>2</bcnt>"
    "<release>2.2</release><debuginfo>1</debuginfo>"
    "<bdep name='login' version='4.16.0-2+really2.41.5' "
    "release='0+deb13u1' arch='amd64' "
    "hdrmd5='d0af51e7664ca9bd8f24cf863aa7fd05' "
    "project='buildcrab:stage2-deb' repository='standard'/>"
    "<bdep name='debhelper' version='13.24' arch='all' "
    "hdrmd5='d0af51e7664ca9bd8f24cf863aa7fd05' "
    "project='buildcrab:stage2-deb' repository='standard'/>"
    "<bdep name='filesystem' version='2025.10.12' "
    "release='1' arch='any' "
    "hdrmd5='d0af51e7664ca9bd8f24cf863aa7fd05' "
    "project='buildcrab:stage2-deb' repository='standard'/>"
    "<path project='buildcrab:stage2-deb' "
    "repository='standard'/></buildinfo>"
)
root, problem = obs_model.parse_xml_document(body.encode())
assert problem is None, problem
expect = dict(project="buildcrab:stage2-deb",
              repository="standard", arch="x86_64",
              package="buildcrab-hello", backend="deb")
assert obs_model.buildinfo_modelled(root, expect)
# The hyphenated bdep version is deb/arch/apk scope only: the
# same document judged as rpm (or with no backend) is
# unmodelled, and a hyphenated versrel component refuses
# even for deb -- the separator is the one hyphen there.
assert not obs_model.buildinfo_modelled(
    root, dict(expect, backend="rpm"))
assert not obs_model.buildinfo_modelled(
    root, {k: v for k, v in expect.items() if k != "backend"})
bad_versrel = body.replace("<versrel>1.0-2</versrel>",
                           "<versrel>1.0-2-3</versrel>")
root, problem = obs_model.parse_xml_document(
    bad_versrel.encode())
assert problem is None, problem
assert not obs_model.buildinfo_modelled(root, expect)
apk_body = body.replace("buildcrab:stage2-deb", "buildcrab:stage2-apk")
root, problem = obs_model.parse_xml_document(apk_body.encode())
assert problem is None, problem
assert obs_model.buildinfo_modelled(
    root, dict(expect, project="buildcrab:stage2-apk", backend="apk"))
assert not obs_model.version_ok("1-2")
assert obs_model.version_ok("1-2", allow_hyphen=True)
assert not obs_model.evr_ok("1-2-3")
# A kiwi buildinfo carries the same package once as a
# noinstall image-pool bdep and once as a
# preinstall/notmeta build-root bdep: both entries are
# modelled evidence, or provision waits out its cap on a
# resolved document. An exact repeat (same identity,
# same install class) is still a duplicate and refuses.
kiwi_bdep = (
    "<bdep name='bash' {flags} version='5.3' release='1' "
    "arch='x86_64' "
    "hdrmd5='d0af51e7664ca9bd8f24cf863aa7fd05' "
    "project='buildcrab:stage2-kiwi-tw' "
    "repository='standard'/>")
kiwi_body = (
    "<buildinfo project='buildcrab:stage2-kiwi' "
    "repository='standard' package='buildcrab-hello'>"
    "<arch>x86_64</arch><rev>1</rev>"
    "<specfile>buildcrab-hello.kiwi</specfile>"
    "<file>buildcrab-hello.kiwi</file>"
    "<versrel>1.0.0-1</versrel><bcnt>1</bcnt>"
    "<release>1.1</release><debuginfo>1</debuginfo>"
    "<imagetype>oem</imagetype>"
    + kiwi_bdep.format(flags="noinstall='1'")
    + kiwi_bdep.format(flags="preinstall='1' notmeta='1'")
    + "<path project='buildcrab:stage2-kiwi' "
    "repository='standard'/></buildinfo>")
root, problem = obs_model.parse_xml_document(
    kiwi_body.encode())
assert problem is None, problem
kiwi_expect = dict(
    project="buildcrab:stage2-kiwi",
    repository="standard", arch="x86_64",
    package="buildcrab-hello", backend="kiwi")
assert obs_model.buildinfo_modelled(root, kiwi_expect)
dup_body = kiwi_body.replace(
    "preinstall='1' notmeta='1'", "noinstall='1'")
root, problem = obs_model.parse_xml_document(
    dup_body.encode())
assert problem is None, problem
assert not obs_model.buildinfo_modelled(root, kiwi_expect)
# A flag spelled 0 is the absent flag, not a distinct
# install class, and the same package in two classes
# must be one resolved binary.
zero_body = kiwi_body.replace(
    "preinstall='1' notmeta='1'", "noinstall='1' preinstall='0'")
root, problem = obs_model.parse_xml_document(
    zero_body.encode())
assert problem is None, problem
assert not obs_model.buildinfo_modelled(root, kiwi_expect)
skew_body = kiwi_body.replace(
    "preinstall='1' notmeta='1' version='5.3'",
    "preinstall='1' notmeta='1' version='9.9'")
root, problem = obs_model.parse_xml_document(
    skew_body.encode())
assert problem is None, problem
assert not obs_model.buildinfo_modelled(root, kiwi_expect)
MODELEOF
for bad_body in \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides $dep, nothing provides libfoo</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides libfoo, nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides $dep needed by some-other-package</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides $dep needed by !!! garbage tail</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides $dep needed by buildcrab-unresolvable garbage</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><bdep name='gcc'><error>unresolvable: nothing provides $dep</error></bdep></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><bdep name='gcc'/><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><path><error>extra</error></path><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='other'><arch>x86_64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable:  nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><mystery>1</mystery><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><arch>aarch64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><srcmd5>not-a-md5</srcmd5><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><rev>abc</rev><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><debuginfo>2</debuginfo><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><specfile>../escape.spec</specfile><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><release></release><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><subpack>buildcrab-unresolvable</subpack><subpack>buildcrab-unresolvable</subpack><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><subpack><error>extra</error></subpack><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><path project='buildcrab:stage2'/><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable' mystery='1'><arch>x86_64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><dep>gcc</dep><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>garbagearch</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><bcnt>99999999999999999999</bcnt><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><release>garbage</release><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><versrel>garbage</versrel><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    ; do
    if printf '%s' "$bad_body" \
        | obs_xml buildinfo-error "$dep" buildcrab-unresolvable >/dev/null 2>&1; then
        fail_test "unresolvable proof accepted: $bad_body"
    fi
done
# Identity defects on an otherwise exact diagnostic, plus an
# empty expectation, refuse the same way.
for bad_identity_body in \
    "<buildinfo><arch>x86_64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard'><arch>x86_64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='other:proj' repository='standard' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='other' package='buildcrab-unresolvable'><arch>x86_64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    "<buildinfo project='buildcrab:stage2' repository='standard' package='buildcrab-unresolvable'><arch>aarch64</arch><error>unresolvable: nothing provides $dep</error></buildinfo>" \
    ; do
    if printf '%s' "$bad_identity_body" \
        | obs_xml buildinfo-error "$dep" buildcrab-unresolvable >/dev/null 2>&1; then
        fail_test "unresolvable proof with absent/wrong identity accepted: $bad_identity_body"
    fi
done
if printf '%s' "$real_bi</buildinfo>" \
    | REPO='' obs_xml buildinfo-error "$dep" buildcrab-unresolvable >/dev/null 2>&1; then
    fail_test "unresolvable proof accepted with an empty repository expectation"
fi

# The result, job-history, and binary-list documents are
# modelled whole by the same shared model: a duplicate or
# nested status, a garbage code, a leading-zero or huge
# integer, and a duplicated filename are not evidence,
# however the downstream checks might have caught them.
printf '%s' "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    | obs_xml result-code buildcrab-hello >/dev/null \
    || fail_test "modelled result list refused"
for bad_result_xml in \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-hello' code='failed'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><mystery><status package='buildcrab-hello' code='succeeded'/></mystery></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='garbage'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='garbagearch'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded' mystery='1'/></result></resultlist>" \
    ; do
    if printf '%s' "$bad_result_xml" \
        | obs_xml result-code buildcrab-hello >/dev/null 2>&1; then
        fail_test "unmodelled result list accepted: $bad_result_xml"
    fi
done
# Result identity defects: absent (whole or per attribute) or
# wrong project/repository/arch, an empty result list, and an
# empty expectation all refuse, however modelled the status.
for bad_identity_result in \
    "<resultlist><result><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='other:proj' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='other' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='aarch64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist/>" \
    ; do
    if printf '%s' "$bad_identity_result" \
        | obs_xml result-code buildcrab-hello >/dev/null 2>&1; then
        fail_test "result list with absent/wrong identity accepted: $bad_identity_result"
    fi
done
if printf '%s' "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    | PROJECT='' obs_xml result-code buildcrab-hello >/dev/null 2>&1; then
    fail_test "result code accepted with an empty project expectation"
fi
printf '%s' "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='succeeded'/></jobhistlist>" \
    | obs_xml latest-job buildcrab-hello >/dev/null \
    || fail_test "modelled job history refused"
for bad_job_xml in \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='garbage'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='01766000000' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='99999999999999999999' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='succeeded'/><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='failed'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='succeeded'/><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><mystery><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='succeeded'/></mystery></jobhistlist>" \
    ; do
    if printf '%s' "$bad_job_xml" \
        | obs_xml latest-job buildcrab-hello >/dev/null 2>&1; then
        fail_test "unmodelled job history accepted: $bad_job_xml"
    fi
done
# Job-history identity defects: an entry naming no host arch,
# the wrong host arch, or another package, and an empty arch
# expectation, all refuse.
for bad_identity_job in \
    "<jobhistlist><jobhist package='buildcrab-hello' endtime='1766000000' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='aarch64' endtime='1766000000' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='other' hostarch='x86_64' endtime='1766000000' code='succeeded'/></jobhistlist>" \
    ; do
    if printf '%s' "$bad_identity_job" \
        | obs_xml latest-job buildcrab-hello >/dev/null 2>&1; then
        fail_test "job history with absent/wrong identity accepted: $bad_identity_job"
    fi
done
if printf '%s' "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='succeeded'/></jobhistlist>" \
    | ARCH='' obs_xml latest-job buildcrab-hello >/dev/null 2>&1; then
    fail_test "latest job accepted with an empty arch expectation"
fi
printf '%s' "<binarylist><binary filename='_buildenv' size='10' mtime='1766000000'/></binarylist>" \
    | obs_xml binaries >/dev/null \
    || fail_test "modelled binary list refused"
for bad_binary_xml in \
    "<binarylist><binary filename='a-1.0-1.noarch.rpm' size='1' mtime='1'/><binary filename='a-1.0-1.noarch.rpm' size='2' mtime='2'/></binarylist>" \
    "<binarylist><binary filename='a-1.0-1.noarch.rpm' size='01' mtime='1'/></binarylist>" \
    "<binarylist><binary filename='a-1.0-1.noarch.rpm' size='1' mtime='01'/></binarylist>" \
    "<binarylist><binary filename='a-1.0-1.noarch.rpm' size='99999999999999999999' mtime='1'/></binarylist>" \
    "<binarylist><binary filename='a-1.0-1.noarch.rpm' size='1' mtime='99999999999999999999'/></binarylist>" \
    "<binarylist><binary filename='a-1.0-1.noarch.rpm' size='1' mtime='1' mystery='1'/></binarylist>" \
    ; do
    if printf '%s' "$bad_binary_xml" \
        | obs_xml binaries >/dev/null 2>&1; then
        fail_test "unmodelled binary list accepted: $bad_binary_xml"
    fi
done

# The exact live shapes (sanitized values): a result list
# whose root state is the contents md5 and whose result
# carries the repository state as both code and state --
# unpublished here, because the fixture disables publishing
# -- and a job history carrying every field the
# per-repository _jobhistory endpoint emits. The repository
# and package code domains are distinct, dirty is only ever
# "true", and fields from other endpoints (retryafter,
# scmsync, repository/arch on a job history) fail closed.
live_result="<resultlist state='0123456789abcdef0123456789abcdef'><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='unpublished' state='unpublished'><status package='buildcrab-failing' code='failed'/><status package='buildcrab-hello' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'><details>nothing provides buildcrab-nonexistent-dependency</details></status></result></resultlist>"
live_code="$(printf '%s' "$live_result" \
    | obs_xml result-code buildcrab-hello)" \
    || fail_test "live result list refused"
[ "$live_code" = failed ] \
    || fail_test "live result code is '$live_code', want failed"
printf '%s' "<resultlist state='0123456789abcdef0123456789abcdef'><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='scheduling' state='scheduling' details='no config (buildcrab:stage2)' dirty='true'><status package='buildcrab-hello' code='dispatching'/></result></resultlist>" \
    | obs_xml result-code buildcrab-hello >/dev/null \
    || fail_test "scheduling/dispatching result list refused"
for bad_live_result in \
    "<resultlist state='0123456789abcdef0123456789abcdef'><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='unpublished' state='published'><status package='buildcrab-hello' code='failed'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='succeeded' state='succeeded'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='unpublished' state='unpublished'><status package='buildcrab-hello' code='unpublished'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='scheduling' state='scheduling'><status package='buildcrab-hello' code='scheduling'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='scheduling' state='scheduling' dirty='false'><status package='buildcrab-hello' code='scheduled'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='scheduling' state='scheduling' dirty='1'><status package='buildcrab-hello' code='scheduled'/></result></resultlist>" \
    "<resultlist state='not-a-md5'><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='unpublished' state='unpublished'><status package='buildcrab-hello' code='failed'/></result></resultlist>" \
    "<resultlist retryafter='60'><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='unpublished' state='unpublished'><status package='buildcrab-hello' code='failed'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='unpublished' state='unpublished' mystery='1'><status package='buildcrab-hello' code='failed'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='unpublished' state='unpublished'><scmsync>https://example.invalid/repo</scmsync><status package='buildcrab-hello' code='failed'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64' code='blocked' state='blocked'><status package='buildcrab-hello' code='blocked'><details>waiting</details><details>downloading 3 dod packages</details></status></result></resultlist>" \
    ; do
    if printf '%s' "$bad_live_result" \
        | obs_xml result-code buildcrab-hello >/dev/null 2>&1; then
        fail_test "unmodelled live result list accepted: $bad_live_result"
    fi
done
live_job="<jobhistlist><jobhist package='buildcrab-hello' rev='1' srcmd5='0123456789abcdef0123456789abcdef' versrel='1.0-1' bcnt='1' readytime='1766000000' starttime='1766000172' endtime='1766000181' code='succeeded' uri='http://worker.invalid:44853' workerid='abcdef012345:1' hostarch='x86_64' reason='new build' verifymd5='0123456789abcdef0123456789abcdef'/></jobhistlist>"
live_latest="$(printf '%s' "$live_job" \
    | obs_xml latest-job buildcrab-hello)" \
    || fail_test "live job history refused"
[ "$live_latest" = "1766000181 succeeded" ] \
    || fail_test "live latest job is '$live_latest'"
for bad_live_job in \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' repo='standard' endtime='1766000181' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' repository='standard' arch='x86_64' endtime='1766000181' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' rev='garbage' endtime='1766000181' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' rev='01' endtime='1766000181' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='garbagearch' endtime='1766000181' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' verifymd5='not-a-md5' endtime='1766000181' code='succeeded'/></jobhistlist>" \
    "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' mystery='1' endtime='1766000181' code='succeeded'/></jobhistlist>" \
    ; do
    if printf '%s' "$bad_live_job" \
        | obs_xml latest-job buildcrab-hello >/dev/null 2>&1; then
        fail_test "unmodelled live job history accepted: $bad_live_job"
    fi
done

# Provision readiness is positive proof: a numeric cookie
# stamped after provision start, and a result list naming
# every corpus package exactly once with no download block.
sed -n '/^dod_cookie_proves_recheck() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" > "$tmp/dod-cookie.sh"
sed -n '/^dod_payload_state() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" > "$tmp/dod-payload.sh"
# shellcheck disable=SC1091
. "$tmp/dod-cookie.sh"
# shellcheck disable=SC1091
. "$tmp/dod-payload.sh"
dod_cookie_proves_recheck 100 200 201 300 \
    || fail_test "numeric recheck cookie refused"
dod_cookie_proves_recheck '' 200 201 300 \
    || fail_test "first recheck cookie refused"
for bad_cookie in "100 200 garbage 300" "100 200 100 300" \
    "100 200 200 300" "250 200 250 300" "100 200 9999999999 300" \
    "100 200 0201 300" "100 garbage 201 300"; do
    # shellcheck disable=SC2086
    if dod_cookie_proves_recheck $bad_cookie; then
        fail_test "cookie proof accepted: $bad_cookie"
    fi
done
payload_pkgs="buildcrab-hello buildcrab-failing buildcrab-unresolvable"
# shellcheck disable=SC2086
payload_out="$(printf '%s' "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='blocked'><details>waiting for buildcrab-hello</details></status><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" | dod_payload_state $payload_pkgs)"
[ -z "$payload_out" ] \
    || fail_test "proven payload not ready: $payload_out"
for bad_result in \
    "<resultlist/>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='blocked'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='blocked'><details>downloading 3 dod packages</details></status><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='garbage'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='other' code='succeeded'/><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "garbage" \
    ; do
    # shellcheck disable=SC2086
    payload_out="$(printf '%s' "$bad_result" | dod_payload_state $payload_pkgs)" \
        || payload_out="${payload_out:-lookup failed}"
    [ -n "$payload_out" ] \
        || fail_test "payload readiness accepted absence/garbage: $bad_result"
done

# The expected identity is threaded in unconditionally (as
# provision sets it): absence or a wrong value for any of
# project/repository/arch defeats the expectation, as does
# an empty expectation; a download block in any details
# element, however cased, and a corpus proving nothing
# (all disabled/excluded/unknown) are not payload readiness.
dod_result="<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'>"
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$dod_result<status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" | dod_payload_state $payload_pkgs)"
[ -z "$payload_out" ] \
    || fail_test "expected-identity payload not ready: $payload_out"
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$live_result" | dod_payload_state $payload_pkgs)"
[ -z "$payload_out" ] \
    || fail_test "live-shape payload not ready: $payload_out"
# Waiting is nonzero with the reasons on stdout: a
# status-only caller must not read a blocked payload as
# ready, and the polling caller keeps the reasons.
set +e
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$dod_result<status package='buildcrab-hello' code='blocked'><details>downloading 3 dod packages</details></status><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" | dod_payload_state $payload_pkgs)"
payload_code=$?
set -e
[ "$payload_code" -ne 0 ] \
    || fail_test "waiting payload exited zero"
case "$payload_out" in
    *"downloading 3 dod packages"*) ;;
    *) fail_test "waiting payload lost its reasons: $payload_out" ;;
esac
# A retained full-tier project under smoke: the other
# tier's corpus packages are allowed, completeness for
# the selected packages is retained, and an unknown
# package still blocks.
retained_result="$dod_result<status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-c' code='blocked'><details>downloading 3 dod packages</details></status><status package='buildcrab-python' code='failed'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$retained_result" | DOD_ALLOWED_PACKAGES="buildcrab-c buildcrab-python" dod_payload_state $payload_pkgs)"
[ -z "$payload_out" ] \
    || fail_test "retained full-tier payload not ready: $payload_out"
# A multibuild flavor lists its source package beside the
# flavor identity; the base is allowed corpus, and the
# flavor itself must still be present.
flavor_result="$dod_result<status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-flavor' code='disabled'/><status package='buildcrab-flavor:extra' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
payload_out="$(printf '%s' "$flavor_result" | DOD_ALLOWED_PACKAGES="buildcrab-flavor" dod_payload_state buildcrab-hello buildcrab-flavor:extra buildcrab-failing buildcrab-unresolvable)"
[ -z "$payload_out" ] \
    || fail_test "flavor payload with base package not ready: $payload_out"
set +e
payload_out="$(printf '%s' "$flavor_result" | DOD_ALLOWED_PACKAGES="buildcrab-flavor" dod_payload_state buildcrab-hello buildcrab-flavor:other buildcrab-failing buildcrab-unresolvable)"
payload_code=$?
set -e
[ "$payload_code" -ne 0 ] && [ -n "$payload_out" ] \
    || fail_test "absent flavor beside its base read as ready"
set +e
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$retained_result" | dod_payload_state $payload_pkgs)"
payload_code=$?
set -e
[ "$payload_code" -ne 0 ] && [ -n "$payload_out" ] \
    || fail_test "retained packages without allowance read as ready"
set +e
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$dod_result<status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-c' code='succeeded'/><status package='other' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" | DOD_ALLOWED_PACKAGES="buildcrab-c buildcrab-python" dod_payload_state $payload_pkgs)"
payload_code=$?
set -e
[ "$payload_code" -ne 0 ] \
    || fail_test "unknown package beside retained corpus read as ready"
case "$payload_out" in
    *"other: status for a non-corpus package"*) ;;
    *) fail_test "unknown package not named: $payload_out" ;;
esac
set +e
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$dod_result<status package='buildcrab-hello' code='succeeded'/></result></resultlist>" | DOD_ALLOWED_PACKAGES="buildcrab-c buildcrab-python" dod_payload_state $payload_pkgs)"
payload_code=$?
set -e
[ "$payload_code" -ne 0 ] \
    || fail_test "incomplete selected corpus beside retained read as ready"
for bad_dod in \
    "<resultlist><result><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "$dod_result<status package='buildcrab-hello' code='blocked'><details>Downloading 3 DOD packages</details></status><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "$dod_result<status package='buildcrab-hello' code='blocked'><details>waiting</details><details>downloading 3 dod packages</details></status><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "$dod_result<status package='buildcrab-hello' code='disabled'/><status package='buildcrab-failing' code='disabled'/><status package='buildcrab-unresolvable' code='disabled'/></result></resultlist>" \
    "$dod_result<status package='buildcrab-hello' code='excluded'/><status package='buildcrab-failing' code='unknown'/><status package='buildcrab-unresolvable' code='disabled'/></result></resultlist>" \
    "<resultlist><result project='other:proj' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='other' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    "<resultlist><result project='buildcrab:stage2' repository='standard' arch='aarch64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>" \
    ; do
    # shellcheck disable=SC2086
    payload_out="$(printf '%s' "$bad_dod" | dod_payload_state $payload_pkgs)" \
        || payload_out="${payload_out:-lookup failed}"
    [ -n "$payload_out" ] \
        || fail_test "payload readiness accepted absence/garbage: $bad_dod"
done
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$live_result" | PROJECT='' dod_payload_state $payload_pkgs)" \
    || payload_out="${payload_out:-lookup failed}"
[ -n "$payload_out" ] \
    || fail_test "payload readiness accepted an empty project expectation"

# Auxiliary package readiness counts packages, not
# lines: compact XML with both runtime packages
# succeeded in the intended project/repository/arch is
# ready; a missing package replaced by an unrelated
# success, a wrong arch, and a failed package are not.
sed -n '/^aux_packages_state() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" > "$tmp/aux-state.sh"
# shellcheck disable=SC1091
. "$tmp/aux-state.sh"
aux_pkgs="org.freedesktop.Sdk-v24.08 org.freedesktop.Platform-v24.08"
aux_result_head="<resultlist><result project='buildcrab:stage2-flatpak-runtime' repository='standard' arch='x86_64'>"
# shellcheck disable=SC2086
aux_out="$(printf '%s' "$aux_result_head<status package='org.freedesktop.Sdk-v24.08' code='succeeded'/><status package='org.freedesktop.Platform-v24.08' code='succeeded'/></result></resultlist>" | AUX_PROJECT=buildcrab:stage2-flatpak-runtime REPO=standard ARCH=x86_64 aux_packages_state $aux_pkgs)"
[ -z "$aux_out" ] \
    || fail_test "compact auxiliary success not ready: $aux_out"
set +e
# shellcheck disable=SC2086
aux_out="$(printf '%s' "$aux_result_head<status package='org.freedesktop.Sdk-v24.08' code='succeeded'/><status package='unrelated' code='succeeded'/></result></resultlist>" | AUX_PROJECT=buildcrab:stage2-flatpak-runtime REPO=standard ARCH=x86_64 aux_packages_state $aux_pkgs)"
aux_code=$?
set -e
[ "$aux_code" -eq 1 ] \
    || fail_test "missing auxiliary package read as ready (code $aux_code)"
case "$aux_out" in
    *"org.freedesktop.Platform-v24.08: no status"*"unrelated: status for a non-auxiliary package"*) ;;
    *) fail_test "missing auxiliary package not named: $aux_out" ;;
esac
set +e
# shellcheck disable=SC2086
aux_out="$(printf '%s' "<resultlist><result project='buildcrab:stage2-flatpak-runtime' repository='standard' arch='aarch64'><status package='org.freedesktop.Sdk-v24.08' code='succeeded'/><status package='org.freedesktop.Platform-v24.08' code='succeeded'/></result></resultlist>" | AUX_PROJECT=buildcrab:stage2-flatpak-runtime REPO=standard ARCH=x86_64 aux_packages_state $aux_pkgs)"
aux_code=$?
set -e
[ "$aux_code" -ne 0 ] && [ -n "$aux_out" ] \
    || fail_test "wrong-arch auxiliary success read as ready"
set +e
# shellcheck disable=SC2086
aux_out="$(printf '%s' "$aux_result_head<status package='org.freedesktop.Sdk-v24.08' code='failed'/><status package='org.freedesktop.Platform-v24.08' code='succeeded'/></result></resultlist>" | AUX_PROJECT=buildcrab:stage2-flatpak-runtime REPO=standard ARCH=x86_64 aux_packages_state $aux_pkgs)"
aux_code=$?
set -e
[ "$aux_code" -eq 2 ] \
    || fail_test "failed auxiliary package not terminal (code $aux_code: $aux_out)"

# Full-tier provisioning requests, stubbed end to end: the
# stub driver above supplies finished snapshots, so only a
# stubbed provision run can catch dropped build flags or a
# missing _multibuild upload. Fake curl records every
# request URL and body; fake podman answers the container
# date/cookie probes. Full must provision the flavor
# under its base package (the result list carries the
# base beside the flavor identity, allowed corpus) and
# upload _multibuild to the base package; smoke config
# stays byte-identical to the Tumbleweed config and
# carries none of it.
mkdir -p "$tmp/provbin"
cat > "$tmp/provbin/curl" <<'EOF'
#!/usr/bin/env bash
url="" out="" data="" method="GET" write_out=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -w) write_out="$2"; shift 2 ;;
        -X) method="$2"; shift 2 ;;
        --data-binary) data="$2"; shift 2 ;;
        http*) url="$1"; shift ;;
        *) shift ;;
    esac
done
n="$(cat "$PROVISION_LOG/count" 2>/dev/null || echo 0)"
n=$((n + 1))
echo "$n" > "$PROVISION_LOG/count"
printf '%s\n' "$url" > "$PROVISION_LOG/$n.url"
printf '%s\n' "$method" > "$PROVISION_LOG/$n.method"
case "$data" in
    @-) cat > "$PROVISION_LOG/$n.body" ;;
    @*) cat "${data#@}" > "$PROVISION_LOG/$n.body" ;;
    *) : > "$PROVISION_LOG/$n.body" ;;
esac
case "$url" in
    */_buildinfo)
        proj="$(printf '%s' "$url" | sed 's|.*/build/||; s|/standard/.*||')"
        arch="$(printf '%s' "$url" | sed 's|.*/standard/||; s|/.*||')"
        printf '<buildinfo project="%s" repository="standard" package="buildcrab-hello"><arch>%s</arch><bdep name="gcc"/></buildinfo>' "$proj" "$arch" > "$out"
        printf '200'
        ;;
    */_result|*/_result\?*)
        case "$url" in
            */_result\?*)
                # The auxiliary result request is
                # repository/arch-filtered; the main
                # request is not. Serving the auxiliary
                # document only on the filtered form keeps
                # an unfiltered auxiliary request failing
                # on the main document's identity, and the
                # recorded URL is asserted per leg.
                cat "${PROVISION_AUX_RESULT:-$PROVISION_RESULT}" ;;
            *) cat "$PROVISION_RESULT" ;;
        esac
        ;;
    */source/*/*)
        ;;
    */source/*)
        # Main fixture project lookup/delete: absent by
        # default; PROVISION_PROJECT_PRESENT models a
        # retained project until the force delete lands.
        if [ "$method" = DELETE ]; then
            : > "$PROVISION_LOG/project-deleted"
            [ -z "$out" ] || : > "$out"
            [ -z "$write_out" ] || printf '200'
        elif [ -n "${PROVISION_PROJECT_PRESENT:-}" ] \
            && [ ! -e "$PROVISION_LOG/project-deleted" ]; then
            [ -z "$out" ] || printf '<project/>' > "$out"
            [ -z "$write_out" ] || printf '200'
        else
            [ -z "$out" ] || : > "$out"
            [ -z "$write_out" ] || printf '404'
        fi
        ;;
esac
EOF
cat > "$tmp/provbin/podman" <<'EOF'
#!/usr/bin/env bash
# exec [-i] <container> <command...>
shift
[ "${1:-}" = "-i" ] && shift
shift
case "${1:-}" in
    date) echo 1000000 ;;
    cat)
        n="$(cat "$PROVISION_LOG/cookie-count" 2>/dev/null || echo 0)"
        n=$((n + 1))
        echo "$n" > "$PROVISION_LOG/cookie-count"
        if [ "$n" -eq 1 ]; then echo 999999; else echo 1000001; fi
        ;;
    tee)
        recheck_body="$(cat)"
        printf 'tee %s %s\n' "$2" "$recheck_body" \
            >> "$PROVISION_LOG/podman.log"
        if [ -n "${PROVISION_AUX_SUCCESS:-}" ] \
            && [ -n "${PROVISION_AUX_RESULT:-}" ]; then
            case "$2" in
                *stage2-flatpak-runtime.recheck|*stage2-rpm-i586-kernel.recheck)
                    cat "$PROVISION_AUX_SUCCESS" \
                        > "$PROVISION_AUX_RESULT"
                    ;;
            esac
        fi
        ;;
    touch)
        printf 'touch %s\n' "$2" >> "$PROVISION_LOG/podman.log"
        ;;
    *) : ;;
esac
EOF
cat > "$tmp/provbin/uname" <<'EOF'
#!/usr/bin/env bash
# The stubbed provision host is an input, not the machine
# running the suite: the i586 fixture refuses every host
# except x86_64, so reading the real uname -m makes the
# factory-i586 success case fail on aarch64/arm64 hosts
# and pass only where CI happens to run. Every other
# provision stub leg is host-arch orthogonal; the stub
# covers them all alike. PROVISION_HOST_ARCH names the
# modelled host, so the foreign-host refusal stays
# exercised below.
case "${1:-}" in
    -m) echo "${PROVISION_HOST_ARCH:-x86_64}" ;;
    *) echo stub-host ;;
esac
EOF
chmod +x "$tmp/provbin/curl" "$tmp/provbin/podman" \
    "$tmp/provbin/uname"
# No trailing newline: the separator before the appended
# build flags is provision's to add, exactly once.
printf 'Macros:\n%%define _x 1\n%%suse_version 1699\n%%is_opensuse 1\n%%leap_version 0\n%%_vendor suse\n:Macros' > "$tmp/tumbleweed.conf"
provision_body() {
    # $1 = request log dir, $2 = URL suffix; prints the
    # recorded body path, nonzero when no request matches.
    local f url
    for f in "$1"/*.url; do
        url="$(cat "$f")"
        case "$url" in
            *"$2") echo "${f%.url}.body"; return 0 ;;
        esac
    done
    return 1
}
run_provision_stub_raw() {
    # $1 = tier, $2 = _result document, $3 = request log
    # dir, $4 = harness dir holding provision-fixture.sh,
    # $5 = Tumbleweed config (default the stub config),
    # $6 = fixture arch (default x86_64),
    # $7 = backend (default rpm),
    # $8 = variant (default tumbleweed).
    # Returns the provision exit code.
    mkdir -p "$3"
    printf '%s' "$2" > "$tmp/prov-result-$1"
    PATH="$tmp/provbin:$PATH" \
        PROVISION_HOST_ARCH="${PROVISION_HOST_ARCH:-x86_64}" \
        PROVISION_LOG="$3" \
        PROVISION_RESULT="$tmp/prov-result-$1" \
        GEECTL_LIVE_URL=http://127.0.0.1:9 \
        BACKEND_CONTAINER=stub-backend \
        ENGINE=podman \
        TUMBLEWEED_CONF="${5:-$tmp/tumbleweed.conf}" \
        FIXTURE_TIER="$1" \
        FIXTURE_ARCH="${6:-x86_64}" \
        FIXTURE_BACKEND="${7:-rpm}" \
        FIXTURE_VARIANT="${8:-tumbleweed}" \
        FIXTURE_POLL_TIMEOUT_SECONDS=5 \
        FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS=5 \
        FIXTURE_PAYLOAD_TIMEOUT_SECONDS=5 \
        HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 3600 )) \
        bash "$4/provision-fixture.sh" > "$3.out" 2>&1
}
run_provision_stub() {
    # $1 = tier, $2 = _result document, $3 = request log dir.
    if ! run_provision_stub_raw "$1" "$2" "$3" "$HARNESS_DIR"; then
        cat "$3.out" >&2
        fail_test "stubbed $1 provision failed"
    fi
}
full_result="$dod_result<status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-flavor' code='disabled'/><status package='buildcrab-flavor:extra' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/><status package='buildcrab-baselibs' code='succeeded'/><status package='buildcrab-genbuildreqs' code='succeeded'/><status package='buildcrab-modulemd' code='succeeded'/></result></resultlist>"
run_provision_stub full "$full_result" "$tmp/prov-full"
config_body="$(provision_body "$tmp/prov-full" /source/buildcrab:stage2/_config)" \
    || fail_test "full provision sent no _config"
cmp "$tmp/tumbleweed.conf" "$config_body" \
    || fail_test "full _config is not the unmodified Tumbleweed config"
multibuild_body="$(provision_body "$tmp/prov-full" /source/buildcrab:stage2/buildcrab-flavor/_multibuild)" \
    || fail_test "full provision sent no _multibuild for the flavor base package"
cmp "$HARNESS_DIR/buildcrab-flavor.multibuild" "$multibuild_body" \
    || fail_test "full _multibuild body is not the corpus multibuild file"
flavor_spec_body="$(provision_body "$tmp/prov-full" /source/buildcrab:stage2/buildcrab-flavor/buildcrab-flavor.spec)" \
    || fail_test "full provision sent no flavor spec under the base package"
cmp "$HARNESS_DIR/buildcrab-flavor.spec" "$flavor_spec_body" \
    || fail_test "full flavor spec body differs from the corpus spec"
for upload in buildcrab-flavor.changes buildcrab-genbuildreqs.spec \
        buildcrab-genbuildreqs.changes; do
    upload_pkg="${upload%.*}"
    upload_body="$(provision_body "$tmp/prov-full" "/source/buildcrab:stage2/$upload_pkg/$upload")" \
        || fail_test "full provision sent no $upload"
    cmp "$HARNESS_DIR/$upload" "$upload_body" \
        || fail_test "full $upload body differs from the corpus file"
done
for meta_pkg in buildcrab-flavor buildcrab-genbuildreqs \
        buildcrab-modulemd; do
    provision_body "$tmp/prov-full" \
        "/source/buildcrab:stage2/$meta_pkg/_meta" > /dev/null \
        || fail_test "full provision sent no _meta for $meta_pkg"
done
for upload in buildcrab-modulemd.spec \
        buildcrab-modulemd.changes _modulemd.yml; do
    upload_body="$(provision_body "$tmp/prov-full" \
        "/source/buildcrab:stage2/buildcrab-modulemd/$upload")" \
        || fail_test "full provision sent no $upload"
    cmp "$HARNESS_DIR/corpus/modulemd/$upload" "$upload_body" \
        || fail_test "full $upload body differs from the corpus file"
done
if grep -rq 'buildcrab-flavor:extra\|buildcrab-flavor\.multibuild' \
        "$tmp/prov-full" --include='*.url'; then
    fail_test "full provision addressed the flavor identity as a package"
fi
smoke_result="$dod_result<status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
run_provision_stub smoke "$smoke_result" "$tmp/prov-smoke"
config_body="$(provision_body "$tmp/prov-smoke" /source/buildcrab:stage2/_config)" \
    || fail_test "smoke provision sent no _config"
cmp "$tmp/tumbleweed.conf" "$config_body" \
    || fail_test "smoke _config is not the unmodified Tumbleweed config"
if grep -rq '_multibuild\|buildcrab-flavor\|buildcrab-sccache\|buildcrab-baselibs\|buildcrab-genbuildreqs\|buildcrab-modulemd' \
        "$tmp/prov-smoke" --include='*.url'; then
    fail_test "smoke provision sent full-tier package requests"
fi
if grep -rqx DELETE "$tmp/prov-smoke" --include='*.method'; then
    fail_test "absent fixture project was deleted in stubbed provision"
fi
# A retained main fixture project is force-deleted
# before the project _meta PUT recreates it, so the
# revision counter resets for this arm.
export PROVISION_PROJECT_PRESENT=1
run_provision_stub smoke "$smoke_result" "$tmp/prov-retained"
unset PROVISION_PROJECT_PRESENT
delete_n="" meta_n=""
for url_file in "$tmp/prov-retained"/*.url; do
    req_n="${url_file##*/}"
    req_n="${req_n%.url}"
    req_url="$(cat "$url_file")"
    req_method="$(cat "$tmp/prov-retained/$req_n.method")"
    case "$req_method $req_url" in
        "DELETE "*" /source/buildcrab:stage2?force=1"|"DELETE "*/source/buildcrab:stage2?force=1)
            delete_n="$req_n" ;;
        "PUT "*/source/buildcrab:stage2/_meta)
            [ -n "$meta_n" ] || meta_n="$req_n" ;;
    esac
done
[ -n "$delete_n" ] && [ -n "$meta_n" ] \
    && [ "$delete_n" -lt "$meta_n" ] \
    || fail_test "retained fixture project not deleted before recreation (delete=$delete_n meta=$meta_n)"
# Variant provisioning stubbed end to end: leap and
# factory-aarch64 emit their own project, DOD URL, arch,
# and config body -- leap the carried config plus the
# local additions, factory-aarch64 the Tumbleweed config.
leap_result="<resultlist><result project='buildcrab:stage2-rpm-leap' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
set +e
run_provision_stub_raw smoke "$leap_result" \
    "$tmp/prov-leap" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 rpm leap
leap_code=$?
set -e
[ "$leap_code" -eq 0 ] \
    || fail_test "stubbed leap provision failed: $(cat "$tmp/prov-leap.out")"
leap_meta="$(provision_body "$tmp/prov-leap" /source/buildcrab:stage2-rpm-leap/_meta)" \
    || fail_test "leap provision sent no project _meta"
grep -q '<project name="buildcrab:stage2-rpm-leap">' "$leap_meta" \
    || fail_test "leap _meta names the wrong project: $(cat "$leap_meta")"
grep -q 'distribution/leap/16.0/repo/oss/' "$leap_meta" \
    || fail_test "leap _meta carries the wrong DOD URL: $(cat "$leap_meta")"
grep -q '<arch>x86_64</arch>' "$leap_meta" \
    || fail_test "leap _meta carries the wrong arch: $(cat "$leap_meta")"
leap_config="$(provision_body "$tmp/prov-leap" /source/buildcrab:stage2-rpm-leap/_config)" \
    || fail_test "leap provision sent no _config"
cat "$HARNESS_DIR/corpus/leap.conf" \
    "$HARNESS_DIR/corpus/leap-local.conf" > "$tmp/leap-config-want"
cmp "$tmp/leap-config-want" "$leap_config" \
    || fail_test "leap _config is not carried config plus local additions"
aarch64_result="<resultlist><result project='buildcrab:stage2-rpm-aarch64' repository='standard' arch='aarch64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
set +e
run_provision_stub_raw smoke "$aarch64_result" \
    "$tmp/prov-aarch64" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" aarch64 rpm factory-aarch64
aarch64_code=$?
set -e
[ "$aarch64_code" -eq 0 ] \
    || fail_test "stubbed factory-aarch64 provision failed: $(cat "$tmp/prov-aarch64.out")"
aarch64_meta="$(provision_body "$tmp/prov-aarch64" /source/buildcrab:stage2-rpm-aarch64/_meta)" \
    || fail_test "factory-aarch64 provision sent no project _meta"
grep -q '<project name="buildcrab:stage2-rpm-aarch64">' "$aarch64_meta" \
    || fail_test "factory-aarch64 _meta names the wrong project: $(cat "$aarch64_meta")"
grep -q 'ports/aarch64/tumbleweed/repo/oss/' "$aarch64_meta" \
    || fail_test "factory-aarch64 _meta carries the wrong DOD URL: $(cat "$aarch64_meta")"
grep -q '<arch>aarch64</arch>' "$aarch64_meta" \
    || fail_test "factory-aarch64 _meta carries the wrong arch: $(cat "$aarch64_meta")"
aarch64_config="$(provision_body "$tmp/prov-aarch64" /source/buildcrab:stage2-rpm-aarch64/_config)" \
    || fail_test "factory-aarch64 provision sent no _config"
cmp "$tmp/tumbleweed.conf" "$aarch64_config" \
    || fail_test "factory-aarch64 _config is not the Tumbleweed config"
# Leap aarch64 and the deb release legs provisioned
# stubbed end to end: own project, the variant
# repository as the download element, aarch64, and the
# variant config body -- leap-aarch64 the carried Leap
# config plus local additions, each deb leg its own
# release config copy.
for stub_case in \
    "rpm leap-aarch64 buildcrab:stage2-rpm-leap-aarch64 distribution/leap/16.0/repo/oss/aarch64/" \
    "deb debian12 buildcrab:stage2-deb-debian12 deb.debian.org/debian/bookworm/main" \
    "deb debian-unstable buildcrab:stage2-deb-debian-unstable deb.debian.org/debian/sid/main"; do
    read -r stub_backend stub_variant stub_project stub_url \
        <<<"$stub_case"
    stub_result="<resultlist><result project='$stub_project' repository='standard' arch='aarch64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
    set +e
    run_provision_stub_raw smoke "$stub_result" \
        "$tmp/prov-$stub_variant" "$HARNESS_DIR" \
        "$tmp/tumbleweed.conf" aarch64 \
        "$stub_backend" "$stub_variant"
    stub_code=$?
    set -e
    [ "$stub_code" -eq 0 ] \
        || fail_test "stubbed $stub_variant provision failed: $(cat "$tmp/prov-$stub_variant.out")"
    stub_meta="$(provision_body "$tmp/prov-$stub_variant" "/source/$stub_project/_meta")" \
        || fail_test "$stub_variant provision sent no project _meta"
    grep -q "<project name=\"$stub_project\">" "$stub_meta" \
        || fail_test "$stub_variant _meta names the wrong project: $(cat "$stub_meta")"
    grep -q "$stub_url" "$stub_meta" \
        || fail_test "$stub_variant _meta carries the wrong DOD URL: $(cat "$stub_meta")"
    grep -q '<arch>aarch64</arch>' "$stub_meta" \
        || fail_test "$stub_variant _meta carries the wrong arch: $(cat "$stub_meta")"
    stub_config="$(provision_body "$tmp/prov-$stub_variant" "/source/$stub_project/_config")" \
        || fail_test "$stub_variant provision sent no _config"
    if [ "$stub_backend" = rpm ]; then
        cmp "$tmp/leap-config-want" "$stub_config" \
            || fail_test "$stub_variant _config is not carried config plus local additions"
    elif [ "$stub_variant" = debian12 ]; then
        cmp "$HARNESS_DIR/corpus/deb12.conf" "$stub_config" \
            || fail_test "$stub_variant _config is not deb12.conf"
    else
        cmp "$HARNESS_DIR/corpus/deb-unstable.conf" \
            "$stub_config" \
            || fail_test "$stub_variant _config is not deb-unstable.conf"
    fi
done
# Kiwi factory-aarch64 provisioned stubbed: own main
# and auxiliary projects, the auxiliary download
# element carrying the aarch64 ports repository, the
# main repository pathing only to that auxiliary.
kiwi_aarch64_result="<resultlist><result project='buildcrab:stage2-kiwi-aarch64' repository='standard' arch='aarch64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
set +e
run_provision_stub_raw smoke "$kiwi_aarch64_result" \
    "$tmp/prov-kiwi-aarch64" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" aarch64 kiwi factory-aarch64
kiwi_aarch64_code=$?
set -e
[ "$kiwi_aarch64_code" -eq 0 ] \
    || fail_test "stubbed kiwi factory-aarch64 provision failed: $(cat "$tmp/prov-kiwi-aarch64.out")"
kiwi_aux_meta="$(provision_body "$tmp/prov-kiwi-aarch64" /source/buildcrab:stage2-kiwi-tw-aarch64/_meta)" \
    || fail_test "kiwi factory-aarch64 provision sent no auxiliary _meta"
grep -q '<project name="buildcrab:stage2-kiwi-tw-aarch64">' "$kiwi_aux_meta" \
    || fail_test "kiwi auxiliary _meta names the wrong project: $(cat "$kiwi_aux_meta")"
grep -q 'ports/aarch64/tumbleweed/repo/oss/' "$kiwi_aux_meta" \
    || fail_test "kiwi auxiliary _meta carries the wrong DOD URL: $(cat "$kiwi_aux_meta")"
grep -q '<arch>aarch64</arch>' "$kiwi_aux_meta" \
    || fail_test "kiwi auxiliary _meta carries the wrong arch: $(cat "$kiwi_aux_meta")"
kiwi_meta="$(provision_body "$tmp/prov-kiwi-aarch64" /source/buildcrab:stage2-kiwi-aarch64/_meta)" \
    || fail_test "kiwi factory-aarch64 provision sent no project _meta"
grep -q '<path project="buildcrab:stage2-kiwi-tw-aarch64" repository="standard"/>' "$kiwi_meta" \
    || fail_test "kiwi _meta does not path to its auxiliary: $(cat "$kiwi_meta")"
if grep -q '<download' "$kiwi_meta"; then
    fail_test "kiwi _meta carries a download element beside the path: $(cat "$kiwi_meta")"
fi
grep -q '<arch>aarch64</arch>' "$kiwi_meta" \
    || fail_test "kiwi _meta carries the wrong arch: $(cat "$kiwi_meta")"
kiwi_config="$(provision_body "$tmp/prov-kiwi-aarch64" /source/buildcrab:stage2-kiwi-aarch64/_config)" \
    || fail_test "kiwi factory-aarch64 provision sent no _config"
cmp "$HARNESS_DIR/corpus/kiwi.conf" "$kiwi_config" \
    || fail_test "kiwi _config is not the kiwi config"
# Preinstallimage factory-aarch64 provisioned stubbed:
# own project, the aarch64 ports repository as its
# download element, no auxiliary project, the
# maintained Tumbleweed config.
pre_aarch64_result="<resultlist><result project='buildcrab:stage2-preinstallimage-aarch64' repository='standard' arch='aarch64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
set +e
run_provision_stub_raw smoke "$pre_aarch64_result" \
    "$tmp/prov-pre-aarch64" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" aarch64 preinstallimage factory-aarch64
pre_aarch64_code=$?
set -e
[ "$pre_aarch64_code" -eq 0 ] \
    || fail_test "stubbed preinstallimage factory-aarch64 provision failed: $(cat "$tmp/prov-pre-aarch64.out")"
pre_meta="$(provision_body "$tmp/prov-pre-aarch64" /source/buildcrab:stage2-preinstallimage-aarch64/_meta)" \
    || fail_test "preinstallimage factory-aarch64 provision sent no project _meta"
grep -q '<project name="buildcrab:stage2-preinstallimage-aarch64">' "$pre_meta" \
    || fail_test "preinstallimage _meta names the wrong project: $(cat "$pre_meta")"
grep -q 'ports/aarch64/tumbleweed/repo/oss/' "$pre_meta" \
    || fail_test "preinstallimage _meta carries the wrong DOD URL: $(cat "$pre_meta")"
grep -q '<arch>aarch64</arch>' "$pre_meta" \
    || fail_test "preinstallimage _meta carries the wrong arch: $(cat "$pre_meta")"
if grep -q '<path ' "$pre_meta"; then
    fail_test "preinstallimage _meta paths to an auxiliary project: $(cat "$pre_meta")"
fi
pre_config="$(provision_body "$tmp/prov-pre-aarch64" /source/buildcrab:stage2-preinstallimage-aarch64/_config)" \
    || fail_test "preinstallimage factory-aarch64 provision sent no _config"
cmp "$tmp/tumbleweed.conf" "$pre_config" \
    || fail_test "preinstallimage _config is not the Tumbleweed config"
# A tier carrying buildcrab-sccache uploads the sccache
# BuildFlags beside any variant additions: the package
# refuses a compiler environment not naming sccache, so
# the flags are part of its provisioning, on the plain
# config and on the Leap additions alike. The trimmed
# corpus carries no sccache tier, so the copied harness
# adds it to the full tier.
cp -R "$HARNESS_DIR" "$tmp/prov-sccache-harness"
python3 - "$tmp/prov-sccache-harness/corpus.sh" <<'SCCACHE_PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
old = "                buildcrab-genbuildreqs\n"
assert text.count(old) == 1
path.write_text(text.replace(
    old, old + "                buildcrab-sccache\n"))
SCCACHE_PY
sccache_result="$dod_result<status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-flavor' code='disabled'/><status package='buildcrab-flavor:extra' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/><status package='buildcrab-baselibs' code='succeeded'/><status package='buildcrab-genbuildreqs' code='succeeded'/><status package='buildcrab-modulemd' code='succeeded'/><status package='buildcrab-sccache' code='succeeded'/></result></resultlist>"
set +e
run_provision_stub_raw full "$sccache_result" \
    "$tmp/prov-sccache" "$tmp/prov-sccache-harness"
sccache_code=$?
set -e
[ "$sccache_code" -eq 0 ] \
    || fail_test "stubbed sccache provision failed: $(cat "$tmp/prov-sccache.out")"
sccache_config="$(provision_body "$tmp/prov-sccache" /source/buildcrab:stage2/_config)" \
    || fail_test "sccache provision sent no _config"
cat "$tmp/tumbleweed.conf" > "$tmp/sccache-config-want"
printf '\n' >> "$tmp/sccache-config-want"
printf '%s\n' \
    'BuildFlags: ccachetype:sccache' \
    'BuildFlags: useccache:buildcrab-sccache' \
    >> "$tmp/sccache-config-want"
cmp "$tmp/sccache-config-want" "$sccache_config" \
    || fail_test "sccache _config lacks the BuildFlags: $(cat "$sccache_config")"
leap_sccache_result="<resultlist><result project='buildcrab:stage2-rpm-leap' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-flavor' code='disabled'/><status package='buildcrab-flavor:extra' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/><status package='buildcrab-baselibs' code='succeeded'/><status package='buildcrab-genbuildreqs' code='succeeded'/><status package='buildcrab-modulemd' code='succeeded'/><status package='buildcrab-sccache' code='succeeded'/></result></resultlist>"
set +e
run_provision_stub_raw full "$leap_sccache_result" \
    "$tmp/prov-leap-sccache" "$tmp/prov-sccache-harness" \
    "$tmp/tumbleweed.conf" x86_64 rpm leap
sccache_code=$?
set -e
[ "$sccache_code" -eq 0 ] \
    || fail_test "stubbed leap sccache provision failed: $(cat "$tmp/prov-leap-sccache.out")"
leap_sccache_config="$(provision_body "$tmp/prov-leap-sccache" /source/buildcrab:stage2-rpm-leap/_config)" \
    || fail_test "leap sccache provision sent no _config"
cat "$HARNESS_DIR/corpus/leap.conf" \
    "$HARNESS_DIR/corpus/leap-local.conf" \
    > "$tmp/leap-sccache-config-want"
printf '%s\n' \
    'BuildFlags: ccachetype:sccache' \
    'BuildFlags: useccache:buildcrab-sccache' \
    >> "$tmp/leap-sccache-config-want"
cmp "$tmp/leap-sccache-config-want" "$leap_sccache_config" \
    || fail_test "leap sccache _config is not additions plus BuildFlags"
# Flatpak provision stubbed end to end: the auxiliary
# runtime packages build (compact result XML, both
# succeeded in the runtime project), their specs and
# aggregates upload, and the main corpus provisions.
printf '%s' "<resultlist><result project='buildcrab:stage2-flatpak-runtime' repository='standard' arch='x86_64'><status package='org.freedesktop.Sdk-v24.08' code='succeeded'/><status package='org.freedesktop.Platform-v24.08' code='succeeded'/></result></resultlist>" \
    > "$tmp/prov-aux-result"
flatpak_result="<resultlist><result project='buildcrab:stage2-flatpak' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/><status package='org.freedesktop.Sdk-v24.08' code='succeeded'/><status package='org.freedesktop.Platform-v24.08' code='succeeded'/></result></resultlist>"
export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 flatpak
flatpak_code=$?
set -e
unset PROVISION_AUX_RESULT
[ "$flatpak_code" -eq 0 ] \
    || fail_test "stubbed flatpak provision failed: $(cat "$tmp/prov-flatpak.out")"
grep -rqxF 'http://127.0.0.1:9/build/buildcrab:stage2-flatpak-runtime/_result?repository=standard&arch=x86_64' \
        "$tmp/prov-flatpak" --include='*.url' \
    || fail_test "flatpak auxiliary result request is not repository/arch-filtered"
aux_config_body="$(provision_body "$tmp/prov-flatpak" /source/buildcrab:stage2-flatpak-runtime/_config)" \
    || fail_test "flatpak provision sent no auxiliary _config"
grep -q '^Preinstall: rpm$' "$aux_config_body" \
    || fail_test "auxiliary _config lacks the base closure: $(cat "$aux_config_body")"
for runtime_pkg in org.freedesktop.Sdk-v24.08 \
        org.freedesktop.Platform-v24.08; do
    provision_body "$tmp/prov-flatpak" \
        "/source/buildcrab:stage2-flatpak-runtime/$runtime_pkg/$runtime_pkg.spec" > /dev/null \
        || fail_test "flatpak provision sent no runtime spec for $runtime_pkg"
    provision_body "$tmp/prov-flatpak" \
        "/source/buildcrab:stage2-flatpak/$runtime_pkg/_aggregate" > /dev/null \
        || fail_test "flatpak provision sent no aggregate for $runtime_pkg"
done
# An indented Type: flatpak with trailing spaces is the
# same identity the bounded validator accepts; provision
# must not re-judge it with a raw untrimmed grep.
printf '  Type: flatpak  \nBinaryType: rpm \nSupport: flatpak flatpak-builder\n' \
    > "$tmp/flatpak-indented.conf"
export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
export FIXTURE_CONF="$tmp/flatpak-indented.conf"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-indented" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 flatpak
flatpak_code=$?
set -e
unset PROVISION_AUX_RESULT FIXTURE_CONF
[ "$flatpak_code" -eq 0 ] \
    || fail_test "indented flatpak config provision failed: $(cat "$tmp/prov-flatpak-indented.out")"
# The auxiliary reduction preserves the source config's
# distro identity macros from its Macros sections: the
# runtime specs build with the engine in engine mode, and
# a reduction stripping %_vendor/%leap_version leaves a
# partial identity the engine refuses. Non-identity
# macros and identity under a conditional (inside the
# Macros section or around it) do not travel.
printf '%s\n' \
    'Prefer: pkg' \
    '%ifarch x86_64 aarch64' \
    '%global qemu_tools qemu-tools' \
    '%else' \
    '%global qemu_tools %nil' \
    '%endif' \
    'Substitute: kiwi-image:iso kiwi-systemdeps-iso-media %qemu_tools' \
    '%define suse_version 1699' \
    'Macros:' \
    '%distribution openSUSE Tumbleweed' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%leap_version 0' \
    '%_vendor suse' \
    '%not_identity 1' \
    '%if 0' \
    '%_vendor conditional-vendor' \
    '%else' \
    '%_vendor else-vendor' \
    '%endif' \
    ':Macros' \
    '%ifarch aarch64' \
    'Macros:' \
    '%_vendor arch-vendor' \
    ':Macros' \
    '%endif' > "$tmp/identity-tumbleweed.conf"
export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-identity" "$HARNESS_DIR" \
    "$tmp/identity-tumbleweed.conf" x86_64 flatpak
flatpak_code=$?
set -e
unset PROVISION_AUX_RESULT
[ "$flatpak_code" -eq 0 ] \
    || fail_test "identity flatpak provision failed: $(cat "$tmp/prov-flatpak-identity.out")"
aux_config_body="$(provision_body "$tmp/prov-flatpak-identity" /source/buildcrab:stage2-flatpak-runtime/_config)" \
    || fail_test "identity flatpak provision sent no auxiliary _config"
for identity_line in \
    '%distribution openSUSE Tumbleweed' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%leap_version 0' \
    '%_vendor suse'; do
    grep -qxF "$identity_line" "$aux_config_body" \
        || fail_test "auxiliary _config drops identity $identity_line: $(cat "$aux_config_body")"
done
# The reduction drops the %ifarch defining %qemu_tools
# but keeps the top-level kiwi-image:iso Substitute
# referencing it, so the auxiliary config defines the
# macro for the fixture arch; without it the scheduler
# resolves a literal %qemu_tools dependency.
grep -qxF '%global qemu_tools qemu-tools' "$aux_config_body" \
    || fail_test "auxiliary _config lacks qemu_tools definition: $(cat "$aux_config_body")"
for dropped_line in '%not_identity 1' \
    '%_vendor conditional-vendor' \
    '%_vendor else-vendor' \
    '%_vendor arch-vendor'; do
    if grep -qxF "$dropped_line" "$aux_config_body"; then
        fail_test "auxiliary _config carries dropped macro $dropped_line: $(cat "$aux_config_body")"
    fi
done
# The modelled config strips leading whitespace, so the
# reduction reads indented outer conditionals and Macros
# sections the same way: identity under an indented
# %ifarch does not travel (the guard refuses before any
# PUT), an indented Macros section reduces to its
# identity, and an indented %endif closes its conditional
# so the identity after it travels.
printf '%s\n' \
    'Prefer: pkg' \
    '  %ifarch aarch64' \
    'Macros:' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor arch-vendor' \
    ':Macros' \
    '  %endif' > "$tmp/indented-ifarch.conf"
export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-indented-ifarch" "$HARNESS_DIR" \
    "$tmp/indented-ifarch.conf" x86_64 flatpak
bad_code=$?
set -e
unset PROVISION_AUX_RESULT
[ "$bad_code" -ne 0 ] \
    || fail_test "indented %ifarch identity provision succeeded"
grep -qF 'carries no suse_version identity' \
    "$tmp/prov-flatpak-indented-ifarch.out" \
    || fail_test "indented %ifarch failure is not the identity guard: $(cat "$tmp/prov-flatpak-indented-ifarch.out")"
[ ! -e "$tmp/prov-flatpak-indented-ifarch/count" ] \
    || fail_test "indented %ifarch provision sent requests before failing"
printf '%s\n' \
    'Prefer: pkg' \
    '  Macros:' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse' \
    '%not_identity 1' \
    '  :Macros' \
    'Prefer: after-macros' > "$tmp/indented-macros.conf"
export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-indented-macros" "$HARNESS_DIR" \
    "$tmp/indented-macros.conf" x86_64 flatpak
flatpak_code=$?
set -e
unset PROVISION_AUX_RESULT
[ "$flatpak_code" -eq 0 ] \
    || fail_test "indented Macros provision failed: $(cat "$tmp/prov-flatpak-indented-macros.out")"
aux_config_body="$(provision_body "$tmp/prov-flatpak-indented-macros" /source/buildcrab:stage2-flatpak-runtime/_config)" \
    || fail_test "indented Macros provision sent no auxiliary _config"
for identity_line in \
    'Macros:' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse' \
    ':Macros' \
    'Prefer: after-macros'; do
    grep -qxF "$identity_line" "$aux_config_body" \
        || fail_test "indented Macros auxiliary _config drops $identity_line: $(cat "$aux_config_body")"
done
if grep -qxF '%not_identity 1' "$aux_config_body"; then
    fail_test "indented Macros auxiliary _config carries %not_identity: $(cat "$aux_config_body")"
fi
printf '%s\n' \
    'Prefer: pkg' \
    '%ifarch aarch64' \
    'Macros:' \
    '%_vendor arch-vendor' \
    ':Macros' \
    '  %endif' \
    'Macros:' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse' \
    ':Macros' \
    'Prefer: after-endif' > "$tmp/indented-endif.conf"
export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-indented-endif" "$HARNESS_DIR" \
    "$tmp/indented-endif.conf" x86_64 flatpak
flatpak_code=$?
set -e
unset PROVISION_AUX_RESULT
[ "$flatpak_code" -eq 0 ] \
    || fail_test "indented %endif provision failed: $(cat "$tmp/prov-flatpak-indented-endif.out")"
aux_config_body="$(provision_body "$tmp/prov-flatpak-indented-endif" /source/buildcrab:stage2-flatpak-runtime/_config)" \
    || fail_test "indented %endif provision sent no auxiliary _config"
for identity_line in \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse' \
    'Prefer: after-endif'; do
    grep -qxF "$identity_line" "$aux_config_body" \
        || fail_test "indented %endif auxiliary _config drops $identity_line: $(cat "$aux_config_body")"
done
if grep -qxF '%_vendor arch-vendor' "$aux_config_body"; then
    fail_test "indented %endif auxiliary _config carries arch identity: $(cat "$aux_config_body")"
fi
# Identity inside a continuation body defines nothing:
# a non-identity macro (or %dnl) whose body spells the
# identity does not launder it into the auxiliary
# config, and a top-level continuation body does not
# satisfy the identity guard. Each refuses before any
# PUT. Identity after a dropped body still travels.
for continuation_case in non-identity dnl top-level \
        whitespace-after-backslash; do
    case "$continuation_case" in
        non-identity)
            printf '%s\n' \
                'Prefer: pkg' \
                'Macros:' \
                "%not_identity foo \\" \
                '%suse_version 1699' \
                '%is_opensuse 1' \
                '%_vendor suse' \
                ':Macros' > "$tmp/continuation.conf"
            ;;
        dnl)
            printf '%s\n' \
                'Prefer: pkg' \
                'Macros:' \
                "%dnl comment \\" \
                '%suse_version 1699' \
                '%is_opensuse 1' \
                '%_vendor suse' \
                ':Macros' > "$tmp/continuation.conf"
            ;;
        top-level)
            printf '%s\n' \
                'Prefer: pkg' \
                "%define foo bar \\" \
                '%suse_version 1699' \
                'Macros:' \
                '%is_opensuse 1' \
                '%_vendor suse' \
                ':Macros' > "$tmp/continuation.conf"
            ;;
        whitespace-after-backslash)
            # The fixture model strips trailing whitespace
            # before reading the continuation, so the
            # identity spelling on the next line is body,
            # in the reducer and the identity guard alike.
            printf '%s\n' \
                'Prefer: pkg' \
                'Macros:' \
                "%not_identity foo \\   " \
                '%suse_version 1699' \
                '%is_opensuse 1' \
                '%_vendor suse' \
                ':Macros' > "$tmp/continuation.conf"
            ;;
    esac
    export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
    set +e
    run_provision_stub_raw smoke "$flatpak_result" \
        "$tmp/prov-flatpak-continuation-$continuation_case" \
        "$HARNESS_DIR" "$tmp/continuation.conf" x86_64 flatpak
    bad_code=$?
    set -e
    unset PROVISION_AUX_RESULT
    [ "$bad_code" -ne 0 ] \
        || fail_test "$continuation_case continuation identity provision succeeded"
    grep -qF 'carries no suse_version identity' \
        "$tmp/prov-flatpak-continuation-$continuation_case.out" \
        || fail_test "$continuation_case continuation failure is not the identity guard: $(cat "$tmp/prov-flatpak-continuation-$continuation_case.out")"
    [ ! -e "$tmp/prov-flatpak-continuation-$continuation_case/count" ] \
        || fail_test "$continuation_case continuation provision sent requests before failing"
done
printf '%s\n' \
    'Prefer: pkg' \
    'Macros:' \
    "%not_identity foo \\" \
    'body-spelling-nothing' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse' \
    ':Macros' > "$tmp/continuation-after.conf"
export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-continuation-after" "$HARNESS_DIR" \
    "$tmp/continuation-after.conf" x86_64 flatpak
flatpak_code=$?
set -e
unset PROVISION_AUX_RESULT
[ "$flatpak_code" -eq 0 ] \
    || fail_test "identity after continuation provision failed: $(cat "$tmp/prov-flatpak-continuation-after.out")"
aux_config_body="$(provision_body "$tmp/prov-flatpak-continuation-after" /source/buildcrab:stage2-flatpak-runtime/_config)" \
    || fail_test "identity after continuation sent no auxiliary _config"
for identity_line in \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse'; do
    grep -qxF "$identity_line" "$aux_config_body" \
        || fail_test "auxiliary _config drops identity $identity_line after continuation: $(cat "$aux_config_body")"
done
if grep -qxF 'body-spelling-nothing' "$aux_config_body"; then
    fail_test "auxiliary _config carries continuation body: $(cat "$aux_config_body")"
fi
# A retained flatpak fixture whose auxiliary download
# failed transiently recovers inside the auxiliary
# wait: the wait requests the auxiliary recheck (and
# touches .changed), and only then do the runtime
# packages build. Without the request this polls to
# the payload deadline; the main-project recheck is
# skipped for flatpak and never names the auxiliary.
printf '%s' "<resultlist><result project='buildcrab:stage2-flatpak-runtime' repository='standard' arch='x86_64'><status package='org.freedesktop.Sdk-v24.08' code='blocked'><details>downloading 3 dod packages</details></status><status package='org.freedesktop.Platform-v24.08' code='blocked'><details>downloading 3 dod packages</details></status></result></resultlist>" \
    > "$tmp/prov-aux-live"
cp "$tmp/prov-aux-result" "$tmp/prov-aux-success"
export PROVISION_AUX_RESULT="$tmp/prov-aux-live"
export PROVISION_AUX_SUCCESS="$tmp/prov-aux-success"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-recheck" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 flatpak
flatpak_code=$?
set -e
unset PROVISION_AUX_RESULT PROVISION_AUX_SUCCESS
[ "$flatpak_code" -eq 0 ] \
    || fail_test "flatpak auxiliary recheck recovery failed: $(cat "$tmp/prov-flatpak-recheck.out")"
grep -qxF 'tee /srv/obs/dods/buildcrab-stage2-flatpak-runtime.recheck buildcrab:stage2-flatpak-runtime/standard' \
    "$tmp/prov-flatpak-recheck/podman.log" \
    || fail_test "auxiliary wait requested no auxiliary recheck: $(cat "$tmp/prov-flatpak-recheck/podman.log")"
grep -qxF 'touch /srv/obs/dods/.changed' \
    "$tmp/prov-flatpak-recheck/podman.log" \
    || fail_test "auxiliary wait touched no .changed"
# Factory-i586 provision stubbed end to end: the corpus
# builds i586, the kernel auxiliary builds x86_64 and
# exports to i586. The auxiliary result request filters
# to the auxiliary arch (x86_64, not the corpus i586),
# the stub kernel spec uploads to the auxiliary, and
# the uploaded auxiliary config carries the stock
# ExportFilter and omits the RegistryURL singleton in
# every spelling the case-insensitive buildconfig
# parser reads, so concatenation through the repository
# path cannot duplicate it beside the main config.
printf '%s' "<resultlist><result project='buildcrab:stage2-rpm-i586-kernel' repository='standard' arch='x86_64'><status package='kernel-obs-build' code='succeeded'/></result></resultlist>" \
    > "$tmp/prov-i586-aux-result"
i586_result="<resultlist><result project='buildcrab:stage2-rpm-i586' repository='standard' arch='i586'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
i586_run=0
for i586_spelling in 'RegistryURL' 'registryurl' '  RegistryUrl'; do
    i586_run=$((i586_run + 1))
    printf '%s\n' \
        'Prefer: pkg' \
        "$i586_spelling: https://registry.example.invalid" \
        'Macros:' \
        '%suse_version 1699' \
        '%is_opensuse 1' \
        '%_vendor suse' \
        ':Macros' > "$tmp/i586-tumbleweed.conf"
    export PROVISION_AUX_RESULT="$tmp/prov-i586-aux-result"
    set +e
    run_provision_stub_raw smoke "$i586_result" \
        "$tmp/prov-i586-$i586_run" "$HARNESS_DIR" \
        "$tmp/i586-tumbleweed.conf" i586 rpm factory-i586
    i586_code=$?
    set -e
    unset PROVISION_AUX_RESULT
    [ "$i586_code" -eq 0 ] \
        || fail_test "stubbed factory-i586 provision ($i586_spelling) failed: $(cat "$tmp/prov-i586-$i586_run.out")"
    i586_aux_config="$(provision_body "$tmp/prov-i586-$i586_run" /source/buildcrab:stage2-rpm-i586-kernel/_config)" \
        || fail_test "factory-i586 provision sent no auxiliary _config"
    if grep -qi '^[[:space:]]*registryurl:' "$i586_aux_config"; then
        fail_test "auxiliary _config carries the RegistryURL singleton ($i586_spelling): $(cat "$i586_aux_config")"
    fi
    grep -qxF 'ExportFilter: ^kernel-obs-build.*\.x86_64.rpm$ . i586' \
            "$i586_aux_config" \
        || fail_test "auxiliary _config lacks the kernel ExportFilter: $(cat "$i586_aux_config")"
    # The reduction retains the choice resolution and
    # the fixture identity whole: a config reduced to
    # only the appended ExportFilter must not pass.
    for retained_line in \
        'Prefer: pkg' \
        '%suse_version 1699' \
        '%is_opensuse 1' \
        '%_vendor suse'; do
        grep -qxF "$retained_line" "$i586_aux_config" \
            || fail_test "auxiliary _config drops $retained_line ($i586_spelling): $(cat "$i586_aux_config")"
    done
done
grep -rqxF 'http://127.0.0.1:9/build/buildcrab:stage2-rpm-i586-kernel/_result?repository=standard&arch=x86_64' \
        "$tmp/prov-i586-$i586_run" --include='*.url' \
    || fail_test "factory-i586 auxiliary result request does not filter to the x86_64 auxiliary arch"
i586_aux_meta="$(provision_body "$tmp/prov-i586-$i586_run" /source/buildcrab:stage2-rpm-i586-kernel/_meta)" \
    || fail_test "factory-i586 provision sent no auxiliary _meta"
grep -q '<download arch="x86_64" url="https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/"' \
        "$i586_aux_meta" \
    || fail_test "kernel auxiliary _meta download is not the x86_64 Tumbleweed repository: $(cat "$i586_aux_meta")"
grep -q '<arch>x86_64</arch>' "$i586_aux_meta" \
    || fail_test "kernel auxiliary _meta lacks the x86_64 build arch: $(cat "$i586_aux_meta")"
grep -q '<arch>i586</arch>' "$i586_aux_meta" \
    || fail_test "kernel auxiliary _meta lacks the i586 export arch: $(cat "$i586_aux_meta")"
i586_kernel_spec="$(provision_body "$tmp/prov-i586-$i586_run" /source/buildcrab:stage2-rpm-i586-kernel/kernel-obs-build/kernel-obs-build.spec)" \
    || fail_test "factory-i586 provision sent no stub kernel spec to the auxiliary"
cmp "$HARNESS_DIR/corpus/kernel/kernel-obs-build.spec" \
        "$i586_kernel_spec" \
    || fail_test "stub kernel spec body differs from the corpus spec"
i586_meta="$(provision_body "$tmp/prov-i586-$i586_run" /source/buildcrab:stage2-rpm-i586/_meta)" \
    || fail_test "factory-i586 provision sent no project _meta"
grep -q '<path project="buildcrab:stage2-rpm-i586-kernel" repository="standard"/>' \
        "$i586_meta" \
    || fail_test "factory-i586 _meta does not path to the kernel auxiliary: $(cat "$i586_meta")"
grep -q '<download arch="i586" url="https://downloadcontentcdn.opensuse.org/ports/i586/tumbleweed/repo/oss/"' \
        "$i586_meta" \
    || fail_test "factory-i586 _meta download is not the i586 ports repository: $(cat "$i586_meta")"
grep -q '<arch>i586</arch>' "$i586_meta" \
    || fail_test "factory-i586 _meta lacks the i586 arch: $(cat "$i586_meta")"
i586_config="$(provision_body "$tmp/prov-i586-$i586_run" /source/buildcrab:stage2-rpm-i586/_config)" \
    || fail_test "factory-i586 provision sent no _config"
cmp "$tmp/i586-tumbleweed.conf" "$i586_config" \
    || fail_test "factory-i586 _config is not the Tumbleweed config"
# RegistryURL drops as a whole logical directive: a
# continued RegistryURL leaves no body behind, and a
# continuation body spelling RegistryURL: under another
# directive is that directive's body and stays.
printf '%s\n' \
    'Prefer: pkg' \
    "%define foo bar \\" \
    'RegistryURL: body-of-define' \
    "RegistryURL: https://registry.example.invalid \\" \
    'continued-registry-body' \
    'Macros:' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse' \
    ':Macros' > "$tmp/i586-continued.conf"
export PROVISION_AUX_RESULT="$tmp/prov-i586-aux-result"
set +e
run_provision_stub_raw smoke "$i586_result" \
    "$tmp/prov-i586-continued" "$HARNESS_DIR" \
    "$tmp/i586-continued.conf" i586 rpm factory-i586
i586_code=$?
set -e
unset PROVISION_AUX_RESULT
[ "$i586_code" -eq 0 ] \
    || fail_test "stubbed factory-i586 continued provision failed: $(cat "$tmp/prov-i586-continued.out")"
i586_aux_config="$(provision_body "$tmp/prov-i586-continued" /source/buildcrab:stage2-rpm-i586-kernel/_config)" \
    || fail_test "continued factory-i586 provision sent no auxiliary _config"
grep -qxF "%define foo bar \\" "$i586_aux_config" \
    || fail_test "auxiliary _config drops the continued define: $(cat "$i586_aux_config")"
grep -qxF 'RegistryURL: body-of-define' "$i586_aux_config" \
    || fail_test "auxiliary _config strips a continuation body spelling RegistryURL: $(cat "$i586_aux_config")"
if grep -qF 'continued-registry-body' "$i586_aux_config"; then
    fail_test "auxiliary _config keeps a continued RegistryURL body: $(cat "$i586_aux_config")"
fi
if grep -qF 'registry.example.invalid' "$i586_aux_config"; then
    fail_test "auxiliary _config keeps the continued RegistryURL: $(cat "$i586_aux_config")"
fi
for retained_line in \
    'Prefer: pkg' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse' \
    'ExportFilter: ^kernel-obs-build.*\.x86_64.rpm$ . i586'; do
    grep -qxF "$retained_line" "$i586_aux_config" \
        || fail_test "continued auxiliary _config drops $retained_line: $(cat "$i586_aux_config")"
done
# The RegistryURL strip is the factory-i586 kernel
# auxiliary's alone: a top-level RegistryURL supplied to
# a non-i586 auxiliary (flatpak) survives whole in the
# uploaded config, continuation body included, and no
# kernel ExportFilter is appended beside it. Unconditional
# stripping fails here.
printf '%s\n' \
    'Prefer: pkg' \
    "RegistryURL: https://registry.example.invalid \\" \
    'continued-registry-body' \
    'Macros:' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse' \
    ':Macros' > "$tmp/flatpak-registryurl.conf"
export PROVISION_AUX_RESULT="$tmp/prov-aux-result"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-registryurl" "$HARNESS_DIR" \
    "$tmp/flatpak-registryurl.conf" x86_64 flatpak
flatpak_code=$?
set -e
unset PROVISION_AUX_RESULT
[ "$flatpak_code" -eq 0 ] \
    || fail_test "stubbed flatpak RegistryURL provision failed: $(cat "$tmp/prov-flatpak-registryurl.out")"
aux_config_body="$(provision_body "$tmp/prov-flatpak-registryurl" /source/buildcrab:stage2-flatpak-runtime/_config)" \
    || fail_test "flatpak RegistryURL provision sent no auxiliary _config"
for retained_line in \
    'Prefer: pkg' \
    "RegistryURL: https://registry.example.invalid \\" \
    'continued-registry-body' \
    '%suse_version 1699' \
    '%is_opensuse 1' \
    '%_vendor suse'; do
    grep -qxF "$retained_line" "$aux_config_body" \
        || fail_test "flatpak auxiliary _config drops $retained_line: $(cat "$aux_config_body")"
done
if grep -q '^ExportFilter:' "$aux_config_body"; then
    fail_test "flatpak auxiliary _config carries the kernel ExportFilter: $(cat "$aux_config_body")"
fi
# A retained kernel auxiliary whose download failed
# transiently recovers inside the auxiliary wait: the
# wait requests the kernel auxiliary recheck (and
# touches .changed), and only then does the stub kernel
# build, as the flatpak recovery case proves for its
# auxiliary.
printf '%s' "<resultlist><result project='buildcrab:stage2-rpm-i586-kernel' repository='standard' arch='x86_64'><status package='kernel-obs-build' code='blocked'><details>downloading 3 dod packages</details></status></result></resultlist>" \
    > "$tmp/prov-i586-aux-live"
export PROVISION_AUX_RESULT="$tmp/prov-i586-aux-live"
export PROVISION_AUX_SUCCESS="$tmp/prov-i586-aux-result"
set +e
run_provision_stub_raw smoke "$i586_result" \
    "$tmp/prov-i586-recheck" "$HARNESS_DIR" \
    "$tmp/i586-tumbleweed.conf" i586 rpm factory-i586
i586_code=$?
set -e
unset PROVISION_AUX_RESULT PROVISION_AUX_SUCCESS
[ "$i586_code" -eq 0 ] \
    || fail_test "kernel auxiliary recheck recovery failed: $(cat "$tmp/prov-i586-recheck.out")"
grep -qxF 'tee /srv/obs/dods/buildcrab-stage2-rpm-i586-kernel.recheck buildcrab:stage2-rpm-i586-kernel/standard' \
    "$tmp/prov-i586-recheck/podman.log" \
    || fail_test "auxiliary wait requested no kernel recheck: $(cat "$tmp/prov-i586-recheck/podman.log")"
grep -qxF 'touch /srv/obs/dods/.changed' \
    "$tmp/prov-i586-recheck/podman.log" \
    || fail_test "kernel auxiliary wait touched no .changed"
# The modelled host is the stub's, not the suite's: a
# foreign host refuses the i586 fixture by name before
# any request, on whatever machine runs the suite.
export PROVISION_HOST_ARCH=aarch64
export PROVISION_AUX_RESULT="$tmp/prov-i586-aux-result"
set +e
run_provision_stub_raw smoke "$i586_result" \
    "$tmp/prov-i586-foreign-host" "$HARNESS_DIR" \
    "$tmp/i586-tumbleweed.conf" i586 rpm factory-i586
i586_code=$?
set -e
unset PROVISION_HOST_ARCH PROVISION_AUX_RESULT
[ "$i586_code" -ne 0 ] \
    || fail_test "factory-i586 provision accepted an aarch64 host"
grep -qF 'i586 fixture requires an x86_64 host (host is aarch64)' \
    "$tmp/prov-i586-foreign-host.out" \
    || fail_test "foreign-host refusal unnamed: $(cat "$tmp/prov-i586-foreign-host.out")"
[ ! -e "$tmp/prov-i586-foreign-host/count" ] \
    || fail_test "foreign-host provision sent requests before refusing"
# The arch auxiliary (extra repository) has no packages
# to wait on, so its recheck rides the main waits: a
# stubbed arch provision requests both projects.
arch_result="<resultlist><result project='buildcrab:stage2-arch' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
set +e
run_provision_stub_raw smoke "$arch_result" \
    "$tmp/prov-arch" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 arch
arch_code=$?
set -e
[ "$arch_code" -eq 0 ] \
    || fail_test "stubbed arch provision failed: $(cat "$tmp/prov-arch.out")"
grep -qxF 'tee /srv/obs/dods/buildcrab-stage2-arch-extra.recheck buildcrab:stage2-arch-extra/standard' \
    "$tmp/prov-arch/podman.log" \
    || fail_test "arch provision requested no auxiliary recheck: $(cat "$tmp/prov-arch/podman.log")"
grep -qxF 'tee /srv/obs/dods/buildcrab-stage2-arch.recheck buildcrab:stage2-arch/standard' \
    "$tmp/prov-arch/podman.log" \
    || fail_test "arch provision requested no main recheck"
grep -qxF 'touch /srv/obs/dods/.changed' \
    "$tmp/prov-arch/podman.log" \
    || fail_test "arch provision touched no .changed"
# Apk provision: the download element and the uploaded
# _config name the same Alpine release and arch, from the
# effective config. A matching single RepoURL provisions;
# a divergent DOD_URL, an override config naming another
# release than the claimed v3.20 entry, and a fixture
# arch the RepoURL does not end in each refuse, never
# silently mix or provision another release's evidence.
apk_result="<resultlist><result project='buildcrab:stage2-apk' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
unset DOD_URL FIXTURE_CONF
set +e
run_provision_stub_raw smoke "$apk_result" \
    "$tmp/prov-apk" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 apk
apk_code=$?
set -e
[ "$apk_code" -eq 0 ] \
    || fail_test "stubbed apk provision failed: $(cat "$tmp/prov-apk.out")"
apk_meta_body="$(provision_body "$tmp/prov-apk" \
    /source/buildcrab:stage2-apk/_meta)" \
    || fail_test "apk provision sent no project _meta"
grep -qF 'url="https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/"' \
    "$apk_meta_body" \
    || fail_test "apk download element is not the config RepoURL: $(cat "$apk_meta_body")"
apk_config_body="$(provision_body "$tmp/prov-apk" \
    /source/buildcrab:stage2-apk/_config)" \
    || fail_test "apk provision sent no _config"
cmp "$HARNESS_DIR/corpus/apk.conf" "$apk_config_body" \
    || fail_test "apk _config is not the corpus apk.conf"
# Full tier uploads the extra install hook beside its
# APKBUILD, so the dual-run evidence exercises scripts.
apk_full_result="<resultlist><result project='buildcrab:stage2-apk' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-extra' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
set +e
run_provision_stub_raw full "$apk_full_result" \
    "$tmp/prov-apk-full" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 apk
apk_code=$?
set -e
[ "$apk_code" -eq 0 ] \
    || fail_test "stubbed apk full provision failed: $(cat "$tmp/prov-apk-full.out")"
hook_body="$(provision_body "$tmp/prov-apk-full" \
    /source/buildcrab:stage2-apk/buildcrab-extra/buildcrab-extra.post-install)" \
    || fail_test "apk full provision sent no extra install hook"
cmp "$HARNESS_DIR/corpus/apk/buildcrab-extra/buildcrab-extra.post-install" \
    "$hook_body" \
    || fail_test "apk extra install hook body differs from the corpus file"
# A divergent DOD_URL override refuses before any request.
export DOD_URL="https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64/"
set +e
run_provision_stub_raw smoke "$apk_result" \
    "$tmp/prov-apk-divergent" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 apk
apk_code=$?
set -e
unset DOD_URL
[ "$apk_code" -ne 0 ] \
    || fail_test "apk provision accepted a divergent DOD_URL"
grep -q "DOD_URL diverges" "$tmp/prov-apk-divergent.out" \
    || fail_test "divergent DOD_URL refusal unnamed: $(cat "$tmp/prov-apk-divergent.out")"
[ ! -e "$tmp/prov-apk-divergent/count" ] \
    || fail_test "divergent DOD_URL provision sent requests before failing"
# An override config naming another release refuses
# before any request: the claimed apk entry pins Alpine
# v3.20 (validate_fixture_config_identity), so pairing
# the v3.21 RepoURL with its own upload would provision
# another release's evidence under the claimed entry.
sed 's|/v3.20/|/v3.21/|' "$HARNESS_DIR/corpus/apk.conf" \
    > "$tmp/apk-v321.conf"
export FIXTURE_CONF="$tmp/apk-v321.conf"
set +e
run_provision_stub_raw smoke "$apk_result" \
    "$tmp/prov-apk-conf" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" x86_64 apk
apk_code=$?
set -e
unset FIXTURE_CONF
[ "$apk_code" -ne 0 ] \
    || fail_test "apk provision accepted an override config naming another release"
grep -qF 'DOD_URL does not name the apk fixture repository (/v3.20/main/x86_64/)' \
    "$tmp/prov-apk-conf.out" \
    || fail_test "apk override-conf refusal unnamed: $(cat "$tmp/prov-apk-conf.out")"
[ ! -e "$tmp/prov-apk-conf/count" ] \
    || fail_test "apk override-conf provision sent requests before failing"
# A fixture arch the repository identity does not name
# refuses before any request: apk through the exact
# repository segment, arch through the claimed-entry
# guard.
set +e
run_provision_stub_raw smoke "$apk_result" \
    "$tmp/prov-apk-arch" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" aarch64 apk
apk_code=$?
set -e
[ "$apk_code" -ne 0 ] \
    || fail_test "apk provision accepted FIXTURE_ARCH=aarch64 against an x86_64 RepoURL"
grep -qF 'DOD_URL does not name the apk fixture repository (/v3.20/main/aarch64/)' \
    "$tmp/prov-apk-arch.out" \
    || fail_test "apk arch mismatch refusal unnamed: $(cat "$tmp/prov-apk-arch.out")"
[ ! -e "$tmp/prov-apk-arch/count" ] \
    || fail_test "apk arch mismatch provision sent requests before failing"
set +e
run_provision_stub_raw smoke "$arch_result" \
    "$tmp/prov-arch-arch" "$HARNESS_DIR" \
    "$tmp/tumbleweed.conf" aarch64 arch
apk_code=$?
set -e
[ "$apk_code" -ne 0 ] \
    || fail_test "arch provision accepted FIXTURE_ARCH=aarch64 against x86_64 repositories"
grep -qF 'FIXTURE_ARCH aarch64 is not the claimed arch entry arch x86_64' \
    "$tmp/prov-arch-arch.out" \
    || fail_test "arch arch mismatch refusal unnamed: $(cat "$tmp/prov-arch-arch.out")"
# A missing runtime spec fails before any PUT, naming
# its path: the auxiliary project and config must not
# be written first.
mkdir -p "$tmp/prov-flatpak-harness/corpus/flatpak/runtime"
cp "$HARNESS_DIR/provision-fixture.sh" \
    "$HARNESS_DIR/corpus.sh" "$HARNESS_DIR/budget.sh" \
    "$HARNESS_DIR/obs_model.py" \
    "$HARNESS_DIR/fixture_model.py" \
    "$tmp/prov-flatpak-harness/"
cp "$HARNESS_DIR/corpus/flatpak.conf" \
    "$tmp/prov-flatpak-harness/corpus/"
cp -R "$HARNESS_DIR/corpus/flatpak/buildcrab-hello" \
    "$HARNESS_DIR/corpus/flatpak/buildcrab-failing" \
    "$HARNESS_DIR/corpus/flatpak/buildcrab-unresolvable" \
    "$tmp/prov-flatpak-harness/corpus/flatpak/"
cp "$HARNESS_DIR/corpus/flatpak/runtime/org.freedesktop.Sdk-v24.08.spec" \
    "$tmp/prov-flatpak-harness/corpus/flatpak/runtime/"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-missing" "$tmp/prov-flatpak-harness" \
    "$tmp/tumbleweed.conf" x86_64 flatpak
bad_code=$?
set -e
[ "$bad_code" -ne 0 ] \
    || fail_test "missing runtime spec provision succeeded"
grep -qF \
    "$tmp/prov-flatpak-harness/corpus/flatpak/runtime/org.freedesktop.Platform-v24.08.spec" \
    "$tmp/prov-flatpak-missing.out" \
    || fail_test "missing runtime spec failure does not name its path: $(cat "$tmp/prov-flatpak-missing.out")"
[ ! -e "$tmp/prov-flatpak-missing/count" ] \
    || fail_test "missing runtime spec provision sent requests before failing"
# An unmatched Macros: in the Tumbleweed source drops
# the rest of the auxiliary reduction: it refuses
# before any PUT, naming the source config and the
# validator's problem. A modelled directive beside the
# unclosed section is that problem, never a config
# carrying no modelled directive.
printf 'Prefer: pkg\nMacros:\n' \
    > "$tmp/unmatched-macros.conf"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-macros" "$HARNESS_DIR" \
    "$tmp/unmatched-macros.conf" x86_64 flatpak
bad_code=$?
set -e
[ "$bad_code" -ne 0 ] \
    || fail_test "unmatched Macros provision succeeded"
grep -qF "$tmp/unmatched-macros.conf" \
    "$tmp/prov-flatpak-macros.out" \
    || fail_test "unmatched Macros failure does not name the source: $(cat "$tmp/prov-flatpak-macros.out")"
grep -qF 'config Macros section is not closed' \
    "$tmp/prov-flatpak-macros.out" \
    || fail_test "unmatched Macros failure does not name the problem: $(cat "$tmp/prov-flatpak-macros.out")"
if grep -q 'carries no modelled directive' \
        "$tmp/prov-flatpak-macros.out"; then
    fail_test "unmatched Macros failure misreports a modelled directive as absent"
fi
[ ! -e "$tmp/prov-flatpak-macros/count" ] \
    || fail_test "unmatched Macros provision sent requests before failing"
# A config that cannot be read as UTF-8 is a read
# failure, distinct from a config the model refuses.
printf 'Prefer: pkg\n\377\n' > "$tmp/utf8-tumbleweed.conf"
set +e
run_provision_stub_raw smoke "$flatpak_result" \
    "$tmp/prov-flatpak-utf8" "$HARNESS_DIR" \
    "$tmp/utf8-tumbleweed.conf" x86_64 flatpak
bad_code=$?
set -e
[ "$bad_code" -ne 0 ] \
    || fail_test "invalid UTF-8 config provision succeeded"
grep -qF "$tmp/utf8-tumbleweed.conf" \
    "$tmp/prov-flatpak-utf8.out" \
    || fail_test "invalid UTF-8 failure does not name the source: $(cat "$tmp/prov-flatpak-utf8.out")"
grep -q 'could not be read' "$tmp/prov-flatpak-utf8.out" \
    || fail_test "invalid UTF-8 failure is not a read failure: $(cat "$tmp/prov-flatpak-utf8.out")"
if grep -q 'is not a modelled project config' \
        "$tmp/prov-flatpak-utf8.out"; then
    fail_test "invalid UTF-8 failure reported as a modelled-config refusal"
fi
[ ! -e "$tmp/prov-flatpak-utf8/count" ] \
    || fail_test "invalid UTF-8 provision sent requests before failing"
# A flavor identity without a usable _multibuild
# declaration must fail before any PUT, naming the
# path: uploading the base spec and changes and
# continuing would test a build identity that was
# never declared. Missing, a directory, an unreadable
# file, an empty file, and a declaration of another
# flavor are all that failure.
mkdir -p "$tmp/prov-missing-harness"
cp "$HARNESS_DIR/provision-fixture.sh" \
    "$HARNESS_DIR/corpus.sh" "$HARNESS_DIR/budget.sh" \
    "$HARNESS_DIR/obs_model.py" \
    "$HARNESS_DIR/fixture_model.py" \
    "$HARNESS_DIR"/*.spec "$HARNESS_DIR"/*.changes \
    "$tmp/prov-missing-harness/"
mkdir -p "$tmp/prov-missing-harness/corpus"
cp -R "$HARNESS_DIR/corpus/baselibs" \
    "$HARNESS_DIR/corpus/modulemd" \
    "$tmp/prov-missing-harness/corpus/"
for bad_case in missing directory wrong-flavor empty unreadable; do
    case "$bad_case" in
        missing) ;;
        directory)
            mkdir "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
            ;;
        wrong-flavor)
            rmdir "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
            printf '<multibuild>\n  <flavor>other</flavor>\n</multibuild>\n' \
                > "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
            ;;
        empty)
            : > "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
            ;;
        unreadable)
            # Root reads regardless of mode bits.
            [ "$(id -u)" -ne 0 ] || continue
            cp "$HARNESS_DIR/buildcrab-flavor.multibuild" \
                "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
            chmod 000 \
                "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
            ;;
    esac
    set +e
    run_provision_stub_raw full "$full_result" \
        "$tmp/prov-$bad_case" "$tmp/prov-missing-harness"
    bad_code=$?
    set -e
    [ "$bad_code" -ne 0 ] \
        || fail_test "$bad_case _multibuild provision succeeded"
    grep -qF \
        "$tmp/prov-missing-harness/buildcrab-flavor.multibuild" \
        "$tmp/prov-$bad_case.out" \
        || fail_test "$bad_case _multibuild failure does not name its path: $(cat "$tmp/prov-$bad_case.out")"
    [ ! -e "$tmp/prov-$bad_case/count" ] \
        || fail_test "$bad_case _multibuild provision sent requests before failing"
done
# The project config is a fixture file too: a missing
# Tumbleweed config fails before the project _meta PUT,
# naming its path, never after partial provisioning.
set +e
run_provision_stub_raw full "$full_result" \
    "$tmp/prov-missing-config" "$HARNESS_DIR" \
    "$tmp/no-such-tumbleweed.conf"
bad_code=$?
set -e
[ "$bad_code" -ne 0 ] \
    || fail_test "missing Tumbleweed config provision succeeded"
grep -qF "$tmp/no-such-tumbleweed.conf" \
    "$tmp/prov-missing-config.out" \
    || fail_test "missing config failure does not name its path: $(cat "$tmp/prov-missing-config.out")"
[ ! -e "$tmp/prov-missing-config/count" ] \
    || fail_test "missing config provision sent requests before failing"
# Empty uploaded fixture files are the same failure:
# an empty config, spec, or changes must fail pre-PUT
# naming its path, never upload and fail late in the
# waits. A _multibuild beside a base package is
# uploaded, so it is validated too: malformed content
# and a directory both fail pre-PUT. The shared XML
# model is required on the smoke tier as well, where
# no flavor identity imports it during preflight.
rm -f "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
cp "$HARNESS_DIR/buildcrab-flavor.multibuild" \
    "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
: > "$tmp/empty-tumbleweed.conf"
for empty_case in config spec changes; do
    case "$empty_case" in
        config)
            empty_path="$tmp/empty-tumbleweed.conf"
            empty_harness="$HARNESS_DIR"
            empty_conf="$tmp/empty-tumbleweed.conf"
            ;;
        spec|changes)
            empty_path="$tmp/prov-missing-harness/buildcrab-hello.$empty_case"
            : > "$empty_path"
            empty_harness="$tmp/prov-missing-harness"
            empty_conf="$tmp/tumbleweed.conf"
            ;;
    esac
    set +e
    run_provision_stub_raw full "$full_result" \
        "$tmp/prov-empty-$empty_case" "$empty_harness" \
        "$empty_conf"
    bad_code=$?
    set -e
    [ "$bad_code" -ne 0 ] \
        || fail_test "empty $empty_case provision succeeded"
    grep -qF "$empty_path" "$tmp/prov-empty-$empty_case.out" \
        || fail_test "empty $empty_case failure does not name its path: $(cat "$tmp/prov-empty-$empty_case.out")"
    [ ! -e "$tmp/prov-empty-$empty_case/count" ] \
        || fail_test "empty $empty_case provision sent requests before failing"
    if [ "$empty_case" != config ]; then
        cp "$HARNESS_DIR/buildcrab-hello.$empty_case" "$empty_path"
    fi
done
for base_case in malformed directory; do
    case "$base_case" in
        malformed)
            printf 'not xml\n' \
                > "$tmp/prov-missing-harness/buildcrab-hello.multibuild"
            ;;
        directory)
            rm "$tmp/prov-missing-harness/buildcrab-hello.multibuild"
            mkdir "$tmp/prov-missing-harness/buildcrab-hello.multibuild"
            ;;
    esac
    set +e
    run_provision_stub_raw full "$full_result" \
        "$tmp/prov-base-$base_case" "$tmp/prov-missing-harness"
    bad_code=$?
    set -e
    [ "$bad_code" -ne 0 ] \
        || fail_test "base $base_case _multibuild provision succeeded"
    grep -qF \
        "$tmp/prov-missing-harness/buildcrab-hello.multibuild" \
        "$tmp/prov-base-$base_case.out" \
        || fail_test "base $base_case _multibuild failure does not name its path: $(cat "$tmp/prov-base-$base_case.out")"
    [ ! -e "$tmp/prov-base-$base_case/count" ] \
        || fail_test "base $base_case _multibuild provision sent requests before failing"
done
rmdir "$tmp/prov-missing-harness/buildcrab-hello.multibuild"
mv "$tmp/prov-missing-harness/obs_model.py" \
    "$tmp/prov-missing-harness/obs_model.py.hidden"
set +e
run_provision_stub_raw smoke "$smoke_result" \
    "$tmp/prov-missing-model" "$tmp/prov-missing-harness"
bad_code=$?
set -e
mv "$tmp/prov-missing-harness/obs_model.py.hidden" \
    "$tmp/prov-missing-harness/obs_model.py"
[ "$bad_code" -ne 0 ] \
    || fail_test "missing obs_model smoke provision succeeded"
grep -qF "$tmp/prov-missing-harness/obs_model.py" \
    "$tmp/prov-missing-model.out" \
    || fail_test "missing obs_model failure does not name its path: $(cat "$tmp/prov-missing-model.out")"
[ ! -e "$tmp/prov-missing-model/count" ] \
    || fail_test "missing obs_model provision sent requests before failing"
# Whitespace-only fixture files and an importable but
# wrong-content model are the empty-equivalent forms:
# both must fail pre-PUT naming the path, on the tier
# that would otherwise upload or import them first.
printf ' \n\t\n' > "$tmp/whitespace-tumbleweed.conf"
for ws_case in config spec changes; do
    case "$ws_case" in
        config)
            ws_path="$tmp/whitespace-tumbleweed.conf"
            ws_harness="$HARNESS_DIR"
            ws_conf="$tmp/whitespace-tumbleweed.conf"
            ;;
        spec|changes)
            ws_path="$tmp/prov-missing-harness/buildcrab-hello.$ws_case"
            printf ' \n\t\n' > "$ws_path"
            ws_harness="$tmp/prov-missing-harness"
            ws_conf="$tmp/tumbleweed.conf"
            ;;
    esac
    set +e
    run_provision_stub_raw full "$full_result" \
        "$tmp/prov-whitespace-$ws_case" "$ws_harness" \
        "$ws_conf"
    bad_code=$?
    set -e
    [ "$bad_code" -ne 0 ] \
        || fail_test "whitespace-only $ws_case provision succeeded"
    grep -qF "$ws_path" "$tmp/prov-whitespace-$ws_case.out" \
        || fail_test "whitespace-only $ws_case failure does not name its path: $(cat "$tmp/prov-whitespace-$ws_case.out")"
    [ ! -e "$tmp/prov-whitespace-$ws_case/count" ] \
        || fail_test "whitespace-only $ws_case provision sent requests before failing"
    if [ "$ws_case" != config ]; then
        cp "$HARNESS_DIR/buildcrab-hello.$ws_case" "$ws_path"
    fi
done
cp "$tmp/prov-missing-harness/obs_model.py" \
    "$tmp/prov-missing-harness/obs_model.py.orig"
printf '# not the harness model\n' \
    > "$tmp/prov-missing-harness/obs_model.py"
set +e
run_provision_stub_raw smoke "$smoke_result" \
    "$tmp/prov-wrong-model" "$tmp/prov-missing-harness"
bad_code=$?
set -e
mv "$tmp/prov-missing-harness/obs_model.py.orig" \
    "$tmp/prov-missing-harness/obs_model.py"
[ "$bad_code" -ne 0 ] \
    || fail_test "wrong-content obs_model smoke provision succeeded"
grep -qF "$tmp/prov-missing-harness/obs_model.py" \
    "$tmp/prov-wrong-model.out" \
    || fail_test "wrong-content obs_model failure does not name its path: $(cat "$tmp/prov-wrong-model.out")"
[ ! -e "$tmp/prov-wrong-model/count" ] \
    || fail_test "wrong-content obs_model provision sent requests before failing"
# Exact identity, not presence, modelled whole by the
# shared fixture validator: an extra or duplicate
# declared flavor, a declaration beside a base package,
# unmodelled _multibuild constructs, a spec naming
# another package (simply, conditionally in %if or
# macro-expansion spelling, duplicated, or in a
# section), a macro-conditional Release, lua/shell/
# include constructs that must refuse before rpmspec
# executes them (marker files prove no execution), a
# Name-only spec, garbage or
# invalid-dated bodyless changes, a comment-only or
# garbage-directive config, an unmodelled fixture arch,
# a model whose parsers accept everything, an inverse
# model that refuses everything, an arch set widened
# with banana/src or collapsed to a string, and a stub
# fixture validator all fail pre-PUT naming the path,
# with zero requests sent.
for exact_case in extra-flavor duplicate-flavor junk-multibuild \
        base-declaration wrong-name garbage-changes \
        comment-config bad-arch stub-model conditional-name \
        duplicate-name lowercase-name section-name \
        name-only-spec macro-conditional-name \
        macro-conditional-release lua-summary \
        shell-summary include-spec expand-conditional \
        global-deferred-lua nobrace-conditional \
        garbage-config invalid-changes inverse-model \
        banana-arches-model string-arches-model \
        stub-fixture-model; do
    exact_path="$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
    exact_conf="$tmp/tumbleweed.conf"
    exact_arch=x86_64
    case "$exact_case" in
        extra-flavor)
            printf '<multibuild>\n  <flavor>extra</flavor>\n  <flavor>sneaky</flavor>\n</multibuild>\n' \
                > "$exact_path"
            ;;
        duplicate-flavor)
            printf '<multibuild>\n  <flavor>extra</flavor>\n  <flavor>extra</flavor>\n</multibuild>\n' \
                > "$exact_path"
            ;;
        junk-multibuild)
            printf '<multibuild>junk<flavor>extra</flavor><bogus/></multibuild>\n' \
                > "$exact_path"
            ;;
        base-declaration)
            cp "$HARNESS_DIR/buildcrab-flavor.multibuild" "$exact_path"
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.multibuild"
            printf '<multibuild>\n  <flavor>sneaky</flavor>\n</multibuild>\n' \
                > "$exact_path"
            ;;
        wrong-name)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: other-package\nVersion: 1.0\n' > "$exact_path"
            ;;
        garbage-changes)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.changes"
            printf 'garbage\n' > "$exact_path"
            ;;
        comment-config)
            exact_path="$tmp/comment-tumbleweed.conf"
            printf '# only a comment\n' > "$exact_path"
            exact_conf="$exact_path"
            ;;
        bad-arch)
            # The identity diagnostic names the calling
            # entry point, not corpus.sh.
            exact_path="$tmp/prov-missing-harness/provision-fixture.sh"
            exact_arch=banana
            ;;
        stub-model)
            exact_path="$tmp/prov-missing-harness/obs_model.py"
            cp "$exact_path" "$exact_path.orig"
            printf '%s\n' 'ARCHES = {"x86_64"}' \
                'def parse_xml_document(data):' \
                '    return (object(), None)' \
                'def dod_waiting(root, packages, expect, allowed=()):' \
                '    return []' \
                'def buildinfo_modelled(root, expect):' \
                '    return True' > "$exact_path"
            ;;
        conditional-name)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf '%%if 0\nName: buildcrab-hello\n%%endif\nName: other-package\nVersion: 1.0\nRelease: 1\nSummary: x\n\n%%description\nx\n' \
                > "$exact_path"
            ;;
        duplicate-name)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello\nName: other-package\nVersion: 1.0\nRelease: 1\nSummary: x\n\n%%description\nx\n' \
                > "$exact_path"
            ;;
        lowercase-name)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello\nname: other-package\nVersion: 1.0\nRelease: 1\nSummary: x\nLicense: MIT\n\n%%description\nx\n' \
                > "$exact_path"
            ;;
        section-name)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello\nVersion: 1.0\nRelease: 1\nSummary: x\n\n%%description\nName: other-package\n' \
                > "$exact_path"
            ;;
        name-only-spec)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello\n' > "$exact_path"
            ;;
        macro-conditional-name)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: %%{!?obs:buildcrab-hello}%%{?obs:other}\nVersion: 1.0\nRelease: 1\nSummary: x\nLicense: MIT\n\n%%description\nx\n' \
                > "$exact_path"
            ;;
        macro-conditional-release)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello\nVersion: 1.0\nRelease: 1%%{?dist}\nSummary: x\nLicense: MIT\n\n%%description\nx\n' \
                > "$exact_path"
            ;;
        lua-summary)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello\nVersion: 1.0\nRelease: 1\nSummary: %%{lua:os.execute("touch %s");print("x")}\nLicense: MIT\n\n%%description\nx\n' \
                "$tmp/lua-marker" > "$exact_path"
            ;;
        shell-summary)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello\nVersion: 1.0\nRelease: 1\nSummary: %%(touch %s; echo x)\nLicense: MIT\n\n%%description\nx\n' \
                "$tmp/shell-marker" > "$exact_path"
            ;;
        include-spec)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf '%%include /dev/null\nName: buildcrab-hello\nVersion: 1.0\nRelease: 1\nSummary: x\nLicense: MIT\n\n%%description\nx\n' \
                > "$exact_path"
            ;;
        expand-conditional)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello%%{expand:%%%%{?obs:-other}}\nVersion: 1.0\nRelease: 1\nSummary: x\nLicense: MIT\n\n%%description\nx\n' \
                > "$exact_path"
            ;;
        global-deferred-lua)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf '%%global run %%%%{lua:os.execute("touch %s");print("x")}\nName: buildcrab-hello\nVersion: 1.0\nRelease: 1\nSummary: %%{run}\nLicense: MIT\n\n%%description\nx\n' \
                "$tmp/lua-marker" > "$exact_path"
            ;;
        nobrace-conditional)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.spec"
            printf 'Name: buildcrab-hello\nVersion: 1.0\nRelease: 1%%?dist\nSummary: x\nLicense: MIT\n\n%%description\nx\n' \
                > "$exact_path"
            ;;
        garbage-config)
            exact_path="$tmp/garbage-tumbleweed.conf"
            printf 'garbage!!! not a directive\n' > "$exact_path"
            exact_conf="$exact_path"
            ;;
        invalid-changes)
            exact_path="$tmp/prov-missing-harness/buildcrab-hello.changes"
            printf -- '---\nWed Feb 99 99:99:99 UTC 2025 - Nobody\n' \
                > "$exact_path"
            ;;
        inverse-model)
            exact_path="$tmp/prov-missing-harness/obs_model.py"
            cp "$exact_path" "$exact_path.orig"
            printf '%s\n' \
                'from fixture_model import MODELLED_ARCHES' \
                'ARCHES = set(MODELLED_ARCHES)' \
                'def parse_xml_document(data):' \
                '    if data == b"<resultlist>":' \
                '        return (None, "malformed")' \
                '    return (object(), None)' \
                'def dod_waiting(root, packages, expect, allowed=()):' \
                '    return ["always waiting"]' \
                'def buildinfo_modelled(root, expect):' \
                '    return False' > "$exact_path"
            ;;
        banana-arches-model)
            exact_path="$tmp/prov-missing-harness/obs_model.py"
            cp "$exact_path" "$exact_path.orig"
            printf '%s\n' \
                'ARCHES = set(ARCHES) | {"banana", "src"}' \
                >> "$exact_path"
            ;;
        string-arches-model)
            exact_path="$tmp/prov-missing-harness/obs_model.py"
            cp "$exact_path" "$exact_path.orig"
            printf '%s\n' 'ARCHES = "x86_64"' >> "$exact_path"
            ;;
        stub-fixture-model)
            exact_path="$tmp/prov-missing-harness/fixture_model.py"
            cp "$exact_path" "$exact_path.orig"
            printf '%s\n' \
                'MODELLED_ARCHES = frozenset({"x86_64", "noarch"})' \
                'def spec_problems(text, base): return []' \
                'def changes_problems(text): return []' \
                'def config_problems(text): return []' \
                'def multibuild_problems(data, flavors, parse): return []' \
                'def validated_arches(value): return MODELLED_ARCHES' \
                'def model_problems(model, arch): return []' \
                > "$exact_path"
            ;;
    esac
    set +e
    run_provision_stub_raw full "$full_result" \
        "$tmp/prov-exact-$exact_case" \
        "$tmp/prov-missing-harness" "$exact_conf" "$exact_arch"
    bad_code=$?
    set -e
    [ "$bad_code" -ne 0 ] \
        || fail_test "$exact_case provision succeeded"
    if [ "$exact_case" = bad-arch ]; then
        # The fixture identity validator refuses the
        # unmodelled arch by name before the model probe.
        grep -qF "unmodelled FIXTURE_ARCH banana" \
            "$tmp/prov-exact-$exact_case.out" \
            || fail_test "bad-arch failure does not name the arch: $(cat "$tmp/prov-exact-$exact_case.out")"
    else
        grep -qF "$exact_path" "$tmp/prov-exact-$exact_case.out" \
            || fail_test "$exact_case failure does not name its path: $(cat "$tmp/prov-exact-$exact_case.out")"
    fi
    [ ! -e "$tmp/prov-exact-$exact_case/count" ] \
        || fail_test "$exact_case provision sent requests before failing"
    [ ! -e "$tmp/lua-marker" ] \
        || fail_test "$exact_case executed lua during validation"
    [ ! -e "$tmp/shell-marker" ] \
        || fail_test "$exact_case executed shell during validation"
    case "$exact_case" in
        extra-flavor|duplicate-flavor|junk-multibuild)
            cp "$HARNESS_DIR/buildcrab-flavor.multibuild" \
                "$tmp/prov-missing-harness/buildcrab-flavor.multibuild"
            ;;
        base-declaration)
            rm "$tmp/prov-missing-harness/buildcrab-hello.multibuild"
            ;;
        wrong-name|conditional-name|duplicate-name|lowercase-name|section-name|name-only-spec|macro-conditional-name|macro-conditional-release|lua-summary|shell-summary|include-spec|expand-conditional|global-deferred-lua|nobrace-conditional)
            cp "$HARNESS_DIR/buildcrab-hello.spec" \
                "$tmp/prov-missing-harness/buildcrab-hello.spec"
            ;;
        garbage-changes|invalid-changes)
            cp "$HARNESS_DIR/buildcrab-hello.changes" \
                "$tmp/prov-missing-harness/buildcrab-hello.changes"
            ;;
        stub-model|inverse-model|banana-arches-model|string-arches-model)
            mv "$tmp/prov-missing-harness/obs_model.py.orig" \
                "$tmp/prov-missing-harness/obs_model.py"
            ;;
        stub-fixture-model)
            mv "$tmp/prov-missing-harness/fixture_model.py.orig" \
                "$tmp/prov-missing-harness/fixture_model.py"
            ;;
    esac
done

# A retained main fixture project is deleted before it is
# recreated, so each dual-run arm starts from the same
# package revision counter and scheduler incarnation. An
# absent project is the fresh-instance shape; a lookup or
# delete failure, or a project still present after delete,
# refuses instead of provisioning over retained revisions.
sed -n '/^reset_fixture_project() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" > "$tmp/reset-project.sh"
[ -s "$tmp/reset-project.sh" ] \
    || fail_test "provision-fixture.sh has no reset_fixture_project"
reset_case() {
    # $1 = space-separated lookup results (HTTP codes, or
    # "fail" for a transport failure), $2 = record file,
    # $3 = delete exit code (default 0).
    local codes_file="$tmp/reset-codes"
    # shellcheck disable=SC2086 # $1 is the code list, split on purpose
    printf '%s\n' $1 > "$codes_file"
    (
        # shellcheck disable=SC2034 # read by the extracted function
        BASE_URL="http://127.0.0.1:9"
        # shellcheck disable=SC2034
        PROJECT="buildcrab:stage2"
        auth=(-u "Admin:opensuse")
        record="$2"
        delete_rc="${3:-0}"
        # shellcheck disable=SC2329 # invoked by the extracted function
        curl_bounded() {
            shift
            printf '%s\n' "$*" >> "$record"
            case " $* " in
                *" -X DELETE "*) return "$delete_rc" ;;
            esac
            local code
            code="$(sed -n 1p "$codes_file")"
            tail -n +2 "$codes_file" > "$codes_file.next"
            mv "$codes_file.next" "$codes_file"
            [ "$code" != fail ] || return 7
            printf '%s' "$code"
        }
        # shellcheck disable=SC1091
        . "$tmp/reset-project.sh"
        reset_fixture_project
    )
}
: > "$tmp/reset-absent.record"
reset_case "404" "$tmp/reset-absent.record" \
    || fail_test "resetting an absent fixture project failed"
if grep -q -- "-X DELETE" "$tmp/reset-absent.record"; then
    fail_test "absent fixture project was deleted"
fi
: > "$tmp/reset-present.record"
reset_case "200 404" "$tmp/reset-present.record" \
    || fail_test "resetting a retained fixture project failed"
grep -q -- "-X DELETE http://127.0.0.1:9/source/buildcrab:stage2?force=1" \
    "$tmp/reset-present.record" \
    || fail_test "retained fixture project not force-deleted"
: > "$tmp/reset-delete-fail.record"
if reset_case "200" "$tmp/reset-delete-fail.record" 1 \
    2>"$tmp/reset-delete-fail.err"; then
    fail_test "failed fixture project delete provisioned"
fi
grep -q "deleting retained fixture project" \
    "$tmp/reset-delete-fail.err" \
    || fail_test "fixture project delete failure unnamed"
: > "$tmp/reset-still.record"
if reset_case "200 200" "$tmp/reset-still.record" \
    2>"$tmp/reset-still.err"; then
    fail_test "fixture project still present after delete provisioned"
fi
grep -q "still present after delete" "$tmp/reset-still.err" \
    || fail_test "fixture project still-present refusal unnamed"
: > "$tmp/reset-lookup.record"
if reset_case "500" "$tmp/reset-lookup.record" \
    2>"$tmp/reset-lookup.err"; then
    fail_test "fixture project lookup HTTP 500 provisioned"
fi
grep -q "returned HTTP 500" "$tmp/reset-lookup.err" \
    || fail_test "fixture project lookup failure unnamed"
: > "$tmp/reset-transport.record"
if reset_case "fail" "$tmp/reset-transport.record" \
    2>"$tmp/reset-transport.err"; then
    fail_test "fixture project lookup transport failure provisioned"
fi
grep -q "fixture project lookup failed" \
    "$tmp/reset-transport.err" \
    || fail_test "fixture project transport failure unnamed"
reset_line="$(grep -n '^reset_fixture_project || exit 1$' \
    "$HARNESS_DIR/provision-fixture.sh" | cut -d: -f1)"
create_line="$(grep -n '^echo "Creating fixture project' \
    "$HARNESS_DIR/provision-fixture.sh" | cut -d: -f1)"
[ -n "$reset_line" ] && [ -n "$create_line" ] \
    && [ "$reset_line" -lt "$create_line" ] \
    || fail_test "fixture project reset does not precede creation"

# Fixture provisioning uploads each corpus package from its
# corpus directory when it has one and from beside the script
# otherwise, baselibs.conf included; a baselibs package
# without its config refuses instead of silently skipping
# the upload that makes the fixture exercise generation.
sed -n -e '/^fixture_package_dir() {/,/^}/p' \
    -e '/^is_baselibs_package() {/,/^}/p' \
    -e '/^check_baselibs_conf() {/,/^}/p' \
    -e '/^provision_fixture_package() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" > "$tmp/provision-package.sh"
[ -s "$tmp/provision-package.sh" ] \
    || fail_test "provision-fixture.sh has no provision_fixture_package"
provision_case() {
    # $1 = package, $2 = script dir, $3 = record file,
    # $4 = backend (default rpm);
    # curl_bounded records argv and uploaded file content,
    # failing on a missing upload file as curl does.
    (
        # shellcheck disable=SC2034 # read by the extracted function
        FIXTURE_BACKEND="${4:-rpm}"
        # shellcheck disable=SC2034
        SCRIPT_DIR="$2"
        # shellcheck disable=SC2034
        BASE_URL="http://127.0.0.1:9"
        # shellcheck disable=SC2034
        PROJECT="buildcrab:stage2"
        auth=(-u "Admin:opensuse")
        record="$3"
        # shellcheck disable=SC2329 # invoked by the extracted function
        curl_bounded() {
            shift
            printf '%s\n' "$*" >> "$record"
            local arg data=""
            for arg in "$@"; do
                case "$arg" in
                    @*) data="${arg#@}" ;;
                esac
            done
            if [ "$data" = "-" ]; then
                cat >> "$record"
            elif [ -n "$data" ]; then
                [ -f "$data" ] || return 26
                cat "$data" >> "$record"
            fi
        }
        # shellcheck disable=SC1091
        . "$tmp/provision-package.sh"
        provision_fixture_package "$1"
    )
}
: > "$tmp/provision-baselibs.record"
provision_case buildcrab-baselibs "$HARNESS_DIR" \
    "$tmp/provision-baselibs.record" \
    || fail_test "provisioning buildcrab-baselibs failed"
grep -q -- "--data-binary @$HARNESS_DIR/corpus/baselibs/buildcrab-baselibs.spec http://127.0.0.1:9/source/buildcrab:stage2/buildcrab-baselibs/buildcrab-baselibs.spec" \
    "$tmp/provision-baselibs.record" \
    || fail_test "baselibs spec not uploaded from corpus/baselibs"
grep -q -- "--data-binary @$HARNESS_DIR/corpus/baselibs/buildcrab-baselibs.changes http://127.0.0.1:9/source/buildcrab:stage2/buildcrab-baselibs/buildcrab-baselibs.changes" \
    "$tmp/provision-baselibs.record" \
    || fail_test "baselibs changes not uploaded from corpus/baselibs"
grep -q -- "--data-binary @$HARNESS_DIR/corpus/baselibs/baselibs.conf http://127.0.0.1:9/source/buildcrab:stage2/buildcrab-baselibs/baselibs.conf" \
    "$tmp/provision-baselibs.record" \
    || fail_test "baselibs.conf not uploaded"
grep -qx "targettype 32bit package buildcrab-baselibs" \
    "$tmp/provision-baselibs.record" \
    || fail_test "uploaded baselibs.conf content differs"
# The deb corpus package of the same name carries
# baselibs-deb.conf, not the rpm baselibs.conf: the
# selector is backend-gated, so deb provisioning uploads
# the deb sibling and never demands the rpm config.
: > "$tmp/provision-deb-baselibs.record"
provision_case buildcrab-baselibs "$HARNESS_DIR" \
    "$tmp/provision-deb-baselibs.record" deb \
    || fail_test "provisioning deb buildcrab-baselibs failed"
grep -q -- "--data-binary @$HARNESS_DIR/corpus/deb/buildcrab-baselibs/baselibs-deb.conf http://127.0.0.1:9/source/buildcrab:stage2/buildcrab-baselibs/baselibs-deb.conf" \
    "$tmp/provision-deb-baselibs.record" \
    || fail_test "deb baselibs-deb.conf not uploaded"
if grep -q "/baselibs.conf" "$tmp/provision-deb-baselibs.record"; then
    fail_test "deb baselibs uploaded an rpm baselibs.conf"
fi
: > "$tmp/provision-hello.record"
provision_case buildcrab-hello "$HARNESS_DIR" \
    "$tmp/provision-hello.record" \
    || fail_test "provisioning buildcrab-hello failed"
grep -q -- "--data-binary @$HARNESS_DIR/buildcrab-hello.spec http://127.0.0.1:9/source/buildcrab:stage2/buildcrab-hello/buildcrab-hello.spec" \
    "$tmp/provision-hello.record" \
    || fail_test "hello spec not uploaded from the flat fallback"
grep -q -- "--data-binary @$HARNESS_DIR/buildcrab-hello.changes http://127.0.0.1:9/source/buildcrab:stage2/buildcrab-hello/buildcrab-hello.changes" \
    "$tmp/provision-hello.record" \
    || fail_test "hello changes not uploaded from the flat fallback"
if grep -q "baselibs.conf" "$tmp/provision-hello.record"; then
    fail_test "flat package uploaded a baselibs.conf"
fi
mkdir -p "$tmp/fake-harness/corpus/baselibs"
cp "$HARNESS_DIR/corpus/baselibs/buildcrab-baselibs.spec" \
    "$HARNESS_DIR/corpus/baselibs/buildcrab-baselibs.changes" \
    "$tmp/fake-harness/corpus/baselibs/"
: > "$tmp/provision-missing.record"
if provision_case buildcrab-baselibs "$tmp/fake-harness" \
    "$tmp/provision-missing.record" 2>"$tmp/provision-missing.err"; then
    fail_test "missing baselibs.conf silently skipped"
fi
grep -q "baselibs.conf" "$tmp/provision-missing.err" \
    || fail_test "missing baselibs.conf refusal does not name it"
# Wrong baselibs.conf content refuses before any upload: a
# typo in the target or the fixture name names no built
# package, so both arms could do nothing and agree.
for wrong_conf in "targettype 32bit package buildcrab-baselib" \
        "targettype 64bit package buildcrab-baselibs" \
        "targettype 32bit buildcrab-baselibs" \
        "targettype 32bit package buildcrab-baselibs extra" ""; do
    printf '%s\n' "$wrong_conf" \
        > "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
    : > "$tmp/provision-wrong.record"
    if provision_case buildcrab-baselibs "$tmp/fake-harness" \
        "$tmp/provision-wrong.record" 2>"$tmp/provision-wrong.err"; then
        fail_test "wrong baselibs.conf '$wrong_conf' provisioned"
    fi
    [ ! -s "$tmp/provision-wrong.record" ] \
        || fail_test "wrong baselibs.conf '$wrong_conf' uploaded before refusing"
    grep -q "baselibs.conf" "$tmp/provision-wrong.err" \
        || fail_test "wrong baselibs.conf refusal does not name it"
done
# An unreadable baselibs.conf refuses as a read failure,
# never as wrong content: the two need different fixes,
# and the read draws from the provisioning budget like
# every other fixture read.
if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' "targettype 32bit package buildcrab-baselibs" \
        > "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
    chmod 000 "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
    : > "$tmp/provision-unreadable.record"
    if provision_case buildcrab-baselibs "$tmp/fake-harness" \
        "$tmp/provision-unreadable.record" \
        2>"$tmp/provision-unreadable.err"; then
        chmod 644 "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
        fail_test "unreadable baselibs.conf provisioned"
    fi
    chmod 644 "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
    [ ! -s "$tmp/provision-unreadable.record" ] \
        || fail_test "unreadable baselibs.conf uploaded before refusing"
    grep -q "could not read baselibs.conf" \
        "$tmp/provision-unreadable.err" \
        || fail_test "unreadable baselibs.conf refusal is not a read failure"
    if grep -q "does not name the expected" \
        "$tmp/provision-unreadable.err"; then
        fail_test "unreadable baselibs.conf reported as wrong content"
    fi
fi
# A baselibs.conf that is not a regular file (directory,
# fifo) refuses naming that, never as missing, and never
# blocks on reading it.
for not_regular in directory fifo; do
    rm -f "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
    if [ "$not_regular" = directory ]; then
        mkdir "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
    else
        mkfifo "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
    fi
    : > "$tmp/provision-not-regular.record"
    if provision_case buildcrab-baselibs "$tmp/fake-harness" \
        "$tmp/provision-not-regular.record" \
        2>"$tmp/provision-not-regular.err"; then
        fail_test "$not_regular baselibs.conf provisioned"
    fi
    [ ! -s "$tmp/provision-not-regular.record" ] \
        || fail_test "$not_regular baselibs.conf uploaded before refusing"
    grep -q "is not a regular file" \
        "$tmp/provision-not-regular.err" \
        || fail_test "$not_regular baselibs.conf refusal does not name it"
    rm -rf "$tmp/fake-harness/corpus/baselibs/baselibs.conf"
done
# A stray baselibs.conf beside a flat package refuses
# before any upload instead of being sent with it.
mkdir -p "$tmp/flat-harness"
cp "$HARNESS_DIR/buildcrab-hello.spec" \
    "$HARNESS_DIR/buildcrab-hello.changes" "$tmp/flat-harness/"
printf '%s\n' "targettype 32bit package buildcrab-baselibs" \
    > "$tmp/flat-harness/baselibs.conf"
: > "$tmp/provision-stray.record"
if provision_case buildcrab-hello "$tmp/flat-harness" \
    "$tmp/provision-stray.record" 2>"$tmp/provision-stray.err"; then
    fail_test "stray baselibs.conf beside a flat package provisioned"
fi
[ ! -s "$tmp/provision-stray.record" ] \
    || fail_test "stray baselibs.conf uploaded before refusing"
grep -q "baselibs.conf" "$tmp/provision-stray.err" \
    || fail_test "stray baselibs.conf refusal does not name it"

# XML bytes and constructs are modelled whole by the one
# strict parser in obs_model.py, for every shell evidence
# kind (result, job history, binary list, buildinfo, DOD):
# UTF-16/32 with or without a BOM, a declaration naming
# another encoding, XML 1.1, DOCTYPE, comments, processing
# instructions, CDATA and namespace constructs refuse even
# when the element shape under them is exact, because a
# lenient parser would decode, drop or merge them into
# modelled-looking evidence. The modelled UTF-8
# declaration (the job-history endpoint's shape) and a
# UTF-8 BOM stay clean.
xml_bytes() {
    # $1 = encoding, $2 = document; bytes on stdout.
    python3 -c 'import sys; sys.stdout.buffer.write(
        sys.argv[2].encode(sys.argv[1]))' "$1" "$2"
}
xml_decl='<?xml version="1.0" encoding="UTF-8"?>'
result_doc="<resultlist><result project='buildcrab:stage2' repository='standard' arch='x86_64'><status package='buildcrab-hello' code='succeeded'/></result></resultlist>"
job_doc="<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='1766000000' code='succeeded'/></jobhistlist>"
binary_doc="<binarylist><binary filename='_buildenv' size='10' mtime='1766000000'/></binarylist>"
printf '%s' "$xml_decl$result_doc" \
    | obs_xml result-code buildcrab-hello >/dev/null \
    || fail_test "UTF-8 declaration result list refused"
printf '%s' "$xml_decl$job_doc" \
    | obs_xml latest-job buildcrab-hello >/dev/null \
    || fail_test "UTF-8 declaration job history refused"
printf '%s' "$xml_decl$binary_doc" \
    | obs_xml binaries >/dev/null \
    || fail_test "UTF-8 declaration binary list refused"
printf '%s' "$xml_decl$real_bi</buildinfo>" \
    | obs_xml buildinfo-error "$dep" buildcrab-unresolvable \
        >/dev/null \
    || fail_test "UTF-8 declaration buildinfo refused"
# shellcheck disable=SC2086
payload_out="$(printf '%s' "$xml_decl$live_result" \
    | dod_payload_state $payload_pkgs)"
[ -z "$payload_out" ] \
    || fail_test "UTF-8 declaration payload not ready: $payload_out"
printf '%s' "$xml_decl" > "$tmp/bi-decl"
cat "$tmp/bi-real" >> "$tmp/bi-decl"
[ "$(buildinfo_resolved "$tmp/bi-decl")" = "1" ] \
    || fail_test "UTF-8 declaration buildinfo did not resolve"
xml_bytes utf-8-sig "$result_doc" \
    | obs_xml result-code buildcrab-hello >/dev/null \
    || fail_test "UTF-8 BOM result list refused"
for bad_result_construct in \
    "<!-- garbage -->$result_doc" \
    "${result_doc%</resultlist>}<!-- garbage --></resultlist>" \
    "$result_doc<!-- garbage -->" \
    "<?garbage x?>$result_doc" \
    "$result_doc<?garbage x?>" \
    "<!DOCTYPE resultlist>$result_doc" \
    '<resultlist><result project="buildcrab:stage2" repository="standard" arch="x86_64"><status package="buildcrab-hello" code="succeeded"><details><![CDATA[ok]]></details></status></result></resultlist>' \
    "${result_doc/<resultlist>/<resultlist xmlns='urn:garbage'>}" \
    "${result_doc/<resultlist>/<resultlist xmlns:p='urn:garbage'>}" \
    "${result_doc/<resultlist>/<resultlist xml:lang='en'>}" \
    "<?xml version=\"1.1\"?>$result_doc" \
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>$result_doc" \
    ; do
    if printf '%s' "$bad_result_construct" \
        | obs_xml result-code buildcrab-hello >/dev/null 2>&1; then
        fail_test "unmodelled XML construct accepted: $bad_result_construct"
    fi
done
for bad_job_construct in \
    "<!-- garbage -->$job_doc" \
    "${job_doc/<jobhistlist>/<jobhistlist xmlns:p='urn:garbage'>}" \
    "<?xml version=\"1.1\"?>$job_doc" \
    ; do
    if printf '%s' "$bad_job_construct" \
        | obs_xml latest-job buildcrab-hello >/dev/null 2>&1; then
        fail_test "unmodelled job XML construct accepted: $bad_job_construct"
    fi
done
for bad_binary_construct in \
    "${binary_doc%</binarylist>}<!-- garbage --></binarylist>" \
    "${binary_doc/<binarylist>/<binarylist xmlns='urn:garbage'>}" \
    "<!DOCTYPE binarylist>$binary_doc" \
    ; do
    if printf '%s' "$bad_binary_construct" \
        | obs_xml binaries >/dev/null 2>&1; then
        fail_test "unmodelled binary XML construct accepted: $bad_binary_construct"
    fi
done
for bad_bi_construct in \
    "<!-- garbage -->$real_bi</buildinfo>" \
    "$real_bi<!-- garbage --></buildinfo>" \
    "${real_bi/<buildinfo /<buildinfo xmlns:p='urn:garbage' }</buildinfo>" \
    ; do
    if printf '%s' "$bad_bi_construct" \
        | obs_xml buildinfo-error "$dep" \
            buildcrab-unresolvable >/dev/null 2>&1; then
        fail_test "unmodelled buildinfo XML construct accepted: $bad_bi_construct"
    fi
    printf '%s' "$bad_bi_construct" > "$tmp/bi-construct"
    if buildinfo_resolved "$tmp/bi-construct" >/dev/null 2>&1; then
        fail_test "buildinfo XML construct resolved: $bad_bi_construct"
    fi
done
# Encodings refuse for every kind, BOM or not; a Latin-1
# declaration over Latin-1 bytes is not UTF-8 evidence.
dod_doc="$dod_result<status package='buildcrab-hello' code='succeeded'/><status package='buildcrab-failing' code='failed'/><status package='buildcrab-unresolvable' code='unresolvable'/></result></resultlist>"
for bad_encoding in utf-16 utf-16-le utf-16-be \
    utf-32 utf-32-le utf-32-be; do
    if xml_bytes "$bad_encoding" "$result_doc" \
        | obs_xml result-code buildcrab-hello >/dev/null 2>&1; then
        fail_test "$bad_encoding result list accepted"
    fi
    if xml_bytes "$bad_encoding" "$job_doc" \
        | obs_xml latest-job buildcrab-hello >/dev/null 2>&1; then
        fail_test "$bad_encoding job history accepted"
    fi
    if xml_bytes "$bad_encoding" "$binary_doc" \
        | obs_xml binaries >/dev/null 2>&1; then
        fail_test "$bad_encoding binary list accepted"
    fi
    if xml_bytes "$bad_encoding" "$real_bi</buildinfo>" \
        | obs_xml buildinfo-error "$dep" \
            buildcrab-unresolvable >/dev/null 2>&1; then
        fail_test "$bad_encoding buildinfo accepted"
    fi
    xml_bytes "$bad_encoding" "$(cat "$tmp/bi-real")" \
        > "$tmp/bi-encoded"
    if buildinfo_resolved "$tmp/bi-encoded" >/dev/null 2>&1; then
        fail_test "$bad_encoding buildinfo resolved"
    fi
    # shellcheck disable=SC2086
    payload_out="$(xml_bytes "$bad_encoding" "$dod_doc" \
        | dod_payload_state $payload_pkgs)" \
        || payload_out="${payload_out:-lookup failed}"
    [ -n "$payload_out" ] \
        || fail_test "$bad_encoding payload readiness accepted"
done
latin1_result='<?xml version="1.0" encoding="ISO-8859-1"?><resultlist><result project="buildcrab:stage2" repository="standard" arch="x86_64"><status package="buildcrab-hello" code="succeeded"><details>café</details></status></result></resultlist>'
if xml_bytes iso-8859-1 "$latin1_result" \
    | obs_xml result-code buildcrab-hello >/dev/null 2>&1; then
    fail_test "Latin-1 declaration result list accepted"
fi
# shellcheck disable=SC2086
payload_out="$(printf '%s' "<!-- garbage -->$dod_doc" \
    | dod_payload_state $payload_pkgs)" \
    || payload_out="${payload_out:-lookup failed}"
[ -n "$payload_out" ] \
    || fail_test "comment payload readiness accepted"

# The argv classifier reads argv once and validates it:
# has_inline stays local, a build recipe comes from that
# single read, and a missing/symlinked/non-regular argv
# is a fail-closed read error, never zero tokens read as
# lifecycle or no dispatch.
sed -n '/^classify_argv() {/,/^}/p' "$HARNESS_DIR/run-harness.sh" \
    > "$tmp/classify-argv.sh"
# shellcheck disable=SC1091
. "$HARNESS_DIR/engine-grammar.sh"
# shellcheck disable=SC1091
. "$tmp/classify-argv.sh"
printf '%s\n' --root /root buildcrab-hello.spec > "$tmp/argv-build"
has_inline="caller-value"
classify_argv "$tmp/argv-build" \
    || fail_test "classify_argv refused a build argv"
[ "$CLASS" = "build" ] && [ "$RECIPE" = "buildcrab-hello.spec" ] \
    || fail_test "classify_argv build: CLASS=$CLASS RECIPE=$RECIPE"
[ "$has_inline" = "caller-value" ] \
    || fail_test "classify_argv leaked has_inline to the caller"
# Value flags the adapter accepts classify as build argv,
# not bad: --repos-directory (package-summaries marker)
# and the --pkg-ccache alias.
printf '%s\n' --root /root --repos-directory /repos image.kiwi > "$tmp/argv-repos"
classify_argv "$tmp/argv-repos" \
    || fail_test "classify_argv refused a repos-directory argv"
[ "$CLASS" = "build" ] && [ "$RECIPE" = "image.kiwi" ] \
    || fail_test "classify_argv repos-directory: CLASS=$CLASS RECIPE=$RECIPE"
printf '%s\n' --root /root --pkg-ccache /a.tar demo.spec > "$tmp/argv-pkgccache"
classify_argv "$tmp/argv-pkgccache" \
    || fail_test "classify_argv refused a pkg-ccache argv"
[ "$CLASS" = "build" ] && [ "$RECIPE" = "demo.spec" ] \
    || fail_test "classify_argv pkg-ccache: CLASS=$CLASS RECIPE=$RECIPE"
# --kiwi-parameter mirrors obs.rs: the separate value is
# taken verbatim, dash-prefixed kiwi parameters included
# (--ignore-repos is the value, never a flag or recipe),
# and the inline spelling classifies the same. A missing
# or empty value and a lifecycle verb beside it are bad.
printf '%s\n' --root /root --kiwi-parameter --ignore-repos \
    --kiwi-parameter --add-repo \
    --kiwi-parameter dir:///./repos/proj/repo image.kiwi \
    > "$tmp/argv-kiwi-parameter"
classify_argv "$tmp/argv-kiwi-parameter" \
    || fail_test "classify_argv refused a kiwi-parameter argv"
[ "$CLASS" = build ] && [ "$RECIPE" = image.kiwi ] \
    || fail_test "classify_argv kiwi-parameter: CLASS=$CLASS RECIPE=$RECIPE"
printf '%s\n' --root /root --kiwi-parameter=--ignore-repos \
    --kiwi-parameter=--add-repo image.kiwi \
    > "$tmp/argv-kiwi-parameter-inline"
classify_argv "$tmp/argv-kiwi-parameter-inline" \
    || fail_test "classify_argv refused an inline kiwi-parameter argv"
[ "$CLASS" = build ] && [ "$RECIPE" = image.kiwi ] \
    || fail_test "classify_argv kiwi-parameter inline: CLASS=$CLASS RECIPE=$RECIPE"
printf '%s\n' --root /root image.kiwi --kiwi-parameter \
    > "$tmp/argv-kiwi-parameter-missing"
classify_argv "$tmp/argv-kiwi-parameter-missing" \
    || fail_test "classify_argv refused a missing-value kiwi-parameter argv"
[ "$CLASS" = bad ] \
    || fail_test "classify_argv kiwi-parameter missing value: CLASS=$CLASS, want bad"
printf '%s\n' --root /root --kiwi-parameter= image.kiwi \
    > "$tmp/argv-kiwi-parameter-empty"
classify_argv "$tmp/argv-kiwi-parameter-empty" \
    || fail_test "classify_argv refused an empty kiwi-parameter argv"
[ "$CLASS" = bad ] \
    || fail_test "classify_argv kiwi-parameter empty value: CLASS=$CLASS, want bad"
printf '%s\n' --root /root --wipe --kiwi-parameter --ignore-repos \
    > "$tmp/argv-kiwi-parameter-lifecycle"
classify_argv "$tmp/argv-kiwi-parameter-lifecycle" \
    || fail_test "classify_argv refused a lifecycle kiwi-parameter argv"
[ "$CLASS" = bad ] \
    || fail_test "classify_argv kiwi-parameter lifecycle: CLASS=$CLASS, want bad"
printf '%s\n' --kill > "$tmp/argv-lifecycle"
classify_argv "$tmp/argv-lifecycle" \
    || fail_test "classify_argv refused a lifecycle argv"
[ "$CLASS" = "lifecycle" ] \
    || fail_test "classify_argv lifecycle: CLASS=$CLASS"
if classify_argv "$tmp/argv-absent" 2>/dev/null; then
    fail_test "classify_argv accepted a missing argv"
fi
if classify_argv "$tmp" 2>/dev/null; then
    fail_test "classify_argv accepted a directory argv"
fi
ln -s "$tmp/argv-build" "$tmp/argv-link"
if classify_argv "$tmp/argv-link" 2>/dev/null; then
    fail_test "classify_argv accepted a symlinked argv"
fi
unset has_inline
# shellcheck disable=SC2016 # literal grep pattern
if grep -q 'tail -n 1 "$d/argv"' "$HARNESS_DIR/run-harness.sh"; then
    fail_test "assert_no_capture re-reads argv with tail"
fi
# assert_no_capture on arch/flatpak/apk/preinstallimage, where
# the recipe name is
# shared across packages: a new build capture whose recorded
# recipe is missing, empty, or symlinked (the shim's copy
# failed) cannot disprove the unresolvable control
# dispatched; a recorded recipe naming another package
# passes; one naming the control is a dispatch.
sed -n -e '/^recorded_recipe_identity() {/,/^}/p' \
    -e '/^assert_no_capture() {/,/^}/p' "$HARNESS_DIR/run-harness.sh" \
    > "$tmp/assert-no-capture.sh"
for backend_recipe in "arch PKGBUILD" "flatpak flatpak.yaml" "apk APKBUILD" \
    "preinstallimage _preinstallimage"; do
    read -r backend recipe_name <<<"$backend_recipe"
    rm -rf "$tmp/nocap"
    mkdir -p "$tmp/nocap/captures/cap1"
    printf '%s\n' --root /root "$recipe_name" \
        > "$tmp/nocap/captures/cap1/argv"
    run_assert_no_capture() {
        # shellcheck disable=SC2016 # $1/$2/$3 are the inner script parameters
        env HARNESS_DIR="$tmp/nocap" CAPTURES_BEFORE="" \
            BACKEND="$backend" bash -c '
                . "$1/engine-grammar.sh"
                . "$1/corpus.sh"
                budget_run_bounded() { shift; "$@"; }
                . "$2"
                . "$3"
                assert_no_capture buildcrab-unresolvable
            ' _ "$HARNESS_DIR" "$tmp/classify-argv.sh" \
                "$tmp/assert-no-capture.sh" 2>&1
    }
    set +e
    nocap_out="$(run_assert_no_capture)"
    nocap_code=$?
    set -e
    [ "$nocap_code" -ne 0 ] \
        || fail_test "assert_no_capture $backend accepted a capture with no recorded recipe"
    case "$nocap_out" in
        *"dispatch cannot be disproven"*) ;;
        *) fail_test "assert_no_capture $backend missing-recipe refusal unnamed: $nocap_out" ;;
    esac
    mkdir -p "$tmp/nocap/captures/cap1/inputs"
    : > "$tmp/nocap/captures/cap1/inputs/$recipe_name"
    set +e
    nocap_out="$(run_assert_no_capture)"
    nocap_code=$?
    set -e
    [ "$nocap_code" -ne 0 ] \
        || fail_test "assert_no_capture $backend accepted an empty recorded recipe"
    rm "$tmp/nocap/captures/cap1/inputs/$recipe_name"
    printf 'pkgname=buildcrab-hello\n' > "$tmp/other-recipe"
    ln -s "$tmp/other-recipe" \
        "$tmp/nocap/captures/cap1/inputs/$recipe_name"
    set +e
    nocap_out="$(run_assert_no_capture)"
    nocap_code=$?
    set -e
    [ "$nocap_code" -ne 0 ] \
        || fail_test "assert_no_capture $backend accepted a symlinked recorded recipe"
    rm "$tmp/nocap/captures/cap1/inputs/$recipe_name"
    rm -rf "$tmp/nocap/captures/cap1/inputs" "$tmp/nocap/evil-inputs"
    mkdir -p "$tmp/nocap/evil-inputs"
    printf 'pkgname=buildcrab-hello\n' \
        > "$tmp/nocap/evil-inputs/$recipe_name"
    ln -s "$tmp/nocap/evil-inputs" "$tmp/nocap/captures/cap1/inputs"
    set +e
    nocap_out="$(run_assert_no_capture)"
    nocap_code=$?
    set -e
    [ "$nocap_code" -ne 0 ] \
        || fail_test "assert_no_capture $backend accepted a symlinked inputs directory"
    rm "$tmp/nocap/captures/cap1/inputs"
    mkdir -p "$tmp/nocap/captures/cap1/inputs"
    printf '# partial copy, no name field\n' \
        > "$tmp/nocap/captures/cap1/inputs/$recipe_name"
    set +e
    nocap_out="$(run_assert_no_capture)"
    nocap_code=$?
    set -e
    [ "$nocap_code" -ne 0 ] \
        || fail_test "assert_no_capture $backend accepted a partial recorded recipe with no name field"
    case "$nocap_out" in
        *"dispatch cannot be disproven"*) ;;
        *) fail_test "assert_no_capture $backend partial-recipe refusal unnamed: $nocap_out" ;;
    esac
    printf 'pkgname=buildcrab-hello\n' \
        > "$tmp/nocap/captures/cap1/inputs/$recipe_name"
    run_assert_no_capture > /dev/null \
        || fail_test "assert_no_capture $backend refused another package's capture"
    printf 'pkgname=buildcrab-unresolvable\n' \
        > "$tmp/nocap/captures/cap1/inputs/$recipe_name"
    set +e
    nocap_out="$(run_assert_no_capture)"
    nocap_code=$?
    set -e
    [ "$nocap_code" -ne 0 ] \
        || fail_test "assert_no_capture $backend accepted a dispatched control"
    case "$nocap_out" in
        *"dispatched in this arm"*) ;;
        *) fail_test "assert_no_capture $backend dispatch refusal unnamed: $nocap_out" ;;
    esac
done
# assert_no_capture on preinstallimage with its real recorded
# shape: _preinstallimage carries `Name: <package>`, so a
# Name naming another package passes and one naming the
# control is a dispatch.
rm -rf "$tmp/nocap"
mkdir -p "$tmp/nocap/captures/cap1/inputs"
printf '%s\n' --root /root _preinstallimage \
    > "$tmp/nocap/captures/cap1/argv"
run_assert_no_capture_preinstallimage() {
    # shellcheck disable=SC2016 # $1/$2/$3 are the inner script parameters
    env HARNESS_DIR="$tmp/nocap" CAPTURES_BEFORE="" \
        BACKEND=preinstallimage bash -c '
            . "$1/engine-grammar.sh"
            . "$1/corpus.sh"
            budget_run_bounded() { shift; "$@"; }
            . "$2"
            . "$3"
            assert_no_capture buildcrab-unresolvable
        ' _ "$HARNESS_DIR" "$tmp/classify-argv.sh" \
            "$tmp/assert-no-capture.sh" 2>&1
}
printf 'Name: buildcrab-hello\n' \
    > "$tmp/nocap/captures/cap1/inputs/_preinstallimage"
run_assert_no_capture_preinstallimage > /dev/null \
    || fail_test "assert_no_capture preinstallimage refused another package's Name: capture"
printf 'Name: buildcrab-unresolvable\n' \
    > "$tmp/nocap/captures/cap1/inputs/_preinstallimage"
set +e
nocap_out="$(run_assert_no_capture_preinstallimage)"
nocap_code=$?
set -e
[ "$nocap_code" -ne 0 ] \
    || fail_test "assert_no_capture preinstallimage accepted a dispatched control"
case "$nocap_out" in
    *"dispatched in this arm"*) ;;
    *) fail_test "assert_no_capture preinstallimage dispatch refusal unnamed: $nocap_out" ;;
esac
# assert_no_capture on deb: a recipe for the control at
# another version is its dispatch evidence, like
# find_capture judges it, never another package to skip.
rm -rf "$tmp/nocap"
mkdir -p "$tmp/nocap/captures/cap1"
printf '%s\n' --root /root cowsay_2.0.dsc \
    > "$tmp/nocap/captures/cap1/argv"
set +e
nocap_out="$(
    env HARNESS_DIR="$tmp/nocap" CAPTURES_BEFORE="" \
        BACKEND=deb bash -c '
            . "$1/engine-grammar.sh"
            . "$1/corpus.sh"
            budget_run_bounded() { shift; "$@"; }
            . "$2"
            . "$3"
            assert_no_capture cowsay
        ' _ "$HARNESS_DIR" "$tmp/classify-argv.sh" \
            "$tmp/assert-no-capture.sh" 2>&1
)"
nocap_code=$?
set -e
[ "$nocap_code" -ne 0 ] \
    || fail_test "assert_no_capture deb accepted a wrong-version control recipe"
case "$nocap_out" in
    *"dispatched in this arm"*) ;;
    *) fail_test "assert_no_capture deb wrong-version refusal unnamed: $nocap_out" ;;
esac
# Grammar parity: the same argument vectors through both
# classifiers -- run-harness classify_argv and the capture
# shim's lifecycle decision (observed through recording
# failure: lifecycle keeps the engine exit 0, a build fails
# closed with 1). The tables are shared
# (engine-grammar.sh); these vectors pin that both sides
# derive the same lifecycle/build boundary from it.
parity_vectors=(
    "--kill"
    "--root /r --wipe"
    "--sysrq 1 --root /r"
    "--vm-type none --kill"
    "--vm-memory 512 --wipe"
    "--root /r buildcrab-hello.spec"
    "--root=/r --arch x86_64 buildcrab-hello.spec"
    "-root /r -jobs 4 buildcrab-hello.spec"
    "--kill buildcrab-hello.spec"
    "--kill --wipe"
    "--root /r --statistics --kill"
    "--unknown-flag"
    "--root"
    "--sysrq 12"
    "--vm-type bogus --kill"
    "--clean=1 --root /r buildcrab-hello.spec"
    "buildcrab-hello.spec"
    "--root /r --reason= --kill"
    "--root /r --ccache=banana demo.spec"
    "--root /r --ccache=sccache demo.spec"
    "--root /r --ccache demo.spec"
    "--root /r --ccache --ccache-type=sccache demo.spec"
    "--root /r --ccache-type=banana demo.spec"
    "--root /r --ccache-type sccache demo.spec"
    "--root /r --kiwi-parameter --ignore-repos image.kiwi"
    "--root /r --kiwi-parameter=--ignore-repos image.kiwi"
    "--root /r --wipe --kiwi-parameter --ignore-repos"
)
for vector in "${parity_vectors[@]}"; do
    # shellcheck disable=SC2086 # vector is a word list by design
    printf '%s\n' $vector > "$tmp/argv-parity"
    classify_argv "$tmp/argv-parity" \
        || fail_test "classify_argv refused parity vector: $vector"
    set +e
    # shellcheck disable=SC2086 # vector is a word list by design
    CAPTURE_DIR="$tmp/not-a-dir/captures" STOCK_ENGINE="$tmp/stock0" \
        bash "$HARNESS_DIR/capture-shim.sh" $vector > /dev/null 2>&1
    code=$?
    set -e
    if [ "$CLASS" = lifecycle ]; then
        [ "$code" -eq 0 ] \
            || fail_test "parity: classify lifecycle but shim exited $code: $vector"
    else
        [ "$code" -eq 1 ] \
            || fail_test "parity: classify $CLASS but shim exited $code: $vector"
    fi
done
# Cache flags mirror obs.rs exactly: an inline --ccache
# value other than sccache and a --ccache-type other than
# sccache are bad; bare --ccache never swallows the next
# token, whether it is the recipe or another flag.
for cache_vector in \
    "--root /r --ccache=sccache demo.spec" \
    "--root /r --ccache demo.spec" \
    "--root /r --ccache --ccache-type=sccache demo.spec" \
    "--root /r --ccache-type sccache demo.spec" \
    "--root /r --ccache-type=sccache demo.spec"; do
    # shellcheck disable=SC2086 # vector is a word list by design
    printf '%s\n' $cache_vector > "$tmp/argv-cache"
    classify_argv "$tmp/argv-cache" \
        || fail_test "classify_argv refused cache vector: $cache_vector"
    [ "$CLASS" = build ] && [ "$RECIPE" = demo.spec ] \
        || fail_test "cache vector $cache_vector: CLASS=$CLASS RECIPE=$RECIPE"
done
for cache_vector in \
    "--root /r --ccache=banana demo.spec" \
    "--root /r --ccache=ccache demo.spec" \
    "--root /r --ccache-type=banana demo.spec" \
    "--root /r --ccache-type banana demo.spec"; do
    # shellcheck disable=SC2086 # vector is a word list by design
    printf '%s\n' $cache_vector > "$tmp/argv-cache"
    classify_argv "$tmp/argv-cache" \
        || fail_test "classify_argv refused cache vector: $cache_vector"
    [ "$CLASS" = bad ] \
        || fail_test "cache vector $cache_vector: CLASS=$CLASS, want bad"
done
# The arity/verb tables exist only in the shared grammar:
# neither classifier carries its own copy to drift.
for classifier in capture-shim.sh run-harness.sh; do
    if grep -q 'vm-disk-clean|vmdisk-clean' "$HARNESS_DIR/$classifier"; then
        fail_test "$classifier carries a duplicated grammar table"
    fi
done
grep -q 'vm-disk-clean|vmdisk-clean' "$HARNESS_DIR/engine-grammar.sh" \
    || fail_test "engine-grammar.sh lost the shared table"

# wait_unresolvable timing: the proof deadline/elapsed and
# requested_at start at the rebuild request, after the
# initial result wait and history snapshot -- a late initial
# result must not expire the proof, the evidence must record
# the actual request time, and an early failure must not
# carry a prior package's requested_at.
sed -n '/^wait_unresolvable() {/,/^}/p' "$HARNESS_DIR/run-harness.sh" \
    > "$tmp/wait-unresolvable.sh"
(
# Stub environment for the extracted wait_unresolvable:
# read by that function, not by this script.
# shellcheck disable=SC2034
auth=()
# shellcheck disable=SC2034
BASE_URL=http://127.0.0.1:1
# shellcheck disable=SC2034
PROJECT=buildcrab:stage2
# shellcheck disable=SC2034
REPO=standard
# shellcheck disable=SC2034
ARCH=x86_64
# shellcheck disable=SC2034
BACKEND=rpm
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
unresolvable_dep() { echo buildcrab-nonexistent-dependency; }
# shellcheck disable=SC1091
. "$tmp/wait-unresolvable.sh"
# shellcheck disable=SC2034
WAIT_TIMEOUT_SECONDS=10
# shellcheck disable=SC2034
WAIT_POLL_SECONDS=1
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
budget_deadline() { echo $((SECONDS + $1)); }
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
budget_remaining() { echo 999; }
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
budget_poll_sleep() { sleep 1; }
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
snapshot_job_end() {
    # shellcheck disable=SC2034 # read by wait_unresolvable
    SNAPSHOT_END=0
}
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
result_code() { echo unresolvable; }
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
curl_bounded() { echo '<buildinfo/>'; }
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
obs_xml() { cat > /dev/null; }
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
request_rebuild() {
    # deadline/started are wait_unresolvable locals, visible
    # here through bash dynamic scoping.
    # shellcheck disable=SC2154
    printf '%s %s %s\n' "$deadline" "$started" "$REQUESTED_AT" \
        > "$tmp/unresolvable-request"
}
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
wait_result_present() { SECONDS=$((SECONDS + 100)); sleep 3; }
REQUESTED_AT=12345
proof_start_epoch=$(date +%s)
proof_start_seconds=$SECONDS
wait_unresolvable > /dev/null \
    || fail_test "wait_unresolvable proof failed under stubs"
read -r proof_deadline proof_started proof_requested \
    < "$tmp/unresolvable-request"
[ $((proof_deadline - proof_started)) -eq 10 ] \
    || fail_test "unresolvable proof deadline not a full cap from rebuild: $proof_deadline-$proof_started"
[ "$proof_started" -ge $((proof_start_seconds + 100)) ] \
    || fail_test "unresolvable proof timer started before the initial wait"
[ "$proof_requested" -ge $((proof_start_epoch + 2)) ] \
    || fail_test "unresolvable requested_at $proof_requested predates the rebuild request"
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
wait_result_present() { return 1; }
REQUESTED_AT=12345
if wait_unresolvable > /dev/null 2>&1; then
    fail_test "wait_unresolvable accepted a missing initial result"
fi
[ -z "$REQUESTED_AT" ] \
    || fail_test "wait_unresolvable carried stale requested_at $REQUESTED_AT"
)

# build_engine_binary diagnostics: prebuilt copy and chmod
# failures route through fail with the path, like the
# cargo-built copy; a directory BUILDCRAB_BIN is not an
# executable file.
sed -n '/^build_engine_binary() {/,/^}/p' "$HARNESS_DIR/run-harness.sh" \
    > "$tmp/build-engine-binary.sh"
(
# shellcheck disable=SC1091
. "$tmp/build-engine-binary.sh"
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
fail() { echo "run-harness: $*" >&2; exit 1; }
# shellcheck disable=SC2329 # invoked indirectly by the extracted function
budget_run_bounded() { shift; "$@"; }
mkdir -p "$tmp/prebuilt-harness" "$tmp/prebuilt-bin"
printf '#!/usr/bin/env bash\nexit 1\n' > "$tmp/prebuilt-bin/cp"
chmod +x "$tmp/prebuilt-bin/cp"
set +e
prebuilt_out="$(
    HARNESS_DIR="$tmp/prebuilt-harness" BUILDCRAB_BIN="$tmp/stock0" \
        PATH="$tmp/prebuilt-bin:$PATH" build_engine_binary 2>&1
)"
code=$?
set -e
[ "$code" -ne 0 ] || fail_test "prebuilt copy failure passed"
case "$prebuilt_out" in
    *"cannot copy prebuilt buildcrab $tmp/stock0 to $tmp/prebuilt-harness/buildcrab"*) ;;
    *) fail_test "prebuilt copy failure lacks fail diagnostic: $prebuilt_out" ;;
esac
rm "$tmp/prebuilt-bin/cp"
printf '#!/usr/bin/env bash\nexit 1\n' > "$tmp/prebuilt-bin/chmod"
chmod +x "$tmp/prebuilt-bin/chmod"
set +e
prebuilt_out="$(
    HARNESS_DIR="$tmp/prebuilt-harness" BUILDCRAB_BIN="$tmp/stock0" \
        PATH="$tmp/prebuilt-bin:$PATH" build_engine_binary 2>&1
)"
code=$?
set -e
[ "$code" -ne 0 ] || fail_test "prebuilt chmod failure passed"
case "$prebuilt_out" in
    *"cannot make copied buildcrab executable: $tmp/prebuilt-harness/buildcrab"*) ;;
    *) fail_test "prebuilt chmod failure lacks fail diagnostic: $prebuilt_out" ;;
esac
rm "$tmp/prebuilt-bin/chmod"
set +e
prebuilt_out="$(
    HARNESS_DIR="$tmp/prebuilt-harness" BUILDCRAB_BIN="$tmp/root" \
        build_engine_binary 2>&1
)"
code=$?
set -e
[ "$code" -ne 0 ] || fail_test "directory BUILDCRAB_BIN passed"
case "$prebuilt_out" in
    *"BUILDCRAB_BIN is not an executable file: $tmp/root"*) ;;
    *) fail_test "directory BUILDCRAB_BIN lacks diagnostic: $prebuilt_out" ;;
esac
)

# Progress on the capture grace and the backend-restart
# wait, with the budget remaining in the failure.
sed -n -e '/^capture_exit_code_ok() {/,/^}/p' \
    -e '/^recorded_recipe_identity() {/,/^}/p' \
    -e '/^find_capture() {/,/^}/p' "$HARNESS_DIR/run-harness.sh" \
    > "$tmp/find-capture.sh"
mkdir -p "$tmp/findcap/captures"
set +e
real_harness_dir="$HARNESS_DIR"
# shellcheck disable=SC2016 # $1/$2 are the inner script parameters
capture_out="$(
    env HARNESS_DIR="$tmp/findcap" CAPTURES_BEFORE="" BACKEND=rpm \
        WAIT_TIMEOUT_SECONDS=2 WAIT_POLL_SECONDS=1 \
        HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 )) \
        bash -c '. "$1/budget.sh"; . "$1/corpus.sh"; . "$2"; find_capture buildcrab-hello /usr/lib/build/build' \
        _ "$real_harness_dir" "$tmp/find-capture.sh" 2>&1
)"
capture_code=$?
set -e
[ "$capture_code" -ne 0 ] \
    || fail_test "find_capture succeeded with no capture"
case "$capture_out" in
    *"waiting for a new buildcrab-hello.spec capture"*"budget remaining"*) ;;
    *) fail_test "find_capture lacks progress/budget: $capture_out" ;;
esac
# find_capture on arch/flatpak/apk/preinstallimage, where the
# recipe name is
# shared across packages: identity is judged before
# completeness. A capture whose recorded recipe is missing,
# empty, or symlinked, or whose inputs are symlinked, cannot
# be proven another package's and is unreadable evidence the
# caller fails on. A capture whose recorded recipe names
# another package is that package's dispatch however
# incomplete its exit code, target, or recorded inputs are:
# a concurrent build of another package is still being
# recorded while this package is judged, and its evidence is
# judged on its own turn. A budget refusal reading the
# recipe, or reading the exit code or target of a capture
# that names this package, is unreadable.
for backend_recipe in "arch PKGBUILD" "flatpak flatpak.yaml" "apk APKBUILD" \
    "preinstallimage _preinstallimage"; do
    read -r backend recipe_name <<<"$backend_recipe"
    setup_findcap() {
        # $1 = capture name, $2 = recorded recipe content
        mkdir -p "$tmp/findcap2/captures/$1/inputs"
        printf '%s\n' --root /root "$recipe_name" \
            > "$tmp/findcap2/captures/$1/argv"
        printf '%s\n' /usr/lib/build/build \
            > "$tmp/findcap2/captures/$1/target"
        printf '0\n' > "$tmp/findcap2/captures/$1/exit-code"
        printf '%s\n' "$2" \
            > "$tmp/findcap2/captures/$1/inputs/$recipe_name"
        echo x > "$tmp/findcap2/captures/$1/inputs/.build.config"
        echo x > "$tmp/findcap2/captures/$1/inputs/.build.rpmlist"
    }
    reset_findcap() {
        rm -rf "$tmp/findcap2"
        setup_findcap cap-good 'pkgname=buildcrab-hello'
        setup_findcap cap-bad 'pkgname=buildcrab-other'
    }
    run_find_capture() {
        # $1 = budget stub mode: none, grep-bad, exit-bad,
        # or target-bad
        # shellcheck disable=SC2016 # $1..$4/$FIND_STUB are inner parameters
        env HARNESS_DIR="$tmp/findcap2" CAPTURES_BEFORE="" \
            BACKEND="$backend" WAIT_TIMEOUT_SECONDS=1 \
            WAIT_POLL_SECONDS=1 FIND_STUB="$1" \
            HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 )) \
            bash -c '
                . "$1/budget.sh"
                . "$1/corpus.sh"
                . "$1/engine-grammar.sh"
                budget_run_bounded() {
                    shift
                    case "$FIND_STUB:$1:$6" in
                        grep-bad:sh:*cap-bad*) return 1 ;;
                    esac
                    case "$FIND_STUB:$1:$4" in
                        exit-bad:head:*cap-bad*/exit-code) return 1 ;;
                        target-bad:head:*cap-bad*/target) return 1 ;;
                    esac
                    "$@"
                }
                . "$2"
                . "$3"
                find_capture buildcrab-hello /usr/lib/build/build
                echo "rc=$? unreadable=$CAPTURE_UNREADABLE count=$CAPTURE_COUNT"
            ' _ "$HARNESS_DIR" "$tmp/classify-argv.sh" \
                "$tmp/find-capture.sh" 2>&1
    }
    reset_findcap
    findcap_out="$(run_find_capture none)"
    case "$findcap_out" in
        *"rc=0 unreadable=0 count=1"*) ;;
        *) fail_test "find_capture $backend refused another package's capture: $findcap_out" ;;
    esac
    for variant in missing-recipe empty-recipe symlink-recipe \
        inputs-symlink partial-recipe missing-exit missing-target empty-exit \
        garbage-exit range-exit missing-inputs-config \
        empty-inputs-rpmlist symlink-inputs-config; do
        reset_findcap
        case "$variant" in
            missing-recipe)
                rm "$tmp/findcap2/captures/cap-bad/inputs/$recipe_name" ;;
            empty-recipe)
                : > "$tmp/findcap2/captures/cap-bad/inputs/$recipe_name" ;;
            symlink-recipe)
                rm "$tmp/findcap2/captures/cap-bad/inputs/$recipe_name"
                printf 'pkgname=buildcrab-other\n' > "$tmp/other-recipe"
                ln -s "$tmp/other-recipe" \
                    "$tmp/findcap2/captures/cap-bad/inputs/$recipe_name" ;;
            partial-recipe)
                printf '%s\n' '# maintainer comment only' \
                    > "$tmp/findcap2/captures/cap-bad/inputs/$recipe_name" ;;
            inputs-symlink)
                rm -rf "$tmp/findcap2/captures/cap-bad/inputs" \
                    "$tmp/findcap2/evil-inputs"
                mkdir -p "$tmp/findcap2/evil-inputs"
                printf 'pkgname=buildcrab-hello\n' \
                    > "$tmp/findcap2/evil-inputs/$recipe_name"
                ln -s "$tmp/findcap2/evil-inputs" \
                    "$tmp/findcap2/captures/cap-bad/inputs" ;;
            missing-exit)
                rm "$tmp/findcap2/captures/cap-bad/exit-code" ;;
            missing-target)
                rm "$tmp/findcap2/captures/cap-bad/target" ;;
            empty-exit)
                : > "$tmp/findcap2/captures/cap-bad/exit-code" ;;
            garbage-exit)
                printf 'x\n' > "$tmp/findcap2/captures/cap-bad/exit-code" ;;
            range-exit)
                printf '256\n' > "$tmp/findcap2/captures/cap-bad/exit-code" ;;
            missing-inputs-config)
                rm "$tmp/findcap2/captures/cap-bad/inputs/.build.config" ;;
            empty-inputs-rpmlist)
                : > "$tmp/findcap2/captures/cap-bad/inputs/.build.rpmlist" ;;
            symlink-inputs-config)
                rm "$tmp/findcap2/captures/cap-bad/inputs/.build.config"
                ln -s /etc/hostname \
                    "$tmp/findcap2/captures/cap-bad/inputs/.build.config" ;;
        esac
        findcap_out="$(run_find_capture none)"
        case "$variant" in
            missing-recipe|empty-recipe|symlink-recipe|inputs-symlink|partial-recipe)
                # Identity unprovable: could be this
                # package's invocation hiding.
                case "$findcap_out" in
                    *"rc=0 unreadable=1 count=1"*) ;;
                    *) fail_test "find_capture $backend $variant not unreadable beside a complete capture: $findcap_out" ;;
                esac
                ;;
            *)
                # Recorded recipe names another package:
                # its incompleteness is its own evidence.
                case "$findcap_out" in
                    *"rc=0 unreadable=0 count=1"*) ;;
                    *) fail_test "find_capture $backend $variant refused another package's incomplete capture: $findcap_out" ;;
                esac
                ;;
        esac
    done
    # A budget refusal reading the recorded recipe, the
    # exit code, or the target is incomplete evidence, not
    # another package.
    reset_findcap
    printf 'pkgname=buildcrab-hello\n' \
        > "$tmp/findcap2/captures/cap-bad/inputs/$recipe_name"
    findcap_out="$(run_find_capture grep-bad)"
    case "$findcap_out" in
        *"rc=0 unreadable=1 count=1"*) ;;
        *) fail_test "find_capture $backend grep budget refusal read as another package: $findcap_out" ;;
    esac
    findcap_out="$(run_find_capture exit-bad)"
    case "$findcap_out" in
        *"rc=0 unreadable=1 count=1"*) ;;
        *) fail_test "find_capture $backend exit-code budget refusal skipped: $findcap_out" ;;
    esac
    findcap_out="$(run_find_capture target-bad)"
    case "$findcap_out" in
        *"rc=0 unreadable=1 count=1"*) ;;
        *) fail_test "find_capture $backend target budget refusal skipped: $findcap_out" ;;
    esac
done
# find_capture on the nameless preinstallimage shape: the
# Factory preinstallimage-base recipe carries no Name:
# line, so correlation judges the complete nameless shape
# (dependency declaration, no name field) for that
# corpus-declared package only. A partial copy with no
# declaration is unreadable, a nameless recipe beside a
# named package proves nothing, and a recipe naming
# another package is that package's dispatch.
run_find_capture_pkg() {
    # $1 = package
    # shellcheck disable=SC2016 # $1..$4 are the inner parameters
    env HARNESS_DIR="$tmp/findcap2" CAPTURES_BEFORE="" \
        BACKEND=preinstallimage WAIT_TIMEOUT_SECONDS=1 \
        WAIT_POLL_SECONDS=1 \
        HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 )) \
        bash -c '
            . "$1/budget.sh"
            . "$1/corpus.sh"
            . "$1/engine-grammar.sh"
            . "$2"
            . "$3"
            find_capture "$4" /usr/lib/build/build
            echo "rc=$? unreadable=$CAPTURE_UNREADABLE count=$CAPTURE_COUNT"
        ' _ "$HARNESS_DIR" "$tmp/classify-argv.sh" \
            "$tmp/find-capture.sh" "$1" 2>&1
}
backend=preinstallimage
recipe_name=_preinstallimage
rm -rf "$tmp/findcap2"
setup_findcap cap-nameless 'BuildRequires: bash coreutils
#!BuildIgnore: coreutils'
findcap_out="$(run_find_capture_pkg preinstallimage-base)"
case "$findcap_out" in
    *"rc=0 unreadable=0 count=1"*) ;;
    *) fail_test "find_capture nameless preinstallimage-base refused: $findcap_out" ;;
esac
rm -rf "$tmp/findcap2"
setup_findcap cap-nameless 'buildrequires: bash coreutils
#!buildignore: coreutils'
findcap_out="$(run_find_capture_pkg preinstallimage-base)"
case "$findcap_out" in
    *"rc=0 unreadable=0 count=1"*) ;;
    *) fail_test "find_capture lowercase nameless preinstallimage-base refused: $findcap_out" ;;
esac
rm -rf "$tmp/findcap2"
setup_findcap cap-nameless 'BuildRequires: bash coreutils
#!BuildIgnore: coreutils'
setup_findcap cap-good 'Name: buildcrab-hello
BuildRequires: bash'
findcap_out="$(run_find_capture_pkg buildcrab-hello)"
case "$findcap_out" in
    *"rc=0 unreadable=1 count=1"*) ;;
    *) fail_test "find_capture nameless recipe proved a named package: $findcap_out" ;;
esac
rm -rf "$tmp/findcap2"
setup_findcap cap-good 'BuildRequires: bash coreutils'
setup_findcap cap-partial '# maintainer comment only'
findcap_out="$(run_find_capture_pkg preinstallimage-base)"
case "$findcap_out" in
    *"rc=0 unreadable=1 count=1"*) ;;
    *) fail_test "find_capture partial nameless recipe accepted: $findcap_out" ;;
esac
# Stock reads the tag case-insensitively and anchors it:
# a lowercase declaration is the nameless shape, an
# indented Name: is no keyword, and an empty Name: or
# empty declaration proves nothing.
rm -rf "$tmp/findcap2"
setup_findcap cap-nameless 'buildrequires: bash coreutils
  Name: buildcrab-other'
findcap_out="$(run_find_capture_pkg preinstallimage-base)"
case "$findcap_out" in
    *"rc=0 unreadable=0 count=1"*) ;;
    *) fail_test "find_capture lowercase/indented nameless shape refused: $findcap_out" ;;
esac
for malformed in 'Name:
BuildRequires: bash' 'BuildRequires:'; do
    rm -rf "$tmp/findcap2"
    setup_findcap cap-good 'BuildRequires: bash coreutils'
    setup_findcap cap-bad "$malformed"
    findcap_out="$(run_find_capture_pkg preinstallimage-base)"
    case "$findcap_out" in
        *"rc=0 unreadable=1 count=1"*) ;;
        *) fail_test "find_capture malformed nameless shape accepted: $findcap_out" ;;
    esac
done
rm -rf "$tmp/findcap2"
setup_findcap cap-nameless 'BuildRequires: bash coreutils'
setup_findcap cap-other 'name: buildcrab-other
BuildRequires: bash'
findcap_out="$(run_find_capture_pkg preinstallimage-base)"
case "$findcap_out" in
    *"rc=0 unreadable=0 count=1"*) ;;
    *) fail_test "find_capture nameless beside another package refused: $findcap_out" ;;
esac
# find_capture on rpm, where the recipe name identifies the
# package: a concurrent build of another package beside a
# complete capture (still recording, so no exit code yet, or
# recorded inputs in another shape) is skipped by identity,
# while a same-package capture still being written gets the
# grace to settle and a permanently unreadable one still
# fails closed after it.
setup_rpm_findcap() {
    # $1 = capture name, $2 = recipe, $3 = with-exit yes/no
    mkdir -p "$tmp/findcap3/captures/$1/inputs"
    printf '%s\n' --root /root "$2" \
        > "$tmp/findcap3/captures/$1/argv"
    printf '%s\n' /usr/lib/build/build \
        > "$tmp/findcap3/captures/$1/target"
    echo x > "$tmp/findcap3/captures/$1/inputs/.build.config"
    echo x > "$tmp/findcap3/captures/$1/inputs/.build.rpmlist"
    if [ "$3" = yes ]; then
        printf '0\n' > "$tmp/findcap3/captures/$1/exit-code"
    fi
}
run_rpm_find_capture() {
    # shellcheck disable=SC2016 # $1..$3 are the inner parameters
    env HARNESS_DIR="$tmp/findcap3" CAPTURES_BEFORE="" \
        BACKEND="${FC_BACKEND:-rpm}" \
        WAIT_TIMEOUT_SECONDS="${FC_WAIT:-5}" \
        WAIT_POLL_SECONDS=1 \
        HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 )) \
        bash -c '
            . "$1/budget.sh"
            . "$1/corpus.sh"
            . "$1/engine-grammar.sh"
            . "$2"
            . "$3"
            find_capture cowsay /usr/lib/build/build
            echo "rc=$? unreadable=$CAPTURE_UNREADABLE count=$CAPTURE_COUNT"
        ' _ "$HARNESS_DIR" "$tmp/classify-argv.sh" \
            "$tmp/find-capture.sh" 2>&1
}
rm -rf "$tmp/findcap3"
setup_rpm_findcap cap-cowsay cowsay.spec yes
setup_rpm_findcap cap-concurrent haveged.spec no
findcap_out="$(run_rpm_find_capture)"
case "$findcap_out" in
    *"rc=0 unreadable=0 count=1"*) ;;
    *) fail_test "find_capture rpm refused a concurrent other-package capture: $findcap_out" ;;
esac
printf '0\n' > "$tmp/findcap3/captures/cap-concurrent/exit-code"
rm "$tmp/findcap3/captures/cap-concurrent/inputs/.build.rpmlist"
findcap_out="$(run_rpm_find_capture)"
case "$findcap_out" in
    *"rc=0 unreadable=0 count=1"*) ;;
    *) fail_test "find_capture rpm refused another package's recorded inputs: $findcap_out" ;;
esac
rm -rf "$tmp/findcap3"
setup_rpm_findcap cap-cowsay cowsay.spec yes
setup_rpm_findcap cap-retry cowsay.spec no
( sleep 1
  printf '0\n' > "$tmp/findcap3/captures/cap-retry/exit-code" ) &
findcap_out="$(run_rpm_find_capture)"
case "$findcap_out" in
    *"rc=0 unreadable=0 count=2"*) ;;
    *) fail_test "find_capture rpm did not let a same-package capture settle: $findcap_out" ;;
esac
rm "$tmp/findcap3/captures/cap-retry/exit-code"
findcap_out="$(run_rpm_find_capture)"
case "$findcap_out" in
    *"rc=0 unreadable=1 count=1"*) ;;
    *) fail_test "find_capture rpm settled a permanently incomplete capture clean: $findcap_out" ;;
esac
# Settling in the final poll interval is judged by the
# final scan, not lost to the deadline.
( sleep 4
  printf '0\n' > "$tmp/findcap3/captures/cap-retry/exit-code" ) &
findcap_out="$(run_rpm_find_capture)"
case "$findcap_out" in
    *"rc=0 unreadable=0 count=2"*) ;;
    *) fail_test "find_capture rpm lost a capture settling in the final interval: $findcap_out" ;;
esac
# A deb capture for this package at another version is
# this package's evidence to judge, never another
# package's dispatch to skip.
rm -rf "$tmp/findcap3"
setup_rpm_findcap cap-cowsay cowsay_1.0.dsc yes
setup_rpm_findcap cap-wrong-version cowsay_2.0.dsc no
findcap_out="$(FC_BACKEND=deb FC_WAIT=1 run_rpm_find_capture)"
case "$findcap_out" in
    *"rc=0 unreadable=1 count=1"*) ;;
    *) fail_test "find_capture deb skipped a wrong-version capture: $findcap_out" ;;
esac
# assert_stock_shape split count: grep -c exits 1 on a
# zero count and a budget refusal/timeout returns
# 1/124 with no count; the assignment must capture that
# status instead of exiting the driver under set -e
# before the recorded baseline failure is judged. The
# corpus continues either way.
sed -n '/^stock_shape_fail() {/,/^}/p;/^assert_stock_shape() {/,/^}/p' \
    "$HARNESS_DIR/run-harness.sh" > "$tmp/stock-shape.sh"
mkdir -p "$tmp/stockshape/dualrun/stock/buildcrab-extra"
printf '_buildenv\n_statistics\n' \
    > "$tmp/stockshape/dualrun/stock/buildcrab-extra/binaries.txt"
echo log > "$tmp/stockshape/dualrun/stock/buildcrab-extra/log.txt"
run_stock_shape() {
    # $1 = count-mode: real (zero count), refuse (124, no
    # count), error (2, no count), one, two.
    # shellcheck disable=SC2016 # $1/$2/$3 are the inner script parameters
    bash -c '
        set -euo pipefail
        HARNESS_DIR="$1"; BACKEND=deb; TERM_RESULT=succeeded
        ARCH=x86_64
        STOCK_SHAPE_FAILURES=0; count_mode="$3"
        expected_result() { echo succeeded; }
        budget_run_bounded() {
            shift
            if [ "$2" = "-cE" ]; then
                case "$count_mode" in
                    refuse) return 124 ;;
                    error) return 2 ;;
                    one) echo 1; return 0 ;;
                    two) echo 2; return 0 ;;
                esac
            fi
            "$@"
        }
        . "$2"
        assert_stock_shape buildcrab-extra
        echo "continued failures=$STOCK_SHAPE_FAILURES"
    ' _ "$tmp/stockshape" "$tmp/stock-shape.sh" "$1" 2>&1
}
for count_case in \
    'real split subpackage' \
    'refuse split count failed (rc 124' \
    'error split count failed (rc 2' \
    'one split subpackage' \
    ; do
    read -r count_mode count_want <<<"$count_case"
    stock_out="$(run_stock_shape "$count_mode")" \
        || fail_test "assert_stock_shape $count_mode count exited the driver: $stock_out"
    case "$stock_out" in
        *"$count_want"*"continued failures="*) ;;
        *) fail_test "assert_stock_shape $count_mode count not recorded/continued: $stock_out" ;;
    esac
done
printf '_buildenv\n_statistics\nbuildcrab-extra_1.0_all.deb\nbuildcrab-extra-data_1.0_all.deb\n' \
    > "$tmp/stockshape/dualrun/stock/buildcrab-extra/binaries.txt"
stock_out="$(run_stock_shape two)" \
    || fail_test "assert_stock_shape two count exited: $stock_out"
case "$stock_out" in
    *"continued failures=0"*) ;;
    *) fail_test "assert_stock_shape two count recorded a failure: $stock_out" ;;
esac
# Engine mode has no comparator: result/job/exit agreement
# is judged in assert_stock_shape. A succeeded result with
# a failed job or nonzero exit, and a failed result with a
# clean exit, record a shape failure; agreeing shapes pass.
mkdir -p "$tmp/stockshape/dualrun/engine/buildcrab-extra" \
    "$tmp/stockshape/dualrun/engine/buildcrab-failing"
cp "$tmp/stockshape/dualrun/stock/buildcrab-extra/binaries.txt" \
    "$tmp/stockshape/dualrun/engine/buildcrab-extra/binaries.txt"
echo log > "$tmp/stockshape/dualrun/engine/buildcrab-extra/log.txt"
: > "$tmp/stockshape/dualrun/engine/buildcrab-failing/binaries.txt"
echo 'buildcrab harness deliberate failure' \
    > "$tmp/stockshape/dualrun/engine/buildcrab-failing/log.txt"
run_engine_shape() {
    # $1 = package, $2 = result, $3 = exit code, $4 = job,
    # $5 = backend (deb default), $6 = fixture arch
    # (x86_64 default).
    # shellcheck disable=SC2016 # $1..$8 are the inner script parameters
    bash -c '
        set -euo pipefail
        HARNESS_DIR="$1"; BACKEND="$7"; MODE=engine
        ARCH="$8"
        TERM_RESULT="$3"; STOCK_SHAPE_FAILURES=0
        expected_result() { echo "$TERM_RESULT"; }
        budget_run_bounded() { shift; "$@"; }
        . "$2"
        assert_stock_shape "$6" engine "$4" "$5"
        echo "continued failures=$STOCK_SHAPE_FAILURES"
    ' _ "$tmp/stockshape" "$tmp/stock-shape.sh" "$2" "$3" "$4" "$1" \
        "${5:-deb}" "${6:-x86_64}" 2>&1
}
for shape_case in \
    'buildcrab-extra succeeded 0 succeeded 0' \
    'buildcrab-extra succeeded 1 succeeded 1' \
    'buildcrab-extra succeeded 0 failed 1' \
    'buildcrab-extra succeeded "" succeeded 1' \
    'buildcrab-failing failed 1 failed 0' \
    'buildcrab-failing failed 0 failed 1' \
    'buildcrab-failing failed 1 succeeded 1' \
    ; do
    read -r shape_pkg shape_result shape_exit shape_job shape_want \
        <<<"$shape_case"
    [ "$shape_exit" = '""' ] && shape_exit=""
    stock_out="$(run_engine_shape "$shape_pkg" "$shape_result" \
        "$shape_exit" "$shape_job")" \
        || fail_test "engine shape $shape_case exited: $stock_out"
    case "$stock_out" in
        *"continued failures=$shape_want"*) ;;
        *) fail_test "engine shape $shape_case: $stock_out" ;;
    esac
done
# The apk shape failure names the arm that ran: in the
# engine-only CI apk leg there is no stock arm, so a
# succeeded package with no .apk is an engine failure,
# never a stock-baseline one.
mkdir -p "$tmp/stockshape/dualrun/engine/buildcrab-hello"
printf '_buildenv\n_statistics\n' \
    > "$tmp/stockshape/dualrun/engine/buildcrab-hello/binaries.txt"
echo log > "$tmp/stockshape/dualrun/engine/buildcrab-hello/log.txt"
stock_out="$(run_engine_shape buildcrab-hello succeeded 0 succeeded apk)" \
    || fail_test "engine shape apk no-apk exited: $stock_out"
case "$stock_out" in
    *"engine buildcrab-hello binaries lack an .apk"*"continued failures=1"*) ;;
    *) fail_test "engine shape apk no-apk not arm-labelled: $stock_out" ;;
esac
case "$stock_out" in
    *"stock buildcrab-hello"*)
        fail_test "engine shape apk no-apk mislabelled stock: $stock_out" ;;
esac
# The buildcrab-extra split count is backend-aware: two
# artifacts of the backend's own format (deb/arch/apk
# split), never one plus a stray artifact of another
# format, and the non-splitting extra backends (flatpak
# one bundle, kiwi one image, preinstallimage one
# archive) carry no split count at all. The apk pair is
# the proof-rerun shape: counting only .deb/.pkg.tar
# read two .apk as a missing split subpackage.
split_shape_case() {
    # $1 = backend, $2 = wanted shape failures,
    # $3.. = binary names beside the bookkeeping pair.
    local split_backend="$1" split_want="$2"
    shift 2
    { printf '_buildenv\n_statistics\n'
      printf '%s\n' "$@"
    } > "$tmp/stockshape/dualrun/engine/buildcrab-extra/binaries.txt"
    stock_out="$(run_engine_shape buildcrab-extra succeeded \
        0 succeeded "$split_backend")" \
        || fail_test "split shape $split_backend $* exited: $stock_out"
    case "$stock_out" in
        *"continued failures=$split_want"*) ;;
        *) fail_test "split shape $split_backend $* want failures=$split_want: $stock_out" ;;
    esac
}
split_shape_case apk 0 \
    buildcrab-extra-1.0-r0.apk buildcrab-extra-data-1.0-r0.apk
split_shape_case apk 1 \
    buildcrab-extra-1.0-r0.apk
split_shape_case apk 1 \
    buildcrab-extra-1.0-r0.apk buildcrab-extra-data_1.0_all.deb
split_shape_case arch 0 \
    buildcrab-extra-1.0-1-x86_64.pkg.tar.zst \
    buildcrab-extra-data-1.0-1-x86_64.pkg.tar.zst
split_shape_case arch 1 \
    buildcrab-extra-1.0-1-x86_64.pkg.tar.zst \
    buildcrab-extra-data-1.0-r0.apk
split_shape_case arch 1 \
    buildcrab-extra-1.0-1-x86_64.pkg.tar.bz2 \
    buildcrab-extra-data-1.0-1-x86_64.pkg.tar.bz2
split_shape_case deb 0 \
    buildcrab-extra_1.0_all.deb buildcrab-extra-data_1.0_all.deb
split_shape_case deb 1 \
    buildcrab-extra_1.0_all.deb buildcrab-extra-data-1.0-r0.apk
split_shape_case flatpak 0 \
    org.buildcrab.Extra_1.0_x86_64.flatpak
split_shape_case kiwi 0 \
    buildcrab-extra.x86_64-1.0.raw
split_shape_case preinstallimage 0 \
    preinstallimage.info preinstallimage.tar.zst
# Stock publishes no _buildenv for productcompose: the
# succeeded shape is _statistics beside the composer
# report, and the same listing under another backend
# still fails for the missing _buildenv.
printf '_statistics\nbuildcrab-hello-1.0-x86_64-Build1.2.report\n' \
    > "$tmp/stockshape/dualrun/engine/buildcrab-hello/binaries.txt"
stock_out="$(run_engine_shape buildcrab-hello succeeded 0 succeeded productcompose)" \
    || fail_test "engine shape productcompose exited: $stock_out"
case "$stock_out" in
    *"continued failures=0"*) ;;
    *) fail_test "engine shape productcompose no-buildenv: $stock_out" ;;
esac
stock_out="$(run_engine_shape buildcrab-hello succeeded 0 succeeded deb)" \
    || fail_test "engine shape deb no-buildenv exited: $stock_out"
case "$stock_out" in
    *"binaries lack _buildenv"*"continued failures="*) ;;
    *) fail_test "engine shape deb no-buildenv not judged: $stock_out" ;;
esac
# A succeeded kiwi baseline whose only primary is a
# compressed container archive (.docker.tar.xz /
# .oci.tar.xz) or a vmx-compressed vhd/vhdfixed
# (.xz/.bz2) publishes a modelled primary
# (dualrun-compare.py KIWI_PRIMARY_SUFFIXES), so the
# stock-shape check accepts it; unmodelled compression,
# a generic tar.xz, or a sidecar alone is not a primary
# and still fails.
for kiwi_primary in \
    buildcrab-hello.x86_64-1.0.docker.tar.xz \
    buildcrab-hello.x86_64-1.0.oci.tar.xz \
    buildcrab-hello.x86_64-1.0.vhd.xz \
    buildcrab-hello.x86_64-1.0.vhd.bz2 \
    buildcrab-hello.x86_64-1.0.vhdfixed.xz \
    buildcrab-hello.x86_64-1.0.vhdfixed.bz2 \
    ; do
    printf '_buildenv\n_statistics\n%s\n' "$kiwi_primary" \
        > "$tmp/stockshape/dualrun/engine/buildcrab-hello/binaries.txt"
    stock_out="$(run_engine_shape buildcrab-hello succeeded 0 succeeded kiwi)" \
        || fail_test "engine shape kiwi $kiwi_primary exited: $stock_out"
    case "$stock_out" in
        *"continued failures=0"*) ;;
        *) fail_test "engine shape kiwi $kiwi_primary not accepted: $stock_out" ;;
    esac
done
for kiwi_nonprimary in \
    buildcrab-hello.x86_64-1.0.docker.tar.bz2 \
    buildcrab-hello.x86_64-1.0.oci.tar.bz2 \
    buildcrab-hello.x86_64-1.0.tar.xz \
    buildcrab-hello.x86_64-1.0.vhd.gz \
    buildcrab-hello.x86_64-1.0.vhdfixed.gz \
    buildcrab-hello.x86_64-1.0.vhd.xz.sha256 \
    buildcrab-hello.x86_64-1.0.packages \
    ; do
    printf '_buildenv\n_statistics\n%s\n' "$kiwi_nonprimary" \
        > "$tmp/stockshape/dualrun/engine/buildcrab-hello/binaries.txt"
    stock_out="$(run_engine_shape buildcrab-hello succeeded 0 succeeded kiwi)" \
        || fail_test "engine shape kiwi $kiwi_nonprimary exited: $stock_out"
    case "$stock_out" in
        *"binaries lack a kiwi image artifact"*"continued failures=1"*) ;;
        *) fail_test "engine shape kiwi $kiwi_nonprimary not refused: $stock_out" ;;
    esac
done
# The kiwi primary carries the fixture arch: the
# aarch64 leg accepts its own primary, and a
# wrong-arch-only listing fails in both directions
# (engine mode has no comparator to diff it), as does
# a primary with no arch segment at all.
for kiwi_arch_case in \
    'aarch64 buildcrab-hello.aarch64-1.0.vhdfixed.xz 0' \
    'aarch64 buildcrab-hello.aarch64-1.0.0-Build1.1.raw.xz 0' \
    'x86_64 buildcrab-hello.aarch64-1.0.vhdfixed.xz 1' \
    'aarch64 buildcrab-hello.x86_64-1.0.vhdfixed.xz 1' \
    'x86_64 buildcrab-hello-1.0.raw.xz 1' \
    ; do
    read -r kiwi_arch kiwi_primary kiwi_want <<<"$kiwi_arch_case"
    printf '_buildenv\n_statistics\n%s\n' "$kiwi_primary" \
        > "$tmp/stockshape/dualrun/engine/buildcrab-hello/binaries.txt"
    stock_out="$(run_engine_shape buildcrab-hello succeeded 0 succeeded kiwi "$kiwi_arch")" \
        || fail_test "engine shape kiwi $kiwi_arch_case exited: $stock_out"
    case "$stock_out" in
        *"continued failures=$kiwi_want"*) ;;
        *) fail_test "engine shape kiwi $kiwi_arch_case: $stock_out" ;;
    esac
done
sed -n '/^wait_backend_restart() {/,/^}/p' "$HARNESS_DIR/stand-up.sh" \
    > "$tmp/wait-backend.sh"
printf '%s\n' '#!/usr/bin/env bash' 'exit 1' > "$tmp/engine-stub"
chmod +x "$tmp/engine-stub"
set +e
# shellcheck disable=SC2016 # $1/$2 are the inner script parameters
backend_out="$(
    env ENGINE="$tmp/engine-stub" BACKEND_CONTAINER=backend-1 \
        BASE_URL="http://127.0.0.1:1" \
        HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 )) \
        bash -c '. "$1/budget.sh"; . "$2"; wait_backend_restart 2' \
        _ "$real_harness_dir" "$tmp/wait-backend.sh" 2>&1
)"
backend_code=$?
set -e
[ "$backend_code" -ne 0 ] \
    || fail_test "wait_backend_restart succeeded with no backend"
case "$backend_out" in
    *"waiting for the backend"*"budget remaining"*) ;;
    *) fail_test "backend restart wait lacks progress/budget: $backend_out" ;;
esac
# The /about probe inside that wait gets the time left to
# the wait deadline (2s here), never a fresh 10s cap past
# it; the daemon probe beside it is deadline-gated the
# same way. Stub curl to record the bound it is given.
backend_cap_ok=0
for _ in 1 2 3; do
    set +e
    # shellcheck disable=SC2016 # $1/$2 are the inner script parameters
    backend_cap_out="$(
        env ENGINE="$tmp/engine-stub" BACKEND_CONTAINER=backend-1 \
            BASE_URL="http://127.0.0.1:1" \
            HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + 60 )) \
            bash -c '
                . "$1/budget.sh"; . "$2"
                curl() { echo "stub-curl:$*"; return 1; }
                daemon_running() { return 1; }
                wait_backend_restart 2
            ' _ "$real_harness_dir" "$tmp/wait-backend.sh" 2>&1
    )"
    set -e
    case "$backend_cap_out" in
        *"--connect-timeout 2"*"--max-time 2"*)
            backend_cap_ok=1
            break
            ;;
    esac
done
[ "$backend_cap_ok" -eq 1 ] \
    || fail_test "wait_backend_restart curl cap is not the remaining wait: $backend_cap_out"
case "$backend_cap_out" in
    *"--max-time 10"*)
        fail_test "wait_backend_restart curl got a fresh 10s past its deadline: $backend_cap_out"
        ;;
esac

# Driver checks: stub stand-up.sh, curl, rpm, and the engine
# binary, run the real run-harness.sh. The stub OBS reports
# per-package result/job state that only a rebuild advances;
# each rebuild also records a capture for the package's recipe
# under the current arm's engine target, mirroring the shim.
# Modes: happy, unchanged, engine-failed, metadata-diff,
# stock-failed, stock-no-{binary-rpm,rpmlint,generated-buildreqs},
# wrong-spec,
# pre-rebuild, provision-inflight-stock,
# stale-{stock,engine},
# empty-history, snapshot-fail-{stock,engine},
# snapshot-{garbage,truncated,bare}-engine,
# snapshot-{truncated-entry,malformed}-stock,
# result-truncated-stock, binaries-truncated-stock,
# captures-snapshot-fail, wrong-target,
# standup-fail-{stock,engine},
# binaries-unicode-stock, capture-unreadable-unresolvable,
# unresolvable-dispatched, and the unresolvable buildinfo
# shapes. A failed snapshot must fail that package before its
# rebuild request, never baseline at 0 and accept the
# previous arm's job; every per-package failure is recorded
# and the corpus, comparison, and report still cover every
# package, so one blocker cannot hide the rest.
# Snapshot failures select by arm, package, and snapshot
# phase (the pre-rebuild history lookup for that arm's
# hello), never by global call count: a count can land in
# the wrong arm while the rebuild total still looks right.
run_driver_case() {
    local mode="$1" want_exit="$2" want_text="$3" tier="${4:-smoke}"
    local dir="$tmp/driver-$mode"
    mkdir -p "$dir/harness/captures" "$dir/bin" "$dir/state"
    cp "$HARNESS_DIR/run-harness.sh" "$HARNESS_DIR/dualrun-compare.py" "$HARNESS_DIR/snapshot-extract.py" \
        "$HARNESS_DIR/obs_model.py" "$HARNESS_DIR/fixture_model.py" \
        "$HARNESS_DIR/postcheck_model.py" "$HARNESS_DIR/tar_model.py" \
        "$HARNESS_DIR/engine-grammar.sh" \
        "$HARNESS_DIR/corpus.sh" "$HARNESS_DIR/budget.sh" "$dir/harness/"
    echo 0 > "$dir/state/rebuilds"
    : > "$dir/state/rebuild-requests"
    echo 0 > "$dir/state/resultcalls"
    echo stock > "$dir/state/arm"
    local pkg
    for pkg in buildcrab-hello buildcrab-c buildcrab-python \
        buildcrab-flavor:extra buildcrab-sccache \
        buildcrab-baselibs buildcrab-failing \
        buildcrab-unresolvable buildcrab-genbuildreqs \
        buildcrab-modulemd; do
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
echo "BUILD_ENGINE=[\${BUILD_ENGINE-<unset>}] ENGINE_TARGET=[\${ENGINE_TARGET-<unset>}] FIXTURE_VARIANT=[\${FIXTURE_VARIANT-<unset>}] FIXTURE_ARCH=[\${FIXTURE_ARCH-<unset>}]" >> "$dir/engines"
if [ "\${ENGINE_TARGET:-}" = "/harness/buildcrab" ]; then
    echo engine > "$dir/state/arm"
else
    echo stock > "$dir/state/arm"
fi
if [ "\${ENGINE_TARGET:-}" = "/harness/buildcrab" ] && [ "$mode" = "standup-fail-engine" ]; then
    echo "stub stand-up failure" >&2
    exit 1
fi
if [ "\${ENGINE_TARGET:-}" = "/usr/lib/build/build" ] && [ "$mode" = "standup-fail-stock" ]; then
    echo "stub stand-up failure" >&2
    exit 1
fi
if [ "\${ENGINE_TARGET:-}" = "/harness/buildcrab" ] && [ "$mode" = "captures-snapshot-fail" ]; then
    rm -rf "$dir/harness/captures"
fi
if [ "$mode" = "string-arches" ]; then
    printf '%s\n' 'ARCHES = "x86_64"' >> "$dir/harness/obs_model.py"
fi
if [ "$mode" = "src-arches" ]; then
    printf '%s\n' 'ARCHES = set(ARCHES) | {"banana", "src"}' >> "$dir/harness/obs_model.py"
fi
if [ "\${ENGINE_TARGET:-}" = "/harness/buildcrab" ] && [ "$mode" = "unresolvable-early-dispatch" ]; then
    mkdir -p "$dir/harness/captures/early1/inputs"
    printf -- '--root\n/tmp/root\nbuildcrab-unresolvable.spec\n' > "$dir/harness/captures/early1/argv"
    echo /harness/buildcrab > "$dir/harness/captures/early1/target"
    echo 1 > "$dir/harness/captures/early1/exit-code"
    echo x > "$dir/harness/captures/early1/inputs/.build.config"
    echo x > "$dir/harness/captures/early1/inputs/.build.rpmlist"
fi
if [ "\${ENGINE_TARGET:-}" = "/usr/lib/build/build" ] && [ "$mode" = "provision-inflight-stock" ]; then
    # Provision dispatched the failing package and it is
    # still building when the arm starts: the capture
    # directory exists (the shim creates it at engine entry)
    # but has no exit code yet, and no job-history entry
    # exists for the in-flight job.
    echo building > "$dir/state/result-buildcrab-failing"
    mkdir -p "$dir/harness/captures/cap-inflight/inputs"
    printf -- '--root\n/tmp/root\nbuildcrab-failing.spec\n' > "$dir/harness/captures/cap-inflight/argv"
    echo /usr/lib/build/build > "$dir/harness/captures/cap-inflight/target"
    echo x > "$dir/harness/captures/cap-inflight/inputs/.build.config"
    echo x > "$dir/harness/captures/cap-inflight/inputs/.build.rpmlist"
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
    # rpm stub: metadata is a valid query-format head;
    # downloads are minimal real rpms whose payload content
    # hashes to the stub --dump digest, so the driver's
    # digest check and payload verification judge them.
    # Payload is one valid --dump row. Broken-shaped
    # evidence is a comparator shape error, so the stub must
    # emit the declared shapes, not the raw content: identity
    # (NAME/VERSION/RELEASE/ARCH/SOURCERPM) derives from the
    # rpm filename, a source rpm carries no SOURCERPM, a gzip
    # payload, no binary-only rpmlib capabilities, and a
    # relative spec payload row, while a binary rpm carries
    # the zstd rpmlib set and an absolute payload row.
    echo "$mode" > "$dir/state/mode"
    cat > "$dir/bin/rpm" <<EOF
#!/usr/bin/env bash
# A failed --queryformat with successful later queries must
# record no metadata at all (chained queries in the driver).
if [ "\$(cat "$dir/state/mode")" = "metadata-query-fail" ]; then
    for arg in "\$@"; do
        if [ "\$arg" = "--queryformat" ]; then
            exit 1
        fi
    done
fi
# A failed digest check (rpm -K) must record no metadata.
if [ "\$(cat "$dir/state/mode")" = "checksig-fail" ]; then
    for arg in "\$@"; do
        if [ "\$arg" = "-K" ]; then
            exit 1
        fi
    done
fi
for last; do :; done
base="\${last##*/}"
stem="\${base%.rpm}"
arch="\${stem##*.}"
rest="\${stem%.*}"
release="\${rest##*-}"
rest="\${rest%-*}"
version="\${rest##*-}"
name="\${rest%-*}"
case "\$name" in
    buildcrab-c-*) srcname=buildcrab-c ;;
    buildcrab-sccache-*) srcname=buildcrab-sccache ;;
    *) srcname="\$name" ;;
esac
# The SRPM payload spec keeps the recipe name: the flavor
# corpus binary is buildcrab-flavor-extra from
# buildcrab-flavor.spec.
case "\$srcname" in
    buildcrab-flavor-extra) specname=buildcrab-flavor ;;
    *) specname="\$srcname" ;;
esac
if [ "\$arch" = src ]; then
    sourcerpm="(none)"
    compressor=gzip
    payloadflags=9
    case "\$srcname" in
        buildcrab-c|buildcrab-sccache|buildcrab-baselibs) metaarch=x86_64 ;;
        *) metaarch=noarch ;;
    esac
else
    sourcerpm="\$srcname-\$version-\$release.src.rpm"
    compressor=zstd
    payloadflags=19T0
    metaarch="\$arch"
fi
for arg in "\$@"; do
    case "\$arg" in
        --dump)
            if [ "\$arch" = src ]; then
                echo "\$specname.spec 24 1766000000 a649dbb05965890c0ba745a26fd6d7a451de29dabc6cf5f2ba0704892fef9dee 0100644 root root 0 0 0 X"
            else
                # The baselibs corpus shape carries a %ghost
                # alternatives symlink: dump/header metadata
                # only, never payload content. Dump rows
                # stay path-sorted, so the ghost row leads.
                if [ "\$name" = buildcrab-baselibs ]; then
                    echo "/usr/lib64/libbuildcrab-baselibs.so.1 44 1766000000 0000000000000000000000000000000000000000000000000000000000000000 0120777 root root 0 0 0 /etc/alternatives/libbuildcrab-baselibs.so.1"
                fi
                echo "/usr/share/doc/\$name/README 24 1766000000 a649dbb05965890c0ba745a26fd6d7a451de29dabc6cf5f2ba0704892fef9dee 0100644 root root 0 0 0 X"
            fi
            exit 0
            ;;
        --queryformat)
            cat <<META
NAME \$name
VERSION \$version
RELEASE \$release
EPOCH (none)
ARCH \$metaarch
SOURCERPM \$sourcerpm
SUMMARY Tiny corpus package
DESCRIPTION
Tiny corpus package
\$(if [ "\$(cat "$dir/state/mode")" = metadata-diff ] && [ "\$(cat "$dir/state/arm")" = engine ]; then echo 'engine difference'; fi)
LICENSE MIT
GROUP Development/Tools
URL (none)
VENDOR (none)
DISTRIBUTION (none)
PACKAGER (none)
PAYLOADFORMAT cpio
PAYLOADCOMPRESSOR \$compressor
PAYLOADFLAGS \$payloadflags
META
            echo "REQUIRES rpmlib(CompressedFileNames) 16777226 3.0.4-1"
            echo "REQUIRES rpmlib(FileDigests) 16777226 4.6.0-1"
            if [ "\$arch" != src ]; then
                echo "REQUIRES rpmlib(PayloadFilesHavePrefix) 16777226 4.0-1"
                echo "REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1"
            fi
            cat <<META
PROVIDES \$name 8 \$version-\$release
CHANGELOG 1766000000 Harness <harness@example.invalid>
- corpus package
META
            exit 0
            ;;
        --scripts)
            if [ "\$name" = buildcrab-python ] && [ "\$arch" != src ]; then
                printf '%s\n' 'postinstall scriptlet (using /bin/sh):' \
                    'echo "buildcrab-python installed" >/dev/null' \
                    'preuninstall scriptlet (using /bin/sh):' \
                    'echo "buildcrab-python removed" >/dev/null'
            fi
            exit 0
            ;;
        --triggers|--filetriggers)
            exit 0
            ;;
    esac
done
cat "\$last"
EOF
    chmod +x "$dir/bin/rpm"
    cat > "$dir/bin/curl" <<EOF
#!/usr/bin/env bash
url="\${@: -1}"
state="$dir/state"
arm="\$(cat "\$state/arm")"
complete_inflight() {
    # The provision-dispatched failing job ends: result and
    # job history advance, the pre-existing capture gains
    # its exit code, and no new capture is recorded.
    echo failed > "\$state/result-buildcrab-failing"
    old_end="\$(cat "\$state/jobend-buildcrab-failing")"
    now_end="\$(date +%s)"
    if [ "\$now_end" -le "\$old_end" ]; then
        now_end=\$((old_end + 1))
    fi
    echo "\$now_end" > "\$state/jobend-buildcrab-failing"
    echo 1 > "$dir/harness/captures/cap-inflight/exit-code"
}
binaries_for() {
    case "\$1:\$arm:$mode" in
        buildcrab-hello:engine:engine-failed)
            printf '%s\n' _buildenv _statistics
            ;;
        buildcrab-hello:*:stock-no-binary-rpm)
            printf '%s\n' _buildenv _statistics rpmlint.log \
                buildcrab-hello-1.0-1.src.rpm
            ;;
        buildcrab-hello:stock:stock-no-rpmlint)
            printf '%s\n' _buildenv _statistics \\
                buildcrab-hello-1.0-1.noarch.rpm \\
                buildcrab-hello-1.0-1.src.rpm
            ;;
        buildcrab-hello:*)
            printf '%s\n' _buildenv _statistics rpmlint.log \\
                buildcrab-hello-1.0-1.noarch.rpm \\
                buildcrab-hello-1.0-1.src.rpm
            ;;
        buildcrab-c:*)
            printf '%s\n' _buildenv _statistics rpmlint.log \\
                buildcrab-c-1.0-1.src.rpm \\
                buildcrab-c-1.0-1.x86_64.rpm \\
                buildcrab-c-debuginfo-1.0-1.x86_64.rpm \\
                buildcrab-c-debugsource-1.0-1.x86_64.rpm \\
                buildcrab-c-devel-1.0-1.x86_64.rpm
            ;;
        buildcrab-baselibs:*)
            printf '%s\n' _buildenv _statistics rpmlint.log \\
                buildcrab-baselibs-1.0-1.src.rpm \\
                buildcrab-baselibs-1.0-1.x86_64.rpm
            ;;
        buildcrab-python:*)
            printf '%s\n' _buildenv _statistics rpmlint.log \\
                buildcrab-python-1.0-1.noarch.rpm \\
                buildcrab-python-1.0-1.src.rpm
            ;;
        buildcrab-flavor:extra:*)
            printf '%s\n' _buildenv _statistics rpmlint.log \\
                buildcrab-flavor-extra-1.0-1.noarch.rpm \\
                buildcrab-flavor-extra-1.0-1.src.rpm
            ;;
        buildcrab-sccache:*)
            printf '%s\n' _buildenv _statistics rpmlint.log _ccache.tar \\
                buildcrab-sccache-1.0-1.src.rpm \\
                buildcrab-sccache-1.0-1.x86_64.rpm \\
                buildcrab-sccache-debuginfo-1.0-1.x86_64.rpm \\
                buildcrab-sccache-debugsource-1.0-1.x86_64.rpm
            ;;
        buildcrab-genbuildreqs:stock:stock-no-generated-buildreqs)
            printf '%s\n' _buildenv _statistics rpmlint.log \\
                buildcrab-genbuildreqs-1.0-1.noarch.rpm \\
                buildcrab-genbuildreqs-1.0-1.src.rpm
            ;;
        buildcrab-genbuildreqs:*)
            printf '%s\n' _buildenv _statistics rpmlint.log _generated_buildreqs \\
                buildcrab-genbuildreqs-1.0-1.noarch.rpm \\
                buildcrab-genbuildreqs-1.0-1.src.rpm
            ;;
        buildcrab-modulemd:*)
            printf '%s\n' _buildenv _statistics rpmlint.log _modulemd.yaml \\
                buildcrab-modulemd-1.0-1.noarch.rpm \\
                buildcrab-modulemd-1.0-1.src.rpm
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
            printf '<buildstatistics><times><total><time unit="s">6</time></total></times><info><workerid>%s</workerid><file>%s.spec</file></info></buildstatistics>\n' "\$arm" "\${1%%:*}"
            ;;
        _buildenv)
            printf '<buildinfo project="buildcrab:stage2" repository="standard" package="%s"><arch>x86_64</arch><srcmd5>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</srcmd5><release>1</release><config>%%define _project buildcrab:stage2</config><bdep name="bash" version="5.3.20" release="11.1" arch="x86_64" hdrmd5="cccccccccccccccccccccccccccccccc" project="buildcrab:stage2" repository="standard"/></buildinfo>\n' "\$1"
            ;;
        _ccache.tar)
            python3 <<'PYEOF'
import io, sys, tarfile
buffer = io.BytesIO()
with tarfile.open(fileobj=buffer, mode="w") as archive:
    for name, data in [(".build.ccache.type", b"sccache\n"),
                       ("cache/entry", b"cache data\n")]:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
sys.stdout.buffer.write(buffer.getvalue())
PYEOF
            ;;
        _generated_buildreqs)
            printf '%s\n' 'bash >= 1' coreutils
            ;;
        _modulemd.yaml)
            printf '%s\n' \
                'document: modulemd' \
                'version: 2' \
                'data:' \
                '  name: buildcrab-modulemd' \
                '  stream: stable' \
                '  license:' \
                '    module:' \
                '      - MIT' \
                '  artifacts:' \
                '    rpms:' \
                '      - buildcrab-modulemd-0:1.0-1.noarch' \
                '      - buildcrab-modulemd-0:1.0-1.src'
            ;;
        rpmlint.log)
            printf '%s\n' \
                '============================ rpmlint session starts ============================' \
                'rpmlint: 2.10.0' \
                'checks: 43, packages: 2' \
                ' 2 packages and 0 specfiles checked; 0 errors, 0 warnings, 0 filtered, 0 badness; has taken 0.0 s'
            ;;
        *.rpm)
            # A minimal real rpm (lead, headers, cpio
            # payload: gzip source, zstd binary) so the
            # driver's rpm -K seam and
            # payload digest verification judge the same
            # shape as a corpus rpm; the payload content
            # hashes to the stub --dump digest. The
            # payload-digest-lie mode serves different
            # content in the engine arm under the same
            # dump digest.
            lie=0
            if [ "$mode" = "payload-digest-lie" ] && [ "\$arm" = engine ]; then
                lie=1
            fi
            missing=0
            if [ "$mode" = "payload-missing-file" ] && [ "\$arm" = engine ]; then
                missing=1
            fi
            python3 - "\$2" "\$lie" "\$missing" <<'PYEOF'
import gzip, subprocess, sys
name, lie = sys.argv[1], sys.argv[2] == "1"
missing = sys.argv[3] == "1"
stem = name[:-4]
arch = stem.rsplit(".", 1)[1]
rest = stem.rsplit(".", 1)[0]
pkg = rest.rsplit("-", 2)[0]
if pkg.startswith("buildcrab-c-"):
    srcname = "buildcrab-c"
elif pkg.startswith("buildcrab-sccache-"):
    srcname = "buildcrab-sccache"
else:
    srcname = pkg
specname = "buildcrab-flavor" if srcname == "buildcrab-flavor-extra" else srcname
path = "./" + specname + ".spec" if arch == "src" else "./usr/share/doc/" + pkg + "/README"
content = (b"y" if lie else b"x") * 24
def cpio(entry, data, mode=0o100644, ino=1):
    name_bytes = entry.encode() + b"\0"
    fields = [ino, mode, 0, 0, 1, 1766000000, len(data),
              0, 0, 0, 0, len(name_bytes), 0]
    blob = b"070701" + b"".join(b"%08x" % f for f in fields)
    blob += name_bytes
    blob += b"\0" * (-len(blob) % 4)
    blob += data + b"\0" * (-len(data) % 4)
    return blob
payload = cpio("TRAILER!!!", b"", 0, 0) if missing else \
    cpio(path, content) + cpio("TRAILER!!!", b"", 0, 0)
# Header file list matching the stub --dump rows: the
# payload file, plus the baselibs %ghost symlink (flags
# 64, header/dump metadata only) on the binary.
digest = "a649dbb05965890c0ba745a26fd6d7a451de29dabc6cf5f2ba0704892fef9dee"
dump_path = path[1:]
files = [(dump_path, 0, 0o100644, 24, "", digest)]
if arch != "src" and pkg == "buildcrab-baselibs":
    target = "/etc/alternatives/libbuildcrab-baselibs.so.1"
    files.append(("/usr/lib64/libbuildcrab-baselibs.so.1",
                  64, 0o120777, len(target), target, ""))
def header(tags):
    store = b""
    index = b""
    for tag, kind, value, count in tags:
        index += b"".join(part.to_bytes(4, "big")
                           for part in (tag, kind,
                                        len(store), count))
        store += value
    return (b"\x8e\xad\xe8\x01" + b"\0" * 4
            + len(tags).to_bytes(4, "big")
            + len(store).to_bytes(4, "big") + index + store)
def strings(values):
    return b"".join(v.encode() + b"\0" for v in values)
def ints(values, width):
    return b"".join(v.to_bytes(width, "big") for v in values)
dirs = []
for file_path, *_rest in files:
    directory = file_path.rsplit("/", 1)[0] + "/"
    if directory not in dirs:
        dirs.append(directory)
# Binary packages declare and carry zstd (the rpmlib
# PayloadIsZstd shape above); source packages gzip.
# The driver verification must exercise the real
# decompression path each header names.
compressor = b"gzip" if arch == "src" else b"zstd"
tags = [(1124, 6, b"cpio\0", 1),
        (1125, 6, compressor + b"\0", 1),
        (1117, 8, strings([f[0].rsplit("/", 1)[1]
                           for f in files]), len(files)),
        (1118, 8, strings(dirs), len(dirs)),
        (1116, 4, ints([dirs.index(f[0].rsplit("/", 1)[0] + "/")
                        for f in files], 4), len(files)),
        (1037, 4, ints([f[1] for f in files], 4), len(files)),
        (1030, 3, ints([f[2] for f in files], 2), len(files)),
        (1028, 4, ints([f[3] for f in files], 4), len(files)),
        (1036, 8, strings([f[4] for f in files]), len(files)),
        (1035, 8, strings([f[5] for f in files]), len(files)),
        (1033, 3, ints([f[6] if len(f) > 6 else 0
                        for f in files], 2), len(files))]
sig = header([])
sig += b"\0" * (-len(sig) % 8)
if arch == "src":
    body = gzip.compress(payload, mtime=0)
else:
    body = subprocess.run(["zstd", "-c", "-q"], input=payload,
                          capture_output=True,
                          check=True).stdout
rpm = (b"\xed\xab\xee\xdb" + b"\0" * 92 + sig
       + header(tags) + body)
sys.stdout.buffer.write(rpm)
PYEOF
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
    echo "[    0s] started \\"build \${pkg%%:*}.spec\\" at Thu Dec 20 00:00:00 UTC 2026"
    echo "[    1s] ----- building \${pkg%%:*}.spec (user abuild)"
    if [ "\$arm:$mode" = "engine:engine-failed" ] && [ "\$pkg" = buildcrab-hello ]; then
        echo "[    2s] recipe type spec is not claimed by any backend; refusing"
        echo "[    2s] failed \\"build \$pkg.spec\\" at Thu Dec 20 00:00:02 UTC 2026"
        return
    fi
    echo "[    2s] Executing(%prep): /bin/sh -e /var/tmp/rpm-tmp.1"
    if [ "\$pkg" = buildcrab-genbuildreqs ]; then
        echo "[    2s] Executing(%generate_buildrequires): /bin/sh -e /var/tmp/rpm-tmp.0"
    fi
    echo "[    3s] Executing(%build): /bin/sh -e /var/tmp/rpm-tmp.2"
    if [ "\$pkg" = buildcrab-failing ]; then
        echo "buildcrab harness deliberate failure"
        echo "[    4s] RPM build errors:"
        echo "[    4s] failed \\"build \$pkg.spec\\" at Thu Dec 20 00:00:04 UTC 2026"
        return
    fi
    echo "[    4s] Executing(%install): /bin/sh -e /var/tmp/rpm-tmp.3"
    echo "[    5s] calling /usr/lib/rpm/brp-suse.d/brp-25-symlink"
    echo "[    5s] calling /usr/lib/rpm/brp-suse.d/brp-50-generate-fips-hmac"
    binaries_for "\$pkg" | while IFS= read -r name; do
        case "\$name" in
            *.rpm) echo "[    5s] Wrote: /usr/src/packages/RPMS/\$name" ;;
        esac
    done
    if [ "\$result" = failed ]; then
        echo "[    6s] failed \\"build \${pkg%%:*}.spec\\" at Thu Dec 20 00:00:06 UTC 2026"
    else
        echo "[    6s] ... running 00-check-install-rpms"
        echo "[    6s] ... installing all built rpms"
        echo "[    6s] ... running 99-check-remove-rpms"
        echo "[    6s] ... removing all built rpms"
        echo "[    6s] finished \\"build \${pkg%%:*}.spec\\" at Thu Dec 20 00:00:06 UTC 2026"
    fi
}
case "\$url" in
    *cmd=wipe*)
        exit 0
        ;;
    *cmd=rebuild*)
        pkg="\${url##*package=}"
        pkg="\${pkg%%&*}"
        n=\$((\$(cat "\$state/rebuilds") + 1))
        echo "\$n" > "\$state/rebuilds"
        echo 1 > "\$state/rebuilt-\$pkg"
        echo "\$arm \$pkg" >> "\$state/rebuild-requests"
        if [ "$mode" = "provision-inflight-stock" ] && [ "\$arm" = stock ] \
            && [ "\$pkg" = buildcrab-failing ] \
            && [ "\$(cat "\$state/result-\$pkg")" = building ]; then
            # A rebuild request against a building package
            # coalesces into the in-flight job: it completes
            # with no second dispatch and no new capture.
            complete_inflight
            exit 0
        fi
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
            if [ "$mode" = "capture-argv-dangling-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                ln -s /nonexistent-argv "$dir/harness/captures/cap-\$n/argv"
            fi
            if [ "$mode" = "capture-hidden-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/.cap-\$n"
                printf -- '--root\n/tmp/root\n%s.spec\n' "\$pkg" > "$dir/harness/captures/.cap-\$n/argv"
                echo 1 > "$dir/harness/captures/.cap-\$n/exit-code"
            fi
            if [ "$mode" = "capture-argv-missing-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n/inputs"
            fi
            if [ "$mode" = "capture-argv-empty-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                : > "$dir/harness/captures/cap-\$n/argv"
            fi
            if [ "$mode" = "capture-recipe-less-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                printf -- '--root\n/tmp/root\n' > "$dir/harness/captures/cap-\$n/argv"
            fi
            if [ "$mode" = "capture-argv-junk-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                printf 'junk\n' > "$dir/harness/captures/cap-\$n/argv"
            fi
            if [ "$mode" = "capture-argv-newline-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                printf '\n' > "$dir/harness/captures/cap-\$n/argv"
            fi
            if [ "$mode" = "capture-lifecycle-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                printf -- '--root\n/tmp/root\n--kill\n' > "$dir/harness/captures/cap-\$n/argv"
                echo /usr/lib/build/build > "$dir/harness/captures/cap-\$n/target"
                echo 0 > "$dir/harness/captures/cap-\$n/exit-code"
            fi
            if [ "$mode" = "capture-contradictory-unresolvable" ]; then
                mkdir -p "$dir/harness/captures/cap-\$n"
                printf -- '--kill\n--root\n/tmp/root\n%s.spec\n' "\$pkg" > "$dir/harness/captures/cap-\$n/argv"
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
            capture-exit-256:engine:buildcrab-hello)
                exit_code=256
                ;;
        esac
        if [ "$mode" = "pre-rebuild" ] && [ "\$arm" = engine ]; then
            exit 0
        fi
        recipe="\${pkg%%:*}.spec"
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
        if [ "$mode" = "capture-argv-dangling-engine" ] \
            && [ "\$arm" = engine ] && [ "\$pkg" = buildcrab-hello ]; then
            rm "$dir/harness/captures/cap-\$n/argv"
            ln -s /nonexistent-argv "$dir/harness/captures/cap-\$n/argv"
        fi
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
        pkg="\${url##*package=}"
        pkg="\${pkg%%&*}"
        # Snapshot phase: this arm has not requested a
        # rebuild of this package yet. The terminal wait
        # polls the same URL after the request and must not
        # be the lookup that fails.
        phase=poll
        grep -qx "\$arm \$pkg" "\$state/rebuild-requests" \
            || phase=snapshot
        case "$mode:\$arm:\$pkg:\$phase" in
            snapshot-fail-stock:stock:buildcrab-hello:snapshot) exit 28 ;;
            snapshot-fail-engine:engine:buildcrab-hello:snapshot) exit 28 ;;
            snapshot-garbage-engine:engine:buildcrab-hello:snapshot)
                echo 'error <jobhistlist unavailable'
                exit 0
                ;;
            snapshot-truncated-engine:engine:buildcrab-hello:snapshot)
                echo '<jobhistlist>'
                exit 0
                ;;
            snapshot-truncated-entry-stock:stock:buildcrab-hello:snapshot)
                echo "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64' endtime='100' code='succeeded'/>"
                exit 0
                ;;
            snapshot-bare-engine:engine:buildcrab-hello:snapshot)
                echo '<jobhistlist><jobhist/></jobhistlist>'
                exit 0
                ;;
            snapshot-malformed-stock:stock:buildcrab-hello:snapshot)
                echo "<jobhistlist><jobhist package='buildcrab-hello' hostarch='x86_64'/></jobhistlist>"
                exit 0
                ;;
        esac
        # No job was ever dispatched for the unresolvable
        # control: its history is the empty list, never a
        # placeholder job code.
        if [ "\$(cat "\$state/jobcode-\$pkg")" = "none" ]; then
            echo '<jobhistlist/>'
            exit 0
        fi
        if [ "$mode" = "empty-history" ] \\
            && { [ "\$(cat "\$state/rebuilt-\$pkg")" -eq 0 ] \\
                || [ "\$pkg" = buildcrab-unresolvable ]; }; then
            echo '<jobhistlist/>'
            exit 0
        fi
        echo "<?xml version=\\"1.0\\" encoding=\\"UTF-8\\"?><jobhistlist><jobhist package='\$pkg' hostarch='x86_64' endtime='\$(cat "\$state/jobend-\$pkg")' code='\$(cat "\$state/jobcode-\$pkg")'/></jobhistlist>"
        ;;
    *_result)
        if [ "$mode" = "provision-inflight-stock" ] && [ "\$arm" = stock ]; then
            c=\$((\$(cat "\$state/resultcalls") + 1))
            echo "\$c" > "\$state/resultcalls"
            # Stock result polls in driver order: hello
            # present/settled/terminal, failing present, then
            # the settle wait. The in-flight provision job
            # completes on the second settle poll, so a driver
            # that baselines without settling first reaches
            # the rebuild (and coalesces) before it can
            # complete here.
            if [ "\$c" -ge 6 ] \
                && [ "\$(cat "\$state/result-buildcrab-failing")" = building ]; then
                complete_inflight
            fi
        fi
        if [ "$mode" = "result-truncated-stock" ] && [ "\$arm" = stock ]; then
            echo '<resultlist><result project="buildcrab:stage2" repository="standard" arch="x86_64"><status package="buildcrab-hello" code="succeeded"/>'
        else
            printf '<resultlist><result project="buildcrab:stage2" repository="standard" arch="x86_64">'
            for p in buildcrab-hello buildcrab-c buildcrab-python buildcrab-flavor:extra buildcrab-sccache buildcrab-baselibs buildcrab-failing buildcrab-unresolvable buildcrab-genbuildreqs buildcrab-modulemd; do
                printf '<status package="%s" code="%s"/>' "\$p" "\$(cat "\$state/result-\$p")"
            done
            printf '</result></resultlist>\n'
        fi
        ;;
    *_buildinfo)
        case "$mode" in
            unresolvable-truncated)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><error>unresolvable: nothing provides buildcrab-nonexistent-dependency'
                ;;
            unresolvable-unrelated)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><error>unresolvable: nothing provides some-other-dependency</error></buildinfo>'
                ;;
            unresolvable-outside-error)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><bdep name="buildcrab-nonexistent-dependency"/><error>unresolvable: nothing provides some-other-dependency</error></buildinfo>'
                ;;
            unresolvable-suffix)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><error>unresolvable: nothing provides buildcrab-nonexistent-dependency-devel</error></buildinfo>'
                ;;
            unresolvable-dependent)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><error>unresolvable: nothing provides libfoo needed by buildcrab-nonexistent-dependency</error></buildinfo>'
                ;;
            unresolvable-extra-error)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><error>unresolvable: nothing provides buildcrab-nonexistent-dependency</error><error>unresolvable: nothing provides some-other-dependency</error></buildinfo>'
                ;;
            unresolvable-wrong-prefix)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><error>broken: nothing provides buildcrab-nonexistent-dependency</error></buildinfo>'
                ;;
            unresolvable-needed-by)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><error>unresolvable: nothing provides buildcrab-nonexistent-dependency needed by buildcrab-unresolvable</error></buildinfo>'
                ;;
            *)
                echo '<buildinfo project="buildcrab:stage2" repository="standard" package="buildcrab-unresolvable"><arch>x86_64</arch><error>unresolvable: nothing provides buildcrab-nonexistent-dependency</error></buildinfo>'
                ;;
        esac
        ;;
    */_log)
        pkg="\${url%/_log}"
        pkg="\${pkg##*/}"
        log_for "\$pkg"
        ;;
    */buildcrab-hello|*/buildcrab-c|*/buildcrab-python|*/buildcrab-flavor:extra|*/buildcrab-sccache|*/buildcrab-baselibs|*/buildcrab-failing|*/buildcrab-unresolvable|*/buildcrab-genbuildreqs|*/buildcrab-modulemd)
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
            # unresolvable rebuild in both: 5, never 6. The
            # skipped request is that arm's hello specifically:
            # the other arm's hello rebuild still happens.
            [ "$(cat "$dir/state/rebuilds")" -eq 5 ] \
                || fail_test "driver case $mode rebuilds $(cat "$dir/state/rebuilds"), want 5 (failed package not rebuilt, corpus continued)"
            case "$mode" in
                *-stock) skipped_arm=stock; kept_arm=engine ;;
                *) skipped_arm=engine; kept_arm=stock ;;
            esac
            if grep -qx "$skipped_arm buildcrab-hello" \
                "$dir/state/rebuild-requests"; then
                fail_test "driver case $mode rebuilt $skipped_arm buildcrab-hello after its snapshot failed"
            fi
            grep -qx "$kept_arm buildcrab-hello" \
                "$dir/state/rebuild-requests" \
                || fail_test "driver case $mode never rebuilt $kept_arm buildcrab-hello"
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
        standup-fail-stock)
            # The baseline was not attempted: the report
            # says so instead of a vacuous zero shape count
            # reading as a clean baseline, and each absent
            # stock snapshot is exactly one comparator diff
            # (smoke tier: 3 packages).
            grep -qx "stock baseline: not attempted" \
                "$dir/harness/dualrun/dualrun-report.txt" \
                || fail_test "driver case $mode report lacks baseline not-attempted"
            if grep -q "^stock baseline shape failures:" \
                "$dir/harness/dualrun/dualrun-report.txt"; then
                fail_test "driver case $mode report carries vacuous shape-failure count"
            fi
            [ "$(grep -c 'stock snapshot is absent' \
                "$dir/harness/dualrun/dualrun-report.txt")" -eq 3 ] \
                || fail_test "driver case $mode absent-snapshot diffs are not one per package"
            ;;
    esac
    # Inherited BUILD_ENGINE/ENGINE_TARGET must not leak into
    # either arm: stock delegates to the stock engine, engine
    # to the copied buildcrab binary, both behind the shim.
    # The resolved variant/arch pair rides the same
    # handoff: a dropped FIXTURE_VARIANT/FIXTURE_ARCH
    # would silently select stand-up defaults.
    [ "$(sed -n 1p "$dir/engines")" = "BUILD_ENGINE=[/harness/capture-shim.sh] ENGINE_TARGET=[/usr/lib/build/build] FIXTURE_VARIANT=[tumbleweed] FIXTURE_ARCH=[x86_64]" ] \
        || fail_test "driver case $mode stock arm engine: $(sed -n 1p "$dir/engines")"
    if [ "$(wc -l < "$dir/engines")" -ge 2 ]; then
        [ "$(sed -n 2p "$dir/engines")" = "BUILD_ENGINE=[/harness/capture-shim.sh] ENGINE_TARGET=[/harness/buildcrab] FIXTURE_VARIANT=[tumbleweed] FIXTURE_ARCH=[x86_64]" ] \
            || fail_test "driver case $mode engine arm engine: $(sed -n 2p "$dir/engines")"
    fi
}

run_driver_case happy pass "dual-run clean"
run_driver_case unchanged fail "job code differs"
run_driver_case engine-failed fail "dualrun: buildcrab-hello: result differs"
run_driver_case metadata-diff fail "rpm meta differs"
run_driver_case stock-failed fail "stock buildcrab-hello reached failed, expected succeeded"
run_driver_case stock-no-binary-rpm fail "stock buildcrab-hello binaries lack a binary rpm"
run_driver_case stock-no-rpmlint fail "stock buildcrab-hello binaries lack rpmlint.log"
run_driver_case wrong-spec fail "no new buildcrab-hello.spec capture"
run_driver_case pre-rebuild fail "no new buildcrab-hello.spec capture"
# Provision dispatch still in flight when the failing
# package's turn comes: its capture predates any per-package
# baseline while its job endtime postdates it, and the
# rebuild coalesces into it. The driver must settle the
# package before baselining so the rebuild is the dispatch
# that creates both the fresh job and the new capture;
# baselining across the in-flight job accepts a terminal
# job whose capture can never be new.
run_driver_case provision-inflight-stock pass "dual-run clean"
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
run_driver_case capture-exit-256 fail "a new capture is unreadable or symlinked"
run_driver_case standup-fail-engine fail "stand-up failed"
run_driver_case standup-fail-stock fail "stock baseline not attempted"
run_driver_case string-arches fail "modelled arches unavailable"
run_driver_case src-arches fail "modelled arches unavailable"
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
run_driver_case stock-no-generated-buildreqs fail "stock buildcrab-genbuildreqs binaries lack _generated_buildreqs" full
# The rpm stub's source metadata arch matches each
# successful corpus package's binary arch: the x86_64
# packages (C, sccache, baselibs) carry no BuildArch
# override, the noarch packages declare it.
for stub_arch in "buildcrab-hello noarch" \
        "buildcrab-c x86_64" "buildcrab-python noarch" \
        "buildcrab-flavor noarch" \
        "buildcrab-sccache x86_64" \
        "buildcrab-baselibs x86_64" \
        "buildcrab-genbuildreqs noarch"; do
    # shellcheck disable=SC2086
    set -- $stub_arch
    : > "$tmp/$1-1.0-1.src.rpm"
    "$tmp/driver-full-happy/bin/rpm" -qp --queryformat x \
        "$tmp/$1-1.0-1.src.rpm" > "$tmp/stub-meta"
    grep -qx "ARCH $2" "$tmp/stub-meta" \
        || fail_test "rpm stub source arch for $1 is not $2: $(grep '^ARCH' "$tmp/stub-meta")"
done
run_driver_case unresolvable-dispatched fail "dispatched in this arm" full
run_driver_case unresolvable-early-dispatch fail "dispatched in this arm"
run_driver_case metadata-query-fail fail "rpm meta missing"
run_driver_case checksig-fail fail "rpm meta missing"
run_driver_case payload-digest-lie fail "rpm payload missing"
run_driver_case payload-missing-file fail "rpm payload missing"
# Only the first two cases depend on permission denial
# (chmod 000 evidence root can still read); the rest --
# dangling links, hidden captures, malformed argv, lifecycle
# classification -- run as root too.
if [ "$(id -u)" -ne 0 ]; then
    run_driver_case capture-unreadable-unresolvable fail "dispatch cannot be disproven" full
    run_driver_case capture-argv-unreadable-unresolvable fail "dispatch cannot be disproven" full
fi
run_driver_case capture-argv-dangling-unresolvable fail "dispatch cannot be disproven" full
run_driver_case capture-hidden-unresolvable fail "dispatched in this arm" full
run_driver_case capture-argv-missing-unresolvable fail "dispatch cannot be disproven" full
run_driver_case capture-argv-empty-unresolvable fail "dispatch cannot be disproven" full
run_driver_case capture-argv-junk-unresolvable fail "dispatch cannot be disproven" full
run_driver_case capture-argv-newline-unresolvable fail "dispatch cannot be disproven" full
run_driver_case capture-lifecycle-unresolvable pass "dual-run clean" full
run_driver_case capture-contradictory-unresolvable fail "dispatch cannot be disproven" full
run_driver_case capture-recipe-less-unresolvable fail "dispatch cannot be disproven" full
run_driver_case capture-argv-dangling-engine fail "a new capture is unreadable or symlinked"
run_driver_case unresolvable-truncated fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-unrelated fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-outside-error fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-suffix fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-dependent fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-extra-error fail "expected unresolvable with buildinfo naming" full
run_driver_case unresolvable-needed-by pass "dual-run clean" full
run_driver_case unresolvable-wrong-prefix fail "expected unresolvable with buildinfo naming" full


# Backend dimension: corpus.sh single-sources backend x tier
# lists, projects, recipes, and upload files.
# Errexit is suppressed inside a compound on the
# left of ||, so every assertion in this block
# fails explicitly; a bare [ ] would be skipped
# over by the final successful test.
(
    # shellcheck disable=SC1091 # corpus.sh under test
    . "$HARNESS_DIR/corpus.sh"
    PACKAGES=()
    [ "$(backend_status rpm)" = ok ] || exit 1
    [ "$(backend_status deb)" = ok ] || exit 1
    [ "$(backend_status arch)" = ok ] || exit 1
    [ "$(backend_status flatpak)" = ok ] || exit 1
    [ "$(backend_status apk)" = ok ] || exit 1
    [ "$(backend_status kiwi)" = ok ] || exit 1
    [ "$(backend_status preinstallimage)" = ok ] || exit 1
    [ "$(backend_status docker)" = ok ] || exit 1
    [ "$(backend_status productcompose)" = ok ] || exit 1
    [ "$(unresolvable_dep rpm)" = \
        buildcrab-nonexistent-dependency ] || exit 1
    # Productcompose product deps dispatch as noinstall:
    # its unresolvable shape is a dispatched failure.
    [ "$(corpus_expected_result productcompose \
        buildcrab-unresolvable)" = failed ] || exit 1
    [ "$(corpus_expected_result rpm \
        buildcrab-unresolvable)" = unresolvable ] || exit 1
    [ "$(backend_status bogus)" = unknown ] || exit 1
    tier_packages rpm smoke || exit 1
    [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-failing buildcrab-unresolvable" ] || exit 1
    tier_packages rpm full || exit 1
    [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-flavor:extra buildcrab-baselibs buildcrab-failing buildcrab-unresolvable buildcrab-genbuildreqs buildcrab-modulemd" ] || exit 1
    # The modulemd sidecar uploads as _modulemd.yml on
    # every rpm variant: the .yaml spelling is an OBS
    # module-definition package and never dispatches, and
    # the leap list omitting it would build unshaped.
    for variant in tumbleweed leap leap-aarch64 factory-aarch64 \
            factory-i586 factory-ppc64le factory-s390x \
            factory-riscv64; do
        export FIXTURE_VARIANT="$variant"
        FILES=()
        package_files rpm buildcrab-modulemd || exit 1
        [ "${FILES[*]}" = "buildcrab-modulemd.spec _modulemd.yml" ] || exit 1
    done
    export FIXTURE_VARIANT=tumbleweed
    [ -f "$HARNESS_DIR/corpus/modulemd/_modulemd.yml" ] || exit 1
    [ ! -e "$HARNESS_DIR/corpus/modulemd/_modulemd.yaml" ] || exit 1
    # The real tier is pinned real source packages per
    # entry; every backend names its slice, its manifest
    # files, and well-formed pins. A backend whose fetch
    # rewrites the recipe pins the transformed digest;
    # every other real package refuses one.
    [ "$(tier_budget_seconds real)" = "5400" ] || exit 1
    for spec in "rpm cowsay haveged jq" "deb netbase hostname" \
        "arch cowsay" "flatpak converternow" "apk tree" \
        "kiwi tumbleweed-container" \
        "preinstallimage preinstallimage-base"; do
        read -r backend pkgs <<<"$spec"
        tier_packages "$backend" real || exit 1
        [ "${PACKAGES[*]}" = "$pkgs" ] || exit 1
        for pkg in "${PACKAGES[@]}"; do
            real_package "$backend" "$pkg" || exit 1
            [ "$(corpus_expected_result "$backend" "$pkg")" = succeeded ] || exit 1
            FILES=()
            package_files "$backend" "$pkg" || exit 1
            [ "${FILES[0]}" = "$(backend_recipe "$backend" "$pkg")" ] || exit 1
            pins="$(real_pins "$backend" tumbleweed "$pkg")" || exit 1
            while read -r url sha256 file; do
                case "$url" in https://*) ;; *) exit 1 ;; esac
                [ "${#sha256}" = 64 ] || exit 1
                case "$sha256" in *[!0-9a-f]*) exit 1 ;; esac
                [ -n "$file" ] || exit 1
            done <<<"$pins"
            case "$backend:$pkg" in
                arch:cowsay|flatpak:converternow|kiwi:tumbleweed-container)
                    read -r tsha tfile \
                        <<<"$(real_transformed "$backend" "$pkg")" \
                        || exit 1
                    [ "${#tsha}" = 64 ] || exit 1
                    case "$tsha" in *[!0-9a-f]*) exit 1 ;; esac
                    [ "$tfile" = \
                        "$(backend_recipe "$backend" "$pkg")" ] \
                        || exit 1
                    ;;
                *)
                    ! real_transformed "$backend" "$pkg" || exit 1
                    ;;
            esac
        done
        ! real_package "$backend" buildcrab-hello || exit 1
        ! real_pins "$backend" tumbleweed buildcrab-hello || exit 1
    done
    # Rpm leap pins are Leap source packages with their
    # own manifest; factory-aarch64 reuses Factory pins.
    for pkg in cowsay haveged jq; do
        [ -s "$HARNESS_DIR/corpus/real/$pkg.changes" ] || exit 1
        leap_pins="$(real_pins rpm leap "$pkg")" || exit 1
        case "$leap_pins" in *"/leap/16.0/"*) ;; *) exit 1 ;; esac
        for variant in factory-aarch64 factory-ppc64le \
                factory-s390x factory-riscv64; do
            [ "$(real_pins rpm "$variant" "$pkg")" = \
                "$(real_pins rpm tumbleweed "$pkg")" ] || exit 1
        done
        export FIXTURE_VARIANT=leap
        FILES=()
        package_files rpm "$pkg" || exit 1
        [ "${FILES[0]}" = "$pkg.spec" ] || exit 1
        export FIXTURE_VARIANT=tumbleweed
    done
    for backend in deb arch flatpak apk kiwi; do
        tier_packages "$backend" smoke || exit 1
        [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-failing buildcrab-unresolvable" ] || exit 1
        tier_packages "$backend" full || exit 1
        if [ "$backend" = deb ]; then
            [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-extra buildcrab-quilt buildcrab-component buildcrab-diff buildcrab-clearsigned buildcrab-buildscript buildcrab-baselibs buildcrab-transform-diff buildcrab-transform-quilt buildcrab-transform-archive buildcrab-transform-zst buildcrab-failing buildcrab-unresolvable" ] || exit 1
        else
            [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-extra buildcrab-failing buildcrab-unresolvable" ] || exit 1
        fi
        [ "$(backend_project "$backend")" = "buildcrab:stage2-$backend" ] || exit 1
        # Every upload file the provisioner would send exists.
        for pkg in "${PACKAGES[@]}"; do
            FILES=()
            package_files "$backend" "$pkg" || exit 1
            for file in "${FILES[@]}"; do
                [ -f "$HARNESS_DIR/corpus/$backend/$pkg/$file" ] || {
                    echo "corpus file missing: $backend/$pkg/$file" >&2
                    exit 1
                }
            done
        done
        [ -f "$HARNESS_DIR/corpus/$backend.conf" ] || exit 1
    done
    [ "$(backend_project rpm)" = "buildcrab:stage2" ] || exit 1
    # Rpm variants: one identity per variant, and a
    # backend without a variant row refuses it.
    [ "$(fixture_variant_status rpm tumbleweed)" = ok ] || exit 1
    [ "$(fixture_variant_status rpm leap)" = ok ] || exit 1
    [ "$(fixture_variant_status rpm leap-aarch64)" = ok ] || exit 1
    [ "$(fixture_variant_status deb leap-aarch64)" = unknown ] || exit 1
    [ "$(fixture_variant_status deb debian12)" = ok ] || exit 1
    [ "$(fixture_variant_status deb debian-unstable)" = ok ] || exit 1
    [ "$(fixture_variant_status rpm debian12)" = unknown ] || exit 1
    [ "$(fixture_variant_status rpm debian-unstable)" = unknown ] || exit 1
    [ "$(fixture_variant_status rpm factory-aarch64)" = ok ] || exit 1
    [ "$(fixture_variant_status rpm factory-i586)" = ok ] || exit 1
    for variant in factory-ppc64le factory-s390x factory-riscv64; do
        [ "$(fixture_variant_status rpm "$variant")" = ok ] || exit 1
        [ "$(fixture_variant_status deb "$variant")" = unknown ] || exit 1
        [ "$(fixture_aux_project rpm "$variant")" = "" ] || exit 1
    done
    [ "$(fixture_variant_status deb leap)" = unknown ] || exit 1
    [ "$(fixture_variant_status rpm bogus)" = unknown ] || exit 1
    [ "$(fixture_project rpm tumbleweed)" = "buildcrab:stage2" ] || exit 1
    [ "$(fixture_project rpm leap)" = "buildcrab:stage2-rpm-leap" ] || exit 1
    [ "$(fixture_project rpm leap-aarch64)" = "buildcrab:stage2-rpm-leap-aarch64" ] || exit 1
    [ "$(fixture_project deb debian12)" = "buildcrab:stage2-deb-debian12" ] || exit 1
    [ "$(fixture_project deb debian-unstable)" = "buildcrab:stage2-deb-debian-unstable" ] || exit 1
    [ "$(fixture_aux_project rpm leap-aarch64)" = "" ] || exit 1
    [ "$(fixture_aux_project deb debian12)" = "" ] || exit 1
    [ "$(fixture_aux_project deb debian-unstable)" = "" ] || exit 1
    [ "$(fixture_project rpm factory-aarch64)" = "buildcrab:stage2-rpm-aarch64" ] || exit 1
    [ "$(fixture_project rpm factory-i586)" = "buildcrab:stage2-rpm-i586" ] || exit 1
    [ "$(fixture_project rpm factory-ppc64le)" = "buildcrab:stage2-rpm-ppc64le" ] || exit 1
    [ "$(fixture_project rpm factory-s390x)" = "buildcrab:stage2-rpm-s390x" ] || exit 1
    [ "$(fixture_project rpm factory-riscv64)" = "buildcrab:stage2-rpm-riscv64" ] || exit 1
    [ "$(fixture_project deb tumbleweed)" = "buildcrab:stage2-deb" ] || exit 1
    ! fixture_project deb leap || exit 1
    # Kiwi factory-aarch64: modelled variant, own
    # project and auxiliary project, aarch64 fixed;
    # other non-rpm backends still refuse the variant.
    [ "$(fixture_variant_status kiwi factory-aarch64)" = ok ] || exit 1
    [ "$(fixture_variant_status deb factory-aarch64)" = unknown ] || exit 1
    [ "$(fixture_project kiwi factory-aarch64)" = "buildcrab:stage2-kiwi-aarch64" ] || exit 1
    [ "$(fixture_aux_project kiwi factory-aarch64)" = "buildcrab:stage2-kiwi-tw-aarch64" ] || exit 1
    [ "$(fixture_aux_project kiwi tumbleweed)" = "buildcrab:stage2-kiwi-tw" ] || exit 1
    [ "$(fixture_aux_project rpm factory-aarch64)" = "" ] || exit 1
    # The rpm factory-i586 leg paths to its x86_64 kernel
    # auxiliary: the maintained config's kernel-obs-build
    # vminstall is the x86_64 binary exported to i586, and
    # the ports/i586 repository alone provides none, so
    # without the auxiliary every package stands up
    # unresolvable on the vminstalls. The auxiliary
    # downloads x86_64 and names i586 as its export
    # target; every other auxiliary shares the fixture
    # arch and exports nothing.
    [ "$(fixture_aux_project rpm factory-i586)" = "buildcrab:stage2-rpm-i586-kernel" ] || exit 1
    [ "$(fixture_aux_project rpm tumbleweed)" = "" ] || exit 1
    [ "$(fixture_aux_arch rpm factory-i586 i586)" = x86_64 ] || exit 1
    [ "$(fixture_aux_export_arches rpm factory-i586)" = i586 ] || exit 1
    [ "$(fixture_aux_arch kiwi factory-aarch64 aarch64)" = aarch64 ] || exit 1
    [ "$(fixture_aux_export_arches kiwi factory-aarch64)" = "" ] || exit 1
    [ "$(fixture_aux_arch arch tumbleweed x86_64)" = x86_64 ] || exit 1
    [ "$(fixture_aux_export_arches arch tumbleweed)" = "" ] || exit 1
    ! fixture_aux_arch rpm banana i586 || exit 1
    ! fixture_aux_export_arches rpm banana || exit 1
    ! fixture_aux_project kiwi leap || exit 1
    [ "$(validate_fixture_identity kiwi factory-aarch64 '')" = aarch64 ] || exit 1
    ! validate_fixture_identity kiwi factory-aarch64 x86_64 2>/dev/null || exit 1
    [ "$(variant_arch tumbleweed)" = x86_64 ] || exit 1
    [ "$(variant_arch leap)" = x86_64 ] || exit 1
    [ "$(variant_arch leap-aarch64)" = aarch64 ] || exit 1
    [ "$(variant_arch debian12)" = aarch64 ] || exit 1
    [ "$(variant_arch debian-unstable)" = aarch64 ] || exit 1
    [ "$(variant_arch factory-aarch64)" = aarch64 ] || exit 1
    [ "$(variant_arch factory-i586)" = i586 ] || exit 1
    [ "$(variant_arch factory-ppc64le)" = ppc64le ] || exit 1
    [ "$(variant_arch factory-s390x)" = s390x ] || exit 1
    [ "$(variant_arch factory-riscv64)" = riscv64 ] || exit 1
    ! variant_arch bogus || exit 1
    # The shared identity decision: an empty arch
    # resolves from the variant; an invalid variant, a
    # malformed or unmodelled arch, an unmodelled variant,
    # and a variant/arch mismatch all refuse.
    [ "$(validate_fixture_identity rpm leap '')" = x86_64 ] \
        || exit 1
    [ "$(validate_fixture_identity rpm leap-aarch64 '')" \
        = aarch64 ] || exit 1
    [ "$(validate_fixture_identity deb debian12 '')" \
        = aarch64 ] || exit 1
    [ "$(validate_fixture_identity deb debian12 x86_64)" \
        = x86_64 ] || exit 1
    [ "$(validate_fixture_identity deb debian-unstable '')" \
        = aarch64 ] || exit 1
    [ "$(validate_fixture_identity deb debian-unstable x86_64)" \
        = x86_64 ] || exit 1
    [ "$(validate_fixture_identity rpm factory-aarch64 '')" \
        = aarch64 ] || exit 1
    [ "$(validate_fixture_identity rpm factory-i586 '')" \
        = i586 ] || exit 1
    [ "$(validate_fixture_identity rpm factory-ppc64le '')" \
        = ppc64le ] || exit 1
    [ "$(validate_fixture_identity rpm factory-s390x '')" \
        = s390x ] || exit 1
    [ "$(validate_fixture_identity rpm factory-riscv64 '')" \
        = riscv64 ] || exit 1
    [ "$(validate_fixture_identity deb tumbleweed x86_64)" \
        = x86_64 ] || exit 1
    ! validate_fixture_identity rpm bogus '' 2>/dev/null \
        || exit 1
    ! validate_fixture_identity deb leap x86_64 2>/dev/null \
        || exit 1
    ! validate_fixture_identity rpm tumbleweed 'banana!' \
        2>/dev/null || exit 1
    ! validate_fixture_identity rpm tumbleweed banana \
        2>/dev/null || exit 1
    # Tumbleweed stays arch-orthogonal for every backend
    # (the central claimed-entry identity); only the
    # leap (x86_64), factory-aarch64 (aarch64), and
    # factory-i586 variants claim a fixed arch and
    # refuse the other.
    [ "$(validate_fixture_identity rpm tumbleweed aarch64)" \
        = aarch64 ] || exit 1
    [ "$(validate_fixture_identity rpm tumbleweed i586)" \
        = i586 ] || exit 1
    [ "$(validate_fixture_identity arch tumbleweed aarch64)" \
        = aarch64 ] || exit 1
    [ "$(validate_fixture_identity flatpak tumbleweed aarch64)" \
        = aarch64 ] || exit 1
    [ "$(validate_fixture_identity deb tumbleweed aarch64)" \
        = aarch64 ] || exit 1
    ! validate_fixture_identity rpm leap aarch64 \
        2>/dev/null || exit 1
    ! validate_fixture_identity rpm leap-aarch64 x86_64 \
        2>/dev/null || exit 1
    ! validate_fixture_identity deb debian12 ppc64le \
        2>/dev/null || exit 1
    ! validate_fixture_identity deb debian-unstable ppc64le \
        2>/dev/null || exit 1
    ! validate_fixture_identity rpm debian12 aarch64 \
        2>/dev/null || exit 1
    ! validate_fixture_identity deb leap-aarch64 aarch64 \
        2>/dev/null || exit 1
    ! validate_fixture_identity rpm factory-aarch64 x86_64 \
        2>/dev/null || exit 1
    ! validate_fixture_identity rpm factory-i586 x86_64 \
        2>/dev/null || exit 1
    ! validate_fixture_identity rpm factory-ppc64le x86_64 \
        2>/dev/null || exit 1
    ! validate_fixture_identity rpm factory-s390x aarch64 \
        2>/dev/null || exit 1
    ! validate_fixture_identity rpm factory-riscv64 s390x \
        2>/dev/null || exit 1
    # The variant repositories are pinned exact, the one
    # source the provisioner serves from.
    [ "$(variant_dod_url tumbleweed)" = \
        "https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/" ] \
        || exit 1
    [ "$(variant_dod_url leap)" = \
        "https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/" ] \
        || exit 1
    [ "$(variant_dod_url leap-aarch64)" = \
        "https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/aarch64/" ] \
        || exit 1
    [ "$(variant_dod_url debian12)" = \
        "https://deb.debian.org/debian/bookworm/main" ] \
        || exit 1
    [ "$(variant_dod_url debian-unstable)" = \
        "https://deb.debian.org/debian/sid/main" ] \
        || exit 1
    [ "$(variant_dod_url factory-aarch64)" = \
        "https://downloadcontentcdn.opensuse.org/ports/aarch64/tumbleweed/repo/oss/" ] \
        || exit 1
    [ "$(variant_dod_url factory-i586)" = \
        "https://downloadcontentcdn.opensuse.org/ports/i586/tumbleweed/repo/oss/" ] \
        || exit 1
    [ "$(variant_dod_url factory-ppc64le)" = \
        "https://downloadcontentcdn.opensuse.org/ports/ppc/tumbleweed/repo/oss/" ] \
        || exit 1
    [ "$(variant_dod_url factory-s390x)" = \
        "https://downloadcontentcdn.opensuse.org/ports/zsystems/tumbleweed/repo/oss/" ] \
        || exit 1
    [ "$(variant_dod_url factory-riscv64)" = \
        "https://downloadcontentcdn.opensuse.org/ports/riscv/tumbleweed/repo/oss/" ] \
        || exit 1
    [ -s "$HARNESS_DIR/corpus/leap.conf" ] || exit 1
    grep -q '^%suse_version 1600$' "$HARNESS_DIR/corpus/leap.conf" || exit 1
    grep -q '^%distribution openSUSE Leap 16.0$' \
        "$HARNESS_DIR/corpus/leap.conf" || exit 1
    [ "$(backend_aux_project rpm)" = "" ] || exit 1
    [ "$(backend_aux_project deb)" = "" ] || exit 1
    [ "$(backend_aux_project arch)" = "buildcrab:stage2-arch-extra" ] || exit 1
    [ "$(backend_aux_project flatpak)" = "buildcrab:stage2-flatpak-runtime" ] || exit 1
    [ "$(backend_aux_project apk)" = "" ] || exit 1
    [ "$(backend_aux_project kiwi)" = "buildcrab:stage2-kiwi-tw" ] || exit 1
    [ "$(backend_aux_project preinstallimage)" = "" ] || exit 1
    ! backend_aux_project bogus || exit 1
    # Fixture identity: tumbleweed is the modelled variant
    # for every backend and arch-orthogonal over the
    # modelled binary arches. An unknown variant, an
    # unmodelled arch, and noarch/src refuse.
    for backend in rpm deb arch flatpak apk kiwi preinstallimage; do
        [ "$(fixture_variant_status "$backend" tumbleweed)" = ok ] || exit 1
        [ "$(fixture_variant_status "$backend" banana)" = unknown ] || exit 1
        [ "$(validate_fixture_identity "$backend" tumbleweed)" = x86_64 ] || exit 1
        [ "$(validate_fixture_identity "$backend" tumbleweed aarch64)" = aarch64 ] || exit 1
        [ "$(fixture_project "$backend" tumbleweed)" = "$(backend_project "$backend")" ] || exit 1
        ! validate_fixture_identity "$backend" banana x86_64 2>/dev/null || exit 1
        ! fixture_project "$backend" banana 2>/dev/null || exit 1
    done
    [ "$(variant_arch tumbleweed)" = x86_64 ] || exit 1
    ! variant_arch banana || exit 1
    for arch in x86_64 aarch64 i586 armv7l ppc64le s390x riscv64 loongarch64; do
        modelled_binary_arch "$arch" || exit 1
        variant_arch_allowed tumbleweed "$arch" || exit 1
    done
    # The scheduler start mode is the corpus.sh table
    # stand-up consumes: backend-managed i586/x86_64,
    # detached qemu-emulation arches, no mode for other modelled
    # arches (stand-up refuses those by name).
    [ "$(scheduler_start_mode x86_64)" = backend-managed ] || exit 1
    [ "$(scheduler_start_mode i586)" = backend-managed ] || exit 1
    [ "$(scheduler_start_mode aarch64)" = detached ] || exit 1
    for arch in ppc64le s390x riscv64; do
        [ "$(scheduler_start_mode "$arch")" = detached ] || exit 1
    done
    for arch in armv7l loongarch64 banana; do
        ! scheduler_start_mode "$arch" || exit 1
    done
    variant_arch_allowed leap x86_64 || exit 1
    ! variant_arch_allowed leap aarch64 || exit 1
    variant_arch_allowed leap-aarch64 aarch64 || exit 1
    ! variant_arch_allowed leap-aarch64 x86_64 || exit 1
    variant_arch_allowed debian12 aarch64 || exit 1
    variant_arch_allowed debian12 x86_64 || exit 1
    ! variant_arch_allowed debian12 ppc64le || exit 1
    variant_arch_allowed debian-unstable aarch64 || exit 1
    variant_arch_allowed debian-unstable x86_64 || exit 1
    ! variant_arch_allowed debian-unstable ppc64le || exit 1
    variant_arch_allowed factory-aarch64 aarch64 || exit 1
    ! variant_arch_allowed factory-aarch64 x86_64 || exit 1
    variant_arch_allowed factory-i586 i586 || exit 1
    ! variant_arch_allowed factory-i586 x86_64 || exit 1
    variant_arch_allowed factory-ppc64le ppc64le || exit 1
    ! variant_arch_allowed factory-ppc64le s390x || exit 1
    variant_arch_allowed factory-s390x s390x || exit 1
    ! variant_arch_allowed factory-s390x riscv64 || exit 1
    variant_arch_allowed factory-riscv64 riscv64 || exit 1
    ! variant_arch_allowed factory-riscv64 ppc64le || exit 1
    for arch in noarch src banana ""; do
        ! modelled_binary_arch "$arch" || exit 1
        ! variant_arch_allowed tumbleweed "$arch" || exit 1
        ! variant_arch_allowed banana x86_64 || exit 1
    done
    ! validate_fixture_identity deb tumbleweed banana 2>/dev/null || exit 1
    ! validate_fixture_identity deb tumbleweed noarch 2>/dev/null || exit 1
    ! validate_fixture_identity deb tumbleweed 'x86_64;evil' 2>/dev/null || exit 1
    [ "$(backend_recipe rpm buildcrab-hello)" = "buildcrab-hello.spec" ] || exit 1
    [ "$(backend_recipe rpm buildcrab-flavor:extra)" = "buildcrab-flavor.spec" ] || exit 1
    [ "$(corpus_expected_result rpm buildcrab-flavor:extra)" = succeeded ] || exit 1
    # Only the declared flavor is a succeeded control:
    # any other flavor, even an empty one, stays unknown.
    [ "$(corpus_expected_result rpm buildcrab-flavor:evil)" = unknown ] || exit 1
    [ "$(corpus_expected_result rpm buildcrab-flavor:)" = unknown ] || exit 1
    [ "$(corpus_expected_result rpm buildcrab-flavor)" = unknown ] || exit 1
    [ "$(corpus_expected_result rpm buildcrab-genbuildreqs)" = succeeded ] || exit 1
    [ "$(corpus_expected_result rpm buildcrab-modulemd)" = succeeded ] || exit 1
    [ "$(backend_recipe deb buildcrab-hello)" = "buildcrab-hello_1.0.dsc" ] || exit 1
    [ "$(backend_recipe arch buildcrab-hello)" = "PKGBUILD" ] || exit 1
    [ "$(backend_recipe flatpak buildcrab-hello)" = "flatpak.yaml" ] || exit 1
    [ "$(backend_recipe apk buildcrab-hello)" = "APKBUILD" ] || exit 1
    [ "$(backend_recipe kiwi buildcrab-hello)" = "buildcrab-hello.kiwi" ] || exit 1
    # Kiwi is unclaimed; its pinned real
    # tier claims nothing, and synthetic packages are
    # never real-tier packages.
    ! real_package kiwi buildcrab-hello || exit 1
    # Preinstallimage is unclaimed with no
    # failing package (the stock build only tars the
    # installed root): smoke is hello/unresolvable, full
    # adds extra, the recipe is the single shared
    # _preinstallimage file, its project is rpm-shaped
    # with no auxiliary project and no corpus config of
    # its own, and its pinned real tier (the Factory
    # preinstallimage-base recipe, in the shared real-tier
    # loop above) claims nothing.
    tier_packages preinstallimage smoke || exit 1
    [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-unresolvable" ] || exit 1
    tier_packages preinstallimage full || exit 1
    [ "${PACKAGES[*]}" = "buildcrab-hello buildcrab-extra buildcrab-unresolvable" ] || exit 1
    [ "$(backend_project preinstallimage)" = "buildcrab:stage2-preinstallimage" ] || exit 1
    [ "$(backend_recipe preinstallimage buildcrab-hello)" = "_preinstallimage" ] || exit 1
    for pkg in "${PACKAGES[@]}"; do
        FILES=()
        package_files preinstallimage "$pkg" || exit 1
        [ "${FILES[*]}" = "_preinstallimage" ] || exit 1
        [ -f "$HARNESS_DIR/corpus/preinstallimage/$pkg/_preinstallimage" ] || exit 1
    done
    [ ! -e "$HARNESS_DIR/corpus/preinstallimage.conf" ] || exit 1
    # The factory-aarch64 leg: modelled variant, own
    # project, aarch64 fixed; other non-rpm backends
    # still refuse the variant. The real tier pins the
    # same arch-free Factory recipe on both legs.
    [ "$(fixture_variant_status preinstallimage factory-aarch64)" = ok ] || exit 1
    [ "$(fixture_variant_status deb factory-aarch64)" = unknown ] || exit 1
    [ "$(fixture_project preinstallimage factory-aarch64)" = "buildcrab:stage2-preinstallimage-aarch64" ] || exit 1
    [ "$(validate_fixture_identity preinstallimage factory-aarch64 '')" = aarch64 ] || exit 1
    ! validate_fixture_identity preinstallimage factory-aarch64 x86_64 2>/dev/null || exit 1
    [ "$(real_pins preinstallimage factory-aarch64 preinstallimage-base)" = \
        "$(real_pins preinstallimage tumbleweed preinstallimage-base)" ] || exit 1
    ! real_package preinstallimage buildcrab-hello || exit 1
    ! real_pins kiwi tumbleweed buildcrab-hello || exit 1
    ! real_pins preinstallimage tumbleweed buildcrab-hello || exit 1
    # The tier/variant decision: the kiwi real tier is
    # tumbleweed-only (only the x86_64 Tumbleweed
    # container description is pinned), so factory-aarch64
    # real refuses while its synthetic tiers and the
    # tumbleweed real tier run; preinstallimage pins both
    # legs, and the rpm factory-i586 leg has no real pins.
    validate_tier_variant test kiwi real tumbleweed || exit 1
    validate_tier_variant test kiwi smoke factory-aarch64 \
        || exit 1
    validate_tier_variant test kiwi full factory-aarch64 \
        || exit 1
    ! validate_tier_variant test kiwi real factory-aarch64 \
        2>/dev/null || exit 1
    validate_tier_variant test preinstallimage real \
        factory-aarch64 || exit 1
    ! validate_tier_variant test rpm real factory-i586 \
        2>/dev/null || exit 1
    # The Leap aarch64 and deb release legs carry no
    # real-tier pins: the real tier refuses by name on
    # each, the synthetic tiers run.
    ! validate_tier_variant test rpm real leap-aarch64 \
        2>/dev/null || exit 1
    ! validate_tier_variant test deb real debian12 \
        2>/dev/null || exit 1
    ! validate_tier_variant test deb real debian-unstable \
        2>/dev/null || exit 1
    validate_tier_variant test rpm smoke leap-aarch64 \
        || exit 1
    validate_tier_variant test deb smoke debian12 || exit 1
    validate_tier_variant test deb full debian-unstable \
        || exit 1
    # Exhaustive over the modelled pairs: the real tier
    # accepts exactly where every real package carries
    # pins for the variant, and the synthetic tiers
    # accept every modelled variant.
    for backend in rpm deb arch flatpak apk kiwi \
            preinstallimage; do
        for variant in tumbleweed leap leap-aarch64 \
                debian12 debian-unstable factory-aarch64 \
                factory-i586 factory-ppc64le factory-s390x \
                factory-riscv64; do
            [ "$(fixture_variant_status "$backend" \
                "$variant")" = ok ] || continue
            tier_packages "$backend" real || exit 1
            pins_ok=1
            for pkg in "${PACKAGES[@]}"; do
                real_pins "$backend" "$variant" "$pkg" \
                    >/dev/null || pins_ok=0
            done
            if [ "$pins_ok" = 1 ]; then
                validate_tier_variant test "$backend" real \
                    "$variant" || exit 1
            else
                ! validate_tier_variant test "$backend" \
                    real "$variant" 2>/dev/null || exit 1
            fi
            validate_tier_variant test "$backend" smoke \
                "$variant" || exit 1
            validate_tier_variant test "$backend" full \
                "$variant" || exit 1
        done
    done
    # The decision leaves the caller's PACKAGES untouched
    # on both the accept and the refuse path.
    PACKAGES=(sentinel)
    validate_tier_variant test kiwi real tumbleweed || exit 1
    [ "${PACKAGES[*]}" = sentinel ] || exit 1
    ! validate_tier_variant test kiwi real factory-aarch64 \
        2>/dev/null || exit 1
    [ "${PACKAGES[*]}" = sentinel ] || exit 1
    ! tier_packages rpm bogus || exit 1
    [ "$(corpus_expected_result rpm buildcrab-extra)" = succeeded ] || exit 1
    [ "$(corpus_expected_result rpm buildcrab-unresolvable)" = unresolvable ] || exit 1
) || fail_test "corpus backend dimension checks failed"
# The real-corpus fetch refuses an unknown package and a
# download that does not match the pinned digest, before
# anything is extracted or cached as pinned.
fetch_tmp="$(mktemp -d)"
mkdir -p "$fetch_tmp/base" "$fetch_tmp/cache"
printf 'not a source rpm\n' \
    > "$fetch_tmp/base/cowsay-3.8.4-1.6.src.rpm"
if REAL_CORPUS_BASE_URL="file://$fetch_tmp/base" \
    bash "$HARNESS_DIR/fetch-real-corpus.sh" \
    "$fetch_tmp/cache" rpm tumbleweed cowsay >"$fetch_tmp/out" 2>&1; then
    fail_test "fetch-real-corpus accepted a digest mismatch"
fi
grep -q "does not match the pinned sha256" "$fetch_tmp/out" \
    || fail_test "fetch-real-corpus digest refusal unnamed: $(cat "$fetch_tmp/out")"
[ ! -e "$fetch_tmp/cache/cowsay" ] \
    || fail_test "fetch-real-corpus cached a digest mismatch"
if bash "$HARNESS_DIR/fetch-real-corpus.sh" \
    "$fetch_tmp/cache" rpm tumbleweed buildcrab-hello >"$fetch_tmp/out" 2>&1; then
    fail_test "fetch-real-corpus accepted a synthetic package"
fi
grep -q "not a rpm real-tier package" "$fetch_tmp/out" \
    || fail_test "fetch-real-corpus unknown-package refusal unnamed"
# The kiwi real tier is tumbleweed-only: factory-aarch64
# refuses by name before the cache directory is created,
# and tumbleweed passes the tier/variant decision and
# reaches the pinned-digest check.
if bash "$HARNESS_DIR/fetch-real-corpus.sh" \
    "$fetch_tmp/kiwi-cache" kiwi factory-aarch64 \
    >"$fetch_tmp/out" 2>&1; then
    fail_test "fetch-real-corpus accepted kiwi factory-aarch64"
fi
grep -q "real tier is not modelled for kiwi on FIXTURE_VARIANT factory-aarch64" \
    "$fetch_tmp/out" \
    || fail_test "fetch-real-corpus kiwi factory-aarch64 refusal unnamed: $(cat "$fetch_tmp/out")"
[ ! -e "$fetch_tmp/kiwi-cache" ] \
    || fail_test "fetch-real-corpus created the cache before refusing kiwi factory-aarch64"
mkdir -p "$fetch_tmp/kiwibase"
printf 'not a kiwi description\n' \
    > "$fetch_tmp/kiwibase/tumbleweed-container.kiwi"
if REAL_CORPUS_BASE_URL="file://$fetch_tmp/kiwibase" \
    bash "$HARNESS_DIR/fetch-real-corpus.sh" \
    "$fetch_tmp/kiwi-cache" kiwi tumbleweed \
    >"$fetch_tmp/out" 2>&1; then
    fail_test "fetch-real-corpus accepted a kiwi digest mismatch"
fi
grep -q "does not match the pinned sha256" "$fetch_tmp/out" \
    || fail_test "fetch-real-corpus kiwi tumbleweed did not reach the digest check: $(cat "$fetch_tmp/out")"
if grep -q "real tier is not modelled" "$fetch_tmp/out"; then
    fail_test "fetch-real-corpus refused the kiwi tumbleweed real tier"
fi
# A cache whose marker names the pin but whose contents
# do not verify (dummy files, an extra _multibuild the
# provisioner would upload) is not reused: the fetch
# refetches and the digest refusal above fires instead.
mkdir -p "$fetch_tmp/cache/cowsay"
printf '%s\n' \
    fe9ee23bf0110aea06feb14ad168657bdafc93d7f390c63db9c74ed39a3ce57a \
    > "$fetch_tmp/cache/cowsay/.pinned"
for file in cowsay.spec cowsay-3.8.4.tar.gz chami.patch \
    cowsay.changes; do
    echo dummy > "$fetch_tmp/cache/cowsay/$file"
done
ln -s /etc/hostname "$fetch_tmp/cache/cowsay/_multibuild"
if REAL_CORPUS_BASE_URL="file://$fetch_tmp/base" \
    bash "$HARNESS_DIR/fetch-real-corpus.sh" \
    "$fetch_tmp/cache" rpm tumbleweed cowsay >"$fetch_tmp/out" 2>&1; then
    fail_test "fetch-real-corpus reused an unverified cache"
fi
grep -q "does not verify against the pin; refetching" \
    "$fetch_tmp/out" \
    || fail_test "fetch-real-corpus cache refetch unnamed: $(cat "$fetch_tmp/out")"
grep -q "does not match the pinned sha256" "$fetch_tmp/out" \
    || fail_test "fetch-real-corpus cache refetch did not reach the digest check"
# The preinstallimage fetch materialises the nameless
# Factory recipe byte-identical: no Name: line prepended,
# no transformed digest recorded, and only a cache
# carrying exactly the pinned bytes verifies. A cache
# from the prepend shape (Name: line plus a transformed
# marker line) refetches instead of provisioning a
# recipe upstream never carried. The fixture base holds
# the pinned upstream bytes; the digest pin is the
# identity.
mkdir -p "$fetch_tmp/prebase" "$fetch_tmp/precache"
printf 'BuildRequires: bash\n#!BuildIgnore: brp-trim-desktopfiles\n#!BuildIgnore: cputype-armv6\n' \
    > "$fetch_tmp/prebase/_preinstallimage"
REAL_CORPUS_BASE_URL="file://$fetch_tmp/prebase" \
    bash "$HARNESS_DIR/fetch-real-corpus.sh" \
    "$fetch_tmp/precache" preinstallimage tumbleweed \
    >"$fetch_tmp/out" 2>&1 \
    || fail_test "fetch-real-corpus preinstallimage fetch failed: $(cat "$fetch_tmp/out")"
cmp "$fetch_tmp/prebase/_preinstallimage" \
    "$fetch_tmp/precache/preinstallimage-base/_preinstallimage" \
    || fail_test "fetch-real-corpus rewrote the nameless recipe"
if grep -q '^transformed ' \
    "$fetch_tmp/precache/preinstallimage-base/.pinned"; then
    fail_test "fetch-real-corpus recorded a transformed digest for the byte-identical recipe"
fi
REAL_CORPUS_BASE_URL="file://$fetch_tmp/prebase" \
    bash "$HARNESS_DIR/fetch-real-corpus.sh" \
    "$fetch_tmp/precache" preinstallimage tumbleweed \
    >"$fetch_tmp/out" 2>&1 \
    || fail_test "fetch-real-corpus preinstallimage cache reuse failed"
grep -q "pinned sources cached" "$fetch_tmp/out" \
    || fail_test "fetch-real-corpus did not reuse the verified preinstallimage cache"
# Prepend-shape cache: Name: line restored coherently
# with a transformed marker line naming the altered
# file. The marker claim no longer verifies, so the
# fetch refetches the pinned bytes.
printf 'Name: preinstallimage-base\n' \
    > "$fetch_tmp/marker-recipe"
cat "$fetch_tmp/prebase/_preinstallimage" \
    >> "$fetch_tmp/marker-recipe"
cp "$fetch_tmp/marker-recipe" \
    "$fetch_tmp/precache/preinstallimage-base/_preinstallimage"
altered_sha="$(sha256sum \
    "$fetch_tmp/precache/preinstallimage-base/_preinstallimage" \
    | cut -d' ' -f1)"
head -n 1 "$fetch_tmp/precache/preinstallimage-base/.pinned" \
    > "$fetch_tmp/marker"
printf 'transformed %s _preinstallimage\n' "$altered_sha" \
    >> "$fetch_tmp/marker"
printf '%s  _preinstallimage\n' "$altered_sha" \
    >> "$fetch_tmp/marker"
mv "$fetch_tmp/marker" \
    "$fetch_tmp/precache/preinstallimage-base/.pinned"
REAL_CORPUS_BASE_URL="file://$fetch_tmp/prebase" \
    bash "$HARNESS_DIR/fetch-real-corpus.sh" \
    "$fetch_tmp/precache" preinstallimage tumbleweed \
    >"$fetch_tmp/out" 2>&1 \
    || fail_test "fetch-real-corpus prepend-cache refetch failed: $(cat "$fetch_tmp/out")"
grep -q "does not verify against the pin; refetching" \
    "$fetch_tmp/out" \
    || fail_test "fetch-real-corpus reused a prepend-shape preinstallimage cache"
cmp "$fetch_tmp/prebase/_preinstallimage" \
    "$fetch_tmp/precache/preinstallimage-base/_preinstallimage" \
    || fail_test "fetch-real-corpus refetch did not restore the pinned bytes"
# Proxy scope: the pinned upstream download and a public
# mirror keep the environment proxy; only a local fixture
# base goes direct with --noproxy followed by exactly '*'.
# A stub curl records argv and writes a dummy download, so
# each run reaches the pinned-digest refusal.
mkdir -p "$fetch_tmp/curl-bin" "$fetch_tmp/proxycache"
cat >"$fetch_tmp/curl-bin/curl" <<'STUB'
#!/bin/sh
printf '%s\n' "$@" >"$CURL_ARGV_FILE"
out=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "-o" ]; then out="$arg"; fi
    prev="$arg"
done
printf 'dummy\n' >"$out"
STUB
chmod +x "$fetch_tmp/curl-bin/curl"
fetch_argv_case() {
    # $1 = REAL_CORPUS_BASE_URL value, empty for unset
    rm -f "$fetch_tmp/fetch-argv"
    if [ -n "$1" ]; then
        env REAL_CORPUS_BASE_URL="$1" \
            PATH="$fetch_tmp/curl-bin:$PATH" \
            CURL_ARGV_FILE="$fetch_tmp/fetch-argv" \
            bash "$HARNESS_DIR/fetch-real-corpus.sh" \
            "$fetch_tmp/proxycache" rpm tumbleweed cowsay \
            >"$fetch_tmp/out" 2>&1 || true
    else
        env -u REAL_CORPUS_BASE_URL \
            PATH="$fetch_tmp/curl-bin:$PATH" \
            CURL_ARGV_FILE="$fetch_tmp/fetch-argv" \
            bash "$HARNESS_DIR/fetch-real-corpus.sh" \
            "$fetch_tmp/proxycache" rpm tumbleweed cowsay \
            >"$fetch_tmp/out" 2>&1 || true
    fi
    grep -q "does not match the pinned sha256" "$fetch_tmp/out" \
        || fail_test "fetch argv case $1 did not reach the digest check: $(cat "$fetch_tmp/out")"
    grep -qE '/cowsay-3\.8\.4-1\.6\.src\.rpm$' \
        "$fetch_tmp/fetch-argv" \
        || fail_test "fetch argv case $1 does not name the pinned file"
}
fetch_argv_case ""
if grep -qxE -- '--noproxy(=.*)?' "$fetch_tmp/fetch-argv"; then
    fail_test "fetch-real-corpus bypasses the proxy for the pinned upstream download"
fi
fetch_argv_case "https://mirror.example.invalid/base"
if grep -qxE -- '--noproxy(=.*)?' "$fetch_tmp/fetch-argv"; then
    fail_test "fetch-real-corpus bypasses the proxy for a public mirror"
fi
fetch_argv_case "file://$fetch_tmp/base"
awk 'prev == "--noproxy" { seen = 1; if ($0 != "*") bad = 1 }
     { prev = $0 }
     END { exit !(seen && !bad) }' "$fetch_tmp/fetch-argv" \
    || fail_test "fetch-real-corpus local fixture --noproxy is not followed by exactly '*'"
fetch_argv_case "http://127.0.0.1:9/base"
awk 'prev == "--noproxy" { seen = 1; if ($0 != "*") bad = 1 }
     { prev = $0 }
     END { exit !(seen && !bad) }' "$fetch_tmp/fetch-argv" \
    || fail_test "fetch-real-corpus loopback fixture --noproxy is not followed by exactly '*'"
# Lookalike and userinfo hosts are public downloads and
# keep the proxy; the loopback spellings the harness
# judges elsewhere (case, trailing dot, bracketed and
# expanded ::1) go direct.
for lookalike in "http://127.evil.example.invalid/base" \
        "http://127.0.0.1@evil.example.invalid/base" \
        "http://[::1]@evil.example.invalid/base" \
        "http://[::1].evil.example.invalid/base" \
        "http://localhost:9@evil.example.invalid/base" \
        "http://127.0.0.1:9@evil.example.invalid/base" \
        "http://[::1]:9@evil.example.invalid/base" \
        "http://localhost:@evil.example.invalid/base" \
        "http://localhost:abc@evil.example.invalid/base" \
        "http://127.0.0.256:9/base" \
        "http://127.0.0.01:9/base" \
        "http://localhost:/base" \
        "http://localhost:0/base" \
        "http://localhost:65536/base" \
        "http://[::1]:/base" \
        "http://[::1]:0/base" \
        "http://[::1]:65536/base"; do
    fetch_argv_case "$lookalike"
    if grep -qxE -- '--noproxy(=.*)?' "$fetch_tmp/fetch-argv"; then
        fail_test "fetch-real-corpus bypasses the proxy for lookalike $lookalike"
    fi
done
for loopback in "http://LOCALHOST:9/base" \
        "HTTP://localhost:9/base" \
        "http://localhost.:9/base" \
        "http://[::1]:9/base" \
        "http://[0:0:0:0:0:0:0:1]:9/base" \
        "http://[0::1]:9/base" \
        "http://[0000::0001]:9/base"; do
    fetch_argv_case "$loopback"
    awk 'prev == "--noproxy" { seen = 1; if ($0 != "*") bad = 1 }
         { prev = $0 }
         END { exit !(seen && !bad) }' \
        "$fetch_tmp/fetch-argv" \
        || fail_test "fetch-real-corpus loopback $loopback does not go direct"
done
rm -rf "$fetch_tmp"
# Project names are single-sourced in corpus.sh: the
# comparator's BACKEND_PROJECTS/BACKEND_AUX_PROJECTS copies
# drift-check against backend_project/backend_aux_project
# and fixture_project/fixture_aux_project, its recipe_name
# (including the pinned real-tier deb .dsc names)
# drift-checks against backend_recipe, and
# provision-fixture.sh carries no aux literal of its own.
python3 - "$HARNESS_DIR" <<'DRIFTEOF' || fail_test "comparator project/recipe tables drifted from corpus.sh"
import importlib.util
import pathlib
import subprocess
import sys
harness = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location(
    "dualrun_compare", harness / "dualrun-compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
for backend in ("rpm", "deb", "arch", "flatpak", "apk",
                "kiwi", "preinstallimage"):
    for function, table in (
        ("backend_project", compare.BACKEND_PROJECTS),
        ("backend_aux_project", compare.BACKEND_AUX_PROJECTS),
    ):
        out = subprocess.run(
            ["bash", "-c",
             f'. "$1/corpus.sh"; {function} "$2"',
             "drift", str(harness), backend],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        assert out == table[backend], (function, backend, out)
# Every modelled non-tumbleweed pair carries its own
# project row: an omitted pair would silently fall
# back to the backend project identity in the
# comparator, reusing the tumbleweed leg's evidence.
_expected_pairs = {
    (backend, variant)
    for variant, row in compare.FIXTURE_VARIANTS.items()
    if variant != "tumbleweed"
    for backend in row["backends"]
}
assert set(compare.FIXTURE_PROJECTS) == _expected_pairs, (
    set(compare.FIXTURE_PROJECTS), _expected_pairs)
for (backend, variant), project in \
        compare.FIXTURE_PROJECTS.items():
    out = subprocess.run(
        ["bash", "-c",
         '. "$1/corpus.sh"; fixture_project "$2" "$3"',
         "drift", str(harness), backend, variant],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert out == project, (backend, variant, out)
for (backend, variant), aux in \
        compare.FIXTURE_AUX_PROJECTS.items():
    out = subprocess.run(
        ["bash", "-c",
         '. "$1/corpus.sh"; fixture_aux_project "$2" "$3"',
         "drift", str(harness), backend, variant],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert out == aux, (backend, variant, out)
provision = (harness / "provision-fixture.sh").read_text()
assert "stage2-arch-extra" not in provision
assert "stage2-flatpak-runtime" not in provision
assert "stage2-kiwi-tw" not in provision
assert "stage2-rpm-i586-kernel" not in provision
assert 'fixture_aux_project "$FIXTURE_BACKEND" "$FIXTURE_VARIANT"' in provision
# The kernel auxiliary shape is provision's own: the
# aux arch/export decisions come from corpus.sh, the
# download element carries the aux arch, the aux config
# carries the stock kernel ExportFilter line, and the
# stub kernel package builds in the auxiliary (a built
# binary exports; download-on-demand does not).
assert 'fixture_aux_arch "$FIXTURE_BACKEND"' in provision
assert 'fixture_aux_export_arches' in provision
# Both aux download branches (AUX_DOD_URL and the
# DOD_URL fallback) carry the aux arch; a presence
# assert would miss one branch reverting to $ARCH.
assert provision.count('arch=\\"$AUX_ARCH\\"') == 2
assert ("ExportFilter: ^kernel-obs-build.*"
        "\\.x86_64.rpm$ . i586") in provision
assert "corpus/kernel/$1.spec" in provision
# The aux _meta carries both arch elements: the aux
# download arch plus every export-target arch the loop
# appends, inside the aux repository beside the
# download element. Dropping the loop or the element
# list leaves the scheduler no arch to export to.
assert 'aux_arches="<arch>$AUX_ARCH</arch>"' in provision
assert "for export_arch in $AUX_EXPORT_ARCHES; do" in provision
assert "<arch>$export_arch</arch>" in provision
assert ("    $aux_download\n    $aux_arches\n"
        "  </repository>") in provision
# The kernel auxiliary download is exact by
# construction, not by a validation that cannot fire:
# AUX_DOD_URL is assigned the Tumbleweed repository
# outright and the override variable reaches only the
# arch auxiliary, so a stray AUX_DOD_URL is ignored
# like every other non-arch backend's.
assert ('AUX_DOD_URL="$(variant_dod_url tumbleweed)"'
        in provision)
assert provision.count("aux_dod_override") == 2
assert "kernel auxiliary repository; refusing" not in provision
# The aux config temp file is trap-removed on failure and
# its awk reduction is byte-bounded, never truncated into
# the upload.
assert "trap cleanup_temp_files EXIT" in provision
assert 'rm -f "$aux_conf" "$body_file" "$reason_file" "$config_tmp" "$arch_tmp"' in provision
assert ".stripped" not in provision
assert "trap - EXIT" not in provision
assert "bytes > 16777216" in provision
assert 'validate_config_file "$aux_conf"' in provision
assert "aux_packages_state" in provision
assert "grep -c 'code=" not in provision
# The real-tier deb set is corpus.sh's own tier table:
# a real deb package added there without a modelled
# pinned recipe here fails this drift check instead
# of silently expecting the synthetic name.
real_deb = subprocess.run(
    ["bash", "-c",
     '. "$1/corpus.sh"; tier_packages deb real && '
     'printf "%s\n" "${PACKAGES[@]}"',
     "drift", str(harness)],
    capture_output=True, text=True, check=True,
).stdout.split()
assert set(real_deb) == set(compare.DEB_REAL_RECIPES), real_deb
for backend, package in (
        ("rpm", "buildcrab-hello"),
        ("deb", "buildcrab-hello"),
        ("arch", "buildcrab-hello"),
        ("flatpak", "buildcrab-hello"),
        ("apk", "buildcrab-hello"),
        ("kiwi", "buildcrab-hello")) + tuple(
        ("deb", package) for package in real_deb):
    out = subprocess.run(
        ["bash", "-c",
         '. "$1/corpus.sh"; backend_recipe "$2" "$3"',
         "drift", str(harness), backend, package],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert out == compare.recipe_name(backend, package), \
        (backend, package, out)
workflow = (
    harness / "../../.github/workflows/obs-harness.yml"
).read_text()
install_rpm = workflow.split("- name: Install rpm", 1)[1]
assert "if: matrix.unit || matrix.backend == 'rpm'" in \
    install_rpm.split("- name:", 1)[0]
assert 'pkgs="${{ matrix.evidence }}"' in workflow
# The install step itself fails closed on empty evidence:
# an empty pkgs list installs nothing and must not pass
# on tools the runner image happens to carry.
assert 'if [ -z "$pkgs" ]; then' in workflow
assert "matrix.evidence is empty" in workflow
assert "run-harness.sh smoke ${{ matrix.backend }} engine" in workflow
# Engine-only CI, dual-run local only: the trigger
# block is modelled whole, like the matrix rows below.
# Exactly the weekly schedule and manual dispatch, in
# the plain block spelling; any other trigger key
# (push, pull_request, pull_request_target,
# workflow_run, merge_group, repository_dispatch) or
# any flow/quoted/spaced spelling fails here, and the
# weekly cron is pinned so the cadence cannot silently
# tighten. The single run-harness.sh invocation in the
# workflow is the engine line asserted above: a second
# invocation in any spelling (mode-less defaults to
# dual, literal-backend dual, full tier) fails the
# count. That proof is local: run-harness.sh full
# <backend> with the dual mode default.
import re
_wlines = workflow.splitlines()
# Exactly one top-level on-key, in the plain spelling:
# a duplicate or quoted/flow on-key is a second trigger
# block this model does not read.
assert [line for line in _wlines
        if re.match(r"^[\"']?on[\"']?\s*:", line)] == ["on:"]
_on = _wlines.index("on:")
_trigger_keys = []
_cron = []
for _line in _wlines[_on + 1:]:
    # Blank and comment lines continue the block at any
    # indent: YAML ignores comment indentation, so a
    # column-0 comment does not end the mapping and
    # lines after it are still modelled. The first
    # non-comment column-0 line ends the block.
    if not _line.strip() or _line.lstrip().startswith("#"):
        continue
    if not _line.startswith(" "):
        break
    # Every line in the block is allowlisted: blank,
    # comment, the two exact trigger keys, or the one
    # exact pinned cron line. Any other spelling (quoted
    # or spaced keys, flow values, a second cron in any
    # quoting) fails here instead of being ignored.
    _key = re.match(r"^  ([A-Za-z_]+):$", _line)
    if _key:
        _trigger_keys.append(_key.group(1))
        continue
    _cron_match = re.match(
        r'^    - cron: "([^"]+)"$', _line)
    if _cron_match:
        _cron.append(_cron_match.group(1))
        continue
    raise AssertionError(f"unmodelled on: line {_line!r}")
assert _trigger_keys == ["schedule", "workflow_dispatch"], \
    _trigger_keys
assert _cron == ["47 3 * * 1"], _cron
assert workflow.count("run-harness.sh") == 1
# The corpus pair drift checks run as exact unit-step
# lines, not mentions: deleting a line while naming it
# in a comment fails here. All three backends with a
# checked-in pair are pinned the same way.
for _pair_check in (
        "python3 tests/obs-harness/corpus/deb/"
        "make-dsc.py --check",
        "python3 tests/obs-harness/corpus/arch/"
        "check-srcinfo.py --check",
        "python3 tests/obs-harness/corpus/apk/"
        "check-sha512sums.py --check"):
    assert f"          {_pair_check}\n" in workflow, \
        _pair_check
assert "FIXTURE_VARIANT: ${{ matrix.variant }}" in workflow
# The matrix rows are modelled whole, values included:
# exactly the claimed legs, each field exactly once in
# descriptor order, evidence naming the snapshot tools
# the leg installs. There is no dod_url field: the
# provisioner selects the repository per backend/variant
# (variant_dod_url), and a dead duplicate in the matrix
# could drift from the served repository. Empty or wrong
# evidence or a wrong variant fails here, not as missing
# evidence tools mid-leg. Claiming an entry adds its row
# here and in the workflow together.
assert "dod_url:" not in workflow
assert "matrix.dod_url" not in workflow
import re as _re
_rows = []
for _chunk in _re.split(r"^          - backend: ", workflow,
                        flags=_re.M)[1:]:
    _lines = _chunk.splitlines()
    _row = {"backend": _lines[0].strip()}
    for _line in _lines[1:]:
        _field = _re.match(r"^            (\w+): (.*)$", _line)
        if _field is None:
            break
        assert _field.group(1) not in _row, _row
        _value = _field.group(2).strip()
        _row[_field.group(1)] = "" if _value == '""' else _value
    _rows.append(_row)
assert [list(_row) for _row in _rows] == [
    ["backend", "variant", "label", "unit",
     "evidence"]] * len(_rows), _rows
assert _rows == [
    {"backend": "rpm", "variant": "tumbleweed",
     "label": "rpm", "unit": "true", "evidence": "rpm zstd"},
    {"backend": "rpm", "variant": "leap",
     "label": "rpm-leap", "unit": "false",
     "evidence": "rpm zstd"},
    {"backend": "rpm", "variant": "factory-aarch64",
     "label": "rpm-aarch64", "unit": "false",
     "evidence": "rpm zstd"},
    {"backend": "deb", "variant": "tumbleweed",
     "label": "deb", "unit": "false", "evidence": "zstd"},
    {"backend": "arch", "variant": "tumbleweed",
     "label": "arch", "unit": "false", "evidence": "zstd"},
    {"backend": "flatpak", "variant": "tumbleweed",
     "label": "flatpak", "unit": "false",
     "evidence": "flatpak ostree rpm"},
    {"backend": "apk", "variant": "tumbleweed",
     "label": "apk", "unit": "false",
     "evidence": "python3"},
], _rows
for _row in _rows:
    assert _row["evidence"].split(), _row
    for _tool in _row["evidence"].split():
        assert _re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", _tool), _row
    _status = subprocess.run(
        ["bash", "-c",
         '. "$1/corpus.sh"; fixture_variant_status "$2" "$3"',
         "drift", str(harness), _row["backend"],
         _row["variant"]],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert _status == "ok", _row
# The comparator's fixture-variant mirror agrees with
# corpus.sh on every backend/variant/arch decision, and
# the modelled binary arch domain agrees with
# fixture_model: a variant or arch added on one side
# only fails here. The sweep is driven by the mirror
# table itself (every modelled variant and backend, plus
# an unmodelled one of each), so a future variant's
# backend set, default arch, allowed-arch set, and
# fixture project are drift-checked as soon as its mirror
# row lands, with no sweep edit beside it.
import fixture_model as _fm
_backends = sorted(compare.BACKEND_DESCRIPTORS) + ["apk", "banana"]
# x:tumbleweed: a colon-carrying variant is not the
# tumbleweed variant; status, project, and identity
# must all refuse it (no wildcard consumes the colon).
_variants = sorted(compare.FIXTURE_VARIANTS) + \
    ["banana", "x:tumbleweed"]
_arches = sorted(_fm.MODELLED_ARCHES) + ["src", "banana", ""]
for _backend in _backends:
    _projects = {}
    for _variant in _variants:
        _status = subprocess.run(
            ["bash", "-c",
             '. "$1/corpus.sh"; fixture_variant_status "$2" "$3"',
             "drift", str(harness), _backend, _variant],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        _mirror = (
            _variant in compare.FIXTURE_VARIANTS
            and _backend in
            compare.FIXTURE_VARIANTS[_variant]["backends"])
        assert (_status == "ok") == _mirror, (_backend, _variant)
        # fixture_project succeeds exactly for a modelled
        # backend/variant pair, and no two variants of one
        # backend share a project: a variant's run never
        # reuses another variant's evidence.
        _project = subprocess.run(
            ["bash", "-c",
             '. "$1/corpus.sh"; fixture_project "$2" "$3"',
             "drift", str(harness), _backend, _variant],
            capture_output=True, text=True)
        assert (_project.returncode == 0) == _mirror, (
            _backend, _variant, _project.stdout, _project.stderr)
        if _mirror:
            _name = _project.stdout.strip()
            assert _name and _name not in _projects, (
                _backend, _variant, _name, _projects)
            _projects[_name] = _variant
for _variant, _row in compare.FIXTURE_VARIANTS.items():
    _default = subprocess.run(
        ["bash", "-c",
         '. "$1/corpus.sh"; variant_arch "$2"',
         "drift", str(harness), _variant],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert _default == _row["default_arch"], _variant
    # The allowed-arch set: variant_arch_allowed agrees
    # with the mirror row (None: every modelled binary
    # arch, the arch-orthogonal tumbleweed shape) over
    # the whole arch domain. The shell decision is per
    # variant, so architectures only here; the
    # whole-identity sweep below covers the
    # backend-specific validation.
    for _arch in _arches:
        _allowed = subprocess.run(
            ["bash", "-c",
             '. "$1/corpus.sh"; '
             'variant_arch_allowed "$2" "$3"',
             "drift", str(harness), _variant, _arch],
            capture_output=True, text=True)
        _mirror = (
            _arch in _fm.MODELLED_ARCHES
            and _arch not in ("noarch", "src")
            and (_row["arches"] is None
                 or _arch in _row["arches"]))
        assert (_allowed.returncode == 0) == _mirror, (
            _variant, _arch)
# The whole identity decision, every modelled
# backend/variant pair over the arch domain, plus an
# unmodelled variant and backend: shell and mirror
# resolve or refuse together, to the same arch.
for _backend in _backends:
    for _variant in _variants:
        for _arch in _arches:
            _shell = subprocess.run(
                ["bash", "-c",
                 '. "$1/corpus.sh"; '
                 'validate_fixture_identity "$2" "$3" "$4"',
                 "drift", str(harness), _backend, _variant,
                 _arch],
                capture_output=True, text=True)
            _resolved, _refusal = compare.resolve_fixture_arch(
                _backend, _variant, _arch)
            assert (_shell.returncode == 0) == (
                _refusal is None), (_backend, _variant, _arch)
            if _refusal is None:
                assert _shell.stdout.strip() == _resolved, (
                    _backend, _variant, _arch)
# Every identity caller routes through the validator and
# the resolved identity propagates: no caller re-defaults
# variant or arch, and none reads the backend project
# bypassing the variant.
for _script in ("run-harness.sh", "stand-up.sh",
                "provision-fixture.sh"):
    _text = (harness / _script).read_text()
    assert "validate_fixture_identity" in _text, _script
    assert "fixture_project" in _text, _script
    assert 'backend_project "$FIXTURE_BACKEND"' not in _text, _script
    assert 'backend_project "$BACKEND"' not in _text, _script
_driver = (harness / "run-harness.sh").read_text()
assert _driver.count('FIXTURE_VARIANT="$FIXTURE_VARIANT"') >= 2
assert _driver.count('FIXTURE_ARCH="$ARCH"') >= 3
_standup = (harness / "stand-up.sh").read_text()
assert 'FIXTURE_VARIANT="$FIXTURE_VARIANT"' in _standup
assert 'FIXTURE_ARCH="$ARCH"' in _standup
# The resolved arch is threaded, not a placeholder: the
# binfmt overlay selection, the scheduler start, and the
# worker export all consume $ARCH, the provision env
# carries the identity pair exactly once, and no
# fixture_arch placeholder survives to be consumed
# empty.
assert "fixture_arch" not in _standup
assert 'worker_binfmt_overlay "$ARCH"' in _standup
assert 'ensure_bs_sched "$ARCH"' in _standup
assert 'export FIXTURE_ARCH="$ARCH"' in _standup
assert _standup.count('FIXTURE_VARIANT="$FIXTURE_VARIANT"') == 1
assert _standup.count('FIXTURE_ARCH="$ARCH"') == 3
assert "report-only" not in workflow
assert "continue-on-error" not in workflow
assert "fixture_project" in workflow
assert "fixture_aux_project" in workflow
assert "for proj in buildcrab:stage2" not in workflow
DRIFTEOF
# The checked-in deb .dsc/tarball pairs match their source trees.
python3 "$HARNESS_DIR/corpus/deb/make-dsc.py" --check \
    || fail_test "deb corpus .dsc pairs are stale"
# The debtransform tarballs match their source trees.
python3 "$HARNESS_DIR/corpus/deb/make-transform.py" --check \
    || fail_test "debtransform corpus tarballs are stale"
# The stock-shape deb upload sets match their source trees.
python3 "$HARNESS_DIR/corpus/deb/make-stock.py" --check \
    || fail_test "stock-shape deb corpus upload sets are stale"
# The arch PKGBUILD/.SRCINFO pairs agree: the scheduler reads
# deps/arch from .SRCINFO, the build reads PKGBUILD, and a
# drifted pair provisions a different corpus than reviewed.
python3 "$HARNESS_DIR/corpus/arch/check-srcinfo.py" --check \
    || fail_test "arch corpus PKGBUILD/.SRCINFO pairs drifted"
# The apk APKBUILD sha512sums match the files beside them:
# a stale digest is caught locally, not by a live build.
python3 "$HARNESS_DIR/corpus/apk/check-sha512sums.py" --check \
    || fail_test "apk corpus sha512sums drifted"
mkdir -p "$tmp/apk-drift"
cp "$HARNESS_DIR/corpus/apk/check-sha512sums.py" "$tmp/apk-drift/"
cp -R "$HARNESS_DIR/corpus/apk/buildcrab-extra" "$tmp/apk-drift/"
printf 'drift\n' >> "$tmp/apk-drift/buildcrab-extra/hello.txt"
if python3 "$tmp/apk-drift/check-sha512sums.py" \
    >"$tmp/drift.out" 2>&1; then
    fail_test "check-sha512sums accepted a stale hello.txt digest"
fi
grep -q "hello.txt sha512 drift" "$tmp/drift.out" \
    || fail_test "check-sha512sums drift does not name the file"
cp "$HARNESS_DIR/corpus/apk/buildcrab-extra/hello.txt" \
    "$tmp/apk-drift/buildcrab-extra/hello.txt"
printf 'drift\n' \
    >> "$tmp/apk-drift/buildcrab-extra/buildcrab-extra.post-install"
if python3 "$tmp/apk-drift/check-sha512sums.py" \
    >"$tmp/drift.out" 2>&1; then
    fail_test "check-sha512sums accepted a stale install-hook digest"
fi
grep -q "buildcrab-extra.post-install sha512 drift" \
    "$tmp/drift.out" \
    || fail_test "check-sha512sums hook drift does not name the file"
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
# The first = is the assignment delimiter, never a
# comparison: ${depends==evil} assigns =evil while
# depends is unset and refuses as a metadata write;
# depends==evil is the modelled override value =evil,
# drifting against an unchanged .SRCINFO and passing
# only when .SRCINFO carries that exact value.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i "s/^package() {/package() {\n  : \"\${depends==evil}\"/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted ${depends==evil} unset assignment"
fi
grep -q "depends assignment" "$tmp/drift.out" \
    || fail_test "check-srcinfo ${depends==evil} refusal unnamed: $(cat "$tmp/drift.out")"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i "s/^package() {/package() {\n  depends==evil/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted depends==evil override drift"
fi
grep -q "depends drift" "$tmp/drift.out" \
    || fail_test "check-srcinfo depends==evil drift unnamed: $(cat "$tmp/drift.out")"
printf '\tdepends = =evil\n' \
    >> "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused modelled depends==evil override: $(cat "$tmp/drift.out")"
# Path.read_text(newline=) is 3.13+; the workflow runs
# unpinned python3, so the pair reads through open().
if grep -q "read_text(newline" \
        "$HARNESS_DIR/corpus/arch/check-srcinfo.py"; then
    fail_test "check-srcinfo uses Python 3.13-only read_text(newline=)"
fi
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
# A second assignment disguised as a scalar executes when
# makepkg sources the file but records as one literal
# pkgver: unquoted shell operators refuse by name, in
# both spellings, while a quoted operator is the literal
# value it spells and passes.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
for disguise in '1.0;depends=(evil)' '1.0&&depends=(evil)'; do
    # Escape & for the sed replacement: unescaped, sed
    # expands it to the whole match and the && case
    # writes a concatenated pkgver that never exercises
    # the operator. The literal lines are asserted
    # below so the disguise cannot silently vanish.
    disguise_sed="${disguise//&/\\&}"
    sed -i "s/^pkgver=.*/pkgver=$disguise_sed/" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    sed -i "s/pkgver = .*/pkgver = $disguise_sed/" \
        "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
    grep -qxF "pkgver=$disguise" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD" \
        || fail_test "operator disguise not written literally: $disguise"
    grep -qF "pkgver = $disguise" \
        "$tmp/arch-drift/buildcrab-hello/.SRCINFO" \
        || fail_test "operator disguise not in .SRCINFO literally: $disguise"
    if python3 "$tmp/arch-drift/check-srcinfo.py" \
        buildcrab-hello >"$tmp/drift.out" 2>&1; then
        fail_test "check-srcinfo accepted operator disguise: $disguise"
    fi
    grep -q "unquoted shell operator" "$tmp/drift.out" \
        || fail_test "check-srcinfo operator refusal unnamed: $disguise"
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
        "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
done
sed -i "s/^pkgver=.*/pkgver='1.0;evil'/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i "s/pkgver = .*/pkgver = 1.0;evil/" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused a quoted literal operator: $(cat "$tmp/drift.out")"
# Array elements brace-expand and glob: the same disguise
# class in array spelling refuses, quoted stays literal.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i "s/^arch=.*/arch=({x86_64,any})/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i "s/arch = .*/arch = {x86_64,any}/" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted a brace-expansion disguise"
fi
grep -q "brace/glob expansion" "$tmp/drift.out" \
    || fail_test "check-srcinfo brace refusal unnamed"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i "s/^arch=.*/arch=('a*')/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i "s/arch = .*/arch = a*/" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused a quoted literal glob: $(cat "$tmp/drift.out")"
# A colon-tilde in a scalar assignment expands when
# makepkg sources the file; quoted it stays literal.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i "s/^pkgver=.*/pkgver=1:~\/foo/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i "s/pkgver = .*/pkgver = 1:~\/foo/" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted a colon-tilde disguise"
fi
grep -q "tilde expansion" "$tmp/drift.out" \
    || fail_test "check-srcinfo colon-tilde refusal unnamed"
sed -i "s/^pkgver=.*/pkgver='1:~\/foo'/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused a quoted literal colon-tilde: $(cat "$tmp/drift.out")"
# Recording matches bash semantics: an unparenthesised
# append concatenates and a scalar over an array replaces
# only element 0, so both refuse; an array append is the
# modelled list append.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
printf 'arch+=x86_64\n' >> "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i 's/arch = any/arch = any\n\tarch = x86_64/' \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted a scalar append disguise"
fi
grep -q "unparenthesised append" "$tmp/drift.out" \
    || fail_test "check-srcinfo scalar-append refusal unnamed"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
printf "arch+=('x86_64')\n" >> "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused a modelled array append: $(cat "$tmp/drift.out")"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
printf 'arch=evil\n' >> "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i "s/arch = .*/arch = evil/" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted a shape-change disguise"
fi
grep -q "changes shape" "$tmp/drift.out" \
    || fail_test "check-srcinfo shape-change refusal unnamed"
# Whitespace after = ends the assignment in bash, and CR
# line endings record into values; both refuse instead of
# recording the stripped reading.
for spelling in 'pkgver= 2.0' "arch= ('x86_64')" "arch+= ('x86_64')"; do
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
        "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
    printf '%s\n' "$spelling" >> "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    if python3 "$tmp/arch-drift/check-srcinfo.py" \
        buildcrab-hello >"$tmp/drift.out" 2>&1; then
        fail_test "check-srcinfo accepted whitespace-after-= disguise: $spelling"
    fi
    grep -q "whitespace after =" "$tmp/drift.out" \
        || fail_test "check-srcinfo whitespace refusal unnamed: $spelling"
done
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i 's/$/\r/' "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted a CRLF PKGBUILD"
fi
grep -q "CR line endings" "$tmp/drift.out" \
    || fail_test "check-srcinfo CRLF refusal unnamed"
# The same whitespace in a package() array override is a
# bash syntax error at the parenthesis, not an override;
# the adjacent spelling records it.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i "s/^package() {/package() {\n  depends= ('foo')/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
printf '\tdepends = foo\n' >> "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted body whitespace-after-= disguise"
fi
grep -q "whitespace after =" "$tmp/drift.out" \
    || fail_test "check-srcinfo body whitespace refusal unnamed"
sed -i "s/depends= ('foo')/depends=('foo')/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused adjacent body array override: $(cat "$tmp/drift.out")"
# The empty-array spelling is an assignment, not a
# function definition: spaced it refuses, adjacent it
# records and a later override stands. A compound after
# a statement with no separator refuses; separated
# compounds pass.
sed -i "s/depends=('foo')/depends= ()/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted empty-array whitespace disguise"
fi
sed -i "s/depends= ()/depends=()\n  depends=('foo')/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused empty array then override: $(cat "$tmp/drift.out")"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i "s/^package() {/package() {\n  echo hi ('foo')/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted missing-separator compound"
fi
grep -q "missing separator" "$tmp/drift.out" \
    || fail_test "check-srcinfo missing-separator refusal unnamed"
sed -i "s/echo hi ('foo')/echo hi; (echo foo)/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused separated compound: $(cat "$tmp/drift.out")"
# A quoted command word after a compound is the same
# missing separator; quoted arguments still pass.
sed -i "s/echo hi; (echo foo)/{ echo a; } \"echo\" b/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted quoted missing-separator word"
fi
sed -i 's/{ echo a; } "echo" b/echo "quoted arg"/' \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused quoted argument: $(cat "$tmp/drift.out")"
# Empty-array assignment is an assignment, not a function
# named depends; inline comments (single-line and inside
# a multi-line array) are comments, not unclosed arrays;
# a per-package pkgdesc override is modelled against the
# .SRCINFO section.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
cat >> "$tmp/arch-drift/buildcrab-hello/PKGBUILD" <<'EOF'
depends=() # none yet
makedepends=('alpha') # note
checkdepends=(
  'beta' # inline
  'gamma')
EOF
sed -i "s/^pkgname =/\tmakedepends = alpha\n\tcheckdepends = beta\n\tcheckdepends = gamma\npkgname =/" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused depends=()/inline comments: $(cat "$tmp/drift.out")"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i "s/^package() {/package() {\n  pkgdesc='split override'/" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted package() pkgdesc .SRCINFO omits"
fi
grep -q "pkgdesc drift" "$tmp/drift.out" \
    || fail_test "check-srcinfo package() pkgdesc drift unnamed"
printf '\tpkgdesc = split override\n' \
    >> "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused modelled package() pkgdesc: $(cat "$tmp/drift.out")"
# A # inside a word is not a comment, a quoted assignment
# executed by eval/declare is still an assignment, and
# dynamic execution refuses outright: none may pass
# unread. A comment naming depends= is still a comment.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
for evil_line in \
    '  echo a#b; depends=(evil)' \
    '  eval "depends=(evil)"' \
    "  eval \"\$cmd\"" \
    "  declare 'depends=(evil)'" \
    '  printf -v depends evil' \
    '  read -ra depends <<< evil' \
    '  for depends in evil; do :; done' \
    '  mapfile -t depends < /dev/null' \
    '  unset depends' \
    '  declare -n ref=depends' \
    '  depends[0]=evil' \
    '  depends[0]+=evil' \
    '  >/dev/null printf -v depends evil' \
    '  >/dev/null source ./evil' \
    '  \\printf -v depends evil' \
    "  prin''tf -v depends evil" \
    "  ''eval \"\$x\"" \
    "  printf -v \"\$x\" evil" \
    "  declare \"\$x=evil\"" \
    '  depends[a[0]]=evil' \
    '  printf>/dev/null -v depends evil' \
    "  eval>/dev/null \"\$x\"" \
    '  source>/dev/null ./evil' \
    '  read</dev/null depends' \
    '  unset>/dev/null depends' \
    '  "prin"tf -v depends evil' \
    "  \"ev\"al \"\$x\"" \
    "  'prin'tf -v depends evil" \
    '  pr"in"tf -v depends evil' \
    "  \$'eval' \"\$x\"" \
    "  declare \$x=evil" \
    "  export \$x=evil" \
    "  local \${x}=evil" \
    "  readonly \$x=evil" \
    "  declare -n r=\$x" \
    "  declare -n r=\"\$x\"" \
    '  local -n r' \
    '  printf -vdepends evil' \
    '  read -adepends < /dev/null' \
    "  declare dep\$x=evil" \
    "  declare \$(echo depends)=evil" \
    '  depends[a[b[0]]]=evil' \
    '  (( depends = 1 ))' \
    '  coproc depends { echo hi; }' \
    '  exec {depends}>/tmp/x' \
    "  \$cmd -v depends evil" \
    '  p* -v depends evil' \
    "  trap \"\$cmd\" EXIT" \
    ; do
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    sed -i "s|^package() {|package() {\n$evil_line|" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    if python3 "$tmp/arch-drift/check-srcinfo.py" \
        buildcrab-hello >"$tmp/drift.out" 2>&1; then
        fail_test "check-srcinfo accepted unread assignment: $evil_line"
    fi
    grep -qE 'depends assignment|indirect assignment|eval inside|source inside|dynamic command inside|trap inside' "$tmp/drift.out" \
        || fail_test "check-srcinfo unread-assignment refusal unnamed: $evil_line: $(cat "$tmp/drift.out")"
done
# The one-line function body path refuses the same
# unread assignments, builtin and subscript spellings
# included.
for evil_line in \
    'printf -v depends evil' \
    'unset depends' \
    'depends[0]=evil' \
    '>/dev/null printf -v depends evil' \
    'depends[a[0]]=evil' \
    'printf>/dev/null -v depends evil' \
    "eval>/dev/null \"\$x\"" \
    'source>/dev/null ./evil' \
    'read</dev/null depends' \
    'unset>/dev/null depends' \
    '"prin"tf -v depends evil' \
    "\"ev\"al \"\$x\"" \
    "'prin'tf -v depends evil" \
    'pr"in"tf -v depends evil' \
    "\$'eval' \"\$x\"" \
    "declare \$x=evil" \
    "export \$x=evil" \
    "local \${x}=evil" \
    "readonly \$x=evil" \
    "declare -n r=\$x" \
    "declare -n r=\"\$x\"" \
    'local -n r' \
    'printf -vdepends evil' \
    'read -adepends < /dev/null' \
    "declare dep\$x=evil" \
    "declare \$(echo depends)=evil" \
    'depends[a[b[0]]]=evil' \
    '(( depends = 1 ))' \
    'coproc depends { echo hi; }' \
    'exec {depends}>/tmp/x' \
    "\$cmd -v depends evil" \
    'p* -v depends evil' \
    "trap \"\$cmd\" EXIT" \
    ; do
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    sed -i "s|^package() {|package() { $evil_line; |" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    if python3 "$tmp/arch-drift/check-srcinfo.py" \
        buildcrab-hello >"$tmp/drift.out" 2>&1; then
        fail_test "check-srcinfo accepted one-line unread assignment: $evil_line"
    fi
    grep -qE 'depends assignment|indirect assignment|eval in|source in|dynamic command in|trap in' "$tmp/drift.out" \
        || fail_test "check-srcinfo one-line refusal unnamed: $evil_line: $(cat "$tmp/drift.out")"
done
# A command word or target split across physical lines
# (backslash continuation, unterminated quote) refuses
# whole, and expansions in value position or a case
# pattern are recipe code, not unread assignments.
for evil_line in \
    '  printf -v \\\n  depends evil' \
    "  'prin\ntf' -v depends evil" \
    ; do
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    sed -i "s|^package() {|package() {\n$evil_line|" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    if python3 "$tmp/arch-drift/check-srcinfo.py" \
        buildcrab-hello >"$tmp/drift.out" 2>&1; then
        fail_test "check-srcinfo accepted split unread assignment: $evil_line"
    fi
    grep -qE 'depends assignment|unterminated quote|dynamic command' "$tmp/drift.out" \
        || fail_test "check-srcinfo split refusal unnamed: $evil_line: $(cat "$tmp/drift.out")"
done
for legit_line in \
    "  read -p \"\$prompt\" line < /dev/null" \
    "  declare x=\$y" \
    "  case \$x in *.txt) echo hi;; *) echo other;; esac" \
    ; do
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    sed -i "s|^package() {|package() {\n$legit_line|" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
        >"$tmp/drift.out" 2>&1 \
        || fail_test "check-srcinfo refused legit line: $legit_line: $(cat "$tmp/drift.out")"
done
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
sed -i 's|^package() {|package() {\n  echo hi # depends=(evil)|' \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo refused a comment: $(cat "$tmp/drift.out")"
# The allowlist body model is positional, not spelling
# lists: a constructed flag, a bracket-glob target,
# prefix arithmetic, a constructed command word past
# redirection/command/builtin/exec prefixes, and
# deferred alias/trap text refuse on every body form
# (multiline package(), one-line package(), and the
# function-keyword form, nested helper included), while
# expansions in modelled value positions -- declare
# array values included -- pass. Each evil shape was
# accepted before the allowlist model; the legit array
# forms were refused by it before value positions were
# modelled.
mutate_pkgbuild() {
    FORM="$1" LINE="$2" python3 - \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD" <<'PYEOF'
import os
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text()
form, line = os.environ["FORM"], os.environ["LINE"]
if form == "multiline":
    text = text.replace(
        "package() {\n", "package() {\n  " + line + "\n", 1)
elif form == "function-multiline":
    text = text.replace(
        "package() {\n",
        "function package {\n  " + line + "\n", 1)
elif form == "oneline":
    text = text.replace(
        "package() {", "package() { " + line + ";", 1)
else:
    text = text.replace(
        "package() {", "function package { " + line + ";", 1)
path.write_text(text)
PYEOF
}
for form in multiline oneline function; do
    for evil_line in \
        "printf -\$x \$y evil" \
        "printf -\${x} \$y evil" \
        "printf -\$'v' \$y evil" \
        "printf -\`echo v\` \$y evil" \
        "declare -\$x r=\$y" \
        "local -\$x r=\$y" \
        "typeset -\$x r=\$y" \
        "declare -n\$x r=\$y" \
        'printf -v dep[e]nds evil' \
        'printf -vdep[e]nds evil' \
        'read dep[e]nds' \
        'unset dep[e]nds' \
        'getopts a: dep[e]nds' \
        'declare dep[e]nds' \
        'export dep[e]nds' \
        'local dep[e]nds' \
        'select dep[e]nds in a; do :; done' \
        "(( ++\$x ))" \
        "(( --\$x ))" \
        "let '++\$x'" \
        '(( ++ depends ))' \
        '(( -- depends ))' \
        '(( x = ++ depends ))' \
        "2>/dev/null \$cmd -v \$y evil" \
        "1>file \$cmd -v \$y evil" \
        "{fd}>file \$cmd -v \$y evil" \
        ">/dev/null 2>&1 \$cmd -v \$y evil" \
        "command 2>/dev/null \$cmd -v \$y evil" \
        "command -- \$cmd -v \$y evil" \
        "builtin -- \$cmd -v \$y evil" \
        "exec -a name \$cmd" \
        "function helper { \$cmd -v \$y evil; }" \
        "alias evil=\$x" \
        "trap 'prin* -v depends evil' DEBUG" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$evil_line"
        if python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1; then
            fail_test "check-srcinfo accepted allowlist evil ($form): $evil_line"
        fi
        grep -qE 'depends assignment|indirect assignment|dynamic command|alias' \
            "$tmp/drift.out" \
            || fail_test "check-srcinfo allowlist refusal unnamed ($form): $evil_line: $(cat "$tmp/drift.out")"
    done
    for legit_line in \
        "declare -a arr=(\$x \$y)" \
        "local arr=(\$x \$y)" \
        "declare -A m=([k]=\$v)" \
        'declare x[0]=evil' \
        "echo hi 2>/dev/null \$x" \
        'command -v printf' \
        'read -ra line <<< evil' \
        'y=2; (( x = 1 << y ))' \
        'x=1; (( x <<= 2 ))' \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$legit_line"
        python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1 \
            || fail_test "check-srcinfo refused legit value position ($form): $legit_line: $(cat "$tmp/drift.out")"
    done
done
# Literal-word normalization, builtin target/callback
# completeness, deferred write paths: a quoted flag is
# the flag, wait -p and the mapfile -C callback are
# modelled positions, every PROMPT_COMMAND and PS*
# write is deferred text, and trap - resets. Each evil
# shape was accepted before; the legit forms were
# refused.
for form in multiline oneline function; do
    for evil_line in \
        "printf \"-v\" depends evil" \
        "printf '-v' depends evil" \
        "printf \$'-v' depends evil" \
        "printf \"-v\"depends evil" \
        "trap '--' 'depends=evil' EXIT" \
        "bind '-x' '\"\\C-x\":depends=evil'" \
        "bind -X '\"\\C-x\":depends=evil'" \
        "printf \$f depends evil" \
        "wait -p depends" \
        "wait -p \$x" \
        "wait -p dep[e]nds" \
        "wait -np depends" \
        "wait -pdepends" \
        "wait '-p' depends" \
        "mapfile -c 1 -C eval arr <<< ';depends=evil'" \
        "mapfile -C declare arr <<< 'depends=evil'" \
        "mapfile -C let arr <<< 'depends=1'" \
        "mapfile -C local arr <<< 'depends=evil'" \
        "mapfile -C printf arr <<< x" \
        "PROMPT_COMMAND=('depends=evil')" \
        "PROMPT_COMMAND+=('depends=evil')" \
        "declare PROMPT_COMMAND=('depends=evil')" \
        "export PROMPT_COMMAND=('depends=evil')" \
        "printf -v PROMPT_COMMAND 'depends=evil'" \
        "printf -v PROMPT_COMMAND[0] 'depends=evil'" \
        "read PROMPT_COMMAND <<< 'depends=evil'" \
        "for PROMPT_COMMAND in 'depends=evil'; do :; done" \
        "mapfile PROMPT_COMMAND <<< 'depends=evil'" \
        "getopts a PROMPT_COMMAND" \
        ": \${PROMPT_COMMAND:=depends=evil}" \
        "PROMPT_COMMAND='depends'; PROMPT_COMMAND+='=evil'" \
        "PS1='\${depends:=evil}'" \
        "declare -ai arr=('depends=1')" \
        "declare -ai arr=(depends=1)" \
        "declare -i x; x=('depends=1')" \
        "declare -ai arr; arr+=('depends=1')" \
        "declare -i x; : \${x:=depends=1}" \
        "declare -ai arr; : \${arr[0]:=depends=1}" \
        "declare -i 'x=depends=1'" \
        "x='depends=1'; echo \$((x))" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$evil_line"
        if python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1; then
            fail_test "check-srcinfo accepted literal/deferred evil ($form): $evil_line"
        fi
        grep -qE 'depends assignment|indirect assignment|dynamic command|alias|trap|bind' \
            "$tmp/drift.out" \
            || fail_test "check-srcinfo literal/deferred refusal unnamed ($form): $evil_line: $(cat "$tmp/drift.out")"
    done
    for legit_line in \
        "trap - EXIT" \
        "wait -p mypid" \
        "wait -n" \
        "mapfile -C mycallback arr <<< x" \
        "printf -v 'myvar' evil" \
        "PROMPT_COMMAND='echo hi'" \
        "PROMPT_COMMAND=('echo hi')" \
        "printf -v PROMPT_COMMAND 'echo hi'" \
        "declare -a arr=(1 2)" \
        "y=2; x=\$[1<<y]" \
        "y=2; arr[1<<y]=z" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$legit_line"
        python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1 \
            || fail_test "check-srcinfo refused legit literal/deferred line ($form): $legit_line: $(cat "$tmp/drift.out")"
    done
done
# Whole classes refuse instead of modelling bash
# semantics: an append or element write to a deferred
# variable, a declare-family case/integer/nameref
# attribute or attribute removal, any write to a
# special variable on any write path, an arithmetic
# read of a name not assigned a literal numeric value
# earlier in the same scope, and parser state leaking
# out of a subshell, pipeline, branch or helper
# definition. Each evil shape was accepted before;
# the legit whole-value and numeric forms pass.
for form in multiline oneline function; do
    for evil_line in \
        "PROMPT_COMMAND[0]='depends'; PROMPT_COMMAND[0]+='=evil'" \
        "PROMPT_COMMAND=('depends'); PROMPT_COMMAND[0]+='=evil'" \
        "declare 'PROMPT_COMMAND[0]=depends'; declare 'PROMPT_COMMAND[0]+==evil'" \
        "PS1='\$'; PS1+='((depends=1))'" \
        "PS1='\$'; PS1+='{depends:=evil}'" \
        "PROMPT_COMMAND+=('echo hi')" \
        "PS1[0]='x'" \
        "declare -l PROMPT_COMMAND; PROMPT_COMMAND='DEPENDS=EVIL'" \
        "declare -l PS1; PS1='\${DEPENDS:=EVIL}'" \
        "local -l PROMPT_COMMAND; PROMPT_COMMAND='DEPENDS=EVIL'" \
        "declare -i PS1; PS1='depends=1'" \
        "declare -i PROMPT_COMMAND; PROMPT_COMMAND='x=depends=1'" \
        "declare -u x" \
        "declare -c x" \
        "declare -n r=x" \
        "declare +i x" \
        "declare +x x" \
        "RANDOM='depends=1'" \
        "SRANDOM=('depends=1')" \
        "OPTIND+='depends=1'" \
        "HISTCMD[0]='depends=1'" \
        "declare RANDOM='depends=1'" \
        "printf -v OPTIND 'depends=1'" \
        "read HISTCMD <<< 'depends=1'" \
        "for RANDOM in 'depends=1'; do :; done" \
        "mapfile RANDOM <<< 'depends=1'" \
        "getopts a OPTIND" \
        ": \${RANDOM:=depends=1}" \
        "RANDOM=42" \
        "IFS=," \
        "SECONDS=0" \
        "COMP_WORDS=(x)" \
        "OPTARG=x" \
        "declare SECONDS" \
        "{SECONDS}>file" \
        "coproc SECONDS { :; }" \
        "(( RANDOM = 1 ))" \
        "let 'OPTIND=1'" \
        "x=y; y='depends=1'; echo \$((x))" \
        "a=b; b=c; c='depends=1'; echo \$((a))" \
        "x='depends=1'; [[ \$x =~ .* ]]; echo \$((BASH_REMATCH[0]))" \
        "echo \$((unknown_var))" \
        "echo \$((SECONDS))" \
        "x='abc'; echo \$((x))" \
        "declare -i x; (declare +i x); x='depends=1'" \
        "x='depends=1'; (x=1); echo \$((x))" \
        "x='depends=1'; x=1 | cat; echo \$((x))" \
        "x='depends=1'; if false; then x=1; fi; echo \$((x))" \
        "x='depends=1'; helper() { x=1; }; echo \$((x))" \
        "PROMPT_COMMAND='depends'; (PROMPT_COMMAND='echo'); PROMPT_COMMAND+='=evil'" \
        "x=1; if true; then x='depends=1'; fi; echo \$((x))" \
        "x=1; helper() { x='depends=1'; }; helper; echo \$((x))" \
        "x=1; for i in 1 2; do echo \$((x)); x='depends=1'; done" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$evil_line"
        if python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1; then
            fail_test "check-srcinfo accepted narrow-class evil ($form): $evil_line"
        fi
        grep -qE 'depends assignment|indirect assignment|dynamic command|alias|trap|bind' \
            "$tmp/drift.out" \
            || fail_test "check-srcinfo narrow-class refusal unnamed ($form): $evil_line: $(cat "$tmp/drift.out")"
    done
    for legit_line in \
        "PROMPT_COMMAND='echo hi'" \
        "PS1='\\u@\\h \\$ '" \
        "declare -A m=([k]=v); echo \${m[k]}" \
        "x=1; echo \$((x + 1))" \
        "x=1; (x='depends=1'); echo \$((x))" \
        "echo \$RANDOM \$SECONDS" \
        "unset RANDOM" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$legit_line"
        python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1 \
            || fail_test "check-srcinfo refused legit narrow-class line ($form): $legit_line: $(cat "$tmp/drift.out")"
    done
done
# Tracked numeric and associative state survives only
# straight-line literal simple statements: a chain, a
# compound, a helper definition or call, a trap, an
# alias, a mapfile callback or a special-variable
# write invalidates it whole instead of joining
# intermediate paths, set and shopt refuse whole, and
# POSIXLY_CORRECT, BASH_ALIASES and BASH_CMDS join the
# refuse-write special set on every write path. A
# pipeline element, a subshell and a background
# statement restore the prior state, a literal
# numeric printf or read target proves numeric, and
# arithmetic conditionality ends at the comma. Each
# evil shape was accepted before; the legit forms
# were refused.
for form in multiline oneline function; do
    for evil_line in \
        "x=1; { x='depends=1'; false; } && x=2; echo \$((x))" \
        "x=1; { x='depends=1'; true; } || x=2; echo \$((x))" \
        "x=1; if false; then x=2; elif { x='depends=1'; false; }; then x=2; fi; echo \$((x))" \
        "x=1; trap 'x=depends=1' DEBUG; echo hi; echo \$((x))" \
        "trap 'x=depends=1' DEBUG; x=1; echo hi; echo \$((x))" \
        "declare -A arr; helper() { unset arr; declare -g -a arr; }; helper; arr[depends=1]=evil" \
        "declare -A arr; helper() { unset arr; declare -g -a arr; }; mapfile -C helper arr2 <<< x; arr[depends=1]=evil" \
        "POSIXLY_CORRECT=1" \
        "x=1; POSIXLY_CORRECT=1; x='depends=1' :; echo \$((x))" \
        "BASH_ALIASES['evil']='depends=evil'" \
        "BASH_CMDS['evil']=/tmp/evil" \
        "printf -v POSIXLY_CORRECT 1" \
        "read BASH_CMDS <<< x" \
        "set -o posix" \
        "set -e" \
        "shopt -s expand_aliases" \
        "shopt -s lastpipe" \
        "x='depends=1'; x=1 & echo \$((x))" \
        "for ((x=1; x<3; x++)); do x='depends=1'; done" \
        "declare -A arr; local arr; arr[depends=1]=evil" \
        "coproc depends=evil" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$evil_line"
        if python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1; then
            fail_test "check-srcinfo accepted invalidation evil ($form): $evil_line"
        fi
        grep -qE 'depends assignment|indirect assignment|dynamic command|alias|trap|bind|set inside|shopt inside' \
            "$tmp/drift.out" \
            || fail_test "check-srcinfo invalidation refusal unnamed ($form): $evil_line: $(cat "$tmp/drift.out")"
    done
    for legit_line in \
        "x=1; x='depends=1' | cat; echo \$((x))" \
        "printf -v x 1; echo \$((x))" \
        "read x <<< 1; echo \$((x))" \
        "printf -v x '%d' 1; echo \$((x))" \
        "(( y = (1 ? 2 : 3), z = 4 )); echo \$((z))" \
        "x=1; (x='depends=1'); echo \$((x))" \
        "trap - EXIT" \
        "mapfile -C mycallback arr <<< x" \
        "for ((i=0; i<3; i++)); do echo hi; done" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$legit_line"
        python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1 \
            || fail_test "check-srcinfo refused legit invalidation line ($form): $legit_line: $(cat "$tmp/drift.out")"
    done
done
# Subscript classification is one path: a double-quoted
# subscript is arithmetic on an indexed array, so the
# quoted assignment spelling refuses on every write and
# expansion path exactly as the unquoted one does, and
# only a proven associative name (or a whole
# single-quoted subscript) reads it as a literal key.
# Numeric proof is recorded only for the exact target
# written: a descriptor close, ambiguous or constructed
# >&/<& target and an element read/wait/printf target
# prove nothing for the base name, while allocating,
# duplicating and moving descriptor forms and scalar
# targets prove it. A write replacing a name whole
# (wait -p scalar, coproc name and unnamed COPROC)
# clears its associative state; scalar and element
# writes, mapfile/read -a erroring on an associative
# name, and an element unset keep it. A brace group
# takes an attached trailing redirection like every
# other compound. Each evil shape was accepted before;
# the legit forms were refused or must keep passing.
for form in multiline oneline function; do
    for evil_line in \
        "arr[\"depends=1\"]=evil" \
        "echo \${arr[\"depends=1\"]}" \
        "echo \${#arr[\"depends=1\"]}" \
        "printf -v 'arr[\"depends=1\"]' evil" \
        "read 'arr[\"depends=1\"]' <<<evil" \
        "mapfile 'arr[\"depends=1\"]' <<<evil" \
        "getopts a 'arr[\"depends=1\"]' -a" \
        "wait -p 'arr[\"depends=1\"]'" \
        "declare arr[\"depends=1\"]=evil" \
        "arr=([\"depends=1\"]=evil)" \
        ": \${arr[\"depends=1\"]:=evil}" \
        "x='depends=1'; arr[\"\$x\"]=evil" \
        "arr[\"\$(echo depends=1)\"]=evil" \
        "declare -A arr; helper() { unset arr; declare -g -a arr; }; helper; arr[\"depends=1\"]=evil" \
        "unset 'arr[\"depends=1\"]'" \
        "fd='depends=1'; exec {fd}>&-; echo \$((fd))" \
        "fd='depends=1'; exec {fd}<&-; echo \$((fd))" \
        "fd='depends=1'; {fd}>&-; echo \$((fd))" \
        "fd='depends=1'; echo hi {fd}>&-; echo \$((fd))" \
        "fd='depends=1'; { echo hi; } {fd}>&-; echo \$((fd))" \
        "fd='depends=1'; printf -v y hi {fd}>&-; echo \$((fd))" \
        "fd='depends=1'; x=-; exec {fd}>&\$x; echo \$((fd))" \
        "fd='depends=1'; x=-; exec {fd}>&\"\$x\"; echo \$((fd))" \
        "fd='depends=1'; exec {fd}>& -; echo \$((fd))" \
        "fd='depends=1'; exec {fd}>&file; echo \$((fd))" \
        "arr[0]='depends=1'; read arr[1] <<<1; echo \$((arr))" \
        "arr[0]='depends=1'; read arr[1] y <<< '1 2'; echo \$((arr))" \
        "REPLY='depends=1'; read 'REPLY[1]' <<<1; echo \$((REPLY))" \
        "arr[0]='depends=1'; wait -p arr[1]; echo \$((arr))" \
        "arr[0]='depends=1'; wait -p 'arr[1]'; echo \$((arr))" \
        "arr[0]='depends=1'; printf -v arr[1] 1; echo \$((arr))" \
        "declare -A arr; wait -p arr; arr[depends=1]=evil" \
        "declare -A arr; coproc arr { echo hi; }; arr[depends=1]=evil" \
        "declare -A COPROC; coproc { echo hi; }; COPROC[depends=1]=evil" \
        "declare -A COPROC; coproc echo hi; COPROC[depends=1]=evil" \
        "arr='depends=1'; read -u 0 arr <<<1; echo \$((arr))" \
        "arr[0]='depends=1'; mapfile -O 1 arr <<<1; echo \$((arr))" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$evil_line"
        if python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1; then
            fail_test "check-srcinfo accepted subscript/descriptor evil ($form): $evil_line"
        fi
        grep -qE 'depends assignment|indirect assignment' \
            "$tmp/drift.out" \
            || fail_test "check-srcinfo subscript/descriptor refusal unnamed ($form): $evil_line: $(cat "$tmp/drift.out")"
    done
    for legit_line in \
        "declare -A arr; arr[\"depends=1\"]=evil" \
        "declare -A arr; arr['depends=1']=evil" \
        "arr[\"1\"]=evil" \
        "x=1; arr[\"x\"]=evil" \
        "x=1; arr[ \"x\" ]=evil" \
        "arr['depends=1']=evil" \
        "fd='depends=1'; exec {fd}>/dev/null; echo \$((fd))" \
        "fd='depends=1'; exec {fd}>&1; echo \$((fd))" \
        "fd='depends=1'; exec {fd}>&1-; echo \$((fd))" \
        "fd='depends=1'; exec {fd}<&0-; echo \$((fd))" \
        "fd=2; exec {fd}>&-; echo \$((fd))" \
        "declare -A arr; arr[0]=2; exec {arr}>&-; arr[depends=1]=evil" \
        "declare -A arr; exec {arr}>&1; arr[depends=1]=evil" \
        "arr[0]='depends=1'; read arr <<<1; echo \$((arr))" \
        "arr[0]='depends=1'; wait -p arr; echo \$((arr))" \
        "arr[0]='depends=1'; printf -v arr 1; echo \$((arr))" \
        "arr[0]='depends=1'; exec {arr}>/dev/null; echo \$((arr))" \
        "arr[0]='depends=1'; arr=1; echo \$((arr))" \
        "declare -A arr; wait -p 'arr[1]'; arr[depends=1]=evil" \
        "declare -A arr_PID; coproc arr { echo hi; }; arr_PID[depends=1]=evil" \
        "declare -A arr; coproc other { echo hi; }; arr[depends=1]=evil" \
        "declare -A arr; printf -v arr evil; arr[depends=1]=evil" \
        "declare -A arr; read arr <<<evil; arr[depends=1]=evil" \
        "declare -A arr; arr=evil; arr[depends=1]=evil" \
        "declare -A arr; read -a arr <<<evil; arr[depends=1]=evil" \
        "declare -A arr; mapfile arr <<<evil; arr[depends=1]=evil" \
        "declare -A arr; mapfile -O 1 arr <<<evil; arr[depends=1]=evil" \
        "declare -A arr; getopts a arr -a; arr[depends=1]=evil" \
        "declare -A arr; : \${arr:=evil}; arr[depends=1]=evil" \
        "declare -A arr; exec {arr}>/dev/null; arr[depends=1]=evil" \
        "declare -A arr; unset 'arr[1]'; arr[depends=1]=evil" \
        "declare -A arr; for arr in evil; do arr[depends=1]=evil; done" \
        "declare -A arr; read -u 0 arr <<<evil; arr[depends=1]=evil" \
        "{ echo hi; }>/dev/null" \
        "{ echo hi; }>&-" \
        "{ echo hi; }2>/dev/null" \
        "{ echo hi; }< /dev/null" \
        "helper() { echo hi; }>/dev/null; helper" \
        "{ echo hi; }<<<hi" \
        "[[ x ]]>/dev/null" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$legit_line"
        python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1 \
            || fail_test "check-srcinfo refused legit subscript/descriptor line ($form): $legit_line: $(cat "$tmp/drift.out")"
    done
done
# A helper defined at PKGBUILD top level runs in this
# shell when a body calls it, directly, through a
# prefix, or as a mapfile callback: the call
# invalidates tracked state however the body is
# spelled, and a helper that sets a trap arms it.
for form in multiline oneline function; do
    for evil_line in \
        "helper() { x='depends=1'; }|x=1; helper; echo \$((x))" \
        "helper() { x='depends=1'; }|x=1; mapfile -c 1 -C helper arr <<< x; echo \$((x))" \
        "helper() { x='depends=1'; }|x=1; command helper; echo \$((x))" \
        "helper() { unset arr; declare -g -a arr; }|declare -A arr; helper; arr[depends=1]=evil" \
        "helper() { trap 'x=depends=1' DEBUG; }|helper; x=1; echo hi; echo \$((x))" \
        ; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        FORM="$form" LINE="$evil_line" python3 - \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD" <<'PYEOF'
import os
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text()
form, line = os.environ["FORM"], os.environ["LINE"]
helper, line = line.split("|", 1)
if form == "multiline":
    text = text.replace(
        "package() {\n",
        helper + "\npackage() {\n  " + line + "\n", 1)
elif form == "oneline":
    text = text.replace(
        "package() {",
        helper + "\npackage() { " + line + ";", 1)
else:
    text = text.replace(
        "package() {",
        helper + "\nfunction package { " + line + ";", 1)
path.write_text(text)
PYEOF
        if python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1; then
            fail_test "check-srcinfo accepted top-level helper evil ($form): $evil_line"
        fi
        grep -qE 'depends assignment|indirect assignment' \
            "$tmp/drift.out" \
            || fail_test "check-srcinfo top-level helper refusal unnamed ($form): $evil_line: $(cat "$tmp/drift.out")"
    done
done
# A quote-concatenated heredoc delimiter names the
# whole word: the body ends at EOF, so the printf
# after it is code and refuses, never heredoc data
# skipped to a lone E line. A constructed delimiter
# refuses; legit plain and concatenated delimiters
# pass with their data unseen.
for form in multiline function-multiline; do
    for opener in "<<'E'OF" "<<E'OF'" '<<"E"OF' "<<E''OF" \
        "<<\$x" "<<E\$x"; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "cat $opener
data
EOF
printf -v depends evil
E
echo hi"
        if python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1; then
            fail_test "check-srcinfo accepted heredoc-delimiter evil ($form): $opener"
        fi
        grep -qE 'depends assignment|indirect assignment' \
            "$tmp/drift.out" \
            || fail_test "check-srcinfo heredoc-delimiter refusal unnamed ($form): $opener: $(cat "$tmp/drift.out")"
    done
    for opener in "<<'EOF'" '<<EOF' "<<EOF''" "<<'E'OF"; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "cat $opener
data depends=evil
EOF"
        python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1 \
            || fail_test "check-srcinfo refused legit heredoc ($form): $opener: $(cat "$tmp/drift.out")"
    done
done
# A descriptor allocation carries the same heredoc
# operators: {fd}<<-EOF is the tab-stripping heredoc
# (never a << redirection to a -EOF target), {fd}<<<word
# the herestring, and code after the descriptor heredoc
# body is code again.
for form in multiline function-multiline; do
    for opener in ': {fd}<<EOF' ': {fd}<<-EOF'; do
        cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
            "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
        mutate_pkgbuild "$form" "$opener
data depends=evil
EOF"
        python3 "$tmp/arch-drift/check-srcinfo.py" \
            buildcrab-hello >"$tmp/drift.out" 2>&1 \
            || fail_test "check-srcinfo refused descriptor heredoc ($form): $opener: $(cat "$tmp/drift.out")"
    done
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    mutate_pkgbuild "$form" ': {fd}<<<word'
    python3 "$tmp/arch-drift/check-srcinfo.py" \
        buildcrab-hello >"$tmp/drift.out" 2>&1 \
        || fail_test "check-srcinfo refused descriptor herestring ($form): $(cat "$tmp/drift.out")"
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    mutate_pkgbuild "$form" ': {fd}<<-EOF
data
EOF
printf -v depends evil'
    if python3 "$tmp/arch-drift/check-srcinfo.py" \
        buildcrab-hello >"$tmp/drift.out" 2>&1; then
        fail_test "check-srcinfo accepted evil after descriptor heredoc ($form)"
    fi
    grep -qE 'depends assignment|indirect assignment' \
        "$tmp/drift.out" \
        || fail_test "check-srcinfo descriptor-heredoc evil refusal unnamed ($form): $(cat "$tmp/drift.out")"
done
# A legit arithmetic shift is not a heredoc opener: the
# depends line after it is code, recorded as the
# package() override and drift against a .SRCINFO that
# omits it, never skipped as heredoc body.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
mutate_pkgbuild multiline 'y=2; x=$[1<<y]
depends=evil
y'
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo skipped depends after arithmetic shift as heredoc body"
fi
grep -q "depends drift" "$tmp/drift.out" \
    || fail_test "check-srcinfo shift-heredoc refusal unnamed: $(cat "$tmp/drift.out")"
# An arithmetic construct split across physical lines
# refuses whole in the multiline body, never passes as
# two unread halves.
for evil_line in \
    '(( depends
= 1 ))' \
    '(( ++
depends ))' \
    "(( \$x
= 1 ))" \
    ; do
    cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
        "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
    mutate_pkgbuild multiline "$evil_line"
    if python3 "$tmp/arch-drift/check-srcinfo.py" \
        buildcrab-hello >"$tmp/drift.out" 2>&1; then
        fail_test "check-srcinfo accepted split arithmetic: $evil_line"
    fi
    grep -qE 'depends assignment|indirect assignment' \
        "$tmp/drift.out" \
        || fail_test "check-srcinfo split arithmetic refusal unnamed: $evil_line: $(cat "$tmp/drift.out")"
done
# A redefined package() replaces the earlier body whole:
# stale overrides from the first body must not merge
# into the second, so .SRCINFO carrying only the fresh
# depends agrees and one carrying the stale pkgdesc
# drifts.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
sed -i "s|^package() {|package() {\n  depends=(stale)\n  pkgdesc='stale desc'|" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cat >> "$tmp/arch-drift/buildcrab-hello/PKGBUILD" <<'EOF'
package() {
  depends=(fresh)
  install -D -m 0644 hello.txt "$pkgdir/usr/share/buildcrab-hello/hello.txt"
}
EOF
printf '\tdepends = fresh\n' \
    >> "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
python3 "$tmp/arch-drift/check-srcinfo.py" buildcrab-hello \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "check-srcinfo merged stale redefined package() overrides: $(cat "$tmp/drift.out")"
printf '\tpkgdesc = stale desc\n' \
    >> "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted stale pkgdesc from redefined package()"
fi
grep -q "pkgdesc drift" "$tmp/drift.out" \
    || fail_test "check-srcinfo stale-pkgdesc drift unnamed"
# A symlinked pair file compares content outside the
# reviewed tree; it refuses instead of passing on it.
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/PKGBUILD" \
    "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
cp "$HARNESS_DIR/corpus/arch/buildcrab-hello/.SRCINFO" \
    "$tmp/arch-drift/buildcrab-hello/.SRCINFO"
mv "$tmp/arch-drift/buildcrab-hello/PKGBUILD" "$tmp/pkgbuild-real"
ln -s "$tmp/pkgbuild-real" "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
if python3 "$tmp/arch-drift/check-srcinfo.py" \
    buildcrab-hello >"$tmp/drift.out" 2>&1; then
    fail_test "check-srcinfo accepted a symlinked PKGBUILD"
fi
grep -q "not a regular file" "$tmp/drift.out" \
    || fail_test "check-srcinfo symlink refusal unnamed"
rm "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
mv "$tmp/pkgbuild-real" "$tmp/arch-drift/buildcrab-hello/PKGBUILD"
# make-dsc copy-and-mutate: a folded Build-Depends line is
# stale until regenerated, and the regenerated .dsc
# carries the folded dependency; a binary Section/Priority
# override reaches Package-List; a changelog version the
# corpus does not carry refuses by name.
mkdir -p "$tmp/deb-drift"
cp "$HARNESS_DIR/corpus/deb/make-dsc.py" "$tmp/deb-drift/"
cp -R "$HARNESS_DIR/corpus/deb/buildcrab-hello" "$tmp/deb-drift/"
sed -i "s/^Build-Depends:.*/Build-Depends: debhelper-compat (= 13),\n alpha-dev/" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
if python3 "$tmp/deb-drift/make-dsc.py" --check \
    >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted folded Build-Depends drift"
fi
python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1 \
    || fail_test "make-dsc regenerate failed: $(cat "$tmp/drift.out")"
grep -q "^Build-Depends: debhelper-compat (= 13), alpha-dev$" \
    "$tmp/deb-drift/buildcrab-hello/buildcrab-hello_1.0.dsc" \
    || fail_test "make-dsc dropped folded Build-Depends"
python3 "$tmp/deb-drift/make-dsc.py" --check \
    >"$tmp/drift.out" 2>&1 \
    || fail_test "make-dsc pair stale after regenerate"
sed -i "s/^Package: buildcrab-hello$/Package: buildcrab-hello\nSection: utils\nPriority: important/" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1 \
    || fail_test "make-dsc section override failed: $(cat "$tmp/drift.out")"
grep -q "^ buildcrab-hello deb utils important arch=all$" \
    "$tmp/deb-drift/buildcrab-hello/buildcrab-hello_1.0.dsc" \
    || fail_test "make-dsc hardcoded Package-List section/priority"
# A multi-arch stanza encodes Package-List arch as one
# comma-separated field, never a second field.
sed -i "s/^Architecture:.*/Architecture: amd64 arm64/" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1 \
    || fail_test "make-dsc multi-arch failed: $(cat "$tmp/drift.out")"
grep -q "^ buildcrab-hello deb utils important arch=amd64,arm64$" \
    "$tmp/deb-drift/buildcrab-hello/buildcrab-hello_1.0.dsc" \
    || fail_test "make-dsc multi-arch Package-List is not one field: $(grep Package-List -A1 "$tmp/deb-drift/buildcrab-hello/buildcrab-hello_1.0.dsc")"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
# A non-native source format refuses: the pair is a
# native archive and descriptor, never Format: 3.0
# (native) emitted over a quilt tree.
printf '3.0 (quilt)\n' \
    > "$tmp/deb-drift/buildcrab-hello/src/debian/source/format"
if python3 "$tmp/deb-drift/make-dsc.py" --check \
    >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted a quilt source format"
fi
grep -q "debian/source/format" "$tmp/drift.out" \
    || fail_test "make-dsc source-format refusal unnamed"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/source/format" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/source/format"
sed -i "s/(1.0)/(2.0)/" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/changelog"
if python3 "$tmp/deb-drift/make-dsc.py" --check \
    >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted changelog version drift"
fi
grep -q "changelog version" "$tmp/drift.out" \
    || fail_test "make-dsc changelog version refusal unnamed"
# Duplicate binary paragraphs and unvalidated
# Section/Priority/Architecture tokens refuse by name:
# each would otherwise forge Package-List fields.
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/changelog" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/changelog"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
cat >> "$tmp/deb-drift/buildcrab-hello/src/debian/control" <<'EOF'

Package: buildcrab-hello
Architecture: all
Description: duplicate
 duplicate paragraph
EOF
if python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted duplicate binary paragraph"
fi
grep -q "duplicate binary paragraph" "$tmp/drift.out" \
    || fail_test "make-dsc duplicate refusal unnamed"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
for mutation in \
    's/^Section:.*/Section: misc evil/' \
    's/^Priority:.*/Priority: bogus/' \
    's/^Architecture:.*/Architecture: all;evil/' \
    's/^Package:.*/Package: buildcrab-hello evil/' \
    ; do
    cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
        "$tmp/deb-drift/buildcrab-hello/src/debian/control"
    sed -i "$mutation" \
        "$tmp/deb-drift/buildcrab-hello/src/debian/control"
    if python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1; then
        fail_test "make-dsc accepted unvalidated token: $mutation"
    fi
    grep -q "debian/control" "$tmp/drift.out" \
        || fail_test "make-dsc token refusal unnamed: $mutation"
done
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
# Debian field names are case-insensitive: a lowercase
# duplicate section refuses instead of hiding beside
# Section:, a lowercase-only section validates through
# the same mapping, and lowercase source/package
# classify their paragraphs.
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
sed -i '1i section: bad value' \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
if python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted lowercase duplicate section field"
fi
grep -q "duplicate or malformed field" "$tmp/drift.out" \
    || fail_test "make-dsc lowercase duplicate refusal unnamed: $(cat "$tmp/drift.out")"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
sed -i 's/^Section:.*/section: bad value/' \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
if python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted unvalidated lowercase section"
fi
grep -q "debian/control Section is not one token" "$tmp/drift.out" \
    || fail_test "make-dsc lowercase section refusal unnamed: $(cat "$tmp/drift.out")"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
sed -i -e 's/^Source:/source:/' -e 's/^Package:/package:/' \
    -e 's/^Maintainer:/maintainer:/' \
    -e 's/^Standards-Version:/standards-version:/' \
    -e 's/^Build-Depends:/build-depends:/' \
    -e 's/^Section:/section:/' -e 's/^Priority:/priority:/' \
    -e 's/^Architecture:/architecture:/' \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1 \
    || fail_test "make-dsc refused lowercase field names: $(cat "$tmp/drift.out")"
grep -q "^ buildcrab-hello deb misc optional arch=all$" \
    "$tmp/deb-drift/buildcrab-hello/buildcrab-hello_1.0.dsc" \
    || fail_test "make-dsc lowercase fields did not reach Package-List"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
# A source paragraph also carrying Package is neither
# paragraph shape: the Package field must refuse, not
# drop silently from the .dsc.
sed -i 's/^Source: buildcrab-hello$/Source: buildcrab-hello\nPackage: evil-binary/' \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
if python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted a source-paragraph Package field"
fi
grep -q "both Source and Package" "$tmp/drift.out" \
    || fail_test "make-dsc source-Package refusal unnamed"
# A column-one comment is not a field, however many
# colons it carries, and does not break continuation
# context; a missing required source field refuses by
# name instead of a bare KeyError.
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
sed -i '1i # note: not a field' \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1 \
    || fail_test "make-dsc refused a column-one comment: $(cat "$tmp/drift.out")"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
sed -i '/^Maintainer:/d' \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
if python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc accepted a missing Maintainer"
fi
grep -q "debian/control source paragraph lacks required field Maintainer" \
    "$tmp/drift.out" \
    || fail_test "make-dsc missing-Maintainer refusal unnamed: $(cat "$tmp/drift.out")"
grep -q "KeyError" "$tmp/drift.out" \
    && fail_test "make-dsc missing Maintainer is a KeyError traceback"
cp "$HARNESS_DIR/corpus/deb/buildcrab-hello/src/debian/control" \
    "$tmp/deb-drift/buildcrab-hello/src/debian/control"
# A symlinked pair file is never followed: regeneration
# refuses before writing through the link, and --check
# refuses instead of passing on the target's content.
echo victim > "$tmp/dsc-victim"
rm "$tmp/deb-drift/buildcrab-hello/buildcrab-hello_1.0.dsc"
ln -s "$tmp/dsc-victim" \
    "$tmp/deb-drift/buildcrab-hello/buildcrab-hello_1.0.dsc"
if python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc regenerated through a symlinked .dsc"
fi
grep -q "not a regular file" "$tmp/drift.out" \
    || fail_test "make-dsc symlink refusal unnamed"
[ "$(cat "$tmp/dsc-victim")" = victim ] \
    || fail_test "make-dsc wrote through the symlinked .dsc"
if python3 "$tmp/deb-drift/make-dsc.py" --check \
    >"$tmp/drift.out" 2>&1; then
    fail_test "make-dsc --check accepted a symlinked .dsc"
fi
rm "$tmp/deb-drift/buildcrab-hello/buildcrab-hello_1.0.dsc"
python3 "$tmp/deb-drift/make-dsc.py" >"$tmp/drift.out" 2>&1 \
    || fail_test "make-dsc regenerate after symlink removal failed: $(cat "$tmp/drift.out")"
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
# bwrap shim: malformed descriptor/mode integers are named
# refusals, never tracebacks; writes loop over partial
# os.write results so the args stream/payload is whole.
if python3 "$HARNESS_DIR/bwrap-no-userns-shim.py" \
        --args notanint >"$tmp/bwrap.out" 2>&1; then
    fail_test "bwrap shim accepted a non-integer --args"
fi
grep -q "bwrap-shim: --args descriptor is not a decimal integer" \
    "$tmp/bwrap.out" \
    || fail_test "bwrap shim --args refusal unnamed: $(cat "$tmp/bwrap.out")"
grep -q "Traceback" "$tmp/bwrap.out" \
    && fail_test "bwrap shim --args refusal is a traceback"
python3 - "$HARNESS_DIR" "$tmp" <<'BWRAPEOF' || fail_test "bwrap shim partial-write/int checks failed"
import importlib.util
import os
import pathlib
import signal
import subprocess
import sys
harness, tmp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
spec = importlib.util.spec_from_file_location(
    "bwrap_shim", harness / "bwrap-no-userns-shim.py")
shim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shim)
# Partial writes: one byte per os.write still lands whole.
target = tmp / "partial.out"
handle = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
real_write = os.write
os.write = lambda fd, data: real_write(fd, bytes(data[:1]))
try:
    shim.write_all(handle, b"whole-args-stream")
finally:
    os.write = real_write
    os.close(handle)
assert target.read_bytes() == b"whole-args-stream"
# Malformed bind descriptor and perms mode in the args
# stream refuse by name through the real entry point.
payload = tmp / "payload"
payload.write_bytes(b"data")
payload_fd = os.open(payload, os.O_RDONLY)
for stream, named in (
    (b"--ro-bind-data\0notanint\0/dest\0",
     "--ro-bind-data descriptor"),
    (b"--perms\0zz\0--file\0"
     + str(payload_fd).encode()
     + b"\0/dest\0", "--perms mode"),
):
    args_file = tmp / "bwrap-args"
    args_file.write_bytes(stream)
    fd = os.open(args_file, os.O_RDONLY)
    proc = subprocess.run(
        [sys.executable, str(harness / "bwrap-no-userns-shim.py"),
         "--args", str(fd)],
        capture_output=True, text=True,
        pass_fds=(fd, payload_fd))
    os.close(fd)
    assert proc.returncode != 0, proc
    assert named in proc.stderr, proc.stderr
    assert "Traceback" not in proc.stderr, proc.stderr
# Unbounded digit runs refuse by name with a bounded
# echo, never int()'s conversion-limit traceback or a
# refusal carrying the whole token.
for value, kwargs in (
    (b"9" * 10000, {}),
    (b"7" * 10000, {"base": 8, "maximum": 0o7777}),
    (b"x" * 10000, {}),
    (b"0" * 10000 + b"1", {}),
):
    try:
        shim.parse_int(value, "descriptor", **kwargs)
    except SystemExit as refusal:
        assert "bwrap-shim: descriptor" in str(refusal), refusal
        assert len(str(refusal)) < 200, len(str(refusal))
    else:
        raise AssertionError(f"parse_int accepted {len(value)} digits")
assert shim.parse_int(b"0644", "mode", base=8,
                      maximum=0o7777) == 0o644
# A successful filtered stream keeps the command and drops only
# the namespace flags; zero arguments rewrite to zero bytes.
def rewritten(stream, argv_rest=(), argv_before=()):
    args_file = tmp / "bwrap-stream"
    args_file.write_bytes(stream)
    fd = os.open(args_file, os.O_RDONLY)
    captured = {}
    real_exec_real, real_argv = shim.exec_real, sys.argv
    def fake_exec_real(argv, created=(), die_with_parent=False):
        # Capture at the exec boundary, not os.execv: exec_real
        # forks, so a mock would capture in the child.
        captured["argv"] = argv
        captured["created"] = created
        captured["die_with_parent"] = die_with_parent
        handle = int(argv[argv.index(b"--args") + 1])
        try:
            captured["bytes"] = os.pread(handle, 65536, 0)
        finally:
            os.close(handle)
    shim.exec_real = fake_exec_real
    sys.argv = ["bwrap", *argv_before, "--args", str(fd), *argv_rest]
    # Save/restore dispositions and shim state per case.
    termination = (signal.SIGTERM, signal.SIGINT,
                   signal.SIGHUP, signal.SIGQUIT)
    saved = {signum: signal.getsignal(signum)
             for signum in termination}
    saved_armed = shim.ARMED_TERMINATION
    try:
        shim.main()
    finally:
        shim.exec_real, sys.argv = real_exec_real, real_argv
        for signum, handler in saved.items():
            signal.signal(signum, handler)
        shim.ARMED_TERMINATION = saved_armed
        os.close(fd)
    return captured
kept = rewritten(
    b"--unshare-user\0--uid\0" b"0\0--gid\0" b"0\0"
    b"--disable-userns\0--ro-bind\0/\0/\0--\0/bin/true\0")
assert kept["argv"][:2] == [b"bwrap-real", b"--args"], kept
assert kept["created"] == [], kept
assert kept["bytes"] == \
    b"--ro-bind\0/\0/\0--\0/bin/true\0", kept["bytes"]
assert rewritten(b"")["bytes"] == b""
assert rewritten(b"--unshare-user\0")["bytes"] == b""
# A lone NUL is one empty argument: a bare argument
# before --, refused by name like any unmodelled option.
try:
    rewritten(b"\0")
except SystemExit as refusal:
    assert "unmodelled bwrap option" in str(refusal), refusal
else:
    raise AssertionError("empty argument accepted")
argv_kept = rewritten(b"--dir\0/dest\0", ("--unshare-user-try", "--", "/bin/true"),
                      argv_before=("--perms", "0700"))  # argv keeps its --args position
assert argv_kept["argv"][:4] == [b"bwrap-real", b"--perms", b"0700", b"--args"], argv_kept
assert argv_kept["argv"][5:] == [b"--", b"/bin/true"], argv_kept
# The args stream command tail is verbatim too: --file
# after -- is a command argument, never a descriptor.
command_tail = rewritten(
    b"--\0demo\0--file\0abc\0out\0")
assert command_tail["bytes"] == \
    b"--\0demo\0--file\0abc\0out\0", command_tail["bytes"]
os.close(payload_fd)
# --level-prefix takes no operand: the option after it is
# still an option, never its value.
assert shim.filtered(
    [b"--level-prefix", b"--unshare-user", b"--", b"example"]
) == [b"--level-prefix", b"--", b"example"]
# --unshare-all expands; --share-net stays in place (order semantics).
assert shim.filtered([b"--unshare-all", b"--share-net"]) == [
    b"--unshare-ipc", b"--unshare-pid", b"--unshare-net",
    b"--unshare-uts", b"--unshare-cgroup-try", b"--share-net"]
assert shim.filtered([b"--share-net", b"--unshare-all"]) == [
    b"--share-net", b"--unshare-ipc", b"--unshare-pid",
    b"--unshare-net", b"--unshare-uts",
    b"--unshare-cgroup-try"]
# An option-looking stream value survives; the same token
# in option position is removed.
kept = rewritten(
    b"--setenv\0VAR\0--unshare-user\0--unshare-user\0"
    b"--\0/bin/true\0")
assert kept["bytes"] == (
    b"--setenv\0VAR\0--unshare-user\0--\0/bin/true\0"
), kept["bytes"]
assert kept["die_with_parent"] is False
kept = rewritten(b"--die-with-parent\0--\0/bin/true\0")
assert kept["die_with_parent"] is True
# Outer argv is arity-aware: --args as a --setenv value is not a descriptor.
captured = {}
real_exec_real, real_argv = shim.exec_real, sys.argv
shim.exec_real = lambda argv, created=(), die=False: \
    captured.update(argv=argv)
sys.argv = ["bwrap", "--setenv", "NAME", "--args", "--",
            "example"]
termination = (signal.SIGTERM, signal.SIGINT,
               signal.SIGHUP, signal.SIGQUIT)
saved = {signum: signal.getsignal(signum)
         for signum in termination}
saved_armed = shim.ARMED_TERMINATION
try:
    shim.main()
finally:
    shim.exec_real, sys.argv = real_exec_real, real_argv
    for signum, handler in saved.items():
        signal.signal(signum, handler)
    shim.ARMED_TERMINATION = saved_armed
assert captured["argv"] == [
    b"bwrap-real", b"--setenv", b"NAME", b"--args", b"--",
    b"example"], captured
# A second --args descriptor refuses instead of silently
# dropping the first stream.
proc = subprocess.run(
    [sys.executable, str(harness / "bwrap-no-userns-shim.py"),
     "--args", "0", "--args", "0"],
    capture_output=True, text=True)
assert proc.returncode != 0, proc
assert "multiple --args" in proc.stderr, proc.stderr
# --file/--ro-bind-data with --perms materialises read-only and
# drops the pair; --file strips write bits (no sandbox write leak).
for option, bind, mode, want_mode in (
    (b"--file", b"--ro-bind", b"0640", 0o440),
    (b"--ro-bind-data", b"--ro-bind", b"0600", 0o600),
):
    payload_fd = os.open(payload, os.O_RDONLY)
    try:
        kept = rewritten(
            b"--perms\0" + mode + b"\0" + option + b"\0"
            + str(payload_fd).encode() + b"\0/dest\0")
    finally:
        os.close(payload_fd)
    fields = kept["bytes"].split(b"\0")
    assert fields[0] == bind, kept["bytes"]
    assert fields[2] == b"/dest", kept["bytes"]
    assert b"--perms" not in fields, kept["bytes"]
    materialised = pathlib.Path(os.fsdecode(fields[1]))
    # The success-cleanup wiring: exec_real receives the
    # materialised file to unlink after bwrap exits.
    assert kept["created"] == [str(materialised)], kept
    try:
        assert materialised.read_bytes() == b"data"
        assert materialised.stat().st_mode & 0o7777 == \
            want_mode, oct(materialised.stat().st_mode)
        # Private directory: bind mode never widens TMPDIR access.
        assert materialised.parent.stat().st_mode & 0o7777 == \
            0o700, oct(materialised.parent.stat().st_mode)
    finally:
        materialised.unlink()
        materialised.parent.rmdir()
        shim.PRIVATE_DIR = None
# A value spelling --perms is not the option: default 0444 applies.
payload_fd = os.open(payload, os.O_RDONLY)
try:
    kept = rewritten(
        b"--setenv\0--perms\0" + b"0644\0--file\0"
        + str(payload_fd).encode() + b"\0/dest\0")
finally:
    os.close(payload_fd)
fields = kept["bytes"].split(b"\0")
assert fields[:3] == [b"--setenv", b"--perms", b"0644"], \
    kept["bytes"]
assert fields[3] == b"--ro-bind", kept["bytes"]
materialised = pathlib.Path(os.fsdecode(fields[4]))
try:
    assert materialised.stat().st_mode & 0o7777 == 0o444, \
        oct(materialised.stat().st_mode)
finally:
    materialised.unlink()
    materialised.parent.rmdir()
    shim.PRIVATE_DIR = None
# --ro-bind-fd preserves source permission bits, never widened.
for source_mode in (0o600, 0o640, 0o755):
    payload.chmod(source_mode)
    payload_fd = os.open(payload, os.O_RDONLY)
    try:
        kept = rewritten(
            b"--ro-bind-fd\0" + str(payload_fd).encode()
            + b"\0/dest\0")
    finally:
        os.close(payload_fd)
    fields = kept["bytes"].split(b"\0")
    assert fields[0] == b"--ro-bind", kept["bytes"]
    materialised = pathlib.Path(os.fsdecode(fields[1]))
    try:
        assert materialised.read_bytes() == b"data"
        assert materialised.stat().st_mode & 0o7777 == \
            source_mode, oct(materialised.stat().st_mode)
        assert materialised.parent.stat().st_mode & 0o7777 == \
            0o700, oct(materialised.parent.stat().st_mode)
    finally:
        materialised.unlink()
        materialised.parent.rmdir()
        shim.PRIVATE_DIR = None
payload.chmod(0o644)
# The forked bwrap child inherits the builder's
# dispositions, not the supervisor's: Python's default
# SIGINT handler becomes SIG_DFL (it must not raise
# KeyboardInterrupt before exec), an inherited SIGTERM
# ignore and SIGCHLD ignore survive the supervisor reset.
child_report = tmp / "bwrap-child-dispositions"
real_execv = os.execv
def recording_execv(path, argv):
    names = {}
    for signum in (signal.SIGINT, signal.SIGTERM,
                   signal.SIGCHLD):
        handler = signal.getsignal(signum)
        names[signum] = (
            "IGN" if handler == signal.SIG_IGN else
            "DFL" if handler == signal.SIG_DFL else
            repr(handler))
    child_report.write_text(repr(names))
    os._exit(0)
saved_child = {signum: signal.getsignal(signum) for signum in
               (signal.SIGINT, signal.SIGTERM, signal.SIGCHLD,
                signal.SIGHUP, signal.SIGQUIT)}
saved_armed = shim.ARMED_TERMINATION
payload_copy = tmp / "bwrap-child-payload"
payload_copy.write_bytes(b"data")
os.execv = recording_execv
try:
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    shim.ARMED_TERMINATION = None
    try:
        shim.exec_real([b"bwrap-real", b"--version"],
                       created=[str(payload_copy)])
    except SystemExit as error:
        assert error.code == 0, error.code
finally:
    os.execv = real_execv
    for signum, handler in saved_child.items():
        signal.signal(signum, handler)
    shim.ARMED_TERMINATION = saved_armed
assert child_report.read_text() == repr({
    signal.SIGINT: "DFL", signal.SIGTERM: "IGN",
    signal.SIGCHLD: "IGN"}), child_report.read_text()
# Invalid descriptors refuse by name without a traceback
# and leak no materialised file -- neither the failing
# argument's own nor an earlier argument's when a
# subsequent one fails.
leak_dir = tmp / "bwrap-tmpdir"
leak_dir.mkdir()
def refused_stream(stream, pass_fds=(), argv_before=()):
    args_file = tmp / "bwrap-refused"
    args_file.write_bytes(stream)
    fd = os.open(args_file, os.O_RDONLY)
    try:
        return subprocess.run(
            [sys.executable,
             str(harness / "bwrap-no-userns-shim.py"),
             *argv_before, "--args", str(fd)],
            capture_output=True, text=True, timeout=20,
            pass_fds=(fd, *pass_fds),
            env={**os.environ, "TMPDIR": str(leak_dir)})
    finally:
        os.close(fd)
proc = subprocess.run(
    [sys.executable, str(harness / "bwrap-no-userns-shim.py"),
     "--args", "999"],
    capture_output=True, text=True)
assert proc.returncode != 0, proc
assert "bwrap-shim: --args descriptor cannot be read" \
    in proc.stderr, proc.stderr
assert "Traceback" not in proc.stderr, proc.stderr
proc = refused_stream(b"--file\0" b"999\0/dest\0")
assert proc.returncode != 0, proc
assert "bwrap-shim: --file descriptor cannot be read" \
    in proc.stderr, proc.stderr
assert "Traceback" not in proc.stderr, proc.stderr
assert list(leak_dir.iterdir()) == [], list(leak_dir.iterdir())
payload_fd = os.open(payload, os.O_RDONLY)
try:
    proc = refused_stream(
        b"--file\0" + str(payload_fd).encode()
        + b"\0/a\0--file\0" b"999\0/b\0",
        pass_fds=(payload_fd,))
finally:
    os.close(payload_fd)
assert proc.returncode != 0, proc
assert list(leak_dir.iterdir()) == [], list(leak_dir.iterdir())
# --bind-fd refuses in the harness shim (copying bytes would lose
# write-through semantics); --perms split from a materialised
# option refuses too, and stays pending across non-operation
# options (flags, --unshare-all expansion, the --args boundary),
# so a detached mode refuses exactly as an adjacent one does.
payload_fd = os.open(payload, os.O_RDONLY)
try:
    fd = str(payload_fd).encode()
    for stream, argv_before, named in (
            (b"--bind-fd\0" + fd + b"\0/dest\0", (), "cannot be materialised"),
            (b"--bind-fd\0" + fd + b"\0/dest\0", ("--perms", "0700"), "--bind-fd"),
            (b"--file\0" + fd + b"\0/dest\0", ("--perms", "0700"), "materialised"),
            (b"--file\0" + fd + b"\0/dest\0", ("--perms", "0700", "--die-with-parent"), "materialised"),
            (b"--file\0" + fd + b"\0/dest\0", ("--perms", "0700", "--unshare-all"), "materialised"),
            (b"--die-with-parent\0--file\0" + fd + b"\0/dest\0", ("--perms", "0700"), "materialised"),
            (b"--perms\0" b"0700\0--die-with-parent\0--file\0" + fd + b"\0/dest\0", (), "materialised"),
            (b"--perms\0" b"0600\0--file\0" + fd + b"\0/dest\0", ("--perms", "0700"), "materialised"),
            (b"--perms\0" b"0700\0--perms\0" b"0600\0--file\0" + fd + b"\0/dest\0", (), "materialised")):
        proc = refused_stream(stream, pass_fds=(payload_fd,), argv_before=argv_before)
        assert proc.returncode != 0 and named in proc.stderr, proc.stderr
    # An intervening operation consumes the --perms and stays allowed.
    kept = rewritten(b"--ro-bind\0/a\0/b\0--file\0" + fd + b"\0/dest\0",
                     argv_before=("--perms", "0700"))
finally: os.close(payload_fd)
assert list(leak_dir.iterdir()) == [], list(leak_dir.iterdir())
assert kept["argv"][:4] == [b"bwrap-real", b"--perms", b"0700", b"--args"], kept
fields = kept["bytes"].split(b"\0")
assert fields[:4] == [b"--ro-bind", b"/a", b"/b", b"--ro-bind"], kept["bytes"]
materialised = pathlib.Path(os.fsdecode(fields[4]))
try:
    assert materialised.read_bytes() == b"data"
finally:
    materialised.unlink(); materialised.parent.rmdir(); shim.PRIVATE_DIR = None
dir_fd = os.open(tmp, os.O_RDONLY)
try:
    proc = refused_stream(
        b"--ro-bind-fd\0" + str(dir_fd).encode()
        + b"\0/dest\0", pass_fds=(dir_fd,))
finally:
    os.close(dir_fd)
assert proc.returncode != 0, proc
assert "--ro-bind-fd" in proc.stderr, proc.stderr
assert "is not a regular file" in proc.stderr, proc.stderr
assert list(leak_dir.iterdir()) == [], list(leak_dir.iterdir())
dev_fd = os.open("/dev/null", os.O_PATH)
try:
    for option in (b"--ro-bind-fd", b"--file",
                   b"--ro-bind-data", b"--bind-data"):
        proc = refused_stream(
            option + b"\0" + str(dev_fd).encode()
            + b"\0/dest\0", pass_fds=(dev_fd,))
        assert proc.returncode != 0, (option, proc)
        assert option.decode() in proc.stderr, proc.stderr
        assert "is not a regular file" in proc.stderr, \
            proc.stderr
        assert "Traceback" not in proc.stderr, proc.stderr
        assert list(leak_dir.iterdir()) == [], \
            list(leak_dir.iterdir())
finally:
    os.close(dev_fd)
fifo = tmp / "bwrap-fifo"
os.mkfifo(fifo)
fifo_fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
try:
    proc = refused_stream(
        b"--file\0" + str(fifo_fd).encode()
        + b"\0/dest\0", pass_fds=(fifo_fd,))
finally:
    os.close(fifo_fd)
assert proc.returncode != 0, proc
assert "is not a regular file" in proc.stderr, proc.stderr
assert list(leak_dir.iterdir()) == [], list(leak_dir.iterdir())
# The materialised exec path in a subprocess against a
# controlled exec stub: wait, unlink, exit status, signal
# status, and exec failure (127) are exercised for real,
# not through a mocked exec_real.
import time
stub = tmp / "bwrap-stub"
stub.write_text(
    "#!/usr/bin/env python3\n"
    "import os, pathlib, signal, sys, time\n"
    "data = b''\n"
    "if len(sys.argv) > 2 and sys.argv[1] == '--args':\n"
    "    data = os.read(int(sys.argv[2]), 65536)\n"
    "pathlib.Path(os.environ['STUB_RECORD']).write_text("
    "repr(sys.argv) + ' pid=' + str(os.getpid())"
    " + ' stream=' + repr(data))\n"
    "mode = os.environ.get('STUB_MODE', 'exit7')\n"
    "if mode == 'info-block':\n"
    "    fields = data.split(b'\\0')\n"
    "    info_fd = int(fields[fields.index(b'--info-fd') + 1])\n"
    "    block_fd = int(fields[fields.index(b'--block-fd') + 1])\n"
    "    os.write(info_fd, b'startup-record')\n"
    "    os.close(info_fd)\n"
    "    os.read(block_fd, 1)\n"
    "    sys.exit(7)\n"
    "elif mode == 'signal':\n"
    "    os.kill(os.getpid(), signal.SIGTERM)\n"
    "elif mode == 'sleep':\n"
    "    time.sleep(30)\n"
    "else:\n"
    "    sys.exit(7)\n")
stub.chmod(0o755)
shim_text = (harness / "bwrap-no-userns-shim.py").read_text()
shim_copy = tmp / "bwrap-shim-copy.py"
shim_copy.write_text(
    shim_text.replace("/usr/bin/bwrap-real", str(stub)))
shim_missing = tmp / "bwrap-shim-missing.py"
shim_missing.write_text(shim_text.replace(
    "/usr/bin/bwrap-real", str(tmp / "no-such-bwrap")))
def stub_pidfd(pid):
    # A pidfd for failure cleanup: signalling through it
    # can never hit a reused numeric pid. None where the
    # platform has no pidfd; cleanup then disarms on
    # confirmed exit and never kills by number.
    try:
        return os.pidfd_open(pid)
    except (AttributeError, OSError):
        return None

def kill_stub(pidfd):
    if pidfd is None:
        return
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    except OSError:
        pass
    os.close(pidfd)

def run_shim_copy(copy, stream, pass_fds=(), mode="exit7"):
    args_file = tmp / "bwrap-stub-args"
    args_file.write_bytes(stream)
    fd = os.open(args_file, os.O_RDONLY)
    record = tmp / "stub-record"
    if record.exists():
        record.unlink()
    try:
        proc = subprocess.run(
            [sys.executable, str(copy), "--args", str(fd)],
            capture_output=True, text=True,
            pass_fds=(fd, *pass_fds), timeout=20,
            env={**os.environ, "TMPDIR": str(leak_dir),
                 "STUB_MODE": mode,
                 "STUB_RECORD": str(record)})
    finally:
        os.close(fd)
    return proc, record
payload_fd = os.open(payload, os.O_RDONLY)
try:
    stream = (b"--file\0" + str(payload_fd).encode()
              + b"\0/dest\0--\0/bin/true\0")
    proc, record = run_shim_copy(
        shim_copy, stream, pass_fds=(payload_fd,))
    assert proc.returncode == 7, proc
    recorded = record.read_text()
    assert "'--args'" in recorded, recorded
    assert "--ro-bind" in recorded and "/dest" in recorded, \
        recorded
    assert list(leak_dir.iterdir()) == [], \
        list(leak_dir.iterdir())
    proc, record = run_shim_copy(
        shim_copy, stream, pass_fds=(payload_fd,),
        mode="signal")
    assert proc.returncode == 128 + 15, proc
    assert list(leak_dir.iterdir()) == [], \
        list(leak_dir.iterdir())
    proc, record = run_shim_copy(
        shim_missing, stream, pass_fds=(payload_fd,))
    assert proc.returncode == 127, proc
    assert "cannot exec" in proc.stderr, proc.stderr
    assert list(leak_dir.iterdir()) == [], \
        list(leak_dir.iterdir())
finally:
    os.close(payload_fd)
# The waiting supervisor closes the descriptors passed to
# bwrap after the fork: the caller reads the --info-fd
# startup record to EOF while the stub still holds
# --block-fd, instead of deadlocking on the supervisor's
# copy of the info writer until waitpid returns.
import select
info_r, info_w = os.pipe()
block_r, block_w = os.pipe()
payload_fd = os.open(payload, os.O_RDONLY)
args_file = tmp / "bwrap-info-args"
args_file.write_bytes(
    b"--info-fd\0" + str(info_w).encode()
    + b"\0--block-fd\0" + str(block_r).encode()
    + b"\0--file\0" + str(payload_fd).encode()
    + b"\0/dest\0--\0/bin/true\0")
args_fd = os.open(args_file, os.O_RDONLY)
shim_proc = subprocess.Popen(
    [sys.executable, str(shim_copy),
     "--args", str(args_fd)],
    pass_fds=(args_fd, payload_fd, info_w, block_r),
    env={**os.environ, "TMPDIR": str(leak_dir),
         "STUB_MODE": "info-block",
         "STUB_RECORD": str(tmp / "stub-record")})
os.close(args_fd)
os.close(payload_fd)
os.close(info_w)
os.close(block_r)
try:
    received = b""
    deadline = time.time() + 20
    while True:
        ready, _, _ = select.select(
            [info_r], [], [], max(0, deadline - time.time()))
        assert ready, "info-fd EOF blocked by the supervisor"
        chunk = os.read(info_r, 65536)
        if not chunk:
            break
        received += chunk
    assert received == b"startup-record", received
    assert shim_proc.poll() is None, \
        "stub exited before the block release"
    os.close(block_w)
    block_w = None
    assert shim_proc.wait(timeout=20) == 7
    assert list(leak_dir.iterdir()) == [], \
        list(leak_dir.iterdir())
finally:
    os.close(info_r)
    if block_w is not None:
        os.close(block_w)
    if shim_proc.poll() is None:
        shim_proc.kill()
        shim_proc.wait(timeout=10)
# --die-with-parent across the materialisation fork:
# killing the intermediate parent (the builder shape)
# kills the stub sandbox instead of orphaning it, and
# the materialised file is unlinked.
parent_script = tmp / "die-parent.py"
parent_script.write_text(
    "import os, subprocess, sys, time\n"
    "copy, args_file, payload = sys.argv[1:4]\n"
    "args_fd = os.open(args_file, os.O_RDONLY)\n"
    "payload_fd = os.open(payload, os.O_RDONLY)\n"
    "stream = (b'--die-with-parent\\0--file\\0'"
    " + str(payload_fd).encode()"
    " + b'\\0/dest\\0--\\0/bin/true\\0')\n"
    "pathlib = __import__('pathlib')\n"
    "pathlib.Path(args_file).write_bytes(stream)\n"
    "subprocess.Popen([sys.executable, copy, '--args',"
    " str(args_fd)], pass_fds=(args_fd, payload_fd))\n"
    "time.sleep(30)\n")
record = tmp / "stub-record"
if record.exists():
    record.unlink()
args_file = tmp / "bwrap-die-args"
args_file.write_bytes(b"")
intermediate = subprocess.Popen(
    [sys.executable, str(parent_script), str(shim_copy),
     str(args_file), str(payload)],
    env={**os.environ, "TMPDIR": str(leak_dir),
         "STUB_MODE": "sleep", "STUB_RECORD": str(record)})
stub_pid = None
stub_fd = None
try:
    for _ in range(100):
        if record.exists() and "pid=" in record.read_text():
            stub_pid = int(record.read_text()
                           .split("pid=")[1].split()[0])
            break
        time.sleep(0.05)
    assert stub_pid, "stub never started"
    stub_fd = stub_pidfd(stub_pid)
    intermediate.kill()
    intermediate.wait(timeout=10)
    for _ in range(100):
        try:
            os.kill(stub_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        raise AssertionError(
            f"stub {stub_pid} survived parent death")
    # Confirmed exit disarms cleanup: the numeric pid may
    # already be reused, so nothing signals it again.
    if stub_fd is not None:
        os.close(stub_fd)
        stub_fd = None
    for _ in range(100):
        if list(leak_dir.iterdir()) == []:
            break
        time.sleep(0.05)
    assert list(leak_dir.iterdir()) == [], \
        list(leak_dir.iterdir())
finally:
    if intermediate.poll() is None:
        intermediate.kill()
    kill_stub(stub_fd)
# A second SIGTERM after the child is reaped (in the
# reap-to-cleanup transition, and again during the unlink
# loop) must never signal the reaped pid, which may have
# been reused: forwarding goes through the child's pidfd
# and the target is retired immediately upon reaping.
# The driver records every os.kill; the stub child exits
# on its own, so any kill of its pid is the race.
race_created = tmp / "race-materialised"
race_created.write_text("payload")
race_record = tmp / "race-record"
race_driver = tmp / "race-driver.py"
race_driver.write_text(
    "import importlib.util, os, signal, sys\n"
    "spec = importlib.util.spec_from_file_location("
    f"'shim', {str(shim_copy)!r})\n"
    "shim = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(shim)\n"
    f"record_path = {str(race_record)!r}\n"
    "def record(line):\n"
    "    with open(record_path, 'a') as handle:\n"
    "        handle.write(line)\n"
    "real_kill = os.kill\n"
    "real_waitpid = os.waitpid\n"
    "real_unlink = os.unlink\n"
    "def kill(pid, sig):\n"
    "    record(f'kill {pid} {sig}\\n')\n"
    "    if pid == os.getpid():\n"
    "        real_kill(pid, sig)\n"
    "os.kill = kill\n"
    "def waitpid(pid, flags):\n"
    "    result = real_waitpid(pid, flags)\n"
    "    record(f'reaped {result[0]}\\n')\n"
    "    signal.raise_signal(signal.SIGTERM)\n"
    "    return result\n"
    "os.waitpid = waitpid\n"
    "def unlink(path):\n"
    "    signal.raise_signal(signal.SIGTERM)\n"
    "    return real_unlink(path)\n"
    "os.unlink = unlink\n"
    "shim.exec_real([b'bwrap-real', b'--', b'/bin/true'],\n"
    f"               created=({str(race_created)!r},),\n"
    "               die_with_parent=True)\n")
proc = subprocess.run(
    [sys.executable, str(race_driver)],
    capture_output=True, text=True, timeout=20,
    env={**os.environ, "TMPDIR": str(leak_dir),
         "STUB_MODE": "exit7",
         "STUB_RECORD": str(tmp / "stub-record")})
assert proc.returncode == 128 + 15, proc
assert not race_created.exists()
race_lines = race_record.read_text().splitlines()
reaped = [int(line.split()[1]) for line in race_lines
          if line.startswith("reaped ")]
assert len(reaped) == 1, race_lines
assert not [line for line in race_lines
            if line.startswith("kill ")
            and int(line.split()[1]) == reaped[0]], race_lines
# Without a pidfd the sandbox must not run untracked:
# opening one fails, the child is killed and reaped, and
# the shim refuses naming the failure.
race_created.write_text("payload")
record = tmp / "stub-record"
if record.exists():
    record.unlink()
pidfd_driver = tmp / "pidfd-driver.py"
pidfd_driver.write_text(
    "import importlib.util, os, sys, time\n"
    "spec = importlib.util.spec_from_file_location("
    f"'shim', {str(shim_copy)!r})\n"
    "shim = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(shim)\n"
    "def no_pidfd(pid):\n"
    # Let the stub start (and record its pid) first, so
    # the refusal provably kills a running child rather
    # than racing its exec.
    f"    record = {str(record)!r}\n"
    "    for _ in range(200):\n"
    "        try:\n"
    "            with open(record) as handle:\n"
    "                if 'pid=' in handle.read():\n"
    "                    break\n"
    "        except OSError:\n"
    "            pass\n"
    "        time.sleep(0.025)\n"
    "    raise OSError(24, 'Too many open files')\n"
    "os.pidfd_open = no_pidfd\n"
    "shim.exec_real([b'bwrap-real', b'--', b'/bin/true'],\n"
    f"               created=({str(race_created)!r},),\n"
    "               die_with_parent=True)\n")
proc = subprocess.run(
    [sys.executable, str(pidfd_driver)],
    capture_output=True, text=True, timeout=20,
    env={**os.environ, "TMPDIR": str(leak_dir),
         "STUB_MODE": "sleep",
         "STUB_RECORD": str(record)})
assert proc.returncode != 0, proc
assert "cannot open pidfd" in proc.stderr, proc.stderr
stub_pid = int(record.read_text().split("pid=")[1].split()[0])
for _ in range(100):
    try:
        os.kill(stub_pid, 0)
    except ProcessLookupError:
        break
    time.sleep(0.05)
else:
    raise AssertionError(
        f"stub {stub_pid} survived pidfd refusal")
assert not race_created.exists()
# The same refusal without --die-with-parent: direct
# termination forwarding needs the pidfd whenever the
# shim forks, so the sandbox must not run untracked
# in that shape either, and the payload is unlinked.
race_created.write_text("payload")
record = tmp / "stub-record"
if record.exists():
    record.unlink()
pidfd_driver = tmp / "pidfd-driver-nodie.py"
pidfd_driver.write_text(
    "import importlib.util, os, sys, time\n"
    "spec = importlib.util.spec_from_file_location("
    f"'shim', {str(shim_copy)!r})\n"
    "shim = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(shim)\n"
    "def no_pidfd(pid):\n"
    f"    record = {str(record)!r}\n"
    "    for _ in range(200):\n"
    "        try:\n"
    "            with open(record) as handle:\n"
    "                if 'pid=' in handle.read():\n"
    "                    break\n"
    "        except OSError:\n"
    "            pass\n"
    "        time.sleep(0.025)\n"
    "    raise OSError(24, 'Too many open files')\n"
    "os.pidfd_open = no_pidfd\n"
    "shim.exec_real([b'bwrap-real', b'--', b'/bin/true'],\n"
    f"               created=({str(race_created)!r},),\n"
    "               die_with_parent=False)\n")
proc = subprocess.run(
    [sys.executable, str(pidfd_driver)],
    capture_output=True, text=True, timeout=20,
    env={**os.environ, "TMPDIR": str(leak_dir),
         "STUB_MODE": "sleep",
         "STUB_RECORD": str(record)})
assert proc.returncode != 0, proc
assert "cannot open pidfd" in proc.stderr, proc.stderr
assert not race_created.exists()
stub_pid = int(record.read_text().split("pid=")[1].split()[0])
for _ in range(100):
    try:
        os.kill(stub_pid, 0)
    except ProcessLookupError:
        break
    time.sleep(0.05)
else:
    raise AssertionError(
        f"stub {stub_pid} survived pidfd refusal")
# An inherited SIGCHLD=SIG_IGN auto-reaps the forked
# child: waitpid would lose its status (and, with
# --die-with-parent, its pid could be reused before
# pidfd_open). The shim resets the disposition, so the
# child's status survives in both shapes.
for die in ("False", "True"):
    race_created.write_text("payload")
    sigchld_driver = tmp / f"sigchld-driver-{die}.py"
    sigchld_driver.write_text(
        "import importlib.util, signal\n"
        "signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
        "spec = importlib.util.spec_from_file_location("
        f"'shim', {str(shim_copy)!r})\n"
        "shim = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(shim)\n"
        "shim.exec_real([b'bwrap-real', b'--',"
        " b'/bin/true'],\n"
        f"               created=({str(race_created)!r},),\n"
        f"               die_with_parent={die})\n")
    proc = subprocess.run(
        [sys.executable, str(sigchld_driver)],
        capture_output=True, text=True, timeout=20,
        env={**os.environ, "TMPDIR": str(leak_dir),
             "STUB_MODE": "exit7",
             "STUB_RECORD": str(tmp / "stub-record")})
    assert proc.returncode == 7, (die, proc)
    assert not race_created.exists(), die
# An inherited blocked SIGTERM mask must not defeat
# termination forwarding in either die mode: the shim
# unblocks it, so the signal kills the sleeping stub
# and the shim exits 128+SIGTERM instead of hanging
# in waitpid.
for die in ("False", "True"):
    race_created.write_text("payload")
    record = tmp / "stub-record"
    if record.exists():
        record.unlink()
    blocked_driver = tmp / f"blocked-driver-{die}.py"
    blocked_driver.write_text(
        "import importlib.util, os, signal, threading, time\n"
        "signal.pthread_sigmask(signal.SIG_BLOCK,"
        " [signal.SIGTERM])\n"
        "spec = importlib.util.spec_from_file_location("
        f"'shim', {str(shim_copy)!r})\n"
        "shim = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(shim)\n"
        "def terminate_when_ready():\n"
        "    deadline = time.time() + 20\n"
        "    while time.time() < deadline:\n"
        "        try:\n"
        "            with open(os.environ['STUB_RECORD']) as handle:\n"
        "                if 'pid=' in handle.read():\n"
        "                    break\n"
        "        except OSError:\n"
        "            pass\n"
        "        time.sleep(0.025)\n"
        "    os.kill(os.getpid(), signal.SIGTERM)\n"
        "threading.Thread("
        "target=terminate_when_ready, daemon=True).start()\n"
        "shim.exec_real([b'bwrap-real', b'--',"
        " b'/bin/true'],\n"
        f"               created=({str(race_created)!r},),\n"
        f"               die_with_parent={die})\n")
    proc = subprocess.run(
        [sys.executable, str(blocked_driver)],
        capture_output=True, text=True, timeout=20,
        env={**os.environ, "TMPDIR": str(leak_dir),
             "STUB_MODE": "sleep",
             "STUB_RECORD": str(record)})
    assert proc.returncode == 128 + 15, (die, proc)
    assert not race_created.exists(), die
    stub_pid = int(record.read_text()
                   .split("pid=")[1].split()[0])
    for _ in range(100):
        try:
            os.kill(stub_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        raise AssertionError(
            f"stub {stub_pid} survived blocked-mask "
            f"forwarding die={die}")
# An inherited SIGTERM ignore without
# --die-with-parent is left alone: the shim does not
# terminate, the stub exits on its own, and the
# payload is unlinked.
race_created.write_text("payload")
ignore_driver = tmp / "ignore-driver.py"
ignore_driver.write_text(
    "import importlib.util, os, signal, threading\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "spec = importlib.util.spec_from_file_location("
    f"'shim', {str(shim_copy)!r})\n"
    "shim = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(shim)\n"
    "threading.Timer(0.5, os.kill,"
    " (os.getpid(), signal.SIGTERM)).start()\n"
    "shim.exec_real([b'bwrap-real', b'--', b'/bin/true'],\n"
    f"               created=({str(race_created)!r},),\n"
    "               die_with_parent=False)\n")
proc = subprocess.run(
    [sys.executable, str(ignore_driver)],
    capture_output=True, text=True, timeout=20,
    env={**os.environ, "TMPDIR": str(leak_dir),
         "STUB_MODE": "exit7",
         "STUB_RECORD": str(tmp / "stub-record")})
assert proc.returncode == 7, proc
assert not race_created.exists()
# Direct termination during materialisation, before
# exec_real forks: the shim exits 128+SIGTERM and
# unlinks the partial payload in both die modes,
# instead of dying with the default action and
# leaking bwrap-data files. The driver signals itself
# from inside the payload copy loop.
for die_stream in (b"", b"--die-with-parent\0"):
    record = tmp / "stub-record"
    if record.exists():
        record.unlink()
    big_payload = tmp / "big-payload"
    big_payload.write_bytes(b"x" * (1024 * 1024))
    payload_fd = os.open(big_payload, os.O_RDONLY)
    args_file = tmp / "bwrap-midcopy-args"
    args_file.write_bytes(
        die_stream + b"--file\0"
        + str(payload_fd).encode()
        + b"\0/dest\0--\0/bin/true\0")
    args_fd = os.open(args_file, os.O_RDONLY)
    midcopy_driver = tmp / "midcopy-driver.py"
    midcopy_driver.write_text(
        "import importlib.util, os, signal, sys\n"
        "spec = importlib.util.spec_from_file_location("
        f"'shim', {str(shim_copy)!r})\n"
        "shim = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(shim)\n"
        f"args_fd = {args_fd}\n"
        "real_read = os.read\n"
        "sent = []\n"
        "def read(fd, size):\n"
        "    if fd != args_fd and not sent:\n"
        "        sent.append(True)\n"
        "        os.kill(os.getpid(), signal.SIGTERM)\n"
        "    return real_read(fd, size)\n"
        "os.read = read\n"
        f"sys.argv = ['bwrap', '--args', {str(args_fd)!r}]\n"
        "shim.main()\n")
    try:
        proc = subprocess.run(
            [sys.executable, str(midcopy_driver)],
            capture_output=True, text=True, timeout=20,
            pass_fds=(args_fd, payload_fd),
            env={**os.environ, "TMPDIR": str(leak_dir),
                 "STUB_MODE": "sleep",
                 "STUB_RECORD": str(record)})
    finally:
        os.close(args_fd)
        os.close(payload_fd)
    assert proc.returncode == 128 + 15, (die_stream, proc)
    assert "Traceback" not in proc.stderr, proc.stderr
    assert not record.exists(), die_stream
    assert list(leak_dir.iterdir()) == [], \
        list(leak_dir.iterdir())
# Simultaneous termination signals mid-copy: pending
# handlers must not re-enter cleanup and skip the
# unlink loop. The driver blocks all four, sends
# them, then unblocks inside the copy loop, so they
# are genuinely simultaneous (sending sequentially
# lets the first handler interrupt the sender); the
# first delivered wins the exit code, no leak.
record = tmp / "stub-record"
if record.exists():
    record.unlink()
payload_fd = os.open(big_payload, os.O_RDONLY)
args_file = tmp / "bwrap-midcopy-multi-args"
args_file.write_bytes(
    b"--file\0" + str(payload_fd).encode()
    + b"\0/dest\0--\0/bin/true\0")
args_fd = os.open(args_file, os.O_RDONLY)
midcopy_driver = tmp / "midcopy-multi-driver.py"
midcopy_driver.write_text(
    "import importlib.util, os, signal, sys\n"
    "spec = importlib.util.spec_from_file_location("
    f"'shim', {str(shim_copy)!r})\n"
    "shim = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(shim)\n"
    f"args_fd = {args_fd}\n"
    "real_read = os.read\n"
    "sent = []\n"
    "def read(fd, size):\n"
    "    if fd != args_fd and not sent:\n"
    "        sent.append(True)\n"
    "        signs = (signal.SIGTERM, signal.SIGHUP,"
    " signal.SIGQUIT, signal.SIGINT)\n"
    "        signal.pthread_sigmask("
    "signal.SIG_BLOCK, signs)\n"
    "        for signum in signs:\n"
    "            os.kill(os.getpid(), signum)\n"
    "        signal.pthread_sigmask("
    "signal.SIG_UNBLOCK, signs)\n"
    "    return real_read(fd, size)\n"
    "os.read = read\n"
    f"sys.argv = ['bwrap', '--args', {str(args_fd)!r}]\n"
    "shim.main()\n")
try:
    proc = subprocess.run(
        [sys.executable, str(midcopy_driver)],
        capture_output=True, text=True, timeout=20,
        pass_fds=(args_fd, payload_fd),
        env={**os.environ, "TMPDIR": str(leak_dir),
             "STUB_MODE": "sleep",
             "STUB_RECORD": str(record)})
finally:
    os.close(args_fd)
    os.close(payload_fd)
assert proc.returncode in (128 + 1, 128 + 2,
                           128 + 3, 128 + 15), proc
assert "Traceback" not in proc.stderr, proc.stderr
assert not record.exists()
assert list(leak_dir.iterdir()) == [], \
    list(leak_dir.iterdir())
# Direct termination of the shim without
# --die-with-parent: the forked stub is killed and
# reaped and the materialised payload unlinked, for
# each termination signal, instead of the shim dying
# and orphaning both.
import signal as signal_module
for signum in (signal_module.SIGTERM,
               signal_module.SIGINT,
               signal_module.SIGHUP,
               signal_module.SIGQUIT):
    record = tmp / "stub-record"
    if record.exists():
        record.unlink()
    payload_fd = os.open(payload, os.O_RDONLY)
    args_file = tmp / "bwrap-direct-args"
    args_file.write_bytes(
        b"--file\0" + str(payload_fd).encode()
        + b"\0/dest\0--\0/bin/true\0")
    args_fd = os.open(args_file, os.O_RDONLY)
    shim_proc = subprocess.Popen(
        [sys.executable, str(shim_copy),
         "--args", str(args_fd)],
        pass_fds=(args_fd, payload_fd),
        env={**os.environ, "TMPDIR": str(leak_dir),
             "STUB_MODE": "sleep",
             "STUB_RECORD": str(record)})
    os.close(args_fd)
    os.close(payload_fd)
    stub_pid = None
    stub_fd = None
    try:
        for _ in range(100):
            if record.exists() and \
                    "pid=" in record.read_text():
                stub_pid = int(record.read_text()
                               .split("pid=")[1].split()[0])
                break
            time.sleep(0.05)
        assert stub_pid, "stub never started"
        stub_fd = stub_pidfd(stub_pid)
        assert list(leak_dir.iterdir()) != []
        shim_proc.send_signal(signum)
        assert shim_proc.wait(timeout=20) == \
            128 + signum, signum
        for _ in range(100):
            try:
                os.kill(stub_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            raise AssertionError(
                f"stub {stub_pid} survived shim "
                f"signal {signum}")
        # Confirmed exit disarms cleanup (see the
        # die-with-parent case): no numeric-pid kill.
        if stub_fd is not None:
            os.close(stub_fd)
            stub_fd = None
        assert list(leak_dir.iterdir()) == [], \
            list(leak_dir.iterdir())
    finally:
        if shim_proc.poll() is None:
            shim_proc.kill()
            shim_proc.wait(timeout=10)
        kill_stub(stub_fd)
# A write failure is the same bounded refusal as a read
# failure, never a traceback.
real_write = os.write
os.write = lambda fd, data: (_ for _ in ()).throw(
    OSError(27, "File too large"))
try:
    shim.write_all(1, b"payload")
except SystemExit as refusal:
    assert "bwrap-shim: write failed" in str(refusal), refusal
else:
    raise AssertionError("write_all accepted a failed write")
finally:
    os.write = real_write
# The octal diagnostic carries its article.
try:
    shim.parse_int(b"zz", "--perms mode", base=8,
                   maximum=0o7777)
except SystemExit as refusal:
    assert "is not an octal integer" in str(refusal), refusal
else:
    raise AssertionError("parse_int accepted zz as octal")
BWRAPEOF
# call-flatpak-builder wrapper: missing --root refuses
# by name; the real bwrap moves aside once and is
# preserved on a second invocation; the original argv
# forwards to the stock builder unchanged. The stock
# and harness paths are stubbed in a copy.
mkdir -p "$tmp/flatpak-root/usr/bin"
printf 'real-bwrap\n' > "$tmp/flatpak-root/usr/bin/bwrap"
cat > "$tmp/call-flatpak-stock" <<'EOF'
#!/usr/bin/env bash
printf 'stock-argv:%s\n' "$*"
EOF
chmod +x "$tmp/call-flatpak-stock"
sed -e "s|/harness/bwrap-no-userns-shim.py|$HARNESS_DIR/bwrap-no-userns-shim.py|" \
    -e "s|/usr/local/lib/call-flatpak-builder-stock|$tmp/call-flatpak-stock|" \
    "$HARNESS_DIR/call-flatpak-builder-shim.sh" \
    > "$tmp/call-flatpak-builder-shim.sh"
set +e
bash "$tmp/call-flatpak-builder-shim.sh" --arch x86_64 \
    > "$tmp/flatpak.out" 2>&1
flatpak_code=$?
set -e
[ "$flatpak_code" -ne 0 ] \
    || fail_test "call-flatpak-builder accepted a missing --root"
grep -q "no --root" "$tmp/flatpak.out" \
    || fail_test "call-flatpak-builder missing-root refusal unnamed: $(cat "$tmp/flatpak.out")"
bash "$tmp/call-flatpak-builder-shim.sh" \
    --root "$tmp/flatpak-root" --arch x86_64 recipe.yaml \
    > "$tmp/flatpak.out" 2>&1 \
    || fail_test "call-flatpak-builder first run failed: $(cat "$tmp/flatpak.out")"
grep -qx "stock-argv:--root $tmp/flatpak-root --arch x86_64 recipe.yaml" \
    "$tmp/flatpak.out" \
    || fail_test "call-flatpak-builder did not forward argv: $(cat "$tmp/flatpak.out")"
[ "$(cat "$tmp/flatpak-root/usr/bin/bwrap-real")" = "real-bwrap" ] \
    || fail_test "call-flatpak-builder did not preserve the real bwrap"
cmp "$HARNESS_DIR/bwrap-no-userns-shim.py" \
    "$tmp/flatpak-root/usr/bin/bwrap" \
    || fail_test "call-flatpak-builder did not install the bwrap shim"
bash "$tmp/call-flatpak-builder-shim.sh" \
    --root "$tmp/flatpak-root" --arch x86_64 recipe.yaml \
    > "$tmp/flatpak.out" 2>&1 \
    || fail_test "call-flatpak-builder second run failed: $(cat "$tmp/flatpak.out")"
[ "$(cat "$tmp/flatpak-root/usr/bin/bwrap-real")" = "real-bwrap" ] \
    || fail_test "call-flatpak-builder second run clobbered bwrap-real"
grep -qx "stock-argv:--root $tmp/flatpak-root --arch x86_64 recipe.yaml" \
    "$tmp/flatpak.out" \
    || fail_test "call-flatpak-builder second run did not forward argv"
# Bogus-backend refusal reaches the driver entry point,
# before any OBS or engine work.
if bash "$HARNESS_DIR/run-harness.sh" smoke bogus >"$tmp/bogus-driver.out" 2>&1; then
    fail_test "run-harness accepted a bogus backend"
fi
grep -q "usage: run-harness.sh" "$tmp/bogus-driver.out" \
    || fail_test "run-harness bogus-backend refusal lacks usage"
if bash "$HARNESS_DIR/run-harness.sh" smoke deb bogus \
    >"$tmp/extra-arg.out" 2>&1; then
    fail_test "run-harness accepted a bogus mode"
fi
grep -q "usage: run-harness.sh" "$tmp/extra-arg.out" \
    || fail_test "run-harness bogus-mode refusal lacks usage"
if bash "$HARNESS_DIR/run-harness.sh" smoke deb engine extra \
    >"$tmp/extra-arg.out" 2>&1; then
    fail_test "run-harness accepted a fourth argument"
fi
grep -q "usage: run-harness.sh" "$tmp/extra-arg.out" \
    || fail_test "run-harness fourth-argument refusal lacks usage"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=bogus bash "$HARNESS_DIR/provision-fixture.sh" \
    >"$tmp/bogus-provision.out" 2>&1; then
    fail_test "provision-fixture accepted a bogus backend"
fi
grep -q "FIXTURE_BACKEND must be" "$tmp/bogus-provision.out" \
    || fail_test "provision-fixture bogus-backend refusal does not name the domain"
# Stand-up refuses a bogus backend and a bogus tier
# An unknown fixture variant refuses at every entry point
# before provisioning, never silently the tumbleweed
# identity; an unmodelled arch refuses the same way.
if FIXTURE_VARIANT=banana bash "$HARNESS_DIR/run-harness.sh" \
    smoke deb >"$tmp/banana-driver.out" 2>&1; then
    fail_test "run-harness accepted FIXTURE_VARIANT=banana"
fi
grep -q "FIXTURE_VARIANT banana is not a modelled variant" \
    "$tmp/banana-driver.out" \
    || fail_test "run-harness banana refusal unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb FIXTURE_VARIANT=banana \
    bash "$HARNESS_DIR/provision-fixture.sh" \
    >"$tmp/banana-provision.out" 2>&1; then
    fail_test "provision-fixture accepted FIXTURE_VARIANT=banana"
fi
grep -q "FIXTURE_VARIANT banana is not a modelled variant" \
    "$tmp/banana-provision.out" \
    || fail_test "provision-fixture banana refusal unnamed"
rm -rf "$tmp/standup-state"
if GEECTL_DIR=/nonexistent HARNESS_STATE="$tmp/standup-state" \
    FIXTURE_BACKEND=deb FIXTURE_VARIANT=banana \
    bash "$HARNESS_DIR/stand-up.sh" >"$tmp/banana-standup.out" 2>&1; then
    fail_test "stand-up accepted FIXTURE_VARIANT=banana"
fi
grep -q "FIXTURE_VARIANT banana is not a modelled variant" \
    "$tmp/banana-standup.out" \
    || fail_test "stand-up banana refusal unnamed"
[ ! -e "$tmp/standup-state" ] \
    || fail_test "stand-up provisioned state before refusing banana variant"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb FIXTURE_ARCH=banana \
    bash "$HARNESS_DIR/provision-fixture.sh" \
    >"$tmp/banana-arch.out" 2>&1; then
    fail_test "provision-fixture accepted FIXTURE_ARCH=banana"
fi
grep -q "unmodelled FIXTURE_ARCH banana" "$tmp/banana-arch.out" \
    || fail_test "provision-fixture banana arch refusal unnamed"
# before provisioning anything: no state directory is even
# created, and the refusal names the domain.
for spec in "bogus FIXTURE_BACKEND" "rpm FIXTURE_TIER"; do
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
# The Compose handoff carries the effective variant
# and arch: a dropped export would silently select
# compose defaults. Stand-up runs whole against a
# stub engine/compose and stub provisioners, and the
# compose stub records the identity it was handed.
mkdir -p "$tmp/standup-compose/harness" \
    "$tmp/standup-compose/geectl/tests/live" \
    "$tmp/standup-compose/obs/src/backend" \
    "$tmp/standup-compose/bin"
cp "$HARNESS_DIR/stand-up.sh" "$HARNESS_DIR/corpus.sh" \
    "$HARNESS_DIR/budget.sh" \
    "$HARNESS_DIR/docker-compose.worker.yml" \
    "$tmp/standup-compose/harness/"
cat > "$tmp/standup-compose/harness/provision-fixture.sh" <<EOF
#!/usr/bin/env bash
echo "provision FIXTURE_BACKEND=[\${FIXTURE_BACKEND-<unset>}] FIXTURE_VARIANT=[\${FIXTURE_VARIANT-<unset>}] FIXTURE_ARCH=[\${FIXTURE_ARCH-<unset>}]" >> "$tmp/standup-compose/calls"
EOF
cat > "$tmp/standup-compose/geectl/tests/live/provision.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
: > "$tmp/standup-compose/geectl/tests/live/docker-compose.yml"
# shellcheck disable=SC2016 # literal Perl config line
printf '%s\n' '$BSConfig::sign = undef;' \
    > "$tmp/standup-compose/obs/src/backend/BSConfig.pm"
cat > "$tmp/standup-compose/bin/docker" <<EOF
#!/usr/bin/env bash
echo "docker \$* FIXTURE_BACKEND=[\${FIXTURE_BACKEND-<unset>}] FIXTURE_VARIANT=[\${FIXTURE_VARIANT-<unset>}] FIXTURE_ARCH=[\${FIXTURE_ARCH-<unset>}]" >> "$tmp/standup-compose/calls"
case "\$1 \${2:-}" in
    "container inspect") echo true ;;
esac
# Stand-up verifies bs_dodup/bs_sched liveness through
# the backend process table; the stub backend runs
# both daemons, so the probe sees them in program
# position like the real stack.
case " \$* " in
    *" ps -eo args="*)
        printf '%s\n' \
            "/usr/bin/perl -w /obs/src/backend/bs_dodup --logfile /srv/obs/log/bs_dodup.log" \
            "/usr/bin/perl -w /obs/src/backend/bs_sched x86_64"
        ;;
esac
exit 0
EOF
chmod +x "$tmp/standup-compose/bin/docker"
PATH="$tmp/standup-compose/bin:$PATH" \
    GEECTL_DIR="$tmp/standup-compose/geectl" \
    HARNESS_STATE="$tmp/standup-compose/state" \
    OBS_SOURCE_DIR="$tmp/standup-compose/obs" \
    COMPOSE="docker compose" FRONTEND_PORT=9 \
    FIXTURE_BACKEND=deb \
    bash "$tmp/standup-compose/harness/stand-up.sh" \
    >"$tmp/standup-compose.out" 2>&1 \
    || fail_test "stand-up compose stub run failed: $(cat "$tmp/standup-compose.out")"
grep -q 'up -d --force-recreate worker FIXTURE_BACKEND=\[deb\] FIXTURE_VARIANT=\[tumbleweed\] FIXTURE_ARCH=\[x86_64\]' \
    "$tmp/standup-compose/calls" \
    || fail_test "stand-up compose handoff lacks effective variant/arch: $(cat "$tmp/standup-compose/calls")"
grep -qFx 'provision FIXTURE_BACKEND=[deb] FIXTURE_VARIANT=[tumbleweed] FIXTURE_ARCH=[x86_64]' \
    "$tmp/standup-compose/calls" \
    || fail_test "stand-up provision handoff lacks effective variant/arch: $(cat "$tmp/standup-compose/calls")"
# Stand-up refuses a variant/arch mismatch before
# provisioning anything, like the backend/tier refusals.
rm -rf "$tmp/standup-state"
if GEECTL_DIR=/nonexistent HARNESS_STATE="$tmp/standup-state" \
    FIXTURE_BACKEND=rpm FIXTURE_VARIANT=leap \
    FIXTURE_ARCH=aarch64 \
    bash "$HARNESS_DIR/stand-up.sh" >"$tmp/standup.out" 2>&1; then
    fail_test "stand-up accepted a leap/aarch64 mismatch"
fi
grep -q "is not an arch of FIXTURE_VARIANT" "$tmp/standup.out" \
    || fail_test "stand-up arch mismatch refusal unnamed: $(cat "$tmp/standup.out")"
[ ! -e "$tmp/standup-state" ] \
    || fail_test "stand-up provisioned state before refusing arch mismatch"
# The driver refuses the same identity inputs at its own
# entry, before tool preflight or stack work: an invalid
# variant, a malformed arch, an unmodelled arch, a
# variant/arch mismatch, and a non-rpm variant.
run_harness_identity_case() {
    # $1 backend, $2 variant, $3 arch, $4 refusal needle
    if FIXTURE_VARIANT="$2" FIXTURE_ARCH="$3" \
        bash "$HARNESS_DIR/run-harness.sh" smoke "$1" \
        >"$tmp/driver-identity.out" 2>&1; then
        fail_test "run-harness accepted $1/$2/$3"
    fi
    grep -q "$4" "$tmp/driver-identity.out" \
        || fail_test "run-harness $1/$2/$3 refusal lacks '$4': $(cat "$tmp/driver-identity.out")"
}
run_harness_identity_case rpm bogus x86_64 FIXTURE_VARIANT
run_harness_identity_case rpm tumbleweed 'banana!' \
    "FIXTURE_ARCH must match"
run_harness_identity_case rpm tumbleweed banana unmodelled
run_harness_identity_case rpm leap aarch64 \
    "is not an arch of FIXTURE_VARIANT"
run_harness_identity_case rpm factory-aarch64 x86_64 \
    "is not an arch of FIXTURE_VARIANT"
run_harness_identity_case deb leap x86_64 FIXTURE_VARIANT
# The kiwi real tier is tumbleweed-only at every entry
# point: the driver refuses factory-aarch64 by name
# before stand-up, stand-up and provision refuse the
# same pair before provisioning anything, and the
# tumbleweed real tier passes the stand-up decision
# (refusing next on the missing GEECTL_DIR, with no
# state created either way).
if FIXTURE_VARIANT=factory-aarch64 \
    bash "$HARNESS_DIR/run-harness.sh" real kiwi \
    >"$tmp/driver-kiwi-real.out" 2>&1; then
    fail_test "run-harness accepted kiwi real factory-aarch64"
fi
grep -q "run-harness: real tier is not modelled for kiwi on FIXTURE_VARIANT factory-aarch64" \
    "$tmp/driver-kiwi-real.out" \
    || fail_test "run-harness kiwi real factory-aarch64 refusal unnamed: $(cat "$tmp/driver-kiwi-real.out")"
rm -rf "$tmp/standup-kiwi-state"
if GEECTL_DIR=/nonexistent \
    HARNESS_STATE="$tmp/standup-kiwi-state" \
    FIXTURE_BACKEND=kiwi FIXTURE_TIER=real \
    FIXTURE_VARIANT=factory-aarch64 \
    bash "$HARNESS_DIR/stand-up.sh" \
    >"$tmp/standup-kiwi.out" 2>&1; then
    fail_test "stand-up accepted kiwi real factory-aarch64"
fi
grep -q "stand-up: real tier is not modelled for kiwi on FIXTURE_VARIANT factory-aarch64" \
    "$tmp/standup-kiwi.out" \
    || fail_test "stand-up kiwi real factory-aarch64 refusal unnamed: $(cat "$tmp/standup-kiwi.out")"
[ ! -e "$tmp/standup-kiwi-state" ] \
    || fail_test "stand-up provisioned state before refusing kiwi real factory-aarch64"
if GEECTL_DIR='' HARNESS_STATE="$tmp/standup-kiwi-state" \
    FIXTURE_BACKEND=kiwi FIXTURE_TIER=real \
    FIXTURE_VARIANT=tumbleweed \
    bash "$HARNESS_DIR/stand-up.sh" \
    >"$tmp/standup-kiwi.out" 2>&1; then
    fail_test "stand-up accepted kiwi real tumbleweed without GEECTL_DIR"
fi
grep -q "GEECTL_DIR must point" "$tmp/standup-kiwi.out" \
    || fail_test "stand-up kiwi real tumbleweed did not pass the tier/variant decision: $(cat "$tmp/standup-kiwi.out")"
if grep -q "real tier is not modelled" \
    "$tmp/standup-kiwi.out"; then
    fail_test "stand-up refused the kiwi tumbleweed real tier"
fi
[ ! -e "$tmp/standup-kiwi-state" ] \
    || fail_test "stand-up provisioned state before the GEECTL_DIR refusal"
if env GEECTL_LIVE_URL=http://127.0.0.1:9 \
    BACKEND_CONTAINER=none FIXTURE_BACKEND=kiwi \
    FIXTURE_TIER=real FIXTURE_VARIANT=factory-aarch64 \
    FIXTURE_ARCH=aarch64 \
    bash "$HARNESS_DIR/provision-fixture.sh" \
    >"$tmp/provision-kiwi.out" 2>&1; then
    fail_test "provision-fixture accepted kiwi real factory-aarch64"
fi
grep -q "provision-fixture: real tier is not modelled for kiwi on FIXTURE_VARIANT factory-aarch64" \
    "$tmp/provision-kiwi.out" \
    || fail_test "provision-fixture kiwi real factory-aarch64 refusal unnamed: $(cat "$tmp/provision-kiwi.out")"
# Every tier/variant caller uses the corpus.sh decision,
# so the refusals above cannot drift per script.
for tier_script in run-harness.sh stand-up.sh \
        provision-fixture.sh fetch-real-corpus.sh; do
    grep -Eq 'validate_tier_variant [a-z-]+ ' \
        "$HARNESS_DIR/$tier_script" \
        || fail_test "$tier_script does not call the shared tier/variant decision"
done
# Every identity caller uses the corpus.sh decision, so
# the refusals above cannot drift per script.
for identity_script in run-harness.sh stand-up.sh \
        provision-fixture.sh worker-entry.sh; do
    # The actual call, not a comment mentioning it.
    grep -Eq '\$\(validate_(fixture|worker)_identity "' \
        "$HARNESS_DIR/$identity_script" \
        || fail_test "$identity_script does not call the shared fixture identity"
done
# Scheduler probe: exact bs_sched program and exact arch
# token, options between them allowed, longer tokens and
# other programs never match.
sed -n '/^daemon_args_match() {/,/^}/p' \
    "$HARNESS_DIR/stand-up.sh" > "$tmp/daemon-match.sh"
[ -s "$tmp/daemon-match.sh" ] \
    || fail_test "daemon_args_match not found in stand-up.sh"
scheduler_match() {
    # $1 arch, $2 ps args line
    printf '%s\n' "$2" | bash -c \
        '. "$1"; daemon_args_match bs_sched "$2"' \
        _ "$tmp/daemon-match.sh" "$1"
}
scheduler_match aarch64 \
    "/usr/bin/perl -w /obs/src/backend/bs_sched aarch64" \
    || fail_test "scheduler probe missed plain bs_sched aarch64"
scheduler_match aarch64 \
    "bs_sched --logfile /path aarch64" \
    || fail_test "scheduler probe missed options before arch"
scheduler_match aarch64 \
    "perl -w -I/obs/src/backend bs_sched aarch64" \
    || fail_test "scheduler probe missed a flag carrying a slash"
if scheduler_match aarch64 "bs_sched aarch64foo"; then
    fail_test "scheduler probe matched a longer arch token"
fi
if scheduler_match aarch64 "bs_sched --arch=aarch64"; then
    fail_test "scheduler probe matched a joined arch token"
fi
if scheduler_match aarch64 "bs_dodup aarch64"; then
    fail_test "scheduler probe matched another program"
fi
if scheduler_match aarch64 "bs_sched x86_64"; then
    fail_test "scheduler probe matched another arch"
fi
# A line merely mentioning bs_sched is not the daemon:
# grep and a non-exec shell wrapper never match.
if scheduler_match aarch64 "grep -r bs_sched aarch64"; then
    fail_test "scheduler probe matched a grep mention"
fi
if scheduler_match aarch64 \
    "sh -c /obs/src/backend/bs_sched aarch64"; then
    fail_test "scheduler probe matched a shell wrapper"
fi
scheduler_match aarch64 \
    "perl -I /obs/src/backend bs_sched aarch64" \
    || fail_test "scheduler probe missed a separate-arg perl flag"
# daemon_running: the captured process table reaches
# the matcher directly, so an early match followed by
# more than a pipe buffer of filler is running, never
# SIGPIPE-as-absence under pipefail. The probe draws
# the caller's remaining time as its cap, and a probe
# consuming that time returns probe-failure, not a
# late sighting.
sed -n '/^daemon_running() {/,/^}/p' \
    "$HARNESS_DIR/stand-up.sh" > "$tmp/daemon-running.sh"
[ -s "$tmp/daemon-running.sh" ] \
    || fail_test "daemon_running not found in stand-up.sh"
bash -c '
    set -o pipefail
    budget_run_bounded() {
        printf "bs_sched aarch64\n"
        i=0
        while [ "$i" -lt 4000 ]; do
            printf "filler process line with arguments %s\n" "$i"
            i=$((i + 1))
        done
    }
    ENGINE=stub; BACKEND_CONTAINER=stub
    . "$1"; . "$2"
    daemon_running bs_sched aarch64
' _ "$tmp/daemon-match.sh" "$tmp/daemon-running.sh" \
    || fail_test "daemon_running read an early match in a large table as absence"
DAEMON_CAP_FILE="$tmp/daemon-cap" bash -c '
    set -o pipefail
    budget_run_bounded() {
        echo "$1" > "$DAEMON_CAP_FILE"
        sleep 2.1
        printf "bs_sched aarch64\n"
    }
    ENGINE=stub; BACKEND_CONTAINER=stub
    . "$1"; . "$2"
    daemon_running bs_sched aarch64 $((SECONDS + 1))
    [ "$?" -eq 2 ]
' _ "$tmp/daemon-match.sh" "$tmp/daemon-running.sh" \
    || fail_test "daemon_running accepted a probe past the caller deadline"
[ "$(cat "$tmp/daemon-cap")" = 1 ] \
    || fail_test "daemon_running probe cap is not the remaining time: $(cat "$tmp/daemon-cap")"
# daemon_absent: a failing probe never reads as absence
# (no duplicate start); absent/running positively
# probed return their own codes. Stub the probe and
# the budget clock around the extracted function.
sed -n '/^daemon_absent() {/,/^}/p' \
    "$HARNESS_DIR/stand-up.sh" > "$tmp/daemon-absent.sh"
[ -s "$tmp/daemon-absent.sh" ] \
    || fail_test "daemon_absent not found in stand-up.sh"
daemon_absent_case() {
    # $1 sequence of probe codes, space separated
    bash -c '
        codes=($1); calls=0
        daemon_running() {
            local rc="${codes[calls]:-2}"
            calls=$((calls + 1)); return "$rc"
        }
        budget_deadline() { echo $((SECONDS + 2)); }
        budget_poll_sleep() { sleep 0.05; }
        . "$2"
        daemon_absent bs_sched aarch64
    ' _ "$1" "$tmp/daemon-absent.sh"
}
daemon_absent_case "1" \
    || fail_test "daemon_absent refused a positively absent daemon"
if daemon_absent_case "0"; then
    fail_test "daemon_absent accepted a running daemon"
else
    [ "$?" -eq 1 ] \
        || fail_test "daemon_absent running code is not 1"
fi
if daemon_absent_case "2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2"; then
    fail_test "daemon_absent accepted a failing probe as absence"
else
    [ "$?" -eq 2 ] \
        || fail_test "daemon_absent probe-failure code is not 2"
fi
daemon_absent_case "2 2 1" \
    || fail_test "daemon_absent did not recover from probe failures"
# wait_daemon: three sightings confirm; first appearance
# gets the whole bounded deadline (absence within the
# deadline is not an exit); a disappearance
# after a sighting, persistent probe errors, a daemon
# that never appears, and an exhausted aggregate budget
# each fail with their own diagnostic. daemon_running
# and the budget clock are stubbed: each poll advances
# SECONDS by one, so the deadline is exact.
sed -n '/^daemon_log_tail() {/,/^}/p; /^wait_daemon() {/,/^}/p; /^ensure_bs_sched() {/,/^}/p; /^ensure_bs_dodup() {/,/^}/p' \
    "$HARNESS_DIR/stand-up.sh" > "$tmp/wait-daemon.sh"
sed -n '/^scheduler_start_mode() {/,/^}/p' \
    "$HARNESS_DIR/corpus.sh" >> "$tmp/wait-daemon.sh"
[ -s "$tmp/wait-daemon.sh" ] \
    || fail_test "wait_daemon not found in stand-up.sh"
wait_daemon_case() {
    # $1 probe codes, $2 deadline offset, $3 budget
    # remaining; sets wait_code, output in wait.out,
    # probe count in wait.calls.
    set +e
    bash -c '
        codes=($1); calls=0
        wd_offset="$2"; wd_remaining="$3"; wd_calls="$4"
        daemon_running() {
            local rc="${codes[calls]:-2}"
            calls=$((calls + 1))
            echo "$calls" > "$wd_calls"
            return "$rc"
        }
        budget_deadline() { echo $((SECONDS + wd_offset)); }
        budget_remaining() { echo "$wd_remaining"; }
        budget_poll_sleep() { SECONDS=$((SECONDS + 1)); }
        budget_run_bounded() { echo "log-tail-stub"; }
        ENGINE=stub; BACKEND_CONTAINER=stub
        . "$5"
        wait_daemon "bs_sched aarch64" \
            /srv/obs/log/bs_sched-aarch64.log \
            bs_sched aarch64
    ' _ "$1" "$2" "$3" "$tmp/wait.calls" \
        "$tmp/wait-daemon.sh" >"$tmp/wait.out" 2>&1
    wait_code=$?
    set -e
}
wait_daemon_case "0 0 0" 30 900
[ "$wait_code" -eq 0 ] \
    || fail_test "wait_daemon refused three sightings: $(cat "$tmp/wait.out")"
[ "$(cat "$tmp/wait.calls")" = 3 ] \
    || fail_test "wait_daemon three sightings took $(cat "$tmp/wait.calls") probes"
wait_daemon_case "1 1 1 1 1 1 1 0 0 0" 30 900
[ "$wait_code" -eq 0 ] \
    || fail_test "wait_daemon read a slow first appearance as an exit: $(cat "$tmp/wait.out")"
wait_daemon_case "0 1" 30 900
[ "$wait_code" -ne 0 ] \
    || fail_test "wait_daemon accepted a disappearance"
grep -q "exited during startup after 1 sighting" \
    "$tmp/wait.out" \
    || fail_test "wait_daemon disappearance unnamed: $(cat "$tmp/wait.out")"
wait_daemon_case "2 2 2" 3 900
[ "$wait_code" -ne 0 ] \
    || fail_test "wait_daemon accepted persistent probe errors"
grep -q "could not be probed: 3 probe error" "$tmp/wait.out" \
    || fail_test "wait_daemon probe errors unnamed: $(cat "$tmp/wait.out")"
if grep -q "exited during startup" "$tmp/wait.out"; then
    fail_test "wait_daemon read probe errors as an exit"
fi
wait_daemon_case "1 1 1" 3 900
[ "$wait_code" -ne 0 ] \
    || fail_test "wait_daemon accepted a daemon that never appeared"
grep -q "did not appear within 3s" "$tmp/wait.out" \
    || fail_test "wait_daemon never-appeared unnamed: $(cat "$tmp/wait.out")"
wait_daemon_case "1 2 1" 3 900
[ "$wait_code" -ne 0 ] \
    || fail_test "wait_daemon accepted absence with probe errors"
grep -q "did not appear" "$tmp/wait.out" \
    || fail_test "wait_daemon mixed absence unnamed: $(cat "$tmp/wait.out")"
grep -q "1 probe error" "$tmp/wait.out" \
    || fail_test "wait_daemon mixed probe errors uncounted: $(cat "$tmp/wait.out")"
wait_daemon_case "0 2 2" 3 900
[ "$wait_code" -ne 0 ] \
    || fail_test "wait_daemon confirmed on one sighting"
grep -q "not confirmed running: 1 sighting" "$tmp/wait.out" \
    || fail_test "wait_daemon unconfirmed unnamed: $(cat "$tmp/wait.out")"
# A probe that itself consumes the remaining time: the
# third sighting lands past the deadline and must not
# confirm, however the earlier sightings read.
set +e
bash -c '
    calls=0
    daemon_running() {
        calls=$((calls + 1))
        if [ "$calls" -ge 3 ]; then
            SECONDS=$((SECONDS + 5))
        fi
        return 0
    }
    budget_deadline() { echo $((SECONDS + 3)); }
    budget_remaining() { echo 900; }
    budget_poll_sleep() { SECONDS=$((SECONDS + 1)); }
    budget_run_bounded() { echo "log-tail-stub"; }
    ENGINE=stub; BACKEND_CONTAINER=stub
    . "$1"
    wait_daemon "bs_sched aarch64" \
        /srv/obs/log/bs_sched-aarch64.log \
        bs_sched aarch64
' _ "$tmp/wait-daemon.sh" >"$tmp/wait.out" 2>&1
wait_code=$?
set -e
[ "$wait_code" -ne 0 ] \
    || fail_test "wait_daemon confirmed on a sighting past its deadline"
grep -q "not confirmed running: 2 sighting" "$tmp/wait.out" \
    || fail_test "wait_daemon late-sighting refusal unnamed: $(cat "$tmp/wait.out")"
wait_daemon_case "1 1" 2 2
[ "$wait_code" -ne 0 ] \
    || fail_test "wait_daemon accepted an exhausted budget"
grep -q "aggregate harness budget exhausted" "$tmp/wait.out" \
    || fail_test "wait_daemon budget exhaustion unnamed: $(cat "$tmp/wait.out")"
if grep -q "did not appear" "$tmp/wait.out"; then
    fail_test "wait_daemon read budget exhaustion as never appearing"
fi
# ensure_bs_sched: x86_64 waits for the backend-managed
# scheduler and never starts a detached second one;
# aarch64 starts detached only on positive absence and
# refuses on probe failure.
ensure_sched_case() {
    # $1 arch, $2 daemon_absent code; sets sched_code,
    # recorded calls in sched.calls, output in sched.out.
    : > "$tmp/sched.calls"
    set +e
    bash -c '
        arch="$1"; absent_code="$2"; calls_file="$3"
        . "$4"
        wait_daemon() { echo "wait:$*" >> "$calls_file"; }
        daemon_absent() {
            echo "absent:$*" >> "$calls_file"
            return "$absent_code"
        }
        budget_run_bounded() {
            echo "exec:$*" >> "$calls_file"
        }
        ENGINE=stub; BACKEND_CONTAINER=backend
        ensure_bs_sched "$arch"
    ' _ "$1" "$2" "$tmp/sched.calls" \
        "$tmp/wait-daemon.sh" >"$tmp/sched.out" 2>&1
    sched_code=$?
    set -e
}
ensure_sched_case x86_64 0
[ "$sched_code" -eq 0 ] \
    || fail_test "ensure_bs_sched x86_64 failed: $(cat "$tmp/sched.out")"
grep -q "wait:bs_sched x86_64 (backend-managed)" \
    "$tmp/sched.calls" \
    || fail_test "ensure_bs_sched x86_64 did not wait for the backend scheduler: $(cat "$tmp/sched.calls")"
if grep -qE '^(absent|exec):' "$tmp/sched.calls"; then
    fail_test "ensure_bs_sched x86_64 started a detached scheduler: $(cat "$tmp/sched.calls")"
fi
ensure_sched_case aarch64 0
[ "$sched_code" -eq 0 ] \
    || fail_test "ensure_bs_sched aarch64 absent failed: $(cat "$tmp/sched.out")"
grep -q "absent:bs_sched aarch64" "$tmp/sched.calls" \
    || fail_test "ensure_bs_sched aarch64 did not probe absence"
grep -q "exec:30 stub exec -d backend" "$tmp/sched.calls" \
    || fail_test "ensure_bs_sched aarch64 did not start detached: $(cat "$tmp/sched.calls")"
grep -q "wait:bs_sched aarch64 /srv/obs/log/bs_sched-aarch64.log bs_sched aarch64" \
    "$tmp/sched.calls" \
    || fail_test "ensure_bs_sched aarch64 did not verify liveness"
ensure_sched_case aarch64 1
[ "$sched_code" -eq 0 ] \
    || fail_test "ensure_bs_sched aarch64 running failed"
if grep -q '^exec:' "$tmp/sched.calls"; then
    fail_test "ensure_bs_sched aarch64 duplicated a running scheduler"
fi
grep -q "wait:bs_sched aarch64 /srv/obs/log/bs_sched-aarch64.log bs_sched aarch64" \
    "$tmp/sched.calls" \
    || fail_test "ensure_bs_sched aarch64 running did not verify liveness"
# ensure_bs_dodup: absent starts detached then waits;
# running waits without duplicating; probe failure
# refuses without starting.
ensure_dodup_case() {
    : > "$tmp/sched.calls"
    set +e
    bash -c '
        absent_code="$1"; calls_file="$2"
        . "$3"
        wait_daemon() { echo "wait:$*" >> "$calls_file"; }
        daemon_absent() {
            echo "absent:$*" >> "$calls_file"
            return "$absent_code"
        }
        budget_run_bounded() {
            echo "exec:$*" >> "$calls_file"
        }
        ENGINE=stub; BACKEND_CONTAINER=backend
        ensure_bs_dodup
    ' _ "$1" "$tmp/sched.calls" "$tmp/wait-daemon.sh" \
        >"$tmp/sched.out" 2>&1
    sched_code=$?
    set -e
}
ensure_dodup_case 0
[ "$sched_code" -eq 0 ] \
    || fail_test "ensure_bs_dodup absent failed: $(cat "$tmp/sched.out")"
grep -q "exec:30 stub exec -d backend" "$tmp/sched.calls" \
    || fail_test "ensure_bs_dodup absent did not start detached"
grep -q "wait:bs_dodup /srv/obs/log/bs_dodup.log bs_dodup" \
    "$tmp/sched.calls" \
    || fail_test "ensure_bs_dodup absent did not verify liveness"
ensure_dodup_case 1
[ "$sched_code" -eq 0 ] \
    || fail_test "ensure_bs_dodup running failed"
if grep -q '^exec:' "$tmp/sched.calls"; then
    fail_test "ensure_bs_dodup duplicated a running daemon"
fi
grep -q "wait:bs_dodup /srv/obs/log/bs_dodup.log bs_dodup" \
    "$tmp/sched.calls" \
    || fail_test "ensure_bs_dodup running did not verify liveness"
ensure_dodup_case 2
[ "$sched_code" -ne 0 ] \
    || fail_test "ensure_bs_dodup accepted a failing probe"
grep -q "cannot probe bs_dodup" "$tmp/sched.out" \
    || fail_test "ensure_bs_dodup probe refusal unnamed"
if grep -qE '^(exec|wait):' "$tmp/sched.calls"; then
    fail_test "ensure_bs_dodup started on a failing probe"
fi
ensure_sched_case aarch64 2
[ "$sched_code" -ne 0 ] \
    || fail_test "ensure_bs_sched aarch64 accepted a failing probe"
grep -q "cannot probe bs_sched aarch64" "$tmp/sched.out" \
    || fail_test "ensure_bs_sched probe refusal unnamed: $(cat "$tmp/sched.out")"
if grep -qE '^(exec|wait):' "$tmp/sched.calls"; then
    fail_test "ensure_bs_sched aarch64 started on a failing probe"
fi
ensure_sched_case banana 0
[ "$sched_code" -ne 0 ] \
    || fail_test "ensure_bs_sched accepted an unmodelled arch"
grep -q "no scheduler start mode" "$tmp/sched.out" \
    || fail_test "ensure_bs_sched unmodelled refusal unnamed"
ensure_sched_case riscv64 0
[ "$sched_code" -eq 0 ] \
    || fail_test "ensure_bs_sched riscv64 absent failed: $(cat "$tmp/sched.out")"
grep -q "wait:bs_sched riscv64 /srv/obs/log/bs_sched-riscv64.log bs_sched riscv64" "$tmp/sched.calls" \
    || fail_test "ensure_bs_sched riscv64 did not start detached: $(cat "$tmp/sched.calls")"
# Binfmt guard: enabled handler, binfmt_misc itself
# enabled (sibling status), and F-pinned -- foreign
# binaries exec inside the build root, where a
# host/container interpreter path establishes nothing.
# A non-F registration refuses however usable its
# interpreter path looks from here.
sed -n '/^binfmt_registration_ok() {/,/^}/p' \
    "$HARNESS_DIR/worker-entry.sh" > "$tmp/binfmt-ok.sh"
[ -s "$tmp/binfmt-ok.sh" ] \
    || fail_test "binfmt_registration_ok not found in worker-entry.sh"
binfmt_case() {
    # $1 interpreter, $2 flags, $3 global status
    # (default enabled)
    printf 'enabled\ninterpreter %s\nflags: %s\n' \
        "$1" "$2" > "$tmp/binfmt-registration"
    printf '%s\n' "${3:-enabled}" > "$tmp/status"
    bash -c '. "$1"; binfmt_registration_ok "$2"' \
        _ "$tmp/binfmt-ok.sh" "$tmp/binfmt-registration"
}
binfmt_case /nonexistent/qemu-aarch64 OCF \
    || fail_test "binfmt guard refused an F-pinned interpreter"
if binfmt_case /bin/true OC; then
    fail_test "binfmt guard accepted a non-F registration"
fi
if binfmt_case /nonexistent/qemu-aarch64 OC; then
    fail_test "binfmt guard accepted a nonexistent interpreter"
fi
if binfmt_case "$tmp" OC; then
    fail_test "binfmt guard accepted a directory interpreter"
fi
if binfmt_case /nonexistent/qemu-aarch64 OCF disabled; then
    fail_test "binfmt guard accepted globally disabled binfmt_misc"
fi
rm -f "$tmp/status"
printf 'enabled\ninterpreter /nonexistent/qemu-aarch64\nflags: OCF\n' \
    > "$tmp/binfmt-registration"
if bash -c '. "$1"; binfmt_registration_ok "$2"' \
    _ "$tmp/binfmt-ok.sh" "$tmp/binfmt-registration"; then
    fail_test "binfmt guard accepted a missing status file"
fi
printf 'enabled\n' > "$tmp/status"
printf 'disabled\ninterpreter /bin/true\nflags: OCF\n' \
    > "$tmp/binfmt-registration"
if bash -c '. "$1"; binfmt_registration_ok "$2"' \
    _ "$tmp/binfmt-ok.sh" "$tmp/binfmt-registration"; then
    fail_test "binfmt guard accepted a disabled registration"
fi
# Worker identity: the backend/variant/arch pair
# validates through the shared corpus decision before
# worker setup, so a direct compose invocation with
# leap/aarch64 refuses instead of silently registering
# the wrong hostarch. An unset arch resolves from the
# variant.
sed -n '/^validate_worker_identity() {/,/^}/p' \
    "$HARNESS_DIR/worker-entry.sh" > "$tmp/worker-identity.sh"
[ -s "$tmp/worker-identity.sh" ] \
    || fail_test "validate_worker_identity not found in worker-entry.sh"
worker_identity_case() {
    # $1 backend, $2 variant, $3 arch; sets
    # worker_code, output in worker-identity.out.
    set +e
    bash -c '. "$1"; . "$2"; validate_worker_identity "$3" "$4" "$5"' \
        _ "$HARNESS_DIR/corpus.sh" "$tmp/worker-identity.sh" \
        "$1" "$2" "$3" >"$tmp/worker-identity.out" 2>&1
    worker_code=$?
    set -e
}
worker_identity_case rpm leap aarch64
[ "$worker_code" -ne 0 ] \
    || fail_test "worker-entry accepted leap/aarch64"
grep -q "is not an arch of FIXTURE_VARIANT" \
    "$tmp/worker-identity.out" \
    || fail_test "worker-entry mismatch refusal unnamed: $(cat "$tmp/worker-identity.out")"
worker_identity_case rpm factory-aarch64 ""
[ "$worker_code" -eq 0 ] \
    || fail_test "worker-entry refused factory-aarch64 with unset arch: $(cat "$tmp/worker-identity.out")"
grep -qx aarch64 "$tmp/worker-identity.out" \
    || fail_test "worker-entry unset arch did not resolve to aarch64"
worker_identity_case rpm leap x86_64
[ "$worker_code" -eq 0 ] \
    || fail_test "worker-entry refused leap/x86_64"
worker_identity_case deb leap x86_64
[ "$worker_code" -ne 0 ] \
    || fail_test "worker-entry accepted deb/leap"
grep -q FIXTURE_VARIANT "$tmp/worker-identity.out" \
    || fail_test "worker-entry deb/leap refusal unnamed"
worker_identity_case rpm bogus ""
[ "$worker_code" -ne 0 ] \
    || fail_test "worker-entry accepted a bogus variant"
worker_identity_case rpm tumbleweed 'banana!'
[ "$worker_code" -ne 0 ] \
    || fail_test "worker-entry accepted a malformed arch"
grep -q "FIXTURE_ARCH must match" "$tmp/worker-identity.out" \
    || fail_test "worker-entry malformed-arch refusal unnamed"
worker_identity_case rpm tumbleweed banana
[ "$worker_code" -ne 0 ] \
    || fail_test "worker-entry accepted an unmodelled arch"
grep -q unmodelled "$tmp/worker-identity.out" \
    || fail_test "worker-entry unmodelled-arch refusal unnamed"
worker_identity_case apk tumbleweed x86_64
[ "$worker_code" -eq 0 ] \
    || fail_test "worker-entry refused apk/tumbleweed/x86_64"
worker_identity_case apk leap x86_64
[ "$worker_code" -ne 0 ] \
    || fail_test "worker-entry accepted apk/leap"
grep -q FIXTURE_VARIANT "$tmp/worker-identity.out" \
    || fail_test "worker-entry apk/leap refusal unnamed"
worker_identity_case bogus tumbleweed x86_64
[ "$worker_code" -ne 0 ] \
    || fail_test "worker-entry accepted a bogus backend"
grep -q "unknown backend" "$tmp/worker-identity.out" \
    || fail_test "worker-entry bogus-backend refusal unnamed"
# The identity call sits before worker setup in the
# entry script, and compose carries no arch default
# that could disagree with the variant.
# shellcheck disable=SC2016 # literal worker-entry line
worker_identity_line="$(grep -n 'FIXTURE_ARCH="$(validate_worker_identity' \
    "$HARNESS_DIR/worker-entry.sh" | cut -d: -f1)"
worker_setup_line="$(grep -n '^setup_build_dir "' \
    "$HARNESS_DIR/worker-entry.sh" | cut -d: -f1)"
[ -n "$worker_identity_line" ] && [ -n "$worker_setup_line" ] \
    && [ "$worker_identity_line" -lt "$worker_setup_line" ] \
    || fail_test "worker-entry validates identity after setup"
# shellcheck disable=SC2016 # literal compose line
grep -q 'FIXTURE_ARCH: ${FIXTURE_ARCH:-}' \
    "$HARNESS_DIR/docker-compose.worker.yml" \
    || fail_test "worker compose carries an arch default"
# Workflow binfmt enable: a missing or failing
# update-binfmts under bash -e reports the enabled
# state and registration path instead of exiting
# before the diagnostic, and an unusable handler
# still refuses. The workflow block runs verbatim
# (dedented, registration path stubbed) with a stub
# sudo.
sed -n '/^            registration=\/proc\/sys\/fs\/binfmt_misc\/qemu-aarch64$/,/^          fi$/p' \
    "$HARNESS_DIR/../../.github/workflows/obs-harness.yml" \
    | sed '$d' | sed 's/^            //' \
    | sed "s|/proc/sys/fs/binfmt_misc/qemu-aarch64|$tmp/binfmt-registration|" \
    > "$tmp/binfmt-workflow.sh"
[ -s "$tmp/binfmt-workflow.sh" ] \
    || fail_test "workflow binfmt block not found"
grep -q 'update-binfmts --enable qemu-aarch64' \
    "$tmp/binfmt-workflow.sh" \
    || fail_test "workflow binfmt block lacks the enable call"
mkdir -p "$tmp/binfmt-bin"
cat > "$tmp/binfmt-bin/sudo" <<'EOF'
#!/usr/bin/env bash
echo "stub sudo: $*" >&2
exit "${SUDO_RC:-3}"
EOF
chmod +x "$tmp/binfmt-bin/sudo"
printf 'enabled\n' > "$tmp/status"
printf 'disabled\ninterpreter /bin/true\nflags: OC\n' \
    > "$tmp/binfmt-registration"
set +e
SUDO_RC=3 PATH="$tmp/binfmt-bin:$PATH" \
    bash -e "$tmp/binfmt-workflow.sh" \
    >"$tmp/binfmt-workflow.out" 2>&1
binfmt_code=$?
set -e
[ "$binfmt_code" -ne 0 ] \
    || fail_test "workflow binfmt accepted a disabled handler"
grep -q "update-binfmts exit 3" "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt enable failure unreported: $(cat "$tmp/binfmt-workflow.out")"
grep -q "registration $tmp/binfmt-registration" \
    "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt registration path unreported"
grep -qx disabled "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt enabled state unreported"
rm -f "$tmp/binfmt-registration"
set +e
SUDO_RC=127 PATH="$tmp/binfmt-bin:$PATH" \
    bash -e "$tmp/binfmt-workflow.sh" \
    >"$tmp/binfmt-workflow.out" 2>&1
binfmt_code=$?
set -e
[ "$binfmt_code" -ne 0 ] \
    || fail_test "workflow binfmt accepted a missing registration"
grep -q "update-binfmts exit 127" "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt missing enable unreported: $(cat "$tmp/binfmt-workflow.out")"
grep -q "no registration at $tmp/binfmt-registration" \
    "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt missing registration unnamed"
cat > "$tmp/binfmt-bin/sudo" <<EOF
#!/usr/bin/env bash
printf 'enabled\ninterpreter /bin/true\nflags: OCF\n' \
    > "$tmp/binfmt-registration"
exit 3
EOF
chmod +x "$tmp/binfmt-bin/sudo"
printf 'disabled\ninterpreter /bin/true\nflags: OC\n' \
    > "$tmp/binfmt-registration"
PATH="$tmp/binfmt-bin:$PATH" \
    bash -e "$tmp/binfmt-workflow.sh" \
    >"$tmp/binfmt-workflow.out" 2>&1 \
    || fail_test "workflow binfmt refused an enabled handler after enable failure: $(cat "$tmp/binfmt-workflow.out")"
grep -q "update-binfmts exited 3 but $tmp/binfmt-registration is enabled" \
    "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt enable failure beside enabled handler unreported"
printf 'enabled\ninterpreter %s\nflags: OCF\n' "$tmp" \
    > "$tmp/binfmt-registration"
set +e
PATH="$tmp/binfmt-bin:$PATH" \
    bash -e "$tmp/binfmt-workflow.sh" \
    >"$tmp/binfmt-workflow.out" 2>&1
binfmt_code=$?
set -e
[ "$binfmt_code" -ne 0 ] \
    || fail_test "workflow binfmt accepted a directory interpreter"
grep -q "not a regular executable file" \
    "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt interpreter refusal unnamed"
cat > "$tmp/binfmt-bin/sudo" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$tmp/binfmt-bin/sudo"
# An enabled non-F handler, and an F handler with
# binfmt_misc globally disabled, both refuse: the
# interpreter must resolve inside the build root and
# the kernel must invoke it at all.
printf 'enabled\ninterpreter /bin/true\nflags: OC\n' \
    > "$tmp/binfmt-registration"
printf 'enabled\n' > "$tmp/status"
set +e
PATH="$tmp/binfmt-bin:$PATH" \
    bash -e "$tmp/binfmt-workflow.sh" \
    >"$tmp/binfmt-workflow.out" 2>&1
binfmt_code=$?
set -e
[ "$binfmt_code" -ne 0 ] \
    || fail_test "workflow binfmt accepted a non-F handler"
grep -q "not F-pinned" "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt non-F refusal unnamed"
printf 'enabled\ninterpreter /bin/true\nflags: OCF\n' \
    > "$tmp/binfmt-registration"
printf 'disabled\n' > "$tmp/status"
set +e
PATH="$tmp/binfmt-bin:$PATH" \
    bash -e "$tmp/binfmt-workflow.sh" \
    >"$tmp/binfmt-workflow.out" 2>&1
binfmt_code=$?
set -e
[ "$binfmt_code" -ne 0 ] \
    || fail_test "workflow binfmt accepted globally disabled binfmt_misc"
grep -q "not F-pinned" "$tmp/binfmt-workflow.out" \
    || fail_test "workflow binfmt global-disable refusal unnamed"
printf 'enabled\n' > "$tmp/status"
# bs_dodup shares the probe: program position, no arch.
printf '%s\n' "/usr/bin/perl -w /obs/src/backend/bs_dodup --logfile /x" \
    | bash -c '. "$1"; daemon_args_match bs_dodup' \
        _ "$tmp/daemon-match.sh" \
    || fail_test "daemon probe missed bs_dodup"
if printf '%s\n' "grep bs_dodup" \
    | bash -c '. "$1"; daemon_args_match bs_dodup' \
        _ "$tmp/daemon-match.sh"; then
    fail_test "daemon probe matched a bs_dodup mention"
fi
# Provisioner arch validation: spelling, modelled
# domain, then variant equality. banana is unmodelled,
# banana! the spelling.
for arch_case in "banana|unmodelled" \
        "banana!|FIXTURE_ARCH must match"; do
    IFS='|' read -r arch_value arch_want <<<"$arch_case"
    if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=rpm FIXTURE_ARCH="$arch_value" \
        TUMBLEWEED_CONF="$HARNESS_DIR/corpus/leap.conf" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        >"$tmp/prov.out" 2>&1; then
        fail_test "provision-fixture accepted FIXTURE_ARCH=$arch_value"
    fi
    grep -q "$arch_want" "$tmp/prov.out" \
        || fail_test "provision-fixture arch $arch_value refusal lacks $arch_want: $(cat "$tmp/prov.out")"
done
# Driver tool preflight: a deb or rpm run without zstd
# aborts as tooling before package evidence, like arch.
# PATH carries
# every system tool except zstd, plus the active python3
# directory (run-harness requires python3 before zstd, so
# a python3 outside /usr/bin and /bin must survive the
# restriction or the test fails the wrong prerequisite),
# as the rpmspec restriction below does. The basename
# skip and the rm still remove zstd wherever it lives.
mkdir -p "$tmp/no-zstd-bin"
for tool in /usr/bin/* /bin/* \
        "$(dirname "$(command -v python3)")"/*; do
    [ "$(basename "$tool")" = zstd ] && continue
    ln -sf "$tool" "$tmp/no-zstd-bin/$(basename "$tool")" 2>/dev/null || true
done
rm -f "$tmp/no-zstd-bin/zstd"
for backend in deb rpm; do
    # The rpm preflight checks rpm/rpmspec before zstd:
    # without them the run fails the wrong prerequisite.
    if [ "$backend" = rpm ] && ! { command -v rpm >/dev/null \
            && command -v rpmspec >/dev/null; }; then
        continue
    fi
    if PATH="$tmp/no-zstd-bin" bash "$HARNESS_DIR/run-harness.sh" \
        smoke "$backend" >"$tmp/$backend-zstd.out" 2>&1; then
        fail_test "run-harness $backend accepted a PATH without zstd"
    fi
    grep -q "zstd not found" "$tmp/$backend-zstd.out" \
        || fail_test "run-harness $backend zstd preflight missing: $(cat "$tmp/$backend-zstd.out")"
done
# Flatpak provisioning validates runtime specs through
# rpmspec, so a flatpak run without it aborts as tooling
# before stack setup, like the zstd preflight.
if command -v rpmspec >/dev/null; then
    mkdir -p "$tmp/no-rpmspec-bin"
    for tool in /usr/bin/* /bin/* \
            "$(dirname "$(command -v python3)")"/*; do
        [ "$(basename "$tool")" = rpmspec ] && continue
        ln -sf "$tool" "$tmp/no-rpmspec-bin/$(basename "$tool")" 2>/dev/null || true
    done
    rm -f "$tmp/no-rpmspec-bin/rpmspec"
    for backend in flatpak rpm; do
        if PATH="$tmp/no-rpmspec-bin" bash "$HARNESS_DIR/run-harness.sh" \
            smoke "$backend" >"$tmp/$backend-rpmspec.out" 2>&1; then
            fail_test "run-harness $backend accepted a PATH without rpmspec"
        fi
        grep -q "rpmspec not found" "$tmp/$backend-rpmspec.out" \
            || fail_test "run-harness $backend rpmspec preflight missing: $(cat "$tmp/$backend-rpmspec.out")"
    done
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
# $ and * are allowlisted URL characters, deterministically:
# positional parameters must not expand into the pattern
# and change the allowlist (the run fails later on the
# absent container, never on the URL charset).
GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    DOD_URL='https://example.invalid/deb$ian/*' \
    bash "$HARNESS_DIR/provision-fixture.sh" alpha beta \
    >"$tmp/prov.out" 2>&1 || true
if grep -q "DOD_URL must not contain" "$tmp/prov.out"; then
    fail_test "provision-fixture DOD_URL allowlist depends on positional parameters"
fi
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
    "$HARNESS_DIR/budget.sh" "$HARNESS_DIR/fixture_model.py" \
    "$tmp/prov-tree/"
cp "$HARNESS_DIR/corpus/deb.conf" "$tmp/prov-tree/corpus/"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    bash "$tmp/prov-tree/provision-fixture.sh" >"$tmp/prov.out" 2>&1; then
    fail_test "provision-fixture accepted a missing corpus file"
fi
grep -q "readable regular file with content" "$tmp/prov.out" \
    || fail_test "provision-fixture missing-corpus refusal unnamed"
if grep -q "Creating fixture project" "$tmp/prov.out"; then
    fail_test "provision-fixture created the project before corpus check"
fi
# An empty non-rpm corpus source is the same preflight
# failure, before any project creation: existence alone
# would upload it and fail only in the build.
mkdir -p "$tmp/prov-tree/corpus/arch"
cp "$HARNESS_DIR/corpus/arch.conf" "$tmp/prov-tree/corpus/"
cp -R "$HARNESS_DIR/corpus/arch/buildcrab-hello" \
    "$HARNESS_DIR/corpus/arch/buildcrab-failing" \
    "$HARNESS_DIR/corpus/arch/buildcrab-unresolvable" \
    "$tmp/prov-tree/corpus/arch/"
: > "$tmp/prov-tree/corpus/arch/buildcrab-hello/hello.txt"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=arch \
    bash "$tmp/prov-tree/provision-fixture.sh" >"$tmp/prov.out" 2>&1; then
    fail_test "provision-fixture accepted an empty arch corpus file"
fi
grep -qF "$tmp/prov-tree/corpus/arch/buildcrab-hello/hello.txt" \
    "$tmp/prov.out" \
    || fail_test "provision-fixture empty-corpus refusal unnamed: $(cat "$tmp/prov.out")"
grep -q "readable regular file with content" "$tmp/prov.out" \
    || fail_test "provision-fixture empty-corpus refusal is not the fixture-file check"
if grep -q "Creating fixture project" "$tmp/prov.out"; then
    fail_test "provision-fixture created the project before empty-corpus check"
fi
# Cross-corpus fixture identity: tumbleweed is
# arch-orthogonal, so a modelled arch resolves
# for every backend; leap resolves only for rpm and
# factory-aarch64 for rpm, kiwi and preinstallimage, at
# their fixed arch,
# and a malformed or unmodelled arch refuses in
# corpus.sh and at every caller before stack work,
# and the effective provision config/repository must
# name the selected backend/variant and resolved arch.
for identity_backend in rpm deb arch flatpak; do
    [ "$(bash -c '. "$1/corpus.sh"; validate_fixture_identity "$2" tumbleweed ""' \
        _ "$HARNESS_DIR" "$identity_backend")" = x86_64 ] \
        || fail_test "identity refused $identity_backend tumbleweed"
    [ "$(bash -c '. "$1/corpus.sh"; validate_fixture_identity "$2" tumbleweed aarch64' \
        _ "$HARNESS_DIR" "$identity_backend")" = aarch64 ] \
        || fail_test "identity refused $identity_backend tumbleweed/aarch64"
    if [ "$identity_backend" = rpm ]; then
        [ "$(bash -c '. "$1/corpus.sh"; validate_fixture_identity rpm leap ""' \
            _ "$HARNESS_DIR")" = x86_64 ] \
            || fail_test "identity refused rpm leap"
        [ "$(bash -c '. "$1/corpus.sh"; validate_fixture_identity rpm factory-aarch64 ""' \
            _ "$HARNESS_DIR")" = aarch64 ] \
            || fail_test "identity refused rpm factory-aarch64"
    else
        if bash -c '. "$1/corpus.sh"; validate_fixture_identity "$2" leap ""' \
            _ "$HARNESS_DIR" "$identity_backend" >"$tmp/identity.out" 2>&1; then
            fail_test "identity accepted $identity_backend leap variant"
        fi
        if bash -c '. "$1/corpus.sh"; validate_fixture_identity "$2" factory-aarch64 ""' \
            _ "$HARNESS_DIR" "$identity_backend" >"$tmp/identity.out" 2>&1; then
            fail_test "identity accepted $identity_backend factory-aarch64 variant"
        fi
    fi
done
[ "$(bash -c '. "$1/corpus.sh"; validate_fixture_identity kiwi factory-aarch64 ""' \
    _ "$HARNESS_DIR")" = aarch64 ] \
    || fail_test "identity refused kiwi factory-aarch64"
if bash -c '. "$1/corpus.sh"; validate_fixture_identity kiwi factory-aarch64 x86_64' \
        _ "$HARNESS_DIR" >"$tmp/identity.out" 2>&1; then
    fail_test "identity accepted kiwi factory-aarch64/x86_64"
fi
[ "$(bash -c '. "$1/corpus.sh"; validate_fixture_identity preinstallimage factory-aarch64 ""' \
    _ "$HARNESS_DIR")" = aarch64 ] \
    || fail_test "identity refused preinstallimage factory-aarch64"
if bash -c '. "$1/corpus.sh"; validate_fixture_identity preinstallimage factory-aarch64 x86_64' \
        _ "$HARNESS_DIR" >"$tmp/identity.out" 2>&1; then
    fail_test "identity accepted preinstallimage factory-aarch64/x86_64"
fi
if bash -c '. "$1/corpus.sh"; validate_fixture_identity deb tumbleweed banana' \
    _ "$HARNESS_DIR" >"$tmp/identity.out" 2>&1; then
    fail_test "identity accepted unmodelled arch banana"
fi
grep -q "unmodelled FIXTURE_ARCH banana" "$tmp/identity.out" \
    || fail_test "identity unmodelled arch unnamed"
if bash -c '. "$1/corpus.sh"; validate_fixture_identity deb tumbleweed "banana!"' \
    _ "$HARNESS_DIR" >"$tmp/identity.out" 2>&1; then
    fail_test "identity accepted malformed arch banana!"
fi
grep -q "FIXTURE_ARCH must match" "$tmp/identity.out" \
    || fail_test "identity malformed arch unnamed"
# An unsupported backend refuses as a backend, never as
# a variant; modelled arches beyond x86_64/aarch64
# resolve under arch-orthogonal tumbleweed, and the
# unmodelled-arch diagnostic names the calling entry
# point, not corpus.sh.
if bash -c '. "$1/corpus.sh"; validate_fixture_identity bogus tumbleweed ""' \
    _ "$HARNESS_DIR" >"$tmp/identity.out" 2>&1; then
    fail_test "identity accepted bogus backend"
fi
grep -q "unsupported FIXTURE_BACKEND 'bogus'" "$tmp/identity.out" \
    || fail_test "identity bogus backend unnamed: $(cat "$tmp/identity.out")"
if grep -q "FIXTURE_VARIANT must be" "$tmp/identity.out"; then
    fail_test "identity bogus backend conflated with variant"
fi
[ "$(bash -c '. "$1/corpus.sh"; validate_fixture_identity apk tumbleweed ""' \
    _ "$HARNESS_DIR")" = x86_64 ] \
    || fail_test "identity refused apk tumbleweed"
cat > "$tmp/identity-caller.sh" <<'CALLER'
#!/usr/bin/env bash
. "$1/corpus.sh"
validate_fixture_identity deb tumbleweed banana
CALLER
if bash "$tmp/identity-caller.sh" "$HARNESS_DIR" \
    >"$tmp/identity.out" 2>&1; then
    fail_test "identity accepted unmodelled arch banana via caller"
fi
grep -q "unmodelled FIXTURE_ARCH banana" \
    "$tmp/identity.out" \
    || fail_test "identity banana not unmodelled: $(cat "$tmp/identity.out")"
grep -qF "($tmp/identity-caller.sh)" "$tmp/identity.out" \
    || fail_test "identity diagnostic does not name the caller"
if grep -q "corpus.sh" "$tmp/identity.out"; then
    fail_test "identity diagnostic names corpus.sh, not the caller"
fi
for identity_arch in i686 ppc64le s390x; do
    [ "$(bash -c '. "$1/corpus.sh"; validate_fixture_identity deb tumbleweed "$2"' \
        _ "$HARNESS_DIR" "$identity_arch")" = "$identity_arch" ] \
        || fail_test "identity refused modelled arch $identity_arch"
done
if FIXTURE_ARCH=banana bash "$HARNESS_DIR/run-harness.sh" \
    smoke deb >"$tmp/identity.out" 2>&1; then
    fail_test "run-harness accepted deb banana arch"
fi
grep -q "unmodelled FIXTURE_ARCH banana" "$tmp/identity.out" \
    || fail_test "run-harness deb arch refusal unnamed"
if FIXTURE_BACKEND=deb FIXTURE_ARCH=banana \
    HARNESS_STATE="$tmp/identity-state" \
    bash "$HARNESS_DIR/stand-up.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "stand-up accepted deb banana arch"
fi
grep -q "unmodelled FIXTURE_ARCH banana" "$tmp/identity.out" \
    || fail_test "stand-up deb arch refusal unnamed"
[ ! -e "$tmp/identity-state" ] \
    || fail_test "stand-up provisioned state before identity refusal"
sed -n '/^validate_worker_identity() {/,/^}/p' \
    "$HARNESS_DIR/worker-entry.sh" > "$tmp/worker-identity.sh"
[ -s "$tmp/worker-identity.sh" ] \
    || fail_test "validate_worker_identity not found in worker-entry.sh"
[ "$(bash -c '. "$1/corpus.sh"; . "$2"; validate_worker_identity deb tumbleweed aarch64' \
    _ "$HARNESS_DIR" "$tmp/worker-identity.sh")" = aarch64 ] \
    || fail_test "worker-entry refused deb tumbleweed/aarch64"
if bash -c '. "$1/corpus.sh"; . "$2"; validate_worker_identity deb tumbleweed banana' \
    _ "$HARNESS_DIR" "$tmp/worker-identity.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "worker-entry accepted deb tumbleweed/banana"
fi
grep -q "unmodelled FIXTURE_ARCH banana" "$tmp/identity.out" \
    || fail_test "worker-entry arch refusal unnamed"
# The whole entry, not just the extracted helper: an
# inconsistent identity refuses before the container
# marker or the build directory is created, so
# removing or reordering the startup call fails here.
mkdir -p "$tmp/worker-entry-state"
if FIXTURE_BACKEND=deb FIXTURE_VARIANT=tumbleweed \
    FIXTURE_ARCH=banana \
    WORKER_CONTAINER_MARKER="$tmp/worker-entry-marker" \
    WORKER_STATEDIR="$tmp/worker-entry-state" \
    bash "$HARNESS_DIR/worker-entry.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "worker-entry accepted deb tumbleweed/banana"
fi
grep -q "unmodelled FIXTURE_ARCH banana" "$tmp/identity.out" \
    || fail_test "worker-entry entry arch refusal unnamed"
[ ! -e "$tmp/worker-entry-marker" ] \
    || fail_test "worker-entry created the marker before identity refusal"
[ ! -e "$tmp/worker-entry-state/build" ] \
    || fail_test "worker-entry created the build dir before identity refusal"
# WORKER_STATEDIR outside the chown-covered
# /srv/obs/run tree refuses before the marker or the
# build directory, as does a dot-segment walk out of
# it; identity refusal above still fires first.
rm -f "$tmp/worker-entry-marker"
if FIXTURE_BACKEND=rpm \
    WORKER_CONTAINER_MARKER="$tmp/worker-entry-marker" \
    WORKER_STATEDIR="$tmp/worker-entry-state" \
    bash "$HARNESS_DIR/worker-entry.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "worker-entry accepted WORKER_STATEDIR outside /srv/obs/run"
fi
grep -q "WORKER_STATEDIR must be under /srv/obs/run" \
    "$tmp/identity.out" \
    || fail_test "worker-entry statedir constraint unnamed"
[ ! -e "$tmp/worker-entry-marker" ] \
    || fail_test "worker-entry created the marker before statedir refusal"
[ ! -e "$tmp/worker-entry-state/build" ] \
    || fail_test "worker-entry created the build dir before statedir refusal"
if FIXTURE_BACKEND=rpm \
    WORKER_CONTAINER_MARKER="$tmp/worker-entry-marker" \
    WORKER_STATEDIR=/srv/obs/run/../etc/worker \
    bash "$HARNESS_DIR/worker-entry.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "worker-entry accepted dot-segment WORKER_STATEDIR"
fi
grep -q "WORKER_STATEDIR must not contain dot segments" \
    "$tmp/identity.out" \
    || fail_test "worker-entry statedir dot-segment refusal unnamed"
[ ! -e "$tmp/worker-entry-marker" ] \
    || fail_test "worker-entry created the marker before dot-segment refusal"
if FIXTURE_BACKEND=rpm \
    WORKER_CONTAINER_MARKER="$tmp/worker-entry-marker" \
    WORKER_STATEDIR=/srv/obs/run/ \
    bash "$HARNESS_DIR/worker-entry.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "worker-entry accepted the /srv/obs/run root as statedir"
fi
grep -q "WORKER_STATEDIR must be under /srv/obs/run" \
    "$tmp/identity.out" \
    || fail_test "worker-entry statedir root refusal unnamed"
# Report headers stay the stable backend/tier lines;
# variant and arch ride their own lines in the dual-run,
# engine-only, and repro reports.
# shellcheck disable=SC2016 # literal driver text under test
grep -q 'echo "dual-run report: $BACKEND $TIER tier"' \
    "$HARNESS_DIR/run-harness.sh" \
    || fail_test "dual-run report header is not the stable form"
# shellcheck disable=SC2016 # literal driver text under test
[ "$(grep -c 'echo "variant: $FIXTURE_VARIANT"' \
    "$HARNESS_DIR/run-harness.sh")" -eq 3 ] \
    || fail_test "a report carries no variant line"
# shellcheck disable=SC2016 # literal driver text under test
[ "$(grep -c 'echo "arch: $ARCH"' \
    "$HARNESS_DIR/run-harness.sh")" -eq 3 ] \
    || fail_test "a report carries no arch line"
# Effective config/repository identity at provision:
# another backend's config and another distro's
# repository refuse before any PUT.
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    FIXTURE_CONF="$HARNESS_DIR/corpus/arch.conf" \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted arch config for deb"
fi
grep -q "does not carry 'Type: dsc'" "$tmp/identity.out" \
    || fail_test "provision deb config mismatch unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    DOD_URL=https://deb.debian.org/debian/bookworm/main \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted bookworm repository for deb trixie fixture"
fi
grep -q "does not name the deb fixture repository" "$tmp/identity.out" \
    || fail_test "provision deb repository mismatch unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=arch \
    DOD_URL=https://geo.mirror.pkgbuild.com/extra/os/x86_64/ \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted extra repository as arch core"
fi
grep -q "does not name the arch fixture repository" "$tmp/identity.out" \
    || fail_test "provision arch repository mismatch unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=arch FIXTURE_ARCH=aarch64 \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted arch aarch64 outside the claimed entry"
fi
grep -q "is not the claimed arch entry arch x86_64" "$tmp/identity.out" \
    || fail_test "provision arch claimed-entry refusal unnamed: $(cat "$tmp/identity.out")"
# The auxiliary repository is identity too: an
# AUX_DOD_URL override naming another arch refuses,
# while the derived default follows the resolved arch.
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=arch \
    AUX_DOD_URL=https://geo.mirror.pkgbuild.com/extra/os/aarch64/ \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted arch x86_64 against aarch64 auxiliary repository"
fi
grep -q "AUX_DOD_URL does not name the arch fixture repository (/extra/os/x86_64/)" "$tmp/identity.out" \
    || fail_test "provision arch auxiliary arch mismatch unnamed: $(cat "$tmp/identity.out")"
# The derived arch defaults follow the resolved arch:
# the claimed x86_64 entry with no DOD/AUX overrides
# passes identity and fails only later on the absent
# container, never on a repository naming another
# arch. The AUX override passes the same
# https/character guard as DOD_URL.
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=arch \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision arch defaults unexpectedly succeeded"
fi
if grep -q "does not name the arch fixture repository" "$tmp/identity.out"; then
    fail_test "provision arch derived defaults refused identity: $(cat "$tmp/identity.out")"
fi
for aux_bad_url in \
    "http://geo.mirror.pkgbuild.com/extra/os/x86_64/" \
    'https://geo.mirror.pkgbuild.com/extra/os/x86_64/"><evil'; do
    if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=arch \
        AUX_DOD_URL="$aux_bad_url" \
        bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
        fail_test "provision accepted AUX_DOD_URL $aux_bad_url"
    fi
    grep -q "AUX_DOD_URL must" "$tmp/identity.out" \
        || fail_test "provision AUX_DOD_URL guard unnamed for $aux_bad_url: $(cat "$tmp/identity.out")"
done
# Another backend's config under rpm, a second
# backend's Type beside the wanted one, a repository
# segment carried by the query or walked away by dot
# segments, and a wrong-backend flatpak auxiliary
# config all refuse before any PUT.
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=rpm \
    TUMBLEWEED_CONF="$tmp/tumbleweed.conf" \
    FIXTURE_CONF="$HARNESS_DIR/corpus/deb.conf" \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted deb config for rpm"
fi
grep -q "carries another backend's 'Type: dsc'" "$tmp/identity.out" \
    || fail_test "provision rpm config mismatch unnamed"
printf 'Type: dsc\nBinaryType: deb\nType: arch\n' \
    > "$tmp/identity-both.conf"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb FIXTURE_CONF="$tmp/identity-both.conf" \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted deb config carrying arch Type"
fi
grep -q "does not carry 'Type: dsc' exactly" "$tmp/identity.out" \
    || fail_test "provision deb both-Type mismatch unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    DOD_URL='https://deb.debian.org/debian/bookworm/main?x=/trixie/' \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted query-carried trixie segment"
fi
grep -q "does not name the deb fixture repository" "$tmp/identity.out" \
    || fail_test "provision deb query repository mismatch unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    DOD_URL='https://deb.debian.org/debian/trixie/../bookworm/main' \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted dot-segment trixie path"
fi
grep -q "must not contain dot segments" "$tmp/identity.out" \
    || fail_test "provision deb dot-segment refusal unnamed"
# A slash carried only by the query or fragment is
# not a path: both refuse instead of naming the
# repository from a substring the server never
# routes on.
for identity_url in 'https://deb.debian.org?x=/trixie/' \
    'https://deb.debian.org#x=/trixie/'; do
    if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=deb DOD_URL="$identity_url" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        >"$tmp/identity.out" 2>&1; then
        fail_test "provision accepted pathless repository $identity_url"
    fi
    grep -q "must be an https URL with a path" "$tmp/identity.out" \
        || fail_test "provision pathless refusal unnamed for $identity_url"
done
# Encoded separators resolve on a decoding server to
# segments the identity check never saw.
for identity_url in \
    'https://deb.debian.org/debian/trixie/..%2fbookworm/main' \
    'https://deb.debian.org/debian/trixie/..%2Fbookworm/main' \
    'https://deb.debian.org/debian/trixie/..%5cbookworm/main'; do
    if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=deb DOD_URL="$identity_url" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        >"$tmp/identity.out" 2>&1; then
        fail_test "provision accepted encoded-separator path $identity_url"
    fi
    grep -q "encoded dots or separators" "$tmp/identity.out" \
        || fail_test "provision encoded-separator refusal unnamed for $identity_url"
done
# An indented conflicting Type is a second identity,
# not a conditional line: fixture_model strips
# leading whitespace before reading directives.
printf 'Type: dsc\nBinaryType: deb\n  Type: arch\n' \
    > "$tmp/identity-indented.conf"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb FIXTURE_CONF="$tmp/identity-indented.conf" \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted indented arch Type beside dsc"
fi
grep -q "does not carry 'Type: dsc' exactly" "$tmp/identity.out" \
    || fail_test "provision indented-Type mismatch unnamed"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=flatpak \
    TUMBLEWEED_CONF="$HARNESS_DIR/corpus/deb.conf" \
    bash "$HARNESS_DIR/provision-fixture.sh" >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted deb config as flatpak auxiliary"
fi
grep -q "carries another backend's 'Type: dsc'" "$tmp/identity.out" \
    || fail_test "provision flatpak auxiliary mismatch unnamed"
# A matching Type with a conflicting BinaryType hits
# the BinaryType-specific refusal, not the Type check.
printf 'Type: dsc\nBinaryType: arch\n' \
    > "$tmp/identity-binary.conf"
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb FIXTURE_CONF="$tmp/identity-binary.conf" \
    bash "$HARNESS_DIR/provision-fixture.sh" \
    >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted deb config carrying arch BinaryType"
fi
grep -q "does not carry 'BinaryType: deb' exactly" \
    "$tmp/identity.out" \
    || fail_test "provision BinaryType mismatch unnamed"
# The single-dot segment refuses on its own, separate
# from the /../ cases above.
if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
    FIXTURE_BACKEND=deb \
    DOD_URL='https://deb.debian.org/debian/trixie/./main' \
    bash "$HARNESS_DIR/provision-fixture.sh" \
    >"$tmp/identity.out" 2>&1; then
    fail_test "provision accepted single-dot trixie path"
fi
grep -q "must not contain dot segments" "$tmp/identity.out" \
    || fail_test "provision single-dot refusal unnamed"
# Arch repository identity at the trailing boundary:
# both slash forms name core/os/x86_64 and pass the
# identity check (provision then fails later on the
# absent container), while x86_64-suffix refuses.
for identity_url in \
    https://geo.mirror.pkgbuild.com/core/os/x86_64 \
    https://geo.mirror.pkgbuild.com/core/os/x86_64/; do
    GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=arch DOD_URL="$identity_url" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        >"$tmp/identity.out" 2>&1 || true
    if grep -q "does not name the arch fixture repository" \
        "$tmp/identity.out"; then
        fail_test "provision refused arch repository $identity_url"
    fi
done
for identity_url in \
    https://geo.mirror.pkgbuild.com/core/os/x86_64-suffix \
    https://geo.mirror.pkgbuild.com/core/os/x86_64-suffix/; do
    if GEECTL_LIVE_URL=http://127.0.0.1:9 BACKEND_CONTAINER=none \
        FIXTURE_BACKEND=arch DOD_URL="$identity_url" \
        bash "$HARNESS_DIR/provision-fixture.sh" \
        >"$tmp/identity.out" 2>&1; then
        fail_test "provision accepted arch repository $identity_url"
    fi
    grep -qF "does not name the arch fixture repository (/core/os/x86_64/)" \
        "$tmp/identity.out" \
        || fail_test "provision arch suffix refusal unnamed for $identity_url: $(cat "$tmp/identity.out")"
done
# A bounded config read that times out reports the
# path, directive, and status instead of exiting
# silently under set -e or conflating with identity.
sed -n '/^config_identity_values() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" \
    > "$tmp/config-identity.sh"
sed -n '/^validate_config_identity() {/,/^}/p' \
    "$HARNESS_DIR/provision-fixture.sh" \
    >> "$tmp/config-identity.sh"
grep -q '^validate_config_identity()' "$tmp/config-identity.sh" \
    || fail_test "validate_config_identity not found in provision-fixture.sh"
printf 'Type: dsc\nBinaryType: deb\n' \
    > "$tmp/identity-read.conf"
if bash -c 'set -euo pipefail
    budget_run_bounded() { return 124; }
    . "$1"; validate_config_identity deb "$2"' \
    _ "$tmp/config-identity.sh" "$tmp/identity-read.conf" \
    >"$tmp/identity.out" 2>&1; then
    fail_test "config identity accepted a timed-out Type read"
fi
grep -qF "directive 'Type' in $tmp/identity-read.conf (status 124)" \
    "$tmp/identity.out" \
    || fail_test "config Type read timeout unnamed: $(cat "$tmp/identity.out")"
if grep -q "does not carry" "$tmp/identity.out"; then
    fail_test "config Type read timeout conflated with identity"
fi
if bash -c 'set -euo pipefail
    budget_run_bounded() {
        case "$4" in
            directive=binarytype) return 124 ;;
            *) echo dsc ;;
        esac
    }
    . "$1"; validate_config_identity deb "$2"' \
    _ "$tmp/config-identity.sh" "$tmp/identity-read.conf" \
    >"$tmp/identity.out" 2>&1; then
    fail_test "config identity accepted a timed-out BinaryType read"
fi
grep -qF "directive 'BinaryType' in $tmp/identity-read.conf (status 124)" \
    "$tmp/identity.out" \
    || fail_test "config BinaryType read timeout unnamed: $(cat "$tmp/identity.out")"
# Capture-shim signal forwarding: TERM/INT/HUP/QUIT
# addressed to the shim alone reach the engine (INT
# and QUIT dispositions reset at launch, or the async
# child inherits them ignored), its exit code is
# recorded verbatim, and the shim exits 128+signal.
mkdir -p "$tmp/capture-signal/root"
printf 'recipe\n' > "$tmp/capture-signal/root/pkg.spec"
cat > "$tmp/capture-signal/engine.sh" <<'ENGINE'
#!/usr/bin/env bash
trap 'echo TERM > "$SIGNAL_MARKER"; exit 42' TERM
trap 'echo INT > "$SIGNAL_MARKER"; exit 43' INT
trap 'echo HUP > "$SIGNAL_MARKER"; exit 44' HUP
trap 'echo QUIT > "$SIGNAL_MARKER"; exit 45' QUIT
echo ready > "$SIGNAL_READY"
while :; do sleep 0.05; done
ENGINE
chmod +x "$tmp/capture-signal/engine.sh"
for capture_case in TERM:143:42 INT:130:43 HUP:129:44 QUIT:131:45; do
    capture_signal="${capture_case%%:*}"
    capture_rest="${capture_case#*:}"
    capture_want_shim="${capture_rest%%:*}"
    capture_want_engine="${capture_rest#*:}"
    rm -rf "$tmp/capture-signal/captures" \
        "$tmp/capture-signal/marker" "$tmp/capture-signal/ready"
    # The shim launches with INT/QUIT dispositions reset,
    # the foreground shape bs_worker execs it in: an
    # async launch inherits both ignored, and bash
    # cannot trap a signal ignored on entry.
    ( trap - INT QUIT
      SIGNAL_MARKER="$tmp/capture-signal/marker" \
      SIGNAL_READY="$tmp/capture-signal/ready" \
      ENGINE_TARGET="$tmp/capture-signal/engine.sh" \
      CAPTURE_DIR="$tmp/capture-signal/captures" \
      exec bash "$HARNESS_DIR/capture-shim.sh" \
          --root "$tmp/capture-signal/root" \
          "$tmp/capture-signal/root/pkg.spec" ) \
        >"$tmp/capture-signal.out" 2>&1 &
    capture_shim_pid=$!
    for _ in $(seq 1 100); do
        [ -f "$tmp/capture-signal/ready" ] && break
        sleep 0.05
    done
    [ -f "$tmp/capture-signal/ready" ] \
        || fail_test "capture-shim $capture_signal engine never started"
    kill -"$capture_signal" "$capture_shim_pid"
    # Bounded like the readiness poll: if forwarding
    # breaks, the engine loops forever and an unbounded
    # wait hangs the suite instead of failing it.
    capture_waited=0
    while kill -0 "$capture_shim_pid" 2>/dev/null \
        && [ "$capture_waited" -lt 200 ]; do
        sleep 0.05
        capture_waited=$((capture_waited + 1))
    done
    if kill -0 "$capture_shim_pid" 2>/dev/null; then
        kill -KILL "$capture_shim_pid" 2>/dev/null || true
        pkill -KILL -f "$tmp/capture-signal/engine.sh" \
            2>/dev/null || true
        wait "$capture_shim_pid" 2>/dev/null || true
        fail_test "capture-shim $capture_signal did not exit within 10s of the signal"
    fi
    set +e
    wait "$capture_shim_pid"
    capture_shim_code=$?
    set -e
    [ "$capture_shim_code" -eq "$capture_want_shim" ] \
        || fail_test "capture-shim $capture_signal exit $capture_shim_code, want $capture_want_shim"
    grep -qx "$capture_signal" "$tmp/capture-signal/marker" \
        || fail_test "capture-shim did not forward $capture_signal to the engine"
    grep -qx "$capture_want_engine" \
        "$tmp"/capture-signal/captures/*/exit-code \
        || fail_test "capture-shim did not record engine exit $capture_want_engine on $capture_signal"
done
# Piped stdin reaches the engine: the async launch
# would otherwise inherit /dev/null from the
# job-control-off shell and read EOF.
cat > "$tmp/capture-signal/stdin-engine.sh" <<'ENGINE'
#!/usr/bin/env bash
cat > "$STDIN_MARKER"
ENGINE
chmod +x "$tmp/capture-signal/stdin-engine.sh"
rm -rf "$tmp/capture-signal/captures" "$tmp/capture-signal/stdin"
printf 'fixture-stdin\n' | \
    STDIN_MARKER="$tmp/capture-signal/stdin" \
    ENGINE_TARGET="$tmp/capture-signal/stdin-engine.sh" \
    CAPTURE_DIR="$tmp/capture-signal/captures" \
    bash "$HARNESS_DIR/capture-shim.sh" \
        --root "$tmp/capture-signal/root" \
        "$tmp/capture-signal/root/pkg.spec" \
        >"$tmp/capture-signal.out" 2>&1 \
    || fail_test "capture-shim stdin run failed: $(cat "$tmp/capture-signal.out")"
grep -qx 'fixture-stdin' "$tmp/capture-signal/stdin" \
    || fail_test "capture-shim engine did not receive piped stdin"
# A fast handler exiting with a distinct status: the
# interrupted wait must not lose the engine status to
# the shim's 128+signal, and completion is never
# inferred from PID liveness.
if grep -Eq '^[[:space:]]*kill -0' "$HARNESS_DIR/capture-shim.sh"; then
    fail_test "capture-shim infers completion from PID liveness"
fi
cat > "$tmp/capture-signal/fast-engine.sh" <<'ENGINE'
#!/usr/bin/env bash
trap 'exit 42' TERM
echo ready > "$SIGNAL_READY"
sleep 30 &
wait $!
ENGINE
chmod +x "$tmp/capture-signal/fast-engine.sh"
for _ in 1 2 3; do
    rm -rf "$tmp/capture-signal/captures" \
        "$tmp/capture-signal/ready"
    SIGNAL_READY="$tmp/capture-signal/ready" \
        ENGINE_TARGET="$tmp/capture-signal/fast-engine.sh" \
        CAPTURE_DIR="$tmp/capture-signal/captures" \
        bash "$HARNESS_DIR/capture-shim.sh" \
            --root "$tmp/capture-signal/root" \
            "$tmp/capture-signal/root/pkg.spec" \
            >"$tmp/capture-signal.out" 2>&1 &
    capture_shim_pid=$!
    for _ in $(seq 1 100); do
        [ -f "$tmp/capture-signal/ready" ] && break
        sleep 0.05
    done
    [ -f "$tmp/capture-signal/ready" ] \
        || fail_test "capture-shim fast engine never started"
    kill -TERM "$capture_shim_pid"
    capture_waited=0
    while kill -0 "$capture_shim_pid" 2>/dev/null \
        && [ "$capture_waited" -lt 200 ]; do
        sleep 0.05
        capture_waited=$((capture_waited + 1))
    done
    if kill -0 "$capture_shim_pid" 2>/dev/null; then
        kill -KILL "$capture_shim_pid" 2>/dev/null || true
        wait "$capture_shim_pid" 2>/dev/null || true
        fail_test "capture-shim fast-handler run did not exit within 10s"
    fi
    set +e
    wait "$capture_shim_pid"
    capture_shim_code=$?
    set -e
    [ "$capture_shim_code" -eq 143 ] \
        || fail_test "capture-shim fast-handler exit $capture_shim_code, want 143"
    grep -qx 42 "$tmp"/capture-signal/captures/*/exit-code \
        || fail_test "capture-shim lost fast-handler engine exit 42"
done
# Signals during the evidence writes: the engine
# plants a FIFO as exit-code so the shim blocks in
# the write; TERM then INT must neither terminate the
# shim nor replace the first signal, and both
# evidence files land.
cat > "$tmp/capture-signal/fifo-engine.sh" <<'ENGINE'
#!/usr/bin/env bash
for capture_d in "$CAPTURE_DIR"/*/; do
    mkfifo "${capture_d}exit-code"
done
exit 42
ENGINE
chmod +x "$tmp/capture-signal/fifo-engine.sh"
rm -rf "$tmp/capture-signal/captures"
( trap - INT QUIT
  ENGINE_TARGET="$tmp/capture-signal/fifo-engine.sh" \
  CAPTURE_DIR="$tmp/capture-signal/captures" \
  exec bash "$HARNESS_DIR/capture-shim.sh" \
      --root "$tmp/capture-signal/root" \
      "$tmp/capture-signal/root/pkg.spec" ) \
    >"$tmp/capture-signal.out" 2>&1 &
capture_shim_pid=$!
capture_fifo=
for _ in $(seq 1 100); do
    for capture_f in "$tmp"/capture-signal/captures/*/exit-code; do
        [ -p "$capture_f" ] && capture_fifo="$capture_f"
    done
    [ -n "$capture_fifo" ] && break
    sleep 0.05
done
[ -n "$capture_fifo" ] \
    || fail_test "capture-shim FIFO evidence never planted"
# Let the shim reach the blocked evidence write.
sleep 0.3
kill -TERM "$capture_shim_pid"
# Let the first handler record before the second
# signal: back-to-back pending signals may coalesce.
sleep 0.2
kill -INT "$capture_shim_pid"
sleep 0.2
kill -0 "$capture_shim_pid" 2>/dev/null \
    || fail_test "signal during evidence writes terminated the shim"
timeout 10 cat "$capture_fifo" > "$tmp/capture-signal/fifo-content" \
    || fail_test "capture-shim exit-code evidence never written"
capture_waited=0
while kill -0 "$capture_shim_pid" 2>/dev/null \
    && [ "$capture_waited" -lt 200 ]; do
    sleep 0.05
    capture_waited=$((capture_waited + 1))
done
if kill -0 "$capture_shim_pid" 2>/dev/null; then
    kill -KILL "$capture_shim_pid" 2>/dev/null || true
    wait "$capture_shim_pid" 2>/dev/null || true
    fail_test "capture-shim evidence-write run did not exit within 10s"
fi
set +e
wait "$capture_shim_pid"
capture_shim_code=$?
set -e
[ "$capture_shim_code" -eq 143 ] \
    || fail_test "capture-shim evidence-write exit $capture_shim_code, want first signal 143"
grep -qx 42 "$tmp/capture-signal/fifo-content" \
    || fail_test "capture-shim evidence-write exit-code is not 42"
grep -qx '[0-9][0-9]*' \
    "$tmp"/capture-signal/captures/*/duration-s \
    || fail_test "capture-shim duration-s missing after evidence-write signals"
# Snapshot format dispatch: every format the comparator
# models (deb/arch/flatpak/apk) records meta/payload
# evidence through snapshot-extract.py; a listed binary
# whose suffix the driver does not dispatch downloads
# with no evidence in either arm and the dual-run diffs
# missing evidence instead of comparing the artifact
# (the apk shape: extractor and comparator modelled it,
# the driver never wrote it). Stubbed OBS responses and
# a stub extractor: dispatch is the judgement here,
# extractor correctness is test-snapshot-extract.py.
mkdir -p "$tmp/snap-dispatch"
cat > "$tmp/snap-dispatch/snapshot-extract.py" <<'EXTRACT_EOF'
#!/usr/bin/env python3
import os
import sys
with open(os.environ["SNAP_EXTRACT_LOG"], "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
for out in sys.argv[2:]:
    with open(out, "w") as handle:
        handle.write("evidence\n")
EXTRACT_EOF
python3 - "$HARNESS_DIR/run-harness.sh" \
    "$tmp/snap-dispatch/snapshot-package.sh" <<'SNAP_PY_EOF'
import re
import sys

# Extract the whole function: a column-0 "}" inside a
# heredoc (a Python dict in the repro-env record) is not
# the function end, so track heredoc delimiters and stop
# at the first bare "}" outside one. No end is a failure,
# never a truncated extraction.
lines = open(sys.argv[1]).read().splitlines(keepends=True)
start = next(
    i for i, line in enumerate(lines)
    if line.startswith("snapshot_package() {"))
out = []
delimiter = None
for line in lines[start:]:
    out.append(line)
    if delimiter is not None:
        if line.rstrip("\n") == delimiter:
            delimiter = None
        continue
    match = re.search(r"(?<!<)<<-?['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
    if match:
        delimiter = match.group(1)
        continue
    if line.rstrip("\n") == "}":
        break
else:
    raise SystemExit("snapshot_package end not found")
if delimiter is not None:
    raise SystemExit("snapshot_package heredoc not closed")
open(sys.argv[2], "w").write("".join(out))
SNAP_PY_EOF
[ -s "$tmp/snap-dispatch/snapshot-package.sh" ] \
    || fail_test "snapshot_package extraction empty"
(
    # shellcheck disable=SC2030 # subshell-local by design
    HARNESS_DIR="$tmp/snap-dispatch"
    SNAP_EXTRACT_LOG="$tmp/snap-dispatch/extract.log"
    BASE_URL="http://obs.invalid"
    PROJECT="buildcrab:stage2-apk"
    REPO="standard"
    ARCH="x86_64"
    RPM_QUERYFORMAT="unused"
    MODE=dual
    export SNAP_EXTRACT_LOG BASE_URL PROJECT REPO ARCH \
        RPM_QUERYFORMAT MODE
    # Stubs consumed by the sourced snapshot_package.
    # shellcheck disable=SC2034
    auth=()
    # shellcheck disable=SC2329
    budget_run_bounded() { shift; "$@"; }
    # shellcheck disable=SC2329
    obs_xml() { cat; }
    # shellcheck disable=SC2329
    curl_bounded() {
        shift
        for snap_url in "$@"; do :; done
        case "$snap_url" in
            */x86_64/buildcrab-hello)
                printf '%s\t5\t1766000000\n' \
                    "_buildenv" "_statistics" \
                    "buildcrab-hello-1.0-1-x86_64.pkg.tar.zst" \
                    "buildcrab-hello-1.0-r0.apk" \
                    "buildcrab-hello.flatpak" \
                    "buildcrab-hello_1.0_amd64.deb" \
                    "-1a2b3c4d.rsa.pub"
                ;;
            *) printf 'binary-bytes' ;;
        esac
    }
    # shellcheck disable=SC1091
    . "$tmp/snap-dispatch/snapshot-package.sh"
    snapshot_package stock buildcrab-hello succeeded succeeded 0
) > "$tmp/snap-dispatch.out" 2>&1 \
    || fail_test "stubbed snapshot_package failed: $(cat "$tmp/snap-dispatch.out")"
snap_dir="$tmp/snap-dispatch/dualrun/stock/buildcrab-hello"
for snap_evidence in \
    "apk/buildcrab-hello-1.0-r0.apk.meta" \
    "apk/buildcrab-hello-1.0-r0.apk.payload" \
    "arch/buildcrab-hello-1.0-1-x86_64.pkg.tar.zst.meta" \
    "arch/buildcrab-hello-1.0-1-x86_64.pkg.tar.zst.payload" \
    "deb/buildcrab-hello_1.0_amd64.deb.meta" \
    "deb/buildcrab-hello_1.0_amd64.deb.payload" \
    "flatpak/buildcrab-hello.flatpak.meta" \
    "flatpak/buildcrab-hello.flatpak.payload"; do
    [ -f "$snap_dir/$snap_evidence" ] \
        || fail_test "snapshot dispatch wrote no $snap_evidence"
done
snap_extracts="$(wc -l < "$tmp/snap-dispatch/extract.log")"
[ "$snap_extracts" -eq 4 ] \
    || fail_test "snapshot extractor ran $snap_extracts times, want 4"
# The ephemeral apk signing key is dash-leading
# (-<hex>.rsa.pub when no packager is configured): the
# snapshot download must not feed it to dirname as an
# option, or the listed key silently never downloads.
[ -f "$snap_dir/files/-1a2b3c4d.rsa.pub" ] \
    || fail_test "snapshot dispatch dropped the dash-leading key"
# The evidence extractor fails closed on fabricated
# binaries: container-member validation, payload type
# encoding, and the named-error/no-partial-pair contract.
# shellcheck disable=SC2031 # subshell change above is local
python3 "$HARNESS_DIR/test-snapshot-extract.py" \
    || fail_test "snapshot-extract fabricated-binary checks failed"

echo "shim tests passed"
