#!/usr/bin/env bash
# Regression tests for scripts/bump-version.sh: a bump moves
# every version surface; stale old-version copies fail,
# unrelated/longer versions pass. Fail cases show their
# diagnostic, tree clean. Each case runs the real script in a
# scratch repo, stub `cargo`. Lagging surfaces synchronize,
# ahead/unowned/ignored/missing/symlinked ones fail closed.
# Fixtures use 9.9.9; the last cases bump the real tree.
# Run: bash scripts/bump-version-stale-check-test.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUMP="${SCRIPT_DIR}/bump-version.sh"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

failures=0

mkdir -p "${TMP}/bin"
cat > "${TMP}/bin/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
# Applies the written workspace version to lock entries
# (`update`), or emits man pages/completions (`run`).
set -euo pipefail
new="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml | head -1)"
case "$1" in
  update)
    tmp="$(mktemp)"
    sed -e '/^name = "buildcrab"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "buildcrab-core"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "buildcrab-backends"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "buildcrab-scheduler"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' Cargo.lock >"$tmp"
    cat "$tmp" > Cargo.lock
    rm -f "$tmp"
    ;;
  run)
    gen_dir="${@: -1}"
    mkdir -p "$gen_dir/man" "$gen_dir/completions"
    printf '.TH buildcrab 1 "" "buildcrab %s"\n' "$new" > "$gen_dir/man/buildcrab.1"
    printf '.TH buildcrab-info 1 "" "buildcrab-info %s"\n' "$new" > "$gen_dir/man/buildcrab-info.1"
    printf '.TH buildcrab-run 1 "" "buildcrab-run %s"\n' "$new" > "$gen_dir/man/buildcrab-run.1"
    printf '# buildcrab completions\n' > "$gen_dir/completions/buildcrab.bash"
    printf '# buildcrab completions\n' > "$gen_dir/completions/_buildcrab"
    printf '# buildcrab completions\n' > "$gen_dir/completions/buildcrab.fish"
    if [ -f .stub-subdir-asset ]; then
      mkdir -p "$gen_dir/man/sub"
      printf '.TH x 1 "" "x 9.9.9"\n' > "$gen_dir/man/sub/x.1"
    fi
    if [ -f .stub-symlink-asset ]; then
      ln -s buildcrab.1 "$gen_dir/man/linked.1"
    fi
    if [ -f .stub-new-stale-page ]; then
      printf '.TH buildcrab-new 1 "" "buildcrab-new 9.9.9"\n' > "$gen_dir/man/buildcrab-new.1"
    fi
    if [ -f .stub-new-stale-completion ]; then
      printf '# buildcrab 9.9.9\n' > "$gen_dir/completions/buildcrab-new.bash"
    fi
    if [ -f .stub-new-stale-filename ]; then
      printf '.TH buildcrab 1 "" "buildcrab %s"\n' "$new" > "$gen_dir/completions/buildcrab-9.9.9.bash"
    fi
    if [ -f .stub-ignored-asset ]; then
      printf 'generated\n' > "$gen_dir/man/generated.local"
    fi
    ;;
  *)
    echo "stub cargo: unexpected invocation: $*" >&2
    exit 1
    ;;
esac
STUB_EOF
chmod +x "${TMP}/bin/cargo"

# write_service FILE VENDOR AUDIT [VENDOR_EXTRA] [AUDIT_EXTRA]
# — the one _service layout. An empty VENDOR/AUDIT omits its
# srcdir param; EXTRA is one extra line inside that service.
write_service() {
  local file="$1" vendor="$2" audit="$3" vendor_extra="${4:-}" audit_extra="${5:-}"
  cat > "$file" <<EOF
<services>
    <service name="cargo_vendor" mode="manual">
${vendor:+        <param name=\"srcdir\">buildcrab-${vendor}.crate</param>}
${vendor_extra:+        ${vendor_extra}}
    </service>
    <service name="cargo_audit" mode="manual">
${audit:+        <param name=\"srcdir\">buildcrab-${audit}.crate</param>}
${audit_extra:+        ${audit_extra}}
    </service>
</services>
EOF
}

# make_fixture DIR — scratch repo at 9.9.9, real surface shapes.
make_fixture() {
  local dir="$1"
  mkdir -p "$dir/scripts" "$dir/man" "$dir/completions" "$dir/docs" \
    "$dir/crates/buildcrab" "$dir/crates/buildcrab-core" \
    "$dir/crates/buildcrab-backends" "$dir/crates/buildcrab-scheduler" "$dir/packaging/obs"
  cp "${BUMP}" "$dir/scripts/bump-version.sh"
  cat > "$dir/Cargo.toml" <<'EOF'
[workspace]
resolver = "3"
members = ["crates/buildcrab", "crates/buildcrab-backends", "crates/buildcrab-core", "crates/buildcrab-scheduler"]

[workspace.package]
version = "9.9.9" # workspace version
edition = "2024"
EOF
  local member path
  for member in buildcrab buildcrab-core buildcrab-backends buildcrab-scheduler; do
    path="crates/$member"
    { printf '[package]\nname = "%s"\nversion.workspace = true\nedition.workspace = true\n' "$member"
      case "$member" in
        buildcrab) printf '\n[dependencies]\nbuildcrab-backends = { version = "9.9.9", path = "../buildcrab-backends" }\nbuildcrab-core = { version = "9.9.9", path = "../buildcrab-core" }\n' ;;
        buildcrab-backends) printf '\n[dependencies]\nbuildcrab-core = { version = "9.9.9", path = "../buildcrab-core" }\n' ;;
        buildcrab-scheduler) printf 'publish = false\n' ;;
      esac
    } > "$dir/$path/Cargo.toml"
  done
  { printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n'
    for member in buildcrab buildcrab-core buildcrab-backends buildcrab-scheduler; do
      printf '\n[[package]]\nname = "%s"\nversion = "9.9.9"\n' "$member"
    done
    printf '\n'
  } > "$dir/Cargo.lock"
  printf '.TH buildcrab 1 "" "buildcrab 9.9.9"\n' > "$dir/man/buildcrab.1"
  printf '.TH buildcrab-info 1 "" "buildcrab-info 9.9.9"\n' > "$dir/man/buildcrab-info.1"
  printf '.TH buildcrab-run 1 "" "buildcrab-run 9.9.9"\n' > "$dir/man/buildcrab-run.1"
  printf '# buildcrab completions\n' > "$dir/completions/buildcrab.bash"
  printf '# buildcrab completions\n' > "$dir/completions/_buildcrab"
  printf '# buildcrab completions\n' > "$dir/completions/buildcrab.fish"
  write_service "$dir/packaging/obs/_service" 9.9.9 9.9.9
  printf '# buildcrab\n' > "$dir/README.md"
  printf '# design\n' > "$dir/docs/design.md"
  (cd "$dir" && git init -q -b main && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm fixture)
}

# plant DIR MSG — commit the case change (clean-tree precondition).
plant() {
  local dir="$1" msg="$2"
  (cd "$dir" && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm "$msg")
}

# fixture_case NAME — fresh fixture in $dir.
fixture_case() {
  dir="${TMP}/$1"
  make_fixture "$dir"
}

# sed_inplace SCRIPT FILE — portable in-place sed.
sed_inplace() {
  sed -i.bak "$1" "$2"
  rm -f "$2.bak"
}

# make_real_tree DIR — committed copy of this repo's tracked files.
make_real_tree() {
  local dir="$1" file
  mkdir -p "$dir"
  (cd "$REPO_ROOT" && git ls-files -z) | while IFS= read -r -d '' file; do
    mkdir -p "$dir/$(dirname "$file")"
    cp "$REPO_ROOT/$file" "$dir/$file"
  done
  # The script under test, tracked or not, against real surfaces.
  mkdir -p "$dir/scripts"
  cp "${BUMP}" "$dir/scripts/bump-version.sh"
  (cd "$dir" && git init -q -b main && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm real-tree)
}

# Read a floor/lock entry back: a no-op fixture edit must fail.
fixture_floor_version() { # DIR MANIFEST DEP
  sed -n 's/^[[:space:]]*'"$3"'[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1/$2" | head -1
}
fixture_lock_version() { # DIR PACKAGE
  sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"'"$2"'"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1/Cargo.lock" | head -1
}
require_fixture_value() { # NAME ACTUAL EXPECTED WHAT
  [ "$2" = "$3" ] && return 0
  echo "FAIL: $1 (fixture edit did not take: $4 is '$2', expected '$3')" >&2
  failures=1; return 1
}
require_fixture_contains() { # NAME FILE FIXED WHAT
  grep -F -q "$3" "$2" && return 0
  echo "FAIL: $1 (fixture edit did not take: $4 missing from $2)" >&2
  failures=1; return 1
}
require_fixture_occurrences() { # NAME FILE FIXED EXPECTED WHAT
  local actual
  actual=$(grep -o -F -- "$3" "$2" | grep -c . || true)
  [ "$actual" -eq "$4" ] && return 0
  echo "FAIL: $1 (fixture edit did not take: $5 occurs $actual times in $2, expected $4)" >&2
  failures=1; return 1
}

# require_service_fixture NAME FILE VENDOR AUDIT [VENDOR_EXTRA]
# [AUDIT_EXTRA] — every intended srcdir/extra line landed, with
# multiplicity (identical vendor/audit lines must both be there),
# so a pass case cannot go vacuous if write_service changes.
require_service_fixture() {
  local name="$1" file="$2" intended line other expected
  intended=()
  if [ -n "$3" ]; then
    intended+=("<param name=\"srcdir\">buildcrab-$3.crate</param>")
  fi
  if [ -n "$4" ]; then
    intended+=("<param name=\"srcdir\">buildcrab-$4.crate</param>")
  fi
  if [ -n "${5:-}" ]; then intended+=("$5"); fi
  if [ -n "${6:-}" ]; then intended+=("$6"); fi
  if [ "${#intended[@]}" -eq 0 ]; then return 0; fi
  for line in "${intended[@]}"; do
    expected=0
    for other in "${intended[@]}"; do
      if [ "$other" = "$line" ]; then expected=$((expected + 1)); fi
    done
    require_fixture_occurrences "$name" "$file" "$line" "$expected" \
      "_service fixture line" || return 1
  done
}

# run_case NAME EXPECT DIR [DIAG] [TARGET] — bump to TARGET
# (default 9.9.10); fail cases show DIAG, tree stays clean.
run_case() {
  local name="$1" expect="$2" dir="$3" diag="${4:-old version 9.9.9 still appears in}" target="${5:-9.9.10}"
  local rc=0 out
  out="${TMP}/$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '_').out"
  (cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh "$target" >"$out" 2>&1) || rc=$?
  if [ "$expect" = fail ] && [ -n "$(cd "$dir" && git status --porcelain)" ]; then
    echo "FAIL: ${name} (failed bump left the tree dirty)" >&2
    (cd "$dir" && git status --porcelain) >&2
    failures=1
    return
  fi
  if [ "$expect" = pass ] && [ "$rc" -eq 0 ]; then
    echo "ok: ${name}"
    return
  fi
  if [ "$expect" = fail ] && [ "$rc" -ne 0 ]; then
    if grep -F -q "$diag" "$out"; then
      echo "ok: ${name} (failed as expected, exit ${rc})"
      return
    fi
    echo "FAIL: ${name} (expected a failure showing '${diag}', got exit ${rc} without it)" >&2
    sed 's/^/  /' "$out" >&2
    failures=1
    return
  fi
  echo "FAIL: ${name} (expected ${expect}, got exit ${rc})" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
}

# assert_bumped DIR [VERSION] — every surface moved, members inherit.
assert_bumped() {
  local dir="$1" version="${2:-9.9.10}"
  local manifest floor backends_floor core_floor locked core_locked backends_locked scheduler_locked
  manifest=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.toml" | head -1)
  floor=$(fixture_floor_version "$dir" crates/buildcrab/Cargo.toml buildcrab-core)
  backends_floor=$(fixture_floor_version "$dir" crates/buildcrab/Cargo.toml buildcrab-backends)
  core_floor=$(fixture_floor_version "$dir" crates/buildcrab-backends/Cargo.toml buildcrab-core)
  locked=$(fixture_lock_version "$dir" buildcrab)
  core_locked=$(fixture_lock_version "$dir" buildcrab-core)
  backends_locked=$(fixture_lock_version "$dir" buildcrab-backends)
  scheduler_locked=$(fixture_lock_version "$dir" buildcrab-scheduler)
  if [ "$manifest" != "$version" ] || [ "$floor" != "$version" ] \
    || [ "$backends_floor" != "$version" ] || [ "$core_floor" != "$version" ] \
    || [ "$locked" != "$version" ] || [ "$core_locked" != "$version" ] \
    || [ "$backends_locked" != "$version" ] \
    || [ "$scheduler_locked" != "$version" ]; then
    echo "FAIL: bumped versions wrong (Cargo.toml=$manifest floors=$floor/$backends_floor/$core_floor Cargo.lock=$locked/$backends_locked/$core_locked/$scheduler_locked, expected $version)" >&2
    failures=1
    return
  fi
  for member in crates/buildcrab crates/buildcrab-core crates/buildcrab-backends crates/buildcrab-scheduler; do
    grep -F -q 'version.workspace = true' "$dir/$member/Cargo.toml" || { echo "FAIL: $member/Cargo.toml stopped inheriting the workspace version" >&2; failures=1; return; }
  done
  for page in buildcrab buildcrab-info buildcrab-run; do
    grep -F -q "\"$page $version\"" "$dir/man/$page.1" || { echo "FAIL: man/$page.1 does not stamp $version" >&2; failures=1; return; }
  done
  [ "$(grep -o -F "<param name=\"srcdir\">buildcrab-$version.crate</param>" "$dir/packaging/obs/_service" | grep -c .)" -eq 2 ] \
    || { echo "FAIL: _service srcdirs do not both name buildcrab-$version.crate" >&2; failures=1; return; }
  echo "ok: bumped surfaces carry $version"
}

# run_pass NAME — pass case on $dir, surfaces bumped.
run_pass() {
  run_case "$1" pass "$dir" ""
  assert_bumped "$dir"
}

# plant_run NAME EXPECT [DIAG] [TARGET] — plant $dir, run.
plant_run() {
  plant "$dir" "$1"
  run_case "$1" "$2" "$dir" "${3:-}" "${4:-}"
}

# floor_case NAME MANIFEST VERSION EXPECT [DIAG] — core floor
# at VERSION: lagging synchronizes, ahead refuses.
floor_case() {
  fixture_case "$1"
  sed_inplace "s/buildcrab-core = { version = \"9.9.9\"/buildcrab-core = { version = \"$3\"/" "$dir/$2"
  require_fixture_value "$1" "$(fixture_floor_version "$dir" "$2" buildcrab-core)" "$3" "$2 buildcrab-core floor" || return 0
  plant "$dir" "$1"
  run_case "$1" "$4" "$dir" "${5:-}"
  if [ "$4" = pass ]; then assert_bumped "$dir"; fi
}

# literal_case NAME MANIFEST / missing_case NAME SURFACE —
# literal version or absent surface fails closed pre-edit.
literal_case() {
  fixture_case "$1"
  sed_inplace 's/version\.workspace = true/version = "9.9.10"/' "$dir/$2"
  require_fixture_contains "$1" "$dir/$2" 'version = "9.9.10"' "literal version" || return 0
  plant_run "$1" fail "$2 does not inherit the workspace version"
}
missing_case() {
  fixture_case "$1"
  (cd "$dir" && git rm -q "$2" \
    && git -c user.name=test -c user.email=test@example.com commit -qm "$1")
  run_case "$1" fail "$dir" "refusing to bump: $2 is missing or not a regular file"
}

# lock_case NAME PACKAGE VERSION EXPECT [DIAG] — lock entry
# at VERSION: lagging synchronizes, ahead refuses.
lock_case() {
  fixture_case "$1"
  sed_inplace "/^name = \"$2\"$/{n;s/^version = \"9.9.9\"/version = \"$3\"/;}" "$dir/Cargo.lock"
  require_fixture_value "$1" "$(fixture_lock_version "$dir" "$2")" "$3" "Cargo.lock $2 entry" || return 0
  plant "$dir" "$1"
  run_case "$1" "$4" "$dir" "${5:-}"
  if [ "$4" = pass ]; then assert_bumped "$dir"; fi
}

# Clean bump: surfaces move, trailing comment survives,
# assets the generator no longer produces are pruned.
fixture_case "clean"
printf '.TH buildcrab-old 1 "" "buildcrab-old 9.9.9"\n' > "$dir/man/buildcrab-old.1"
printf '# stale\n' > "$dir/completions/buildcrab-old.bash"
printf '# stale\n' > "$dir/completions/.hidden-old"
printf '.TH hidden 1 "" "hidden 9.9.9"\n' > "$dir/man/.hidden-old.1"
printf '.TH other 5 "" "other 9.9.9"\n' > "$dir/man/buildcrab.5"
printf 'stale\n' > "$dir/man/notes.txt"
plant "$dir" "stale assets"
run_pass "clean bump passes"
if ! grep -F -q 'version = "9.9.10" # workspace version' "$dir/Cargo.toml"; then
  echo "FAIL: bump dropped the trailing workspace version-line comment" >&2
  failures=1
fi
if [ -e "$dir/man/buildcrab-old.1" ] || [ -e "$dir/completions/buildcrab-old.bash" ] \
  || [ -e "$dir/completions/.hidden-old" ] || [ -e "$dir/man/.hidden-old.1" ] \
  || [ -e "$dir/man/buildcrab.5" ] || [ -e "$dir/man/notes.txt" ]; then
  echo "FAIL: stale generated assets were not pruned" >&2
  failures=1
else
  echo "ok: stale generated assets pruned"
fi

# A stale copy on any release surface fails.
for surface in README.md docs/design.md scripts/deploy.sh \
  packaging/obs/buildcrab.spec; do
  fixture_case "stale-$(printf '%s' "$surface" | tr / -)"
  mkdir -p "$dir/$(dirname "$surface")"
  printf 'pinned at 9.9.9\n' >> "$dir/$surface"
  plant_run "stale copy in $surface fails" fail
done

# A v-prefixed stale copy fails, including at the end of a sentence
# where a full stop follows the version; a longer version merely
# containing the old one is not a copy and passes.
fixture_case "v-prefixed"
printf 'release v9.9.9 is out\n' >> "$dir/README.md"
plant_run "v-prefixed stale copy fails" fail

fixture_case "sentence-ending"
printf 'Requires buildcrab v9.9.9.\n' >> "$dir/README.md"
plant_run "sentence-ending stale copy fails" fail

fixture_case "longer-version"
printf 'tool 19.9.9 and 9.9.90 and 9.9.9.1 are unrelated\n' >> "$dir/README.md"
plant "$dir" "longer versions"
run_pass "longer versions containing the old pass"

# A binary file carrying the old version fails closed.
fixture_case "binary-hit"
mkdir -p "$dir/docs/assets"
printf 'buildcrab 9.9.9\x00binary\n' > "$dir/docs/assets/blob.bin"
plant_run "binary hit fails" fail "old version 9.9.9 still appears in a binary file:"

# An unrelated version string that merely equals this repo's passes:
# source, tests and .github/ are not release surfaces.
fixture_case "unrelated-equal"
mkdir -p "$dir/crates/buildcrab/src" "$dir/crates/buildcrab/tests" "$dir/.github/workflows"
printf 'pub const TOOL: &str = "9.9.9";\n' > "$dir/crates/buildcrab/src/example.rs"
printf 'fixture version 9.9.9\n' > "$dir/crates/buildcrab/tests/example.txt"
printf 'uses: example/action@v9.9.9\n' > "$dir/.github/workflows/example.yml"
plant "$dir" "unrelated equal versions"
run_pass "unrelated equal versions pass"

# A floor lagging the workspace version synchronizes; a stale
# reference to the floor's old version fails.
floor_case "lagging floor synchronizes" crates/buildcrab/Cargo.toml 9.9.8 pass

fixture_case "floor-lags-stale"
sed_inplace 's/buildcrab-core = { version = "9.9.9"/buildcrab-core = { version = "9.9.8"/' "$dir/crates/buildcrab/Cargo.toml"
require_fixture_value "stale floor-old reference fails" "$(fixture_floor_version "$dir" crates/buildcrab/Cargo.toml buildcrab-core)" 9.9.8 "crates/buildcrab/Cargo.toml buildcrab-core floor" || true
printf 'pinned at 9.9.8\n' >> "$dir/README.md"
plant_run "stale floor-old reference fails" fail "old version 9.9.8 still appears in"

# A floor ahead of the target refuses instead of downgrading.
floor_case "floor ahead of target fails" crates/buildcrab/Cargo.toml 9.9.11 fail "refusing to downgrade crates/buildcrab/Cargo.toml buildcrab-core floor from 9.9.11 to 9.9.10"

# A lock entry lagging the workspace version synchronizes; a stale
# reference to its old version fails; one ahead refuses.
lock_case "lagging lock entry synchronizes" buildcrab-core 9.9.8 pass

fixture_case "lock-lags-stale"
sed_inplace '/^name = "buildcrab-core"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
require_fixture_value "stale lock-old reference fails" "$(fixture_lock_version "$dir" buildcrab-core)" 9.9.8 "Cargo.lock buildcrab-core entry" || true
printf 'pinned at 9.9.8\n' >> "$dir/README.md"
plant_run "stale lock-old reference fails" fail "old version 9.9.8 still appears in"

lock_case "lock entry ahead of target fails" buildcrab 9.9.11 fail "refusing to downgrade Cargo.lock buildcrab from 9.9.11 to 9.9.10"

# The backends floor and lock entry are surfaces of their own: a
# lagging backends floor synchronizes, one ahead refuses, and a
# lagging backends lock entry synchronizes.
floor_case "lagging backends floor synchronizes" crates/buildcrab-backends/Cargo.toml 9.9.8 pass
floor_case "backends floor ahead of target fails" crates/buildcrab-backends/Cargo.toml 9.9.11 fail "refusing to downgrade crates/buildcrab-backends/Cargo.toml buildcrab-core floor from 9.9.11 to 9.9.10"
lock_case "lagging backends lock entry synchronizes" buildcrab-backends 9.9.8 pass
lock_case "backends lock entry ahead of target fails" buildcrab-backends 9.9.11 fail "refusing to downgrade Cargo.lock buildcrab-backends from 9.9.11 to 9.9.10"

# A backends manifest carrying a literal version, a missing backends
# manifest, and an extra internal floor in the backends manifest
# fail closed the same way as the other members.
literal_case "literal backends member version fails" crates/buildcrab-backends/Cargo.toml
missing_case "missing backends manifest fails" crates/buildcrab-backends/Cargo.toml

fixture_case "backends-floor-extra"
printf '\n[dev-dependencies]\nbuildcrab = "9.9.9"\n' >> "$dir/crates/buildcrab-backends/Cargo.toml"
plant_run "extra backends internal floor fails" fail "no single X.Y.Z internal dependency floors found"

# Scheduler surfaces: lagging lock synchronizes (a stale
# reference to its old version fails), ahead refuses, and
# literal/missing manifest and extra floor fail closed.
lock_case "lagging scheduler lock entry synchronizes" buildcrab-scheduler 9.9.8 pass

fixture_case "scheduler-lock-lags-stale"
sed_inplace '/^name = "buildcrab-scheduler"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
require_fixture_value "stale scheduler lock-old reference fails" "$(fixture_lock_version "$dir" buildcrab-scheduler)" 9.9.8 "Cargo.lock buildcrab-scheduler entry" || true
printf 'pinned at 9.9.8\n' >> "$dir/README.md"
plant_run "stale scheduler lock-old reference fails" fail "old version 9.9.8 still appears in"

lock_case "scheduler lock entry ahead of target fails" buildcrab-scheduler 9.9.11 fail "refusing to downgrade Cargo.lock buildcrab-scheduler from 9.9.11 to 9.9.10"
literal_case "literal scheduler member version fails" crates/buildcrab-scheduler/Cargo.toml
missing_case "missing scheduler manifest fails" crates/buildcrab-scheduler/Cargo.toml

fixture_case "scheduler-floor-extra"
printf '\n[dev-dependencies]\nbuildcrab = "9.9.9"\n' >> "$dir/crates/buildcrab-scheduler/Cargo.toml"
plant_run "extra scheduler internal floor fails" fail "internal entries=4, expected 3) in Cargo.toml, crates/buildcrab/Cargo.toml, crates/buildcrab-core/Cargo.toml, crates/buildcrab-backends/Cargo.toml and crates/buildcrab-scheduler/Cargo.toml"

# The buildcrab-backends floor in the buildcrab manifest is a
# surface of its own: lagging synchronizes, ahead refuses.
fixture_case "backends-dep-floor-lags"
sed_inplace 's/buildcrab-backends = { version = "9.9.9"/buildcrab-backends = { version = "9.9.8"/' "$dir/crates/buildcrab/Cargo.toml"
require_fixture_value "lagging backends dep floor synchronizes" "$(fixture_floor_version "$dir" crates/buildcrab/Cargo.toml buildcrab-backends)" 9.9.8 "crates/buildcrab/Cargo.toml buildcrab-backends floor" || true
plant "$dir" "backends floor lags workspace"
run_pass "lagging backends dep floor synchronizes"

fixture_case "backends-dep-floor-ahead"
sed_inplace 's/buildcrab-backends = { version = "9.9.9"/buildcrab-backends = { version = "9.9.11"/' "$dir/crates/buildcrab/Cargo.toml"
require_fixture_value "backends dep floor ahead of target fails" "$(fixture_floor_version "$dir" crates/buildcrab/Cargo.toml buildcrab-backends)" 9.9.11 "crates/buildcrab/Cargo.toml buildcrab-backends floor" || true
plant_run "backends dep floor ahead of target fails" fail "refusing to downgrade crates/buildcrab/Cargo.toml buildcrab-backends floor from 9.9.11 to 9.9.10"

# The remaining lock cells: every lock entry now has a
# lagging and an ahead case of its own.
lock_case "lagging buildcrab lock entry synchronizes" buildcrab 9.9.8 pass
lock_case "core lock entry ahead of target fails" buildcrab-core 9.9.11 fail "refusing to downgrade Cargo.lock buildcrab-core from 9.9.11 to 9.9.10"

# A member carrying a literal version instead of inheriting fails
# closed before any edit, even when it equals the target. Every
# member manifest now has a literal and a missing case.
literal_case "literal member version fails" crates/buildcrab-core/Cargo.toml
literal_case "literal buildcrab member version fails" crates/buildcrab/Cargo.toml
missing_case "missing buildcrab manifest fails" crates/buildcrab/Cargo.toml

# A missing workspace version fails closed.
fixture_case "no-workspace-version"
sed_inplace '/^version = "9.9.9" # workspace version$/d' "$dir/Cargo.toml"
if grep -F -q 'version = "9.9.9" # workspace version' "$dir/Cargo.toml"; then echo "FAIL: missing workspace version fails (fixture edit did not take: workspace version line still in Cargo.toml)" >&2; failures=1; fi
plant_run "missing workspace version fails" fail "no single X.Y.Z [workspace.package] version found in Cargo.toml"

# An internal floor in table form fails closed: the script does not
# own that copy.
fixture_case "floor-table-form"
cat > "$dir/crates/buildcrab/Cargo.toml" <<'EOF'
[package]
name = "buildcrab"
version.workspace = true
edition.workspace = true

[dependencies.buildcrab-core]
version = "9.9.9"
path = "../buildcrab-core"
EOF
plant_run "table-form floor fails" fail "no single X.Y.Z internal dependency floors found"

# The floor keys in the other order still bump: the floor read is
# not anchored to `version` coming first.
fixture_case "floor-key-order"
sed_inplace 's/buildcrab-core = { version = "9.9.9", path = "..\/buildcrab-core" }/buildcrab-core = { path = "..\/buildcrab-core", version = "9.9.9" }/' "$dir/crates/buildcrab/Cargo.toml"
require_fixture_contains "floor key order passes" "$dir/crates/buildcrab/Cargo.toml" 'buildcrab-core = { path = "../buildcrab-core", version = "9.9.9" }' "swapped floor keys" || true
plant "$dir" "floor keys swapped"
run_pass "floor key order passes"

# A renamed internal dependency fails closed.
fixture_case "floor-renamed"
sed_inplace 's/buildcrab-core = { version = "9.9.9", path = "..\/buildcrab-core" }/core = { package = "buildcrab-core", version = "9.9.9", path = "..\/buildcrab-core" }/' "$dir/crates/buildcrab/Cargo.toml"
require_fixture_contains "renamed internal dependency fails" "$dir/crates/buildcrab/Cargo.toml" 'core = { package = "buildcrab-core"' "renamed floor" || true
plant_run "renamed internal dependency fails" fail "no single X.Y.Z internal dependency floors found"

# A [workspace.dependencies] floor beside the member floor is a
# second copy and fails closed.
fixture_case "floor-workspace-deps"
printf '\n[workspace.dependencies]\nbuildcrab-core = { version = "9.9.9", path = "crates/buildcrab-core" }\n' >> "$dir/Cargo.toml"
plant_run "workspace dependencies floor fails" fail "no single X.Y.Z internal dependency floors found"

# A second internal floor fails closed.
fixture_case "floor-second"
printf 'buildcrab = { version = "9.9.9", path = "../buildcrab" }\n' >> "$dir/crates/buildcrab-core/Cargo.toml"
plant_run "second internal floor fails" fail "no single X.Y.Z internal dependency floors found"

# The version only moves forward, and the argument is one X.Y.Z.
fixture_case "backward"
run_case "equal target fails" fail "$dir" "the version only moves forward" "9.9.9"
run_case "backward target fails" fail "$dir" "the version only moves forward" "9.9.8"
for bad in "v9.9.10" "9.9" "09.9.10" "9.9.10-rc1"; do
  run_case "invalid target $bad fails" fail "$dir" "usage:" "$bad"
done
rc=0
out="${TMP}/extra-arg.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 extra >"$out" 2>&1) || rc=$?
if [ "$rc" -eq 2 ] && grep -F -q "usage:" "$out"; then
  echo "ok: extra argument fails"
else
  echo "FAIL: extra argument (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# A dirty tree refuses before editing anything.
fixture_case "dirty"
printf 'uncommitted\n' >> "$dir/README.md"
rc=0
out="${TMP}/dirty.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && grep -F -q "refusing to bump: the tree has uncommitted changes" "$out" \
  && grep -F -q 'version = "9.9.9"' "$dir/Cargo.toml"; then
  echo "ok: dirty tree refuses"
else
  echo "FAIL: dirty tree (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# An untracked file hidden by status.showUntrackedFiles=no still
# refuses the bump, and the refusal preserves the file: the clean
# check forces untracked files visible, and rollback only touches
# what this run created or changed.
fixture_case "hidden-untracked"
printf 'pre-existing work\n' > "$dir/man/review-fixture.txt"
printf 'pre-existing work\n' > "$dir/completions/review-fixture.txt"
(cd "$dir" && git config status.showUntrackedFiles no)
rc=0
out="${TMP}/hidden-untracked.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.9 >"$out" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && grep -F -q "refusing to bump: the tree has uncommitted changes" "$out" \
  && [ -f "$dir/man/review-fixture.txt" ] && [ -f "$dir/completions/review-fixture.txt" ]; then
  echo "ok: hidden untracked files refuse and survive"
else
  echo "FAIL: hidden untracked files (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# A tracked edit hidden by skip-worktree refuses the bump and
# survives it.
fixture_case "hidden-tracked"
printf 'pre-existing work\n' >> "$dir/README.md"
(cd "$dir" && git update-index --skip-worktree README.md)
rc=0
out="${TMP}/hidden-tracked.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && grep -F -q "assume-unchanged or skip-worktree" "$out" \
  && grep -F -q 'pre-existing work' "$dir/README.md"; then
  echo "ok: hidden tracked edit refuses and survives"
else
  echo "FAIL: hidden tracked edit (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# A second internal floor in any form the owned-floor read cannot
# see fails closed: dotted keys, simple-string floors, quoted keys
# and a dotted prefix all carry a version copy beside the owned one.
fixture_case "floor-dotted"
printf '\n[dev-dependencies]\nbuildcrab-core.version = "9.9.9"\nbuildcrab-core.path = "../buildcrab-core"\n' >> "$dir/crates/buildcrab/Cargo.toml"
plant_run "dotted dev floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-workspace-simple"
printf '\n[workspace.dependencies]\nbuildcrab-core = "9.9.9"\n' >> "$dir/Cargo.toml"
plant_run "simple workspace floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-workspace-dotted"
printf '\n[workspace.dependencies]\nbuildcrab-core.version = "9.9.9"\nbuildcrab-core.path = "crates/buildcrab-core"\n' >> "$dir/Cargo.toml"
plant_run "dotted workspace floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-quoted"
printf '\n[dev-dependencies]\n"buildcrab-core" = { version = "9.9.9", path = "../buildcrab-core" }\n' >> "$dir/crates/buildcrab/Cargo.toml"
plant_run "quoted dev floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-simple-dev"
printf '\n[dev-dependencies]\nbuildcrab = "9.9.9"\n' >> "$dir/crates/buildcrab-core/Cargo.toml"
plant_run "simple dev floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-dotted-prefix"
sed_inplace 's/^edition.workspace = true$/edition.workspace = true\ndev-dependencies.buildcrab-core = { version = "9.9.9", path = "..\/buildcrab-core" }/' "$dir/crates/buildcrab/Cargo.toml"
require_fixture_contains "dotted-prefix dev floor fails" "$dir/crates/buildcrab/Cargo.toml" 'dev-dependencies.buildcrab-core = { version = "9.9.9"' "dotted-prefix floor" || true
plant_run "dotted-prefix dev floor fails" fail "no single X.Y.Z internal dependency floors found"

# A renamed internal dependency with a single-quoted package value
# fails closed the same way as the double-quoted form.
fixture_case "floor-renamed-single-quote"
printf "\n[dev-dependencies]\ncore = { package = 'buildcrab-core', version = \"9.9.9\", path = \"../buildcrab-core\" }\n" >> "$dir/crates/buildcrab/Cargo.toml"
plant_run "renamed single-quoted floor fails" fail "no single X.Y.Z internal dependency floors found"

# A second internal floor nested inside an inline table, a target
# table, a quoted dotted prefix or a patch table counts the same:
# the count comes from the parsed TOML, not a line shape.
fixture_case "floor-dev-inline"
printf '\n[package.metadata]\n' >> "$dir/crates/buildcrab/Cargo.toml"
sed_inplace 's/^\[dependencies\]$/dev-dependencies = { buildcrab-core = { version = "9.9.9", path = "..\/buildcrab-core" } }\n\n[dependencies]/' "$dir/crates/buildcrab/Cargo.toml"
require_fixture_contains "nested dev inline floor fails" "$dir/crates/buildcrab/Cargo.toml" 'dev-dependencies = { buildcrab-core = { version = "9.9.9"' "nested dev floor" || true
plant_run "nested dev inline floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-workspace-inline"
printf '\n[workspace.metadata]\ndependencies = { buildcrab-core = { version = "9.9.9", path = "crates/buildcrab-core" } }\n' >> "$dir/Cargo.toml"
plant_run "nested workspace inline floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-target-inline"
printf '\n[target."cfg(unix)".dev-dependencies]\nbuildcrab-core = { version = "9.9.9", path = "../buildcrab-core" }\n' >> "$dir/crates/buildcrab/Cargo.toml"
plant_run "target dev floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-quoted-prefix"
printf '"dev-dependencies"."buildcrab-core" = { version = "9.9.9", path = "../buildcrab-core" }\n' >> "$dir/crates/buildcrab/Cargo.toml"
plant_run "quoted-prefix dev floor fails" fail "no single X.Y.Z internal dependency floors found"

fixture_case "floor-patch-inline"
printf '\n[patch.crates-io]\nbuildcrab-core = { version = "9.9.9", path = "crates/buildcrab-core" }\n' >> "$dir/Cargo.toml"
plant_run "patch floor fails" fail "no single X.Y.Z internal dependency floors found"

# A stale copy in a release-surface filename fails, even with no
# copy in the content; a longer version in a filename passes, and
# an orphan asset filename carrying the old version is pruned
# rather than reported stale.
fixture_case "stale-filename"
printf '# notes\n' > "$dir/docs/buildcrab-9.9.9.md"
plant_run "stale filename fails" fail "old version 9.9.9 still appears in a filename:"

fixture_case "longer-filename"
printf '# notes\n' > "$dir/docs/buildcrab-19.9.9.md"
printf '.TH buildcrab-old 1 "" "buildcrab-old 9.9.9"\n' > "$dir/man/buildcrab-9.9.9.1"
plant "$dir" "longer filename and orphan asset"
run_pass "longer filename and pruned orphan pass"
if [ -e "$dir/man/buildcrab-9.9.9.1" ]; then
  echo "FAIL: orphan asset with the old version in its name was not pruned" >&2
  failures=1
else
  echo "ok: orphan asset pruned, not stale"
fi

# Ignored untracked files on the surfaces the script edits or
# prunes refuse the bump and survive it: the clean check cannot
# see them, and the rollback cannot restore them.
fixture_case "ignored-assets"
printf '*.local.1\n*.local\n' > "$dir/.gitignore"
plant "$dir" "ignore patterns"
printf 'pre-existing work\n' > "$dir/man/notes.local.1"
printf 'pre-existing work\n' > "$dir/completions/notes.local"
rc=0
out="${TMP}/ignored-assets.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && grep -F -q "ignored untracked files on version surfaces" "$out" \
  && [ -f "$dir/man/notes.local.1" ] && [ -f "$dir/completions/notes.local" ]; then
  echo "ok: ignored asset files refuse and survive"
else
  echo "FAIL: ignored asset files (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# Every edited surface, ignored and untracked, refuses and its
# content survives byte for byte.
# The edited surfaces, named once for the loops below.
edited_surfaces=(Cargo.toml crates/buildcrab/Cargo.toml
  crates/buildcrab-core/Cargo.toml crates/buildcrab-backends/Cargo.toml
  crates/buildcrab-scheduler/Cargo.toml Cargo.lock packaging/obs/_service)
for surface in "${edited_surfaces[@]}"; do
  fixture_case "ignored-surface-$(printf '%s' "$surface" | tr '/' '_')"
  printf '%s\n' "$surface" > "$dir/.gitignore"
  (cd "$dir" && git rm -q --cached "$surface" && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm "ignore surface")
  cp "$dir/$surface" "${TMP}/ignored-surface-before"
  rc=0
  out="${TMP}/ignored-surface.out"
  (cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
  if [ "$rc" -ne 0 ] && grep -F -q "ignored untracked files on version surfaces" "$out" \
    && cmp -s "$dir/$surface" "${TMP}/ignored-surface-before"; then
    echo "ok: ignored $surface refuses and survives"
  else
    echo "FAIL: ignored $surface (exit $rc)" >&2
    sed 's/^/  /' "$out" >&2
    failures=1
  fi
done

# A missing surface refuses with a clear diagnostic, not a raw
# tool error.
missing_case "missing lockfile fails" Cargo.lock
missing_case "missing member manifest fails" crates/buildcrab-core/Cargo.toml

# A symlinked asset is never written through, and a subdirectory
# under the flat asset directories refuses clearly; both survive.
fixture_case "symlink-asset"
printf 'outside work\n' > "${TMP}/symlink-target.txt"
cp "${TMP}/symlink-target.txt" "${TMP}/symlink-target-before.txt"
(cd "$dir" && git rm -q man/buildcrab.1 \
  && ln -s "${TMP}/symlink-target.txt" man/buildcrab.1 && git add -A \
  && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked man page")
rc=0
out="${TMP}/symlink-asset.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && grep -F -q "symlinked release surfaces" "$out" \
  && cmp -s "${TMP}/symlink-target.txt" "${TMP}/symlink-target-before.txt"; then
  echo "ok: symlinked asset refuses and target survives"
else
  echo "FAIL: symlinked asset (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# A symlinked surface is never written through; the link target
# and the link itself both survive the refusal unchanged.
for surface in "${edited_surfaces[@]}"; do
  fixture_case "symlink-surface-$(printf '%s' "$surface" | tr '/' '_')"
  target="${TMP}/symlink-target-$(printf '%s' "$surface" | tr '/' '_')"
  cp "$dir/$surface" "$target"
  cp "$target" "${target}.before"
  (cd "$dir" && git rm -q "$surface" && mkdir -p "$(dirname "$surface")" \
    && ln -s "$target" "$surface" && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked surface")
  rc=0
  out="${TMP}/symlink-surface.out"
  (cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
  if [ "$rc" -ne 0 ] && grep -F -q "$surface is missing or not a regular file" "$out" \
    && [ "$(readlink "$dir/$surface")" = "$target" ] \
    && cmp -s "$target" "${target}.before"; then
    echo "ok: symlinked $surface refuses and survives"
  else
    echo "FAIL: symlinked $surface (exit $rc)" >&2
    sed 's/^/  /' "$out" >&2
    failures=1
  fi
done

# A symlinked parent component is never written through either.
fixture_case "symlink-component"
mkdir -p "${TMP}/outside-crates"
cp -a "$dir/crates/buildcrab" "$dir/crates/buildcrab-core" \
  "$dir/crates/buildcrab-backends" "$dir/crates/buildcrab-scheduler" "${TMP}/outside-crates/"
(cd "$dir" && git rm -qr crates && ln -s "${TMP}/outside-crates" crates \
  && git add -A \
  && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked crates")
cp -a "${TMP}/outside-crates" "${TMP}/outside-crates-before"
rc=0
out="${TMP}/symlink-component.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && grep -F -q "crates is a symlink" "$out" \
  && diff -qr "${TMP}/outside-crates" "${TMP}/outside-crates-before" >/dev/null; then
  echo "ok: symlinked crates component refuses and survives"
else
  echo "FAIL: symlinked crates component (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# The packaging component likewise: never written through.
fixture_case "symlink-packaging"
mkdir -p "${TMP}/outside-packaging"
cp -a "$dir/packaging/obs" "${TMP}/outside-packaging/"
(cd "$dir" && git rm -qr packaging && ln -s "${TMP}/outside-packaging" packaging \
  && git add -A \
  && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked packaging")
cp "${TMP}/outside-packaging/obs/_service" "${TMP}/outside-packaging-before"
run_case "symlinked packaging fails" fail "$dir" "packaging is a symlink"
if ! cmp -s "${TMP}/outside-packaging/obs/_service" "${TMP}/outside-packaging-before"; then
  echo "FAIL: symlinked packaging target changed" >&2
  failures=1
fi

# A symlinked release surface evades git grep, so every scan
# entry refuses: none of these paths is a named surface or
# component, so only the scan catches them.
while IFS='|' read -r label path; do
  fixture_case "symlink-${label// /-}"
  outside="${TMP}/outside-${label// /-}"
  printf 'stale 9.9.9\n' > "$outside"
  cp "$outside" "${outside}.before"
  (cd "$dir" && git rm -qr --ignore-unmatch "$path" && ln -s "$outside" "$path" \
    && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked $label")
  run_case "symlinked $label fails" fail "$dir" "symlinked release surfaces"
  if ! cmp -s "$outside" "${outside}.before"; then
    echo "FAIL: symlinked $label target changed" >&2
    failures=1
  fi
done <<'CASES'
readme|README.md
docs|docs
packaging spec|packaging/obs/buildcrab.spec
completion|completions/buildcrab.bash
script|scripts/helper.sh
CASES

fixture_case "asset-subdir"
mkdir -p "$dir/completions/sub"
printf '# nested\n' > "$dir/completions/sub/file"
plant_run "asset subdirectory fails" fail "must hold only regular files"

# A generated subdirectory or symlink asset refuses the bump and
# rollback leaves the tree clean.
fixture_case "generated-subdir"
touch "$dir/.stub-subdir-asset"
plant_run "generated subdirectory asset fails" fail "must hold only regular files"

fixture_case "generated-symlink"
touch "$dir/.stub-symlink-asset"
plant_run "generated symlink asset fails" fail "must hold only regular files"

# The owned floor carrying an explicit package name is still one
# entry and bumps; an unparsable manifest refuses by name.
fixture_case "floor-package-named"
sed_inplace 's/buildcrab-core = { version/buildcrab-core = { package = "buildcrab-core", version/' "$dir/crates/buildcrab/Cargo.toml"
require_fixture_contains "package-named floor passes" "$dir/crates/buildcrab/Cargo.toml" 'buildcrab-core = { package = "buildcrab-core", version = "9.9.9"' "package-named floor" || true
plant "$dir" "package-named floor"
run_pass "package-named floor passes"

fixture_case "manifest-unparsable"
printf 'not = [valid\n' >> "$dir/crates/buildcrab-core/Cargo.toml"
plant_run "unparsable manifest fails" fail "cannot parse crates/buildcrab-core/Cargo.toml"

# A newly generated asset carrying the old version refuses: it is
# untracked, so the worktree asset check is what catches it.
for marker in new-stale-page new-stale-completion new-stale-filename; do
  fixture_case "generated-${marker}"
  touch "$dir/.stub-${marker}"
  plant_run "generated ${marker} fails" fail "old version 9.9.9 still appears in:"
done

# Rollback removes an ignored asset the generator created:
# preflight refused pre-existing ones, so it is this run's.
fixture_case "rollback-ignored-asset"
printf 'man/generated.local\n' > "$dir/.gitignore"
touch "$dir/.stub-ignored-asset"
printf 'Requires buildcrab v9.9.9.\n' >> "$dir/README.md"
plant_run "rollback ignored asset fails stale" fail
if [ -e "$dir/man/generated.local" ]; then
  echo "FAIL: rollback left the ignored generated asset" >&2
  failures=1
else
  echo "ok: rollback removes ignored generated asset"
fi

# The OBS `_service`: lagging synchronizes, rest fail closed.
service_case() { # NAME V1 V2 EXPECT DIAG
  fixture_case "$1"
  write_service "$dir/packaging/obs/_service" "$2" "$3"
  require_service_fixture "$1" "$dir/packaging/obs/_service" "$2" "$3" || return 0
  plant "$dir" "$1"
  run_case "$1" "$4" "$dir" "$5"
  if [ "$4" = pass ]; then
    assert_bumped "$dir"
  fi
}
service_case service-lagging 9.9.8 9.9.8 pass ""
# A stale copy of the lagging _service version fails, like the
# lagging floor/lock copies above.
fixture_case "service-lagging-stale"
write_service "$dir/packaging/obs/_service" 9.9.8 9.9.8
require_service_fixture service-lagging-stale \
  "$dir/packaging/obs/_service" 9.9.8 9.9.8 || true
printf 'pinned at 9.9.8\n' >> "$dir/README.md"
plant_run service-lagging-stale fail "old version 9.9.8 still appears in"
service_case service-ahead 9.9.10 9.9.10 fail "packaging/obs/_service srcdir 9.9.10 is ahead of the manifest version 9.9.9"
service_case service-ahead-of-target 9.9.11 9.9.11 fail "refusing to downgrade packaging/obs/_service srcdir from 9.9.11 to 9.9.10"
service_case service-mismatched 9.9.8 9.9.9 fail "no two matching X.Y.Z srcdir crate names in packaging/obs/_service (srcdir params=2, got '9.9.8 9.9.9')"
# service_extra_case NAME VENDOR AUDIT VENDOR_EXTRA
# AUDIT_EXTRA EXPECT DIAG — _service with extra lines.
service_extra_case() {
  fixture_case "$1"
  write_service "$dir/packaging/obs/_service" "$2" "$3" "$4" "$5"
  require_service_fixture "$1" "$dir/packaging/obs/_service" \
    "$2" "$3" "$4" "$5" || return 0
  plant "$dir" "$1"
  run_case "$1" "$6" "$dir" "$7"
  if [ "$6" = pass ]; then
    assert_bumped "$dir"
  fi
}
# Per-service, not file-wide: two vendor, no audit srcdir.
service_extra_case service-two-vendor 9.9.9 "" \
  '<param name="srcdir">buildcrab-9.9.9.crate</param>' "" fail \
  "packaging/obs/_service srcdirs are not one per service: cargo_vendor=2 cargo_audit=0"
# A third srcdir param is unowned, whatever it names/quoting.
service_extra_case service-extra-srcdir 9.9.9 9.9.9 "" \
  "<param name='srcdir'>other.tar.zst</param>" fail \
  "no two matching X.Y.Z srcdir crate names in packaging/obs/_service (srcdir params=3, got '9.9.9 9.9.9')"
# Whitespace variants of a third srcdir param are still
# srcdir params: each shape fails closed on its own.
variant_no=0
for variant in '<param  name="srcdir">other.tar.zst</param>' \
  '<param name = "srcdir">other.tar.zst</param>' \
  "<param name='srcdir' >other.tar.zst</param>" \
  '<param name="srcdir"/>'; do
  variant_no=$((variant_no + 1))
  service_extra_case "service-extra-srcdir-whitespace-${variant_no}" \
    9.9.9 9.9.9 "" "$variant" fail \
    "no two matching X.Y.Z srcdir crate names in packaging/obs/_service (srcdir params=3, got '9.9.9 9.9.9')"
done
# Lookalikes are not srcdir params: a srcdirs param and
# name="srcdir" in a comment must not inflate the count.
service_extra_case service-srcdir-lookalikes 9.9.9 9.9.9 \
  '<param name="srcdirs">other.tar.zst</param>' \
  '<!-- name="srcdir" -->' pass ""
# Owned srcdirs in a variant shape (single-quoted, whitespace
# around =) count as srcdir params but are not extracted: fail
# closed, with the element count in the diagnostic.
service_extra_case service-single-quoted-srcdirs "" "" \
  "<param name='srcdir'>buildcrab-9.9.9.crate</param>" \
  "<param name='srcdir'>buildcrab-9.9.9.crate</param>" fail \
  "no two matching X.Y.Z srcdir crate names in packaging/obs/_service (srcdir params=2, got '')"
service_extra_case service-whitespace-srcdirs "" "" \
  '<param name = "srcdir">buildcrab-9.9.9.crate</param>' \
  '<param name = "srcdir">buildcrab-9.9.9.crate</param>' fail \
  "no two matching X.Y.Z srcdir crate names in packaging/obs/_service (srcdir params=2, got '')"
# Minified single-line layout bumps like the pretty one: the
# same helper output with its newlines collapsed.
fixture_case "service-minified"
write_service "$dir/packaging/obs/_service" 9.9.9 9.9.9
require_service_fixture service-minified \
  "$dir/packaging/obs/_service" 9.9.9 9.9.9 || true
tr -d '\n' < "$dir/packaging/obs/_service" > "$dir/packaging/obs/_service.min"
printf '\n' >> "$dir/packaging/obs/_service.min"
mv "$dir/packaging/obs/_service.min" "$dir/packaging/obs/_service"
require_fixture_value service-minified \
  "$(grep -c . "$dir/packaging/obs/_service" || true)" "1" \
  "minified _service line count" || true
plant "$dir" minified
run_pass service-minified
missing_case "missing _service fails" packaging/obs/_service

# The real tree bumps clean to the next patch, asset set
# unchanged. Version derived from the tree, never written here.
# A new page/completion changes the stub's set and fails here
# until the stub learns it.
real_version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO_ROOT/Cargo.toml" | head -1)
IFS=. read -r real_major real_minor real_patch <<<"$real_version"
real_next="${real_major}.${real_minor}.$((10#$real_patch + 1))"

dir="${TMP}/real-tree"
make_real_tree "$dir"
assets_before=$(cd "$dir" && find man completions -type f | sort)
run_case "real tree bumps" pass "$dir" "" "$real_next"
assert_bumped "$dir" "$real_next"
assets_after=$(cd "$dir" && find man completions -type f | sort)
if [ "$assets_after" != "$assets_before" ]; then
  echo "FAIL: real-tree bump changed the generated asset set:" >&2
  printf 'before:\n%s\nafter:\n%s\n' "$assets_before" "$assets_after" >&2
  failures=1
else
  echo "ok: real tree generated asset set unchanged"
fi

# A stale copy of the real version planted in the real README fails
# the real bump.
dir="${TMP}/real-tree-stale"
make_real_tree "$dir"
printf 'pinned at %s\n' "$real_version" >> "$dir/README.md"
plant_run "real stale copy fails" fail "old version $real_version still appears in" "$real_next"

if [ "${failures}" -ne 0 ]; then
  echo "bump-version stale-check tests failed" >&2
  exit 1
fi
echo "all bump-version stale-check tests passed"
