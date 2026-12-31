#!/usr/bin/env bash
# Regression tests for scripts/bump-version.sh.
#
# [workspace.package] in Cargo.toml is the single source of the
# release version and every member manifest inherits it, so a bump
# moves that one line, the internal dependency floors in the
# buildcrab and buildcrab-backends manifests, the
# lock entries and
# the generated man pages and completions. A stale copy
# of any surface's old version on a release surface (root markdown,
# docs/, completions/, man/, scripts/) fails the bump, as does a
# binary hit (fail-closed); an unrelated version string that merely
# equals this repo's in source, tests or .github/ passes, and a
# longer version that merely contains the old one passes. A fail
# case must show the diagnostic for the branch it pins, and a
# passing bump must move every surface, so a no-op exit 0 cannot
# count as success. A failed bump leaves the tree clean. Each case
# runs the real script end to end in a scratch git repo with a stub
# `cargo` on PATH: the stub applies the workspace version already
# written to Cargo.toml to the lock entries and emits regenerated
# man pages and completions, so the script reaches the stale check
# without a network fetch or a real build. A floor or lock entry
# lagging the workspace version synchronizes; one ahead of the
# target refuses. A manifest carrying a literal version instead of
# inheriting, a missing workspace version, and an internal floor in
# a form the script does not own fail closed before any edit. The
# surfaces the script edits or prunes must be tracked regular
# files: an ignored untracked file there, a missing surface, or a
# symlinked or non-regular asset refuses before any edit and the
# pre-existing file survives. A release-surface filename carrying
# the old version fails the stale check; an orphan asset filename
# the prune removes does not.
#
# The fixtures use the synthetic version 9.9.9, not the repo's own:
# this file lives in the tree the real bump greps, so fixture
# literals at the repo's version would trip the real stale check on
# every bump. The last cases bump a copy of the real tree instead,
# deriving the current version from it: a synthetic fixture cannot
# prove the real docs and scripts carry no concrete copy.
#
# Run: bash scripts/bump-version-stale-check-test.sh
# (also run in the `test` job in .github/workflows/test.yml).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUMP="${SCRIPT_DIR}/bump-version.sh"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

failures=0

# Test double for cargo, used only inside the scratch repos below.
mkdir -p "${TMP}/bin"
cat > "${TMP}/bin/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
# Applies the [workspace.package] version already written to Cargo.toml to
# the lock entries (`update`), or emits regenerated man pages and
# completions (`run`). Anything else is a harness bug, not a bump.
set -euo pipefail
new="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml | head -1)"
case "$1" in
  update)
    tmp="$(mktemp)"
    sed -e '/^name = "buildcrab"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "buildcrab-core"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "buildcrab-backends"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "buildcrab-scheduler"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "xtask"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' Cargo.lock >"$tmp"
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

# make_fixture DIR — a scratch repo at workspace version 9.9.9 with
# the same surface shapes as the real tree.
make_fixture() {
  local dir="$1"
  mkdir -p "$dir/scripts" "$dir/man" "$dir/completions" "$dir/docs" \
    "$dir/crates/buildcrab" "$dir/crates/buildcrab-core" \
    "$dir/crates/buildcrab-backends" "$dir/crates/buildcrab-scheduler" \
    "$dir/xtask"
  cp "${BUMP}" "$dir/scripts/bump-version.sh"
  cat > "$dir/Cargo.toml" <<'EOF'
[workspace]
resolver = "3"
members = ["crates/buildcrab", "crates/buildcrab-backends", "crates/buildcrab-core", "crates/buildcrab-scheduler", "xtask"]

[workspace.package]
version = "9.9.9" # workspace version
edition = "2024"
EOF
  local member path
  for member in buildcrab buildcrab-core buildcrab-backends buildcrab-scheduler xtask; do
    path="crates/$member"; [ "$member" = xtask ] && path=xtask
    { printf '[package]\nname = "%s"\nversion.workspace = true\nedition.workspace = true\n' "$member"
      case "$member" in
        buildcrab) printf '\n[dependencies]\nbuildcrab-backends = { version = "9.9.9", path = "../buildcrab-backends" }\nbuildcrab-core = { version = "9.9.9", path = "../buildcrab-core" }\n' ;;
        buildcrab-backends) printf '\n[dependencies]\nbuildcrab-core = { version = "9.9.9", path = "../buildcrab-core" }\n' ;;
        buildcrab-scheduler) printf 'publish = false\n' ;;
        xtask) printf 'publish = false\n\n[dependencies]\nbuildcrab-core = { version = "9.9.9", path = "../crates/buildcrab-core" }\n' ;;
      esac
    } > "$dir/$path/Cargo.toml"
  done
  { printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n'
    for member in buildcrab buildcrab-core buildcrab-backends buildcrab-scheduler xtask; do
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
  printf '# buildcrab\n' > "$dir/README.md"
  printf '# design\n' > "$dir/docs/design.md"
  (cd "$dir" && git init -q -b main && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm fixture)
}

# plant DIR MSG — commit whatever the case changed in the fixture, so
# the script's clean-tree precondition holds and git grep sees it.
plant() {
  local dir="$1" msg="$2"
  (cd "$dir" && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm "$msg")
}

# make_real_tree DIR — a scratch repo holding a copy of this repo's
# tracked files as they stand, committed so the bump's clean-tree
# precondition holds and git grep sees exactly the real surfaces.
make_real_tree() {
  local dir="$1" file
  mkdir -p "$dir"
  (cd "$REPO_ROOT" && git ls-files -z) | while IFS= read -r -d '' file; do
    mkdir -p "$dir/$(dirname "$file")"
    cp "$REPO_ROOT/$file" "$dir/$file"
  done
  # The bump script under test, tracked or not: the real-tree cases
  # prove this script against the real surfaces.
  mkdir -p "$dir/scripts"
  cp "${BUMP}" "$dir/scripts/bump-version.sh"
  (cd "$dir" && git init -q -b main && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm real-tree)
}

# run_case NAME EXPECT DIR [DIAG] [TARGET] — run the real bump to
# TARGET (default 9.9.10, the fixture's next version) in the tree;
# EXPECT is pass (exit 0) or fail (exit nonzero). A fail case must
# show DIAG in the output (default: the generic stale diagnostic),
# so an unrelated fixture failure cannot count as success. A failed
# bump must also leave the tree clean: the restore is part of the
# contract.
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

# assert_bumped DIR [VERSION] — a successful bump moved every
# version surface: the workspace line, the floors, the lock
# entries and the man-page stamps, while the member manifests
# still inherit.
assert_bumped() {
  local dir="$1" version="${2:-9.9.10}"
  local manifest floor backends_floor core_floor locked core_locked backends_locked scheduler_locked xtask_locked xtask_floor
  manifest=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.toml" | head -1)
  floor=$(sed -n 's/^[[:space:]]*buildcrab-core[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/crates/buildcrab/Cargo.toml" | head -1)
  backends_floor=$(sed -n 's/^[[:space:]]*buildcrab-backends[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/crates/buildcrab/Cargo.toml" | head -1)
  core_floor=$(sed -n 's/^[[:space:]]*buildcrab-core[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/crates/buildcrab-backends/Cargo.toml" | head -1)
  locked=$(sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"buildcrab"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.lock" | head -1)
  core_locked=$(sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"buildcrab-core"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.lock" | head -1)
  backends_locked=$(sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"buildcrab-backends"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.lock" | head -1)
  scheduler_locked=$(sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"buildcrab-scheduler"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.lock" | head -1)
  xtask_locked=$(sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"xtask"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.lock" | head -1)
  xtask_floor=$(sed -n 's/^[[:space:]]*buildcrab-core[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/xtask/Cargo.toml" | head -1)
  if [ "$manifest" != "$version" ] || [ "$floor" != "$version" ] \
    || [ "$backends_floor" != "$version" ] || [ "$core_floor" != "$version" ] \
    || [ "$locked" != "$version" ] || [ "$core_locked" != "$version" ] \
    || [ "$backends_locked" != "$version" ] \
    || [ "$scheduler_locked" != "$version" ] \
    || [ "$xtask_locked" != "$version" ] || [ "$xtask_floor" != "$version" ]; then
    echo "FAIL: bumped versions wrong (Cargo.toml=$manifest floors=$floor/$backends_floor/$core_floor/$xtask_floor Cargo.lock=$locked/$backends_locked/$core_locked/$scheduler_locked/$xtask_locked, expected $version)" >&2
    failures=1
    return
  fi
  if ! grep -F -q 'version.workspace = true' "$dir/crates/buildcrab/Cargo.toml" \
    || ! grep -F -q 'version.workspace = true' "$dir/crates/buildcrab-core/Cargo.toml" \
    || ! grep -F -q 'version.workspace = true' "$dir/crates/buildcrab-backends/Cargo.toml" \
    || ! grep -F -q 'version.workspace = true' "$dir/crates/buildcrab-scheduler/Cargo.toml"; then
    echo "FAIL: a manifest stopped inheriting the workspace version" >&2
    failures=1
    return
  fi
  if ! grep -F -q "\"buildcrab $version\"" "$dir/man/buildcrab.1" \
    || ! grep -F -q "\"buildcrab-info $version\"" "$dir/man/buildcrab-info.1" \
    || ! grep -F -q "\"buildcrab-run $version\"" "$dir/man/buildcrab-run.1"; then
    echo "FAIL: man pages do not stamp $version" >&2
    failures=1
    return
  fi
  echo "ok: bumped surfaces carry $version"
}

# Clean bump: every surface moves, the trailing comment on the
# workspace line survives, and assets the generator no longer
# produces are pruned.
dir="${TMP}/clean"
make_fixture "$dir"
printf '.TH buildcrab-old 1 "" "buildcrab-old 9.9.9"\n' > "$dir/man/buildcrab-old.1"
printf '# stale\n' > "$dir/completions/buildcrab-old.bash"
printf '# stale\n' > "$dir/completions/.hidden-old"
printf '.TH hidden 1 "" "hidden 9.9.9"\n' > "$dir/man/.hidden-old.1"
printf '.TH other 5 "" "other 9.9.9"\n' > "$dir/man/buildcrab.5"
printf 'stale\n' > "$dir/man/notes.txt"
plant "$dir" "stale assets"
run_case "clean bump passes" pass "$dir"
assert_bumped "$dir"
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
for surface in README.md docs/design.md scripts/deploy.sh; do
  dir="${TMP}/stale-$(printf '%s' "$surface" | tr / -)"
  make_fixture "$dir"
  mkdir -p "$dir/$(dirname "$surface")"
  printf 'pinned at 9.9.9\n' >> "$dir/$surface"
  plant "$dir" "stale copy"
  run_case "stale copy in $surface fails" fail "$dir"
done

# A v-prefixed stale copy fails, including at the end of a sentence
# where a full stop follows the version; a longer version merely
# containing the old one is not a copy and passes.
dir="${TMP}/v-prefixed"
make_fixture "$dir"
printf 'release v9.9.9 is out\n' >> "$dir/README.md"
plant "$dir" "v-prefixed stale"
run_case "v-prefixed stale copy fails" fail "$dir"

dir="${TMP}/sentence-ending"
make_fixture "$dir"
printf 'Requires buildcrab v9.9.9.\n' >> "$dir/README.md"
plant "$dir" "sentence-ending stale"
run_case "sentence-ending stale copy fails" fail "$dir"

dir="${TMP}/longer-version"
make_fixture "$dir"
printf 'tool 19.9.9 and 9.9.90 and 9.9.9.1 are unrelated\n' >> "$dir/README.md"
plant "$dir" "longer versions"
run_case "longer versions containing the old pass" pass "$dir"
assert_bumped "$dir"

# A binary file carrying the old version fails closed.
dir="${TMP}/binary-hit"
make_fixture "$dir"
mkdir -p "$dir/docs/assets"
printf 'buildcrab 9.9.9\x00binary\n' > "$dir/docs/assets/blob.bin"
plant "$dir" "binary hit"
run_case "binary hit fails" fail "$dir" "old version 9.9.9 still appears in a binary file:"

# An unrelated version string that merely equals this repo's passes:
# source, tests and .github/ are not release surfaces.
dir="${TMP}/unrelated-equal"
make_fixture "$dir"
mkdir -p "$dir/crates/buildcrab/src" "$dir/crates/buildcrab/tests" "$dir/.github/workflows"
printf 'pub const TOOL: &str = "9.9.9";\n' > "$dir/crates/buildcrab/src/example.rs"
printf 'fixture version 9.9.9\n' > "$dir/crates/buildcrab/tests/example.txt"
printf 'uses: example/action@v9.9.9\n' > "$dir/.github/workflows/example.yml"
plant "$dir" "unrelated equal versions"
run_case "unrelated equal versions pass" pass "$dir"
assert_bumped "$dir"

# A floor lagging the workspace version synchronizes; a stale
# reference to the floor's old version fails.
dir="${TMP}/floor-lags"
make_fixture "$dir"
sed -i.bak 's/buildcrab-core = { version = "9.9.9"/buildcrab-core = { version = "9.9.8"/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "floor lags workspace"
run_case "lagging floor synchronizes" pass "$dir"
assert_bumped "$dir"

dir="${TMP}/floor-lags-stale"
make_fixture "$dir"
sed -i.bak 's/buildcrab-core = { version = "9.9.9"/buildcrab-core = { version = "9.9.8"/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
printf 'pinned at 9.9.8\n' >> "$dir/README.md"
plant "$dir" "floor lags with stale reference"
run_case "stale floor-old reference fails" fail "$dir" "old version 9.9.8 still appears in"

# A floor ahead of the target refuses instead of downgrading.
dir="${TMP}/floor-ahead"
make_fixture "$dir"
sed -i.bak 's/buildcrab-core = { version = "9.9.9"/buildcrab-core = { version = "9.9.11"/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "floor ahead of target"
run_case "floor ahead of target fails" fail "$dir" "refusing to downgrade crates/buildcrab/Cargo.toml buildcrab-core floor from 9.9.11 to 9.9.10"

# A lock entry lagging the workspace version synchronizes; a stale
# reference to its old version fails; one ahead refuses.
dir="${TMP}/lock-lags"
make_fixture "$dir"
sed -i.bak '/^name = "buildcrab-core"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "lock entry lags workspace"
run_case "lagging lock entry synchronizes" pass "$dir"
assert_bumped "$dir"

dir="${TMP}/lock-lags-stale"
make_fixture "$dir"
sed -i.bak '/^name = "buildcrab-core"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
printf 'pinned at 9.9.8\n' >> "$dir/README.md"
plant "$dir" "lock lags with stale reference"
run_case "stale lock-old reference fails" fail "$dir" "old version 9.9.8 still appears in"

dir="${TMP}/lock-ahead"
make_fixture "$dir"
sed -i.bak '/^name = "buildcrab"$/{n;s/^version = "9.9.9"/version = "9.9.11"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "lock entry ahead of target"
run_case "lock entry ahead of target fails" fail "$dir" "refusing to downgrade Cargo.lock buildcrab from 9.9.11 to 9.9.10"

# The backends floor and lock entry are surfaces of their own: a
# lagging backends floor synchronizes, one ahead refuses, and a
# lagging backends lock entry synchronizes.
dir="${TMP}/backends-floor-lags"
make_fixture "$dir"
sed -i.bak 's/buildcrab-core = { version = "9.9.9"/buildcrab-core = { version = "9.9.8"/' "$dir/crates/buildcrab-backends/Cargo.toml"
rm -f "$dir/crates/buildcrab-backends/Cargo.toml.bak"
plant "$dir" "backends floor lags workspace"
run_case "lagging backends floor synchronizes" pass "$dir"
assert_bumped "$dir"

dir="${TMP}/backends-floor-ahead"
make_fixture "$dir"
sed -i.bak 's/buildcrab-core = { version = "9.9.9"/buildcrab-core = { version = "9.9.11"/' "$dir/crates/buildcrab-backends/Cargo.toml"
rm -f "$dir/crates/buildcrab-backends/Cargo.toml.bak"
plant "$dir" "backends floor ahead of target"
run_case "backends floor ahead of target fails" fail "$dir" "refusing to downgrade crates/buildcrab-backends/Cargo.toml buildcrab-core floor from 9.9.11 to 9.9.10"

dir="${TMP}/backends-lock-lags"
make_fixture "$dir"
sed -i.bak '/^name = "buildcrab-backends"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "backends lock entry lags workspace"
run_case "lagging backends lock entry synchronizes" pass "$dir"
assert_bumped "$dir"

dir="${TMP}/backends-lock-ahead"
make_fixture "$dir"
sed -i.bak '/^name = "buildcrab-backends"$/{n;s/^version = "9.9.9"/version = "9.9.11"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "backends lock entry ahead of target"
run_case "backends lock entry ahead of target fails" fail "$dir" "refusing to downgrade Cargo.lock buildcrab-backends from 9.9.11 to 9.9.10"

# A backends manifest carrying a literal version, a missing backends
# manifest, and an extra internal floor in the backends manifest
# fail closed the same way as the other members.
dir="${TMP}/backends-member-literal"
make_fixture "$dir"
sed -i.bak 's/version\.workspace = true/version = "9.9.10"/' "$dir/crates/buildcrab-backends/Cargo.toml"
rm -f "$dir/crates/buildcrab-backends/Cargo.toml.bak"
plant "$dir" "backends member carries a literal version"
run_case "literal backends member version fails" fail "$dir" "crates/buildcrab-backends/Cargo.toml does not inherit the workspace version"

dir="${TMP}/missing-backends-manifest"
make_fixture "$dir"
(cd "$dir" && git rm -q crates/buildcrab-backends/Cargo.toml \
  && git -c user.name=test -c user.email=test@example.com commit -qm "no backends manifest")
run_case "missing backends manifest fails" fail "$dir" "refusing to bump: crates/buildcrab-backends/Cargo.toml is missing or not a regular file"

dir="${TMP}/backends-floor-extra"
make_fixture "$dir"
printf '\n[dev-dependencies]\nbuildcrab = "9.9.9"\n' >> "$dir/crates/buildcrab-backends/Cargo.toml"
plant "$dir" "extra internal floor in backends manifest"
run_case "extra backends internal floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

# The scheduler surfaces get the same direct coverage as the
# backends ones: a lagging scheduler lock entry synchronizes (and a
# stale reference to its old version fails), one ahead refuses, and
# a literal-version or missing scheduler manifest fails closed. An
# extra internal floor in the scheduler manifest fails with a
# diagnostic naming the observed count and every manifest checked,
# scheduler included, so the message points at the file that
# changed the count.
dir="${TMP}/scheduler-lock-lags"
make_fixture "$dir"
sed -i.bak '/^name = "buildcrab-scheduler"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "scheduler lock entry lags workspace"
run_case "lagging scheduler lock entry synchronizes" pass "$dir"
assert_bumped "$dir"

dir="${TMP}/scheduler-lock-lags-stale"
make_fixture "$dir"
sed -i.bak '/^name = "buildcrab-scheduler"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
printf 'pinned at 9.9.8\n' >> "$dir/README.md"
plant "$dir" "scheduler lock lags with stale reference"
run_case "stale scheduler lock-old reference fails" fail "$dir" "old version 9.9.8 still appears in"

dir="${TMP}/scheduler-lock-ahead"
make_fixture "$dir"
sed -i.bak '/^name = "buildcrab-scheduler"$/{n;s/^version = "9.9.9"/version = "9.9.11"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "scheduler lock entry ahead of target"
run_case "scheduler lock entry ahead of target fails" fail "$dir" "refusing to downgrade Cargo.lock buildcrab-scheduler from 9.9.11 to 9.9.10"

dir="${TMP}/scheduler-member-literal"
make_fixture "$dir"
sed -i.bak 's/version\.workspace = true/version = "9.9.10"/' "$dir/crates/buildcrab-scheduler/Cargo.toml"
rm -f "$dir/crates/buildcrab-scheduler/Cargo.toml.bak"
plant "$dir" "scheduler member carries a literal version"
run_case "literal scheduler member version fails" fail "$dir" "crates/buildcrab-scheduler/Cargo.toml does not inherit the workspace version"

dir="${TMP}/missing-scheduler-manifest"
make_fixture "$dir"
(cd "$dir" && git rm -q crates/buildcrab-scheduler/Cargo.toml \
  && git -c user.name=test -c user.email=test@example.com commit -qm "no scheduler manifest")
run_case "missing scheduler manifest fails" fail "$dir" "refusing to bump: crates/buildcrab-scheduler/Cargo.toml is missing or not a regular file"

dir="${TMP}/scheduler-floor-extra"
make_fixture "$dir"
printf '\n[dev-dependencies]\nbuildcrab = "9.9.9"\n' >> "$dir/crates/buildcrab-scheduler/Cargo.toml"
plant "$dir" "extra internal floor in scheduler manifest"
run_case "extra scheduler internal floor fails" fail "$dir" "internal entries=5, expected 4) in Cargo.toml, crates/buildcrab/Cargo.toml, crates/buildcrab-core/Cargo.toml, crates/buildcrab-backends/Cargo.toml and crates/buildcrab-scheduler/Cargo.toml and xtask/Cargo.toml"

# The buildcrab-backends floor in the buildcrab manifest is a
# surface of its own: lagging synchronizes, ahead refuses.
dir="${TMP}/backends-dep-floor-lags"
make_fixture "$dir"
sed -i.bak 's/buildcrab-backends = { version = "9.9.9"/buildcrab-backends = { version = "9.9.8"/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "backends floor lags workspace"
run_case "lagging backends dep floor synchronizes" pass "$dir"
assert_bumped "$dir"

dir="${TMP}/backends-dep-floor-ahead"
make_fixture "$dir"
sed -i.bak 's/buildcrab-backends = { version = "9.9.9"/buildcrab-backends = { version = "9.9.11"/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "backends floor ahead of target"
run_case "backends dep floor ahead of target fails" fail "$dir" "refusing to downgrade crates/buildcrab/Cargo.toml buildcrab-backends floor from 9.9.11 to 9.9.10"

# A member carrying a literal version instead of inheriting fails
# closed before any edit, even when it equals the target.
dir="${TMP}/member-literal"
make_fixture "$dir"
sed -i.bak 's/version\.workspace = true/version = "9.9.10"/' "$dir/crates/buildcrab-core/Cargo.toml"
rm -f "$dir/crates/buildcrab-core/Cargo.toml.bak"
plant "$dir" "member carries a literal version"
run_case "literal member version fails" fail "$dir" "crates/buildcrab-core/Cargo.toml does not inherit the workspace version"

# A missing workspace version fails closed.
dir="${TMP}/no-workspace-version"
make_fixture "$dir"
sed -i.bak '/^version = "9.9.9" # workspace version$/d' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "workspace version removed"
run_case "missing workspace version fails" fail "$dir" "no single X.Y.Z [workspace.package] version found in Cargo.toml"

# An internal floor in table form fails closed: the script does not
# own that copy.
dir="${TMP}/floor-table-form"
make_fixture "$dir"
cat > "$dir/crates/buildcrab/Cargo.toml" <<'EOF'
[package]
name = "buildcrab"
version.workspace = true
edition.workspace = true

[dependencies.buildcrab-core]
version = "9.9.9"
path = "../buildcrab-core"
EOF
plant "$dir" "floor in table form"
run_case "table-form floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

# The floor keys in the other order still bump: the floor read is
# not anchored to `version` coming first.
dir="${TMP}/floor-key-order"
make_fixture "$dir"
sed -i.bak 's/buildcrab-core = { version = "9.9.9", path = "..\/buildcrab-core" }/buildcrab-core = { path = "..\/buildcrab-core", version = "9.9.9" }/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "floor keys swapped"
run_case "floor key order passes" pass "$dir"
assert_bumped "$dir"

# A renamed internal dependency fails closed.
dir="${TMP}/floor-renamed"
make_fixture "$dir"
sed -i.bak 's/buildcrab-core = { version = "9.9.9", path = "..\/buildcrab-core" }/core = { package = "buildcrab-core", version = "9.9.9", path = "..\/buildcrab-core" }/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "renamed internal dependency"
run_case "renamed internal dependency fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

# A [workspace.dependencies] floor beside the member floor is a
# second copy and fails closed.
dir="${TMP}/floor-workspace-deps"
make_fixture "$dir"
printf '\n[workspace.dependencies]\nbuildcrab-core = { version = "9.9.9", path = "crates/buildcrab-core" }\n' >> "$dir/Cargo.toml"
plant "$dir" "workspace dependencies floor"
run_case "workspace dependencies floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

# A second internal floor fails closed.
dir="${TMP}/floor-second"
make_fixture "$dir"
printf 'buildcrab = { version = "9.9.9", path = "../buildcrab" }\n' >> "$dir/crates/buildcrab-core/Cargo.toml"
plant "$dir" "second internal floor"
run_case "second internal floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

# The version only moves forward, and the argument is one X.Y.Z.
dir="${TMP}/backward"
make_fixture "$dir"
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
dir="${TMP}/dirty"
make_fixture "$dir"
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
dir="${TMP}/hidden-untracked"
make_fixture "$dir"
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
dir="${TMP}/hidden-tracked"
make_fixture "$dir"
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
dir="${TMP}/floor-dotted"
make_fixture "$dir"
printf '\n[dev-dependencies]\nbuildcrab-core.version = "9.9.9"\nbuildcrab-core.path = "../buildcrab-core"\n' >> "$dir/crates/buildcrab/Cargo.toml"
plant "$dir" "dotted dev floor"
run_case "dotted dev floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-workspace-simple"
make_fixture "$dir"
printf '\n[workspace.dependencies]\nbuildcrab-core = "9.9.9"\n' >> "$dir/Cargo.toml"
plant "$dir" "simple workspace floor"
run_case "simple workspace floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-workspace-dotted"
make_fixture "$dir"
printf '\n[workspace.dependencies]\nbuildcrab-core.version = "9.9.9"\nbuildcrab-core.path = "crates/buildcrab-core"\n' >> "$dir/Cargo.toml"
plant "$dir" "dotted workspace floor"
run_case "dotted workspace floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-quoted"
make_fixture "$dir"
printf '\n[dev-dependencies]\n"buildcrab-core" = { version = "9.9.9", path = "../buildcrab-core" }\n' >> "$dir/crates/buildcrab/Cargo.toml"
plant "$dir" "quoted dev floor"
run_case "quoted dev floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-simple-dev"
make_fixture "$dir"
printf '\n[dev-dependencies]\nbuildcrab = "9.9.9"\n' >> "$dir/crates/buildcrab-core/Cargo.toml"
plant "$dir" "simple dev floor"
run_case "simple dev floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-dotted-prefix"
make_fixture "$dir"
sed -i.bak 's/^edition.workspace = true$/edition.workspace = true\ndev-dependencies.buildcrab-core = { version = "9.9.9", path = "..\/buildcrab-core" }/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "dotted-prefix dev floor"
run_case "dotted-prefix dev floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

# A renamed internal dependency with a single-quoted package value
# fails closed the same way as the double-quoted form.
dir="${TMP}/floor-renamed-single-quote"
make_fixture "$dir"
printf "\n[dev-dependencies]\ncore = { package = 'buildcrab-core', version = \"9.9.9\", path = \"../buildcrab-core\" }\n" >> "$dir/crates/buildcrab/Cargo.toml"
plant "$dir" "renamed dev floor, single-quoted package"
run_case "renamed single-quoted floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

# A second internal floor nested inside an inline table, a target
# table, a quoted dotted prefix or a patch table counts the same:
# the count comes from the parsed TOML, not a line shape.
dir="${TMP}/floor-dev-inline"
make_fixture "$dir"
printf '\n[package.metadata]\n' >> "$dir/crates/buildcrab/Cargo.toml"
sed -i.bak 's/^\[dependencies\]$/dev-dependencies = { buildcrab-core = { version = "9.9.9", path = "..\/buildcrab-core" } }\n\n[dependencies]/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "nested dev inline floor"
run_case "nested dev inline floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-workspace-inline"
make_fixture "$dir"
printf '\n[workspace.metadata]\ndependencies = { buildcrab-core = { version = "9.9.9", path = "crates/buildcrab-core" } }\n' >> "$dir/Cargo.toml"
plant "$dir" "nested workspace inline floor"
run_case "nested workspace inline floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-target-inline"
make_fixture "$dir"
printf '\n[target."cfg(unix)".dev-dependencies]\nbuildcrab-core = { version = "9.9.9", path = "../buildcrab-core" }\n' >> "$dir/crates/buildcrab/Cargo.toml"
plant "$dir" "target dev floor"
run_case "target dev floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-quoted-prefix"
make_fixture "$dir"
printf '"dev-dependencies"."buildcrab-core" = { version = "9.9.9", path = "../buildcrab-core" }\n' >> "$dir/crates/buildcrab/Cargo.toml"
plant "$dir" "quoted-prefix dev floor"
run_case "quoted-prefix dev floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

dir="${TMP}/floor-patch-inline"
make_fixture "$dir"
printf '\n[patch.crates-io]\nbuildcrab-core = { version = "9.9.9", path = "crates/buildcrab-core" }\n' >> "$dir/Cargo.toml"
plant "$dir" "patch floor"
run_case "patch floor fails" fail "$dir" "no single X.Y.Z internal dependency floors found"

# A stale copy in a release-surface filename fails, even with no
# copy in the content; a longer version in a filename passes, and
# an orphan asset filename carrying the old version is pruned
# rather than reported stale.
dir="${TMP}/stale-filename"
make_fixture "$dir"
printf '# notes\n' > "$dir/docs/buildcrab-9.9.9.md"
plant "$dir" "stale filename"
run_case "stale filename fails" fail "$dir" "old version 9.9.9 still appears in a filename:"

dir="${TMP}/longer-filename"
make_fixture "$dir"
printf '# notes\n' > "$dir/docs/buildcrab-19.9.9.md"
printf '.TH buildcrab-old 1 "" "buildcrab-old 9.9.9"\n' > "$dir/man/buildcrab-9.9.9.1"
plant "$dir" "longer filename and orphan asset"
run_case "longer filename and pruned orphan pass" pass "$dir"
assert_bumped "$dir"
if [ -e "$dir/man/buildcrab-9.9.9.1" ]; then
  echo "FAIL: orphan asset with the old version in its name was not pruned" >&2
  failures=1
else
  echo "ok: orphan asset pruned, not stale"
fi

# Ignored untracked files on the surfaces the script edits or
# prunes refuse the bump and survive it: the clean check cannot
# see them, and the rollback cannot restore them.
dir="${TMP}/ignored-assets"
make_fixture "$dir"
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
for surface in Cargo.toml crates/buildcrab/Cargo.toml \
  crates/buildcrab-core/Cargo.toml crates/buildcrab-backends/Cargo.toml \
  crates/buildcrab-scheduler/Cargo.toml Cargo.lock; do
  dir="${TMP}/ignored-surface-$(printf '%s' "$surface" | tr '/' '_')"
  make_fixture "$dir"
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
dir="${TMP}/missing-lock"
make_fixture "$dir"
(cd "$dir" && git rm -q Cargo.lock \
  && git -c user.name=test -c user.email=test@example.com commit -qm "no lock")
run_case "missing lockfile fails" fail "$dir" "refusing to bump: Cargo.lock is missing or not a regular file"

dir="${TMP}/missing-manifest"
make_fixture "$dir"
(cd "$dir" && git rm -q crates/buildcrab-core/Cargo.toml \
  && git -c user.name=test -c user.email=test@example.com commit -qm "no core manifest")
run_case "missing member manifest fails" fail "$dir" "refusing to bump: crates/buildcrab-core/Cargo.toml is missing or not a regular file"

# A symlinked asset is never written through, and a subdirectory
# under the flat asset directories refuses clearly; both survive.
dir="${TMP}/symlink-asset"
make_fixture "$dir"
printf 'outside work\n' > "${TMP}/symlink-target.txt"
(cd "$dir" && git rm -q man/buildcrab.1 \
  && ln -s "${TMP}/symlink-target.txt" man/buildcrab.1 && git add -A \
  && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked man page")
rc=0
out="${TMP}/symlink-asset.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && grep -F -q "symlinked release surfaces" "$out" \
  && grep -F -q 'outside work' "${TMP}/symlink-target.txt"; then
  echo "ok: symlinked asset refuses and target survives"
else
  echo "FAIL: symlinked asset (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# A symlinked surface is never written through; the link target
# and the link itself both survive the refusal unchanged.
for surface in Cargo.toml crates/buildcrab/Cargo.toml \
  crates/buildcrab-core/Cargo.toml crates/buildcrab-backends/Cargo.toml \
  crates/buildcrab-scheduler/Cargo.toml Cargo.lock; do
  dir="${TMP}/symlink-surface-$(printf '%s' "$surface" | tr '/' '_')"
  make_fixture "$dir"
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
dir="${TMP}/symlink-component"
make_fixture "$dir"
mkdir -p "${TMP}/outside-crates"
cp -a "$dir/crates/buildcrab" "$dir/crates/buildcrab-core" \
  "$dir/crates/buildcrab-backends" "$dir/crates/buildcrab-scheduler" "${TMP}/outside-crates/"
(cd "$dir" && git rm -qr crates && ln -s "${TMP}/outside-crates" crates \
  && git add -A \
  && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked crates")
rc=0
out="${TMP}/symlink-component.out"
(cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 >"$out" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && grep -F -q "crates is a symlink" "$out" \
  && grep -F -q 'version = "9.9.9"' "${TMP}/outside-crates/buildcrab/Cargo.toml"; then
  echo "ok: symlinked crates component refuses and survives"
else
  echo "FAIL: symlinked crates component (exit $rc)" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
fi

# A symlinked release surface evades git grep, so it refuses: the
# stale copy behind the link must not ride through a bump.
dir="${TMP}/symlink-readme"
make_fixture "$dir"
printf 'Requires buildcrab v9.9.9.\n' > "${TMP}/outside-readme.md"
(cd "$dir" && git rm -q README.md && ln -s "${TMP}/outside-readme.md" README.md \
  && git add -A \
  && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked readme")
run_case "symlinked README fails" fail "$dir" "symlinked release surfaces"

dir="${TMP}/symlink-docs"
make_fixture "$dir"
mkdir -p "${TMP}/outside-docs"
printf 'Requires buildcrab v9.9.9.\n' > "${TMP}/outside-docs/design.md"
(cd "$dir" && git rm -qr docs && ln -s "${TMP}/outside-docs" docs \
  && git add -A \
  && git -c user.name=test -c user.email=test@example.com commit -qm "symlinked docs")
run_case "symlinked docs fails" fail "$dir" "symlinked release surfaces"

dir="${TMP}/asset-subdir"
make_fixture "$dir"
mkdir -p "$dir/completions/sub"
printf '# nested\n' > "$dir/completions/sub/file"
plant "$dir" "nested completion"
run_case "asset subdirectory fails" fail "$dir" "must hold only regular files"

# A generated subdirectory or symlink asset refuses the bump and
# rollback leaves the tree clean.
dir="${TMP}/generated-subdir"
make_fixture "$dir"
touch "$dir/.stub-subdir-asset"
plant "$dir" "generated subdir marker"
run_case "generated subdirectory asset fails" fail "$dir" "must hold only regular files"

dir="${TMP}/generated-symlink"
make_fixture "$dir"
touch "$dir/.stub-symlink-asset"
plant "$dir" "generated symlink marker"
run_case "generated symlink asset fails" fail "$dir" "must hold only regular files"

# The owned floor carrying an explicit package name is still one
# entry and bumps; an unparsable manifest refuses by name.
dir="${TMP}/floor-package-named"
make_fixture "$dir"
sed -i.bak 's/buildcrab-core = { version/buildcrab-core = { package = "buildcrab-core", version/' "$dir/crates/buildcrab/Cargo.toml"
rm -f "$dir/crates/buildcrab/Cargo.toml.bak"
plant "$dir" "package-named floor"
run_case "package-named floor passes" pass "$dir"
assert_bumped "$dir"

dir="${TMP}/manifest-unparsable"
make_fixture "$dir"
printf 'not = [valid\n' >> "$dir/crates/buildcrab-core/Cargo.toml"
plant "$dir" "unparsable manifest"
run_case "unparsable manifest fails" fail "$dir" "cannot parse crates/buildcrab-core/Cargo.toml"

# A newly generated asset carrying the old version refuses: it is
# untracked, so the worktree asset check is what catches it.
for marker in new-stale-page new-stale-completion new-stale-filename; do
  dir="${TMP}/generated-${marker}"
  make_fixture "$dir"
  touch "$dir/.stub-${marker}"
  plant "$dir" "generated stale marker"
  run_case "generated ${marker} fails" fail "$dir" "old version 9.9.9 still appears in:"
done

# Rollback removes an ignored asset the generator created: the
# entry preflight refused pre-existing ignored files, so anything
# ignored under man/ at rollback was created by this run.
dir="${TMP}/rollback-ignored-asset"
make_fixture "$dir"
printf 'man/generated.local\n' > "$dir/.gitignore"
touch "$dir/.stub-ignored-asset"
printf 'Requires buildcrab v9.9.9.\n' >> "$dir/README.md"
plant "$dir" "ignored generated asset"
run_case "rollback ignored asset fails stale" fail "$dir"
if [ -e "$dir/man/generated.local" ]; then
  echo "FAIL: rollback left the ignored generated asset" >&2
  failures=1
else
  echo "ok: rollback removes ignored generated asset"
fi

# The real tree bumps clean: every surface moves to the next patch
# version and the generated asset set is unchanged. The current
# version is derived from the tree, never written here, so this
# case keeps proving the real surfaces at every version. The stub
# emits the current asset set; a new subcommand page or completion
# file changes the set and fails here until the stub learns it.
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
plant "$dir" "stale copy in real docs"
run_case "real stale copy fails" fail "$dir" "old version $real_version still appears in" "$real_next"

if [ "${failures}" -ne 0 ]; then
  echo "bump-version stale-check tests failed" >&2
  exit 1
fi
echo "all bump-version stale-check tests passed"
