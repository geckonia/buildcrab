#!/usr/bin/env bash
# Move every release-version surface to a new version in one step.
# Usage: scripts/bump-version.sh X.Y.Z
# [workspace.package] is the single source; every member inherits
# it. Surfaces: that line, internal dep floors, member Cargo.lock
# entries, generated man pages/completions, OBS `_service` srcdirs.
# Stale check: release surfaces. Fails closed before editing on
# any unowned shape; surfaces are tracked regular files, flat dirs.
set -euo pipefail

# No leading zeros: Cargo rejects them, and only after the tree is edited.
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

if [ "$#" -ne 1 ] || ! [[ "$1" =~ $semver ]]; then
  echo "usage: $0 X.Y.Z" >&2
  exit 2
fi
new="$1"

cd "$(git rev-parse --show-toplevel)"

# The tree must be clean, so restore-on-failure cannot discard
# unrelated work. Untracked files are forced visible:
# status.showUntrackedFiles=no must not hide pre-existing work.
if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
  echo "refusing to bump: the tree has uncommitted changes" >&2
  exit 1
fi
# Assume-unchanged/skip-worktree entries hide tracked edits the
# same way; refuse them. `git ls-files -v` marks assume-unchanged
# lowercase, skip-worktree S.
if grep -q '^[a-zS] ' <<<"$(git ls-files -v)"; then
  echo "refusing to bump: the tree has assume-unchanged or skip-worktree entries" >&2
  exit 1
fi
# Every surface must have the shape owned here, checked before
# editing: missing/symlinked/non-regular refuses, never written
# through. Asset dirs are flat regular files only.
surfaces=(Cargo.toml crates/buildcrab/Cargo.toml crates/buildcrab-core/Cargo.toml
  crates/buildcrab-backends/Cargo.toml crates/buildcrab-scheduler/Cargo.toml
  Cargo.lock packaging/obs/_service)
for surface in "${surfaces[@]}"; do
  if [ -L "$surface" ] || [ ! -f "$surface" ]; then
    echo "refusing to bump: $surface is missing or not a regular file" >&2
    exit 1
  fi
done
for asset_dir in man completions; do
  if [ -L "$asset_dir" ] || [ ! -d "$asset_dir" ]; then
    echo "refusing to bump: $asset_dir/ is missing or not a directory" >&2
    exit 1
  fi
done
for component in crates crates/buildcrab crates/buildcrab-core \
  crates/buildcrab-backends crates/buildcrab-scheduler packaging packaging/obs; do
  if [ -L "$component" ]; then
    echo "refusing to bump: $component is a symlink" >&2
    exit 1
  fi
done
# A symlinked release surface evades the stale check (git grep
# does not follow it); refuse every tracked surface symlink.
symlinked_surfaces=$(git ls-files -s -- ':(glob)*.md' docs completions man packaging scripts \
  | awk '$1 == "120000" { print $4 }')
if [ -n "$symlinked_surfaces" ]; then
  echo "refusing to bump: symlinked release surfaces:" >&2
  printf '%s\n' "$symlinked_surfaces" >&2
  exit 1
fi
non_regular=$(find man completions -mindepth 1 -maxdepth 1 ! -type f -print)
if [ -n "$non_regular" ]; then
  echo "refusing to bump: man/ and completions/ must hold only regular files:" >&2
  printf '%s\n' "$non_regular" >&2
  exit 1
fi
# Ignored untracked files evade the clean check and rollback
# cannot restore them: refuse them on every touched surface.
ignored_surfaces=$(git ls-files --others --ignored --exclude-standard -- \
  Cargo.toml Cargo.lock crates/buildcrab/Cargo.toml \
  crates/buildcrab-core/Cargo.toml crates/buildcrab-backends/Cargo.toml \
  crates/buildcrab-scheduler/Cargo.toml man completions packaging)
if [ -n "$ignored_surfaces" ]; then
  echo "refusing to bump: ignored untracked files on version surfaces:" >&2
  printf '%s\n' "$ignored_surfaces" >&2
  exit 1
fi

# One EXIT cleanup: removes tempfiles and, on nonzero exit,
# restores surfaces. EXIT (not ERR) covers explicit `exit 1`
# failures too. Installed after the clean-tree precondition.
subst_tmp=""
stale_tmp=""
gen_tmp=""
# Rollback touches only what this run changed: a failure before the
# first edit restores nothing, and the generated assets are restored
# only once generation has run.
edited=0
assets_touched=0
cleanup() {
  local rc=$?
  if [ -n "$subst_tmp" ]; then rm -f "$subst_tmp"; fi
  if [ -n "$stale_tmp" ]; then rm -f "$stale_tmp"; fi
  if [ -n "$gen_tmp" ]; then rm -rf "$gen_tmp"; fi
  if [ "$rc" -ne 0 ] && [ "$edited" -eq 1 ]; then
    # One file at a time: a single checkout naming a surface that is
    # not in the index (no Cargo.lock yet, say) restores neither.
    for surface in "${surfaces[@]}"; do
      git checkout -- "$surface" 2>/dev/null || true
    done
    if [ "$assets_touched" -eq 1 ]; then
      # The regenerated assets are restored the same way. The tree
      # was clean at entry (see the precondition above), so any
      # untracked file under man/ or completions/ was created by
      # this run and is removed with it.
      git checkout -- man/ 2>/dev/null || true
      git clean -fdx man/ 2>/dev/null || true
      git checkout -- completions/ 2>/dev/null || true
      git clean -fdx completions/ 2>/dev/null || true
    fi
  fi
}
trap cleanup EXIT

# Tolerant [workspace.package] read (spaces, trailing comment).
# Every match prints: a duplicated line is a second copy, and
# the caller refuses anything but exactly one.
workspace_version() {
  sed -n '/^\[workspace\.package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml
}

# A manifest inherits exactly when its [package] table carries one
# `version.workspace = true` and no literal `version = "..."` beside
# it.
inherits_workspace_version() {
  local file="$1" inherit literal
  inherit=$(sed -n '/^\[package\]/,/^\[/s/^[[:space:]]*version\.workspace[[:space:]]*=[[:space:]]*true[[:space:]]*\(#.*\)\{0,1\}$/yes/p' "$file" | grep -c . || true)
  literal=$(sed -n '/^\[package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$file" | grep -c . || true)
  [ "$inherit" -eq 1 ] && [ "$literal" -eq 0 ]
}

# Internal floors: exactly three entries across the manifests may
# name a buildcrab crate (two in crates/buildcrab, one in
# backends). Parsed TOML, so every entry form counts; any extra
# entry is an unowned version copy and fails closed.
internal_dep_count() {
  python3 - Cargo.toml crates/buildcrab/Cargo.toml \
    crates/buildcrab-core/Cargo.toml \
    crates/buildcrab-backends/Cargo.toml \
    crates/buildcrab-scheduler/Cargo.toml <<'PYEOF'
import sys, tomllib
count = 0
def walk(node, counted=False):
    global count
    if isinstance(node, dict):
        if not counted and node.get("package") in (
            "buildcrab", "buildcrab-backends", "buildcrab-core",
            "buildcrab-scheduler"):
            count += 1
        for key, value in node.items():
            if key in ("buildcrab", "buildcrab-backends", "buildcrab-core",
                    "buildcrab-scheduler") \
                    and isinstance(value, (dict, str)):
                count += 1
                walk(value, counted=True)
            else:
                walk(value)
    elif isinstance(node, list):
        for item in node:
            walk(item)
for path in sys.argv[1:]:
    try:
        with open(path, "rb") as fh:
            walk(tomllib.load(fh))
    except Exception as exc:
        print(f"refusing to bump: cannot parse {path}: {exc}", file=sys.stderr)
        sys.exit(1)
print(count)
PYEOF
}

floor_version() { # dependency manifest
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*/\1/p" \
    "$2"
}

# Lock-entry read, scoped to the exact package name so buildcrab
# and buildcrab-core can never satisfy each other's read.
lock_version() {
  sed -n "/^[[:space:]]*name[[:space:]]*=[[:space:]]*\"$1\"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*/\1/p" Cargo.lock | head -1
}

old=$(workspace_version)
if [ "$(printf '%s' "$old" | grep -c . || true)" -ne 1 ] || ! [[ "$old" =~ $semver ]]; then
  echo "no single X.Y.Z [workspace.package] version found in Cargo.toml (got '$old')" >&2
  exit 1
fi
for manifest in crates/buildcrab/Cargo.toml crates/buildcrab-core/Cargo.toml \
  crates/buildcrab-backends/Cargo.toml crates/buildcrab-scheduler/Cargo.toml; do
  if ! inherits_workspace_version "$manifest"; then
    echo "$manifest does not inherit the workspace version (expected version.workspace = true in [package], no literal version)" >&2
    exit 1
  fi
done
floor_old=$(floor_version buildcrab-core crates/buildcrab/Cargo.toml)
backends_floor_old=$(floor_version buildcrab-backends crates/buildcrab/Cargo.toml)
core_floor_old=$(floor_version buildcrab-core crates/buildcrab-backends/Cargo.toml)
dep_count=$(internal_dep_count)
if [ "$dep_count" -ne 3 ] \
  || [ "$(printf '%s' "$floor_old" | grep -c . || true)" -ne 1 ] \
  || ! [[ "$floor_old" =~ $semver ]] \
  || [ "$(printf '%s' "$backends_floor_old" | grep -c . || true)" -ne 1 ] \
  || [ "$(printf '%s' "$core_floor_old" | grep -c . || true)" -ne 1 ] \
  || ! [[ "$core_floor_old" =~ $semver ]] \
  || ! [[ "$backends_floor_old" =~ $semver ]]; then
  echo "no single X.Y.Z internal dependency floors found (internal entries=$dep_count, expected 3) in Cargo.toml, crates/buildcrab/Cargo.toml, crates/buildcrab-core/Cargo.toml, crates/buildcrab-backends/Cargo.toml and crates/buildcrab-scheduler/Cargo.toml (got buildcrab-core='$floor_old' buildcrab-backends='$backends_floor_old' backends buildcrab-core='$core_floor_old')" >&2
  exit 1
fi
locked_old=$(lock_version buildcrab)
core_locked_old=$(lock_version buildcrab-core)
backends_locked_old=$(lock_version buildcrab-backends)
scheduler_locked_old=$(lock_version buildcrab-scheduler)
if ! [[ "$locked_old" =~ $semver ]] || ! [[ "$core_locked_old" =~ $semver ]] \
  || ! [[ "$backends_locked_old" =~ $semver ]] \
  || ! [[ "$scheduler_locked_old" =~ $semver ]]; then
  echo "no X.Y.Z lock entries found in Cargo.lock (got buildcrab=$locked_old buildcrab-backends=$backends_locked_old buildcrab-core=$core_locked_old buildcrab-scheduler=$scheduler_locked_old)" >&2
  exit 1
fi

# One portable tag splitter for both srcdir reads (awk gsub, no GNU sed).
service_lines() { awk '{ gsub(/<service /, "\n<service "); gsub(/<\/service>/, "\n</service>\n"); gsub(/<param name="srcdir">/, "\n<param name=\"srcdir\">"); print }' packaging/obs/_service; }
# Per-service srcdir count: occurrences in the named block, not lines.
service_srcdir_count() { # service-name version
  service_lines \
    | awk -v name="$1" -v needle="<param name=\"srcdir\">buildcrab-$2.crate</param>" '
      function occ(str, n,   c, i) { c = 0; while ((i = index(str, n)) > 0) { c++; str = substr(str, i + length(n)) } return c }
      index($0, "<service name=\"" name "\"") > 0 { in_service = 1 }
      in_service { total += occ($0, needle) }
      in_service && index($0, "</service>") > 0 { in_service = 0 }
      END { print total + 0 }'
}
require_service_srcdirs() { # version diagnostic-prefix
  local vendor audit
  vendor=$(service_srcdir_count cargo_vendor "$1")
  audit=$(service_srcdir_count cargo_audit "$1")
  [ "$vendor" = 1 ] && [ "$audit" = 1 ] && return 0
  echo "$2: cargo_vendor=$vendor cargo_audit=$audit (expected 1 each naming buildcrab-$1.crate)" >&2; exit 1
}

# OBS `_service`: exactly two srcdir params, one per service,
# same X.Y.Z, or refuse; the param count catches extras.
service_srcdirs=$(service_lines \
  | sed -n 's/.*<param name="srcdir">buildcrab-\([0-9][0-9.]*\)\.crate<\/param>.*/\1/p')
# Exact srcdir param element only (either quote style, XML
# whitespace tolerated): lookalikes do not count, variants do.
srcdir_params=$(grep -o -E "<param[[:space:]]+name[[:space:]]*=[[:space:]]*(\"srcdir\"|'srcdir')([[:space:]]|/|>)" packaging/obs/_service | grep -c . || true)
service_old=$(printf '%s\n' "$service_srcdirs" | head -1)
if [ "$srcdir_params" -ne 2 ] \
  || [ "$(printf '%s' "$service_srcdirs" | grep -c . || true)" -ne 2 ] \
  || [ "$(printf '%s\n' "$service_srcdirs" | sort -u | grep -c . || true)" -ne 1 ] \
  || ! [[ "$service_old" =~ $semver ]]; then
  echo "no two matching X.Y.Z srcdir crate names in packaging/obs/_service (got '$(printf '%s' "$service_srcdirs" | tr '\n' ' ')')" >&2
  exit 1
fi
require_service_srcdirs "$service_old" "packaging/obs/_service srcdirs are not one per service"

# Numeric X.Y.Z comparison (10# keeps leading zeros decimal); portable,
# unlike sort -V. version_gt A B succeeds exactly when A > B.
version_gt() {
  local a1 a2 a3 b1 b2 b3
  IFS=. read -r a1 a2 a3 <<<"$1"
  IFS=. read -r b1 b2 b3 <<<"$2"
  if ((10#$a1 != 10#$b1)); then
    ((10#$a1 > 10#$b1))
  elif ((10#$a2 != 10#$b2)); then
    ((10#$a2 > 10#$b2))
  else
    ((10#$a3 > 10#$b3))
  fi
}
if ! version_gt "$new" "$old"; then
  echo "refusing to move $old to $new: the version only moves forward" >&2
  exit 1
fi
# Floors/lock entries can lag the workspace version: synchronize
# each surface from its own current version; one already past
# the target would downgrade, so refuse before editing.
for surface in "crates/buildcrab/Cargo.toml buildcrab-core floor:$floor_old" \
  "crates/buildcrab/Cargo.toml buildcrab-backends floor:$backends_floor_old" \
  "crates/buildcrab-backends/Cargo.toml buildcrab-core floor:$core_floor_old" \
  "Cargo.lock buildcrab:$locked_old" "Cargo.lock buildcrab-core:$core_locked_old" \
  "Cargo.lock buildcrab-backends:$backends_locked_old" \
  "Cargo.lock buildcrab-scheduler:$scheduler_locked_old" \
  "packaging/obs/_service srcdir:$service_old"; do
  if version_gt "${surface##*:}" "$new"; then
    echo "refusing to downgrade ${surface%:*} from ${surface##*:} to $new" >&2
    exit 1
  fi
done

# Ahead of the manifest, the `_service` names an unpublished crate.
if version_gt "$service_old" "$old"; then
  echo "refusing to bump: packaging/obs/_service srcdir $service_old is ahead of the manifest version $old" >&2
  exit 1
fi

# In-place edit without GNU sed -i; `cat >` keeps the file's mode.
subst() { # sed-script file
  local tmp
  tmp=$(mktemp)
  # Registered with the script-wide EXIT cleanup, not a trap of
  # its own (which would replace it).
  subst_tmp="$tmp"
  sed "$1" "$2" >"$tmp"
  cat "$tmp" >"$2"
  rm -f "$tmp"
  subst_tmp=""
}

old_re=${old//./\\.}
floor_old_re=${floor_old//./\\.}
backends_floor_old_re=${backends_floor_old//./\\.}
core_floor_old_re=${core_floor_old//./\\.}
service_old_re=${service_old//./\\.}

edited=1
subst "/^\[workspace\.package\]/,/^\[/s/^\([[:space:]]*version[[:space:]]*=[[:space:]]*\)\"$old_re\"\(.*\)/\1\"$new\"\2/" Cargo.toml
subst "s/^\([[:space:]]*buildcrab-core[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*\)\"$floor_old_re\"/\1\"$new\"/" crates/buildcrab/Cargo.toml
subst "s/^\([[:space:]]*buildcrab-backends[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*\)\"$backends_floor_old_re\"/\1\"$new\"/" crates/buildcrab/Cargo.toml
subst "s/^\([[:space:]]*buildcrab-core[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*\)\"$core_floor_old_re\"/\1\"$new\"/" crates/buildcrab-backends/Cargo.toml
# Anchored to the full srcdir param, never a bare crate name.
subst "s|<param name=\"srcdir\">buildcrab-$service_old_re\\.crate</param>|<param name=\"srcdir\">buildcrab-$new.crate</param>|g" packaging/obs/_service

# Updating only the workspace crates moves only their lock
# entries; anything more is out of scope for a bump.
cargo update -p buildcrab -p buildcrab-backends -p buildcrab-core \
  -p buildcrab-scheduler --quiet
# Compare against HEAD, not the worktree (a staged edit would
# evade it): each surface moves exactly its version lines, or
# not at all when already at target. _service counts changed
# lines, as minified srcdirs share one.
diff_lines() {
  local lines
  lines=$(git diff HEAD --numstat -- "$1" | cut -f1-2)
  printf '%s' "${lines:-$(printf '0\t0')}"
}
expected_buildcrab_floors=0
for v in "$floor_old" "$backends_floor_old"; do
  [ "$v" != "$new" ] && expected_buildcrab_floors=$((expected_buildcrab_floors + 1))
done
expected_core_floor=0
[ "$core_floor_old" != "$new" ] && expected_core_floor=1
expected_lock=0
for v in "$locked_old" "$core_locked_old" "$backends_locked_old" "$scheduler_locked_old"; do
  [ "$v" != "$new" ] && expected_lock=$((expected_lock + 1))
done
toml_diff=$(diff_lines Cargo.toml)
buildcrab_toml_diff=$(diff_lines crates/buildcrab/Cargo.toml)
core_toml_diff=$(diff_lines crates/buildcrab-core/Cargo.toml)
backends_toml_diff=$(diff_lines crates/buildcrab-backends/Cargo.toml)
scheduler_toml_diff=$(diff_lines crates/buildcrab-scheduler/Cargo.toml)
lock_diff=$(diff_lines Cargo.lock)
expected_service=0
[ "$service_old" != "$new" ] && expected_service=$(grep -c -F "<param name=\"srcdir\">buildcrab-$new.crate</param>" packaging/obs/_service || true)
service_diff=$(diff_lines packaging/obs/_service)
# The core manifest carries no version copy, so it must not move at
# all; anything more is out of scope for a bump.
if [ "$toml_diff" != "$(printf '1\t1')" ] \
  || [ "$buildcrab_toml_diff" != "$(printf '%s\t%s' "$expected_buildcrab_floors" "$expected_buildcrab_floors")" ] \
  || [ "$core_toml_diff" != "$(printf '0\t0')" ] \
  || [ "$backends_toml_diff" != "$(printf '%s\t%s' "$expected_core_floor" "$expected_core_floor")" ] \
  || [ "$scheduler_toml_diff" != "$(printf '0\t0')" ] \
  || [ "$lock_diff" != "$(printf '%s\t%s' "$expected_lock" "$expected_lock")" ] \
  || [ "$service_diff" != "$(printf '%s\t%s' "$expected_service" "$expected_service")" ]; then
  echo "version surfaces changed beyond the version lines (Cargo.toml=$toml_diff crates/buildcrab/Cargo.toml=$buildcrab_toml_diff crates/buildcrab-backends/Cargo.toml=$backends_toml_diff crates/buildcrab-core/Cargo.toml=$core_toml_diff crates/buildcrab-scheduler/Cargo.toml=$scheduler_toml_diff Cargo.lock=$lock_diff packaging/obs/_service=$service_diff):" >&2
  git diff HEAD -- Cargo.toml crates/buildcrab/Cargo.toml crates/buildcrab-core/Cargo.toml crates/buildcrab-backends/Cargo.toml crates/buildcrab-scheduler/Cargo.toml Cargo.lock packaging/obs/_service >&2
  exit 1
fi

# Man pages stamp the version: regenerated, never edited, after
# the manifest edits so the generator builds the new version.
gen_tmp=$(mktemp -d)
cargo run --locked --quiet --features gen --bin buildcrab-gen -- "$gen_tmp"
assets_touched=1
cp -a "$gen_tmp"/man/. man/
cp -a "$gen_tmp"/completions/. completions/
# Prune assets the generator no longer produces: a removed command
# leaves no orphan page or completion behind, dotfiles included.
for asset_dir in man completions; do
  while IFS= read -r -d '' asset; do
    [ -f "$gen_tmp/$asset_dir/$(basename "$asset")" ] || rm -f "$asset"
  done < <(find "$asset_dir" -mindepth 1 -maxdepth 1 -type f -print0)
done
# The generated set must stay flat regular files: a subdir or
# symlink is invisible to prune and the tracked stale check.
non_regular=$(find man completions -mindepth 1 -maxdepth 1 ! -type f -print)
if [ -n "$non_regular" ]; then
  echo "refusing to bump: man/ and completions/ must hold only regular files:" >&2
  printf '%s\n' "$non_regular" >&2
  exit 1
fi

# Verify every surface carries the new version and manifests
# still inherit it; the stale check covers the rest.
manifest=$(workspace_version)
floor=$(floor_version buildcrab-core crates/buildcrab/Cargo.toml)
backends_floor=$(floor_version buildcrab-backends crates/buildcrab/Cargo.toml)
core_floor=$(floor_version buildcrab-core crates/buildcrab-backends/Cargo.toml)
locked=$(lock_version buildcrab)
core_locked=$(lock_version buildcrab-core)
backends_locked=$(lock_version buildcrab-backends)
scheduler_locked=$(lock_version buildcrab-scheduler)
if [ "$manifest" != "$new" ] || [ "$floor" != "$new" ] \
  || [ "$backends_floor" != "$new" ] || [ "$core_floor" != "$new" ] \
  || [ "$locked" != "$new" ] || [ "$core_locked" != "$new" ] \
  || [ "$backends_locked" != "$new" ] \
  || [ "$scheduler_locked" != "$new" ]; then
  echo "version mismatch after bump: Cargo.toml=$manifest floors=$floor/$backends_floor/$core_floor Cargo.lock=$locked/$backends_locked/$core_locked/$scheduler_locked (expected $new)" >&2
  exit 1
fi
for manifest_file in crates/buildcrab/Cargo.toml crates/buildcrab-core/Cargo.toml \
  crates/buildcrab-backends/Cargo.toml crates/buildcrab-scheduler/Cargo.toml; do
  if ! inherits_workspace_version "$manifest_file"; then
    echo "$manifest_file does not inherit the workspace version after the bump" >&2
    exit 1
  fi
done
if ! grep -F -q "\"buildcrab $new\"" man/buildcrab.1; then
  echo "man/buildcrab.1 does not stamp the new version $new" >&2
  exit 1
fi
require_service_srcdirs "$new" "packaging/obs/_service srcdirs do not both name buildcrab-$new.crate"

# Surfaces can start diverged: stale-check each distinct old.
# Scope is the release surfaces (root markdown, docs/,
# completions/, man/, packaging/, scripts/) — where this repo
# publishes its own version. Source, tests, .github/, manifests
# and Cargo.lock carry unrelated or directly-verified versions,
# so grepping them would fail on strings that are not copies.
check_stale_version() {
  local check_old="$1"
  local check_old_re=${check_old//./\\.}
  # git grep exits 1 on no match (clean) and 0 on a match (stale), but
  # 2-plus on a real error (bad pathspec, corrupt index): only exit 1
  # is tolerated, anything else fails loudly.
  stale_tmp=$(mktemp)
  stale_rc=0
  # Whole-token match: a longer version containing the old one
  # is not a copy; a sentence-ending `vX.Y.Z.` is.
  git grep -E -n "(^|[^0-9.])$check_old_re([^0-9.]|\.([^0-9]|$)|$)" -- ':(glob)*.md' docs completions man packaging scripts >"$stale_tmp" || stale_rc=$?
  if [ "$stale_rc" -gt 1 ]; then
    echo "stale-version check failed (git grep exit $stale_rc)" >&2
    exit 1
  fi
  if [ -s "$stale_tmp" ]; then
    # A binary hit reports only `Binary file <path> matches`, with no
    # line to filter: it cannot be exonerated, so it fails closed.
    binary_rc=0
    grep -q '^Binary file .* matches$' "$stale_tmp" || binary_rc=$?
    if [ "$binary_rc" -gt 1 ]; then
      echo "stale-version check failed (grep exit $binary_rc)" >&2
      exit 1
    fi
    if [ "$binary_rc" -eq 0 ]; then
      echo "old version $check_old still appears in a binary file:" >&2
      grep '^Binary file .* matches$' "$stale_tmp" >&2
      exit 1
    fi
    echo "old version $check_old still appears in:" >&2
    cut -d: -f1 "$stale_tmp" | uniq >&2
    exit 1
  fi
  # A filename can carry the old version with no content copy;
  # tracked filenames get the same whole-token check. A pruned
  # filename is gone, not stale, and is skipped.
  git ls-files -z -- ':(glob)*.md' docs completions man packaging scripts >"$stale_tmp"
  local filename filename_re stale_name=0
  filename_re="(^|[^0-9.])$check_old_re([^0-9.]|\.([^0-9]|$)|$)"
  while IFS= read -r -d '' filename; do
    if [ ! -e "$filename" ] && [ ! -L "$filename" ]; then
      continue
    fi
    if [[ "$filename" =~ $filename_re ]]; then
      if [ "$stale_name" -eq 0 ]; then
        echo "old version $check_old still appears in a filename:" >&2
      fi
      printf '%s\n' "$filename" >&2
      stale_name=1
    fi
  done <"$stale_tmp"
  if [ "$stale_name" -ne 0 ]; then
    exit 1
  fi
  # Newly generated assets are untracked, so neither git check
  # sees them; check their content and filename directly.
  local asset stale_asset=0
  while IFS= read -r -d '' asset; do
    if [[ "$asset" =~ $filename_re ]] \
      || grep -q -E "(^|[^0-9.])$check_old_re([^0-9.]|\.([^0-9]|$)|$)" "$asset"; then
      if [ "$stale_asset" -eq 0 ]; then
        echo "old version $check_old still appears in:" >&2
      fi
      printf '%s\n' "$asset" >&2
      stale_asset=1
    fi
  done < <(find man completions -mindepth 1 -maxdepth 1 -type f -print0)
  if [ "$stale_asset" -ne 0 ]; then
    exit 1
  fi
  rm -f "$stale_tmp"
  stale_tmp=""
}
seen_olds=" "
for check_old in "$old" "$floor_old" "$backends_floor_old" "$core_floor_old" "$locked_old" \
  "$core_locked_old" "$backends_locked_old" "$scheduler_locked_old" "$service_old"; do
  [ "$check_old" = "$new" ] && continue
  case "$seen_olds" in
    *" $check_old "*) continue ;;
  esac
  seen_olds="$seen_olds$check_old "
  check_stale_version "$check_old"
done
