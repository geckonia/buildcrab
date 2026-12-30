#!/usr/bin/env bash
# Move every release-version surface to a new version in one step.
#
# Usage: scripts/bump-version.sh X.Y.Z
#
# [workspace.package] in Cargo.toml is the single source of the
# release version; crates/buildcrab, crates/buildcrab-backends and
# crates/buildcrab-core inherit it with
# `version.workspace = true`, so the version surfaces are:
# that one workspace line, the internal path-dependency floors
# in crates/buildcrab/Cargo.toml (buildcrab-backends and
# buildcrab-core) and crates/buildcrab-backends/Cargo.toml
# (buildcrab-core), the buildcrab, buildcrab-backends and
# buildcrab-core entries in Cargo.lock, the OBS package `_service`
# under packaging/obs/ (it names the release tag in the tar_scm
# revision and the release tarball in the cargo_vendor/cargo_audit
# srcdirs), and the generated man pages and shell
# completions under man/ and completions/ (the man pages stamp the
# version in their `.TH` header). README.md, AGENTS.md and docs/
# carry no version copy. The stale check below is scoped to the
# release surfaces — the places this repo publishes its own version
# (root markdown, docs/, completions/, man/, packaging/ and
# scripts/) — and confirms no old version copy survives there; code, tests and CI
# configuration carry unrelated versions that can equal this repo's
# by coincidence, so they are not grepped for the old version. The
# script rewrites the manifest surfaces and regenerates the assets,
# then verifies the result, so a half-applied bump fails here rather
# than riding along in a version-bump PR. A manifest that stops
# inheriting the workspace version, or an internal dependency floor
# in a form this script does not own, fails closed before anything
# is edited: a literal version beside the workspace one is a second
# copy this script does not own. The surfaces the script edits or
# prunes must be tracked regular files in flat asset directories:
# an ignored untracked file there is invisible to the clean check
# yet would be overwritten, pruned or left edited by a rollback
# that cannot restore it, and a symlink would write through to its
# target.
set -euo pipefail

# No leading zeros: Cargo rejects them, and only after the tree is edited.
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

if [ "$#" -ne 1 ] || ! [[ "$1" =~ $semver ]]; then
  echo "usage: $0 X.Y.Z" >&2
  exit 2
fi
new="$1"

cd "$(git rev-parse --show-toplevel)"

# The tree must be clean before the bump, so the restore on failure
# below cannot discard unrelated work. Untracked files are forced
# visible: status.showUntrackedFiles=no must not hide pre-existing
# work from this check (or from the rollback's git clean).
if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
  echo "refusing to bump: the tree has uncommitted changes" >&2
  exit 1
fi
# Assume-unchanged and skip-worktree entries hide tracked edits from
# the status check the same way; refuse them rather than let the
# bump or its rollback overwrite the hidden work. `git ls-files -v`
# marks assume-unchanged with a lowercase letter and skip-worktree
# with S.
if grep -q '^[a-zS] ' <<<"$(git ls-files -v)"; then
  echo "refusing to bump: the tree has assume-unchanged or skip-worktree entries" >&2
  exit 1
fi
# Every surface the script reads, edits or prunes must have the
# shape it owns, checked before anything is edited: a missing
# surface gets a clear refusal instead of a raw tool error, and a
# symlinked or non-regular surface is never written through or
# pruned. The asset directories are flat; the generator produces
# only regular files directly under man/ and completions/.
for surface in Cargo.toml crates/buildcrab/Cargo.toml \
  crates/buildcrab-core/Cargo.toml crates/buildcrab-backends/Cargo.toml \
  Cargo.lock packaging/obs/_service; do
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
  crates/buildcrab-backends packaging packaging/obs; do
  if [ -L "$component" ]; then
    echo "refusing to bump: $component is a symlink" >&2
    exit 1
  fi
done
# A symlinked release surface evades the stale check (git grep does
# not follow it) and a symlinked asset directory component writes
# through; refuse every tracked symlink on the release surfaces.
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
# Ignored untracked files are invisible to the clean check above,
# but the bump overwrites and prunes under man/ and completions/
# and edits the manifests and the lockfile, and the rollback
# cannot restore a file git does not track. Refuse them on every
# surface the script touches, rather than delete or strand them.
ignored_surfaces=$(git ls-files --others --ignored --exclude-standard -- \
  Cargo.toml Cargo.lock crates/buildcrab/Cargo.toml \
  crates/buildcrab-core/Cargo.toml crates/buildcrab-backends/Cargo.toml \
  man completions packaging/obs/_service)
if [ -n "$ignored_surfaces" ]; then
  echo "refusing to bump: ignored untracked files on version surfaces:" >&2
  printf '%s\n' "$ignored_surfaces" >&2
  exit 1
fi

# One EXIT cleanup for the whole script: it removes every tempfile
# the script creates and, on any nonzero exit, restores the version
# surfaces. EXIT (not ERR) is what makes explicit `exit 1`
# validation failures restore too — ERR never fires for an explicit
# exit, so a post-edit drift/mismatch/stale failure would leave a
# dirty tree behind. Installed after the clean-tree precondition: a
# failure before this point has edited nothing, so there is nothing
# to restore.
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
    git checkout -- Cargo.toml 2>/dev/null || true
    git checkout -- crates/buildcrab/Cargo.toml 2>/dev/null || true
    git checkout -- crates/buildcrab-core/Cargo.toml 2>/dev/null || true
    git checkout -- crates/buildcrab-backends/Cargo.toml 2>/dev/null || true
    git checkout -- Cargo.lock 2>/dev/null || true
    git checkout -- packaging/obs/_service 2>/dev/null || true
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

# Tolerant [workspace.package] version read: spaces around `=` and a
# trailing comment are allowed. Every match is printed, not just the
# first: a duplicated version line is a second copy, and the caller
# refuses anything but exactly one.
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

# Internal dependency floors: exactly three entries in the workspace
# manifests may name a buildcrab crate as a dependency — the
# buildcrab-backends and buildcrab-core floors in
# crates/buildcrab/Cargo.toml and the buildcrab-core floor in
# crates/buildcrab-backends/Cargo.toml. The count is
# taken from the parsed TOML, so every form counts: table, dotted,
# quoted, simple-string, nested inline table, target-specific and
# renamed (package =) entries alike. Any second entry is a version
# copy this script does not own and fails closed below.
internal_dep_count() {
  python3 - Cargo.toml crates/buildcrab/Cargo.toml \
    crates/buildcrab-core/Cargo.toml \
    crates/buildcrab-backends/Cargo.toml <<'PYEOF'
import sys, tomllib
count = 0
def walk(node, counted=False):
    global count
    if isinstance(node, dict):
        if not counted and node.get("package") in (
            "buildcrab", "buildcrab-backends", "buildcrab-core"):
            count += 1
        for key, value in node.items():
            if key in ("buildcrab", "buildcrab-backends", "buildcrab-core") \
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

# Lock-entry version read, scoped to the exact package name so the
# buildcrab entry can never satisfy the buildcrab-core read or the
# reverse.
lock_version() {
  sed -n "/^[[:space:]]*name[[:space:]]*=[[:space:]]*\"$1\"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*/\1/p" Cargo.lock | head -1
}

old=$(workspace_version)
if [ "$(printf '%s' "$old" | grep -c . || true)" -ne 1 ] || ! [[ "$old" =~ $semver ]]; then
  echo "no single X.Y.Z [workspace.package] version found in Cargo.toml (got '$old')" >&2
  exit 1
fi
for manifest in crates/buildcrab/Cargo.toml crates/buildcrab-core/Cargo.toml \
  crates/buildcrab-backends/Cargo.toml; do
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
  echo "no single X.Y.Z internal dependency floors found in crates/buildcrab/Cargo.toml and crates/buildcrab-backends/Cargo.toml (got buildcrab-core='$floor_old' buildcrab-backends='$backends_floor_old' backends buildcrab-core='$core_floor_old' internal entries=$dep_count)" >&2
  exit 1
fi
locked_old=$(lock_version buildcrab)
core_locked_old=$(lock_version buildcrab-core)
backends_locked_old=$(lock_version buildcrab-backends)
if ! [[ "$locked_old" =~ $semver ]] || ! [[ "$core_locked_old" =~ $semver ]] \
  || ! [[ "$backends_locked_old" =~ $semver ]]; then
  echo "no X.Y.Z lock entries found in Cargo.lock (got buildcrab=$locked_old buildcrab-backends=$backends_locked_old buildcrab-core=$core_locked_old)" >&2
  exit 1
fi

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
# The OBS `_service` names the release tag and the release tarball,
# so it is a version surface too — rewritten, never edited by hand:
# the tar_scm revision and both srcdirs move to the new version.
# Its current version is read from the file itself, not from the
# manifest: the file is the source of truth for its own content.
# The pin tracks the manifest's release line — a _service ahead of
# the manifest is refused, never silently rewound; a lagging one
# synchronizes like the floors below.
service_old=$(sed -n 's/.*<param name="revision">v\([0-9][0-9.]*\)<\/param>.*/\1/p' packaging/obs/_service)
if [ "$(printf '%s' "$service_old" | grep -c . || true)" -ne 1 ] || ! [[ "$service_old" =~ $semver ]]; then
  echo "no single X.Y.Z tar_scm revision found in packaging/obs/_service (got '$service_old')" >&2
  exit 1
fi
if version_gt "$service_old" "$old"; then
  echo "refusing to rewind _service $service_old to $new: the _service only moves forward with the manifest (manifest is $old)" >&2
  exit 1
fi

# The floor and the lock entries move with the workspace version,
# but they can lag it when a workspace bump lands beside a floor or
# lockfile that has not moved yet. Synchronize each surface from its
# own current version; a surface already past the target would be a
# downgrade, so refuse before editing anything.
for surface in "crates/buildcrab/Cargo.toml buildcrab-core floor:$floor_old" \
  "crates/buildcrab/Cargo.toml buildcrab-backends floor:$backends_floor_old" \
  "crates/buildcrab-backends/Cargo.toml buildcrab-core floor:$core_floor_old" \
  "Cargo.lock buildcrab:$locked_old" "Cargo.lock buildcrab-core:$core_locked_old" \
  "Cargo.lock buildcrab-backends:$backends_locked_old"; do
  if version_gt "${surface##*:}" "$new"; then
    echo "refusing to downgrade ${surface%:*} from ${surface##*:} to $new" >&2
    exit 1
  fi
done

# In-place edit without GNU sed -i; `cat >` keeps the file's mode.
subst() { # sed-script file
  local tmp
  tmp=$(mktemp)
  # Registered with the script-wide EXIT cleanup, not a trap of its
  # own (which would replace it): a failure mid-call still removes
  # the tempfile, and so does any later failure.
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

edited=1
subst "/^\[workspace\.package\]/,/^\[/s/^\([[:space:]]*version[[:space:]]*=[[:space:]]*\)\"$old_re\"\(.*\)/\1\"$new\"\2/" Cargo.toml
subst "s/^\([[:space:]]*buildcrab-core[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*\)\"$floor_old_re\"/\1\"$new\"/" crates/buildcrab/Cargo.toml
subst "s/^\([[:space:]]*buildcrab-backends[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*\)\"$backends_floor_old_re\"/\1\"$new\"/" crates/buildcrab/Cargo.toml
subst "s/^\([[:space:]]*buildcrab-core[[:space:]]*=[[:space:]]*{[^}]*version[[:space:]]*=[[:space:]]*\)\"$core_floor_old_re\"/\1\"$new\"/" crates/buildcrab-backends/Cargo.toml
service_old_re=${service_old//./\\.}
subst "s|<param name=\"revision\">v$service_old_re</param>|<param name=\"revision\">v$new</param>|" packaging/obs/_service
# Anchored to the full srcdir param: a global tarball-name
# substitution could rewrite a non-srcdir occurrence (a header
# comment naming the tarball, say).
subst "s|<param name=\"srcdir\">buildcrab-$service_old_re\\.tar\\.zst</param>|<param name=\"srcdir\">buildcrab-$new.tar.zst</param>|g" packaging/obs/_service

# Updating only the workspace crates by name moves only their lock
# entries; dependencies stay put. Anything more (a newer cargo
# rewriting the lock format, say) is out of scope for a version bump.
cargo update -p buildcrab -p buildcrab-backends -p buildcrab-core --quiet
# Compare against HEAD, not the worktree: a staged pre-existing edit
# would otherwise evade the check. Each surface must move exactly its
# version line when it was not already at the target, and not at all
# when it was; anything more is out of scope for a bump.
diff_lines() {
  local lines
  lines=$(git diff HEAD --numstat -- "$1" | cut -f1-2)
  printf '%s' "${lines:-$(printf '0\t0')}"
}
expected_buildcrab_floors=0
[ "$floor_old" != "$new" ] && expected_buildcrab_floors=$((expected_buildcrab_floors + 1))
[ "$backends_floor_old" != "$new" ] && expected_buildcrab_floors=$((expected_buildcrab_floors + 1))
expected_core_floor=0
[ "$core_floor_old" != "$new" ] && expected_core_floor=1
expected_lock=0
[ "$locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
[ "$core_locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
[ "$backends_locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
toml_diff=$(diff_lines Cargo.toml)
buildcrab_toml_diff=$(diff_lines crates/buildcrab/Cargo.toml)
core_toml_diff=$(diff_lines crates/buildcrab-core/Cargo.toml)
backends_toml_diff=$(diff_lines crates/buildcrab-backends/Cargo.toml)
lock_diff=$(diff_lines Cargo.lock)
service_diff=$(diff_lines packaging/obs/_service)
expected_service=0
[ "$service_old" != "$new" ] && expected_service=3
# The core manifest carries no version copy, so it must not move at
# all; anything more is out of scope for a bump.
if [ "$toml_diff" != "$(printf '1\t1')" ] \
  || [ "$buildcrab_toml_diff" != "$(printf '%s\t%s' "$expected_buildcrab_floors" "$expected_buildcrab_floors")" ] \
  || [ "$core_toml_diff" != "$(printf '0\t0')" ] \
  || [ "$backends_toml_diff" != "$(printf '%s\t%s' "$expected_core_floor" "$expected_core_floor")" ] \
  || [ "$lock_diff" != "$(printf '%s\t%s' "$expected_lock" "$expected_lock")" ] \
  || [ "$service_diff" != "$(printf '%s\t%s' "$expected_service" "$expected_service")" ]; then
  echo "version surfaces changed beyond the version lines (Cargo.toml=$toml_diff crates/buildcrab/Cargo.toml=$buildcrab_toml_diff crates/buildcrab-backends/Cargo.toml=$backends_toml_diff crates/buildcrab-core/Cargo.toml=$core_toml_diff Cargo.lock=$lock_diff packaging/obs/_service=$service_diff):" >&2
  git diff HEAD -- Cargo.toml crates/buildcrab/Cargo.toml crates/buildcrab-core/Cargo.toml crates/buildcrab-backends/Cargo.toml Cargo.lock packaging/obs/_service >&2
  exit 1
fi

# The man pages stamp the version in their `.TH` header, so they are
# a version surface too — regenerated, never edited: the generator is
# the single source of truth for their content (the assets-drift
# step in the test job fails if the committed assets differ from a fresh generation).
# Generate into a fresh temp dir and copy the pages and completions
# over. This runs after the manifest edits, so the generator builds
# against the new version.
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
# The generated set must keep the flat regular-file shape the entry
# check required: a subdirectory or symlink from the generator is
# invisible to the prune and the tracked-only stale check.
non_regular=$(find man completions -mindepth 1 -maxdepth 1 ! -type f -print)
if [ -n "$non_regular" ]; then
  echo "refusing to bump: man/ and completions/ must hold only regular files:" >&2
  printf '%s\n' "$non_regular" >&2
  exit 1
fi

# Verify the workspace line, the floors and the lock entries carry
# the new version, every manifest still inherits it, and the
# regenerated man page stamps it. The stale check below covers the
# remaining release surfaces.
manifest=$(workspace_version)
floor=$(floor_version buildcrab-core crates/buildcrab/Cargo.toml)
backends_floor=$(floor_version buildcrab-backends crates/buildcrab/Cargo.toml)
core_floor=$(floor_version buildcrab-core crates/buildcrab-backends/Cargo.toml)
locked=$(lock_version buildcrab)
core_locked=$(lock_version buildcrab-core)
backends_locked=$(lock_version buildcrab-backends)
if [ "$manifest" != "$new" ] || [ "$floor" != "$new" ] \
  || [ "$backends_floor" != "$new" ] || [ "$core_floor" != "$new" ] \
  || [ "$locked" != "$new" ] || [ "$core_locked" != "$new" ] \
  || [ "$backends_locked" != "$new" ]; then
  echo "version mismatch after bump: Cargo.toml=$manifest floors=$floor/$backends_floor/$core_floor Cargo.lock=$locked/$backends_locked/$core_locked (expected $new)" >&2
  exit 1
fi
for manifest_file in crates/buildcrab/Cargo.toml crates/buildcrab-core/Cargo.toml \
  crates/buildcrab-backends/Cargo.toml; do
  if ! inherits_workspace_version "$manifest_file"; then
    echo "$manifest_file does not inherit the workspace version after the bump" >&2
    exit 1
  fi
done
if ! grep -F -q "\"buildcrab $new\"" man/buildcrab.1; then
  echo "man/buildcrab.1 does not stamp the new version $new" >&2
  exit 1
fi

# The `_service` must name the new tag and the new tarball in both
# srcdirs. Per-service anchored counts: each service block carries
# exactly one srcdir naming the new tarball — a file-wide count
# passes with two vendor srcdirs and zero audit entries. The file
# is split at service boundaries first so a minified layout still
# splits one service per line, and occurrences are counted with
# index, not grep -c, so two srcdirs on one line count as two.
service_revision=$(sed -n 's/.*<param name="revision">\(v[^<]*\)<\/param>.*/\1/p' packaging/obs/_service)
service_srcdir_count() { # service-name
  sed -e 's|<service |\n<service |g' -e 's|</service>|</service>\n|g' packaging/obs/_service \
    | awk -v name="$1" -v needle="<param name=\"srcdir\">buildcrab-$new.tar.zst</param>" '
      function count_occurrences(str, n,   c, i) {
        c = 0
        while ((i = index(str, n)) > 0) { c++; str = substr(str, i + length(n)) }
        return c
      }
      index($0, "<service name=\"" name "\"") > 0 { in_service = 1 }
      in_service { total += count_occurrences($0, needle) }
      in_service && index($0, "</service>") > 0 { in_service = 0 }
      END { print total + 0 }
    '
}
vendor_srcdirs=$(service_srcdir_count cargo_vendor)
audit_srcdirs=$(service_srcdir_count cargo_audit)
if [ "$service_revision" != "v$new" ] || [ "$vendor_srcdirs" != "1" ] || [ "$audit_srcdirs" != "1" ]; then
  echo "version mismatch in packaging/obs/_service: revision=$service_revision cargo_vendor srcdirs=$vendor_srcdirs cargo_audit srcdirs=$audit_srcdirs (expected v$new and 1 each)" >&2
  exit 1
fi

# Surfaces can start diverged from the workspace version, so there
# is no single old version: run the stale check for each distinct
# surface old, skipping a surface already at the target (its version
# is the new one, which the surfaces legitimately carry after the
# bump).
#
# The grep is scoped to the release surfaces (root markdown, docs/,
# completions/, man/, packaging/, scripts/): the places this repo publishes its
# own version. It is deliberately not repo-wide. Source, tests and
# .github/ carry unrelated version strings — a dependency pin, a
# fixture, an action version — that can equal this repo's version by
# coincidence, and grepping them would fail a bump on a string that
# is not a copy of this version at all. The manifests and Cargo.lock
# are verified directly above, and their other version strings are
# dependency versions, so they are not grepped either. The man pages
# and completions are in scope: regenerated above, they must not
# retain the old stamp.
check_stale_version() {
  local check_old="$1"
  local check_old_re=${check_old//./\\.}
  # git grep exits 1 on no match (clean) and 0 on a match (stale), but
  # 2-plus on a real error (bad pathspec, corrupt index): only exit 1
  # is tolerated, anything else fails loudly.
  stale_tmp=$(mktemp)
  stale_rc=0
  # The old version must match as a whole token, not a substring: a
  # plain -F search also matches longer versions that merely contain
  # it (a 10.x release contains the 0.x string). The ERE requires a
  # non-digit, non-dot (or a line edge) before it, so a v-prefixed or
  # quoted occurrence still matches while the longer one does not.
  # After it, a dot counts as a boundary only when no digit follows
  # the dot: a sentence-ending `vX.Y.Z.` is a stale copy, while
  # `X.Y.Z.1` is a longer version that merely contains the old one.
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
  # A release-surface filename can carry the old version with no
  # copy in the content (`docs/buildcrab-X.Y.Z.md`); git grep sees
  # content only, so the tracked filenames get the same whole-token
  # check. A filename the prune above already removed from the
  # worktree is gone, not stale, and is skipped.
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
  # Newly generated assets are untracked, so neither git check above
  # sees them; the flat regular files under man/ and completions/
  # get the same whole-token check on content and filename directly.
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
  "$core_locked_old" "$backends_locked_old" "$service_old"; do
  [ "$check_old" = "$new" ] && continue
  case "$seen_olds" in
    *" $check_old "*) continue ;;
  esac
  seen_olds="$seen_olds$check_old "
  check_stale_version "$check_old"
done
