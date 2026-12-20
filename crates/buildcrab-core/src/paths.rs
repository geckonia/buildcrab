//! Physical path resolution for overlap and containment decisions.
//!
//! Lexical normalization is not physical: `link/../root` names the
//! parent of the link target, not the lexical parent. Resolution
//! therefore walks components in order, resolving every symlink it
//! meets before applying a later `..`, and only the nonexistent
//! tail is carried lexically (it contains no symlinks by
//! construction, because every existing component was resolved).

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

const MAX_SYMLINK_DEPTH: usize = 40;

/// Resolve `path` to the physical location it names: absolute,
/// with symlinks in the existing prefix resolved and `..` applied
/// to the physical parent. A nonexistent tail is appended to the
/// resolved existing ancestor.
pub(crate) fn physical_path(path: &Path) -> io::Result<PathBuf> {
    physical_path_at_depth(path, 0)
}

fn physical_path_at_depth(path: &Path, depth: usize) -> io::Result<PathBuf> {
    if depth > MAX_SYMLINK_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many symlinks resolving path".to_owned(),
        ));
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(part) => {
                current.push(part);
                current = resolve_existing_component(current, depth)?;
            }
        }
    }
    if current.as_os_str().is_empty() {
        current.push("/");
    }
    Ok(current)
}

/// Resolve one just-appended component: a symlink is replaced by
/// its physical target (even when dangling), an existing path is
/// canonicalized, and a nonexistent component is carried as-is.
fn resolve_existing_component(current: PathBuf, depth: usize) -> io::Result<PathBuf> {
    let metadata = match fs::symlink_metadata(&current) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(current),
        Err(_) => return Ok(current),
    };
    if metadata.file_type().is_symlink() {
        let target = fs::read_link(&current)?;
        let joined = if target.is_absolute() {
            target
        } else {
            current
                .parent()
                .map(|parent| parent.join(&target))
                .unwrap_or(target)
        };
        return physical_path_at_depth(&joined, depth + 1);
    }
    match current.canonicalize() {
        Ok(canonical) => Ok(canonical),
        Err(_) => Ok(current),
    }
}

/// Whether two physical paths name the same location or one
/// contains the other.
pub(crate) fn overlaps(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

/// Whether `path` is strictly inside `ancestor` (both physical).
pub(crate) fn is_within(path: &Path, ancestor: &Path) -> bool {
    path != ancestor && path.starts_with(ancestor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonexistent_tail_resolves_against_existing_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let resolved = physical_path(&dir.path().join("no/such/dir")).unwrap();
        assert_eq!(
            resolved,
            dir.path().canonicalize().unwrap().join("no/such/dir")
        );
    }

    #[cfg(unix)]
    #[test]
    fn parent_dir_applies_to_symlink_target_not_lexical_parent() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let inner = real.join("inner");
        fs::create_dir_all(&inner).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&inner, &link).unwrap();
        // link/../sibling is real/sibling, not dir/sibling.
        let resolved = physical_path(&link.join("../sibling")).unwrap();
        assert_eq!(resolved, real.canonicalize().unwrap().join("sibling"));
        // A dangling symlink still resolves to its target location.
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("gone/deep"), &dangling).unwrap();
        let resolved = physical_path(&dangling.join("../other")).unwrap();
        assert_eq!(
            resolved,
            dir.path().canonicalize().unwrap().join("gone/other")
        );
    }
}
