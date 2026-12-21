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
pub fn physical_path(path: &Path) -> io::Result<PathBuf> {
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
    // A nonexistent or inaccessible component is carried as-is;
    // only an existing symlink is replaced by its target.
    let metadata = match fs::symlink_metadata(&current) {
        Ok(metadata) => metadata,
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

/// Metadata of `path` as named: the final component is never
/// followed, even when the spelling ends in separators or dot
/// components (`link/`, `link/.`), which make
/// `fs::symlink_metadata` follow a final directory link on
/// Unix. Rebuilding from components drops exactly that
/// trailing spelling; intermediate components keep their
/// physical meaning, so `link/../root` still names the
/// directory beside the link target. Guards that refuse a
/// symlinked named root check through this, never through
/// `fs::symlink_metadata` on the caller's spelling.
pub fn named_symlink_metadata(path: &Path) -> io::Result<fs::Metadata> {
    let mut named = PathBuf::new();
    for component in path.components() {
        named.push(component.as_os_str());
    }
    fs::symlink_metadata(named)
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
    fn named_metadata_never_follows_final_link_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir_all(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        for suffix in ["", "/", "//", "/.", "/./", "/./."] {
            let named = PathBuf::from(format!("{}{suffix}", link.display()));
            let metadata = named_symlink_metadata(&named).unwrap();
            assert!(
                metadata.file_type().is_symlink(),
                "spelling {named:?} followed the link"
            );
        }
        // A real directory keeps its identity in every spelling,
        // and a final `..` still names the physical parent.
        for suffix in ["", "/", "/."] {
            let named = PathBuf::from(format!("{}{suffix}", target.display()));
            let metadata = named_symlink_metadata(&named).unwrap();
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        }
        let parent = named_symlink_metadata(&link.join("..")).unwrap();
        assert!(parent.is_dir() && !parent.file_type().is_symlink());
        // Absence stays absence in every spelling.
        let absent = PathBuf::from(format!("{}/", dir.path().join("gone").display()));
        assert_eq!(
            named_symlink_metadata(&absent).unwrap_err().kind(),
            io::ErrorKind::NotFound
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

    #[cfg(unix)]
    #[test]
    fn symlink_depth_boundary_and_loop() {
        let dir = tempfile::tempdir().unwrap();
        // Canonicalize once: a symlinked temp prefix (macOS
        // /var) would otherwise spend one depth hop itself.
        let root = dir.path().canonicalize().unwrap();
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        // A chain of exactly MAX_SYMLINK_DEPTH links resolves;
        // one more link crosses the limit. This pins the
        // boundary itself, not just that some limit exists.
        let mut next = target.clone();
        for index in (0..MAX_SYMLINK_DEPTH).rev() {
            let link = root.join(format!("link{index}"));
            std::os::unix::fs::symlink(&next, &link).unwrap();
            next = link;
        }
        assert_eq!(
            physical_path(&next).unwrap(),
            target.canonicalize().unwrap()
        );
        let extra = root.join("extra");
        std::os::unix::fs::symlink(&next, &extra).unwrap();
        assert_eq!(
            physical_path(&extra).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // A loop hits the same limit instead of recursing
        // forever: depth must advance on every hop.
        let a = root.join("a");
        let b = root.join("b");
        std::os::unix::fs::symlink(&b, &a).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        assert_eq!(
            physical_path(&a).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn overlaps_and_is_within_are_strictness_exact() {
        let root = Path::new("/root");
        let child = Path::new("/root/child");
        let sibling = Path::new("/rootish");
        assert!(overlaps(root, root));
        assert!(overlaps(root, child));
        assert!(overlaps(child, root));
        assert!(!overlaps(root, sibling));
        assert!(!overlaps(sibling, root));
        assert!(is_within(child, root));
        assert!(!is_within(root, root));
        assert!(!is_within(root, child));
        assert!(!is_within(sibling, root));
    }
}
