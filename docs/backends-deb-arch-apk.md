# Deb, Arch, and apk backends

Contract for the backend slots in `crates/buildcrab/src/backends/`.
Declaration and build commands are implemented; engine wiring
(registration, root prep, cwd, artifact collection) is not yet,
and no format is claimed in `SUPPORTED_FORMATS` until its
dual-run corpus is clean.

One shape, mirroring rpm: narrow declaration through a
dedicated parser where a static declaration format exists, and
the distro's own build tool inside the engine-prepared root.
The engine owns isolation, dependency installation, and
artifact return. No shell recipe is parsed or evaluated.

| | Declaration | Build in prepared root | Artifacts |
|---|---|---|---|
| deb | `debian/control` via `deb822-lossless` crate (Apache-2.0) | `dpkg-buildpackage --build=any,all -us -uc` | parse `.changes` Files list, never glob |
| arch | `.SRCINFO` via official `alpm-srcinfo`/`alpm-types` (Apache-2.0 OR MIT) | `makepkg --noconfirm --log --holdver` | `PKGDEST/*.pkg.tar.zst`, cross-check split names |
| apk | none exists: `APKBUILD` is shell, no static form, no maintained parser crate — declaration is `Unsupported` | `abuild -r` (sources recipe, installs makedepends, indexes) | `$REPODEST/<repo>/<arch>/*.apk` + `APKINDEX.tar.gz` |

Apk is declaration-less: it needs a core declaration-less mode
(engine preps an Alpine root, `abuild -r` installs makedepends
and fetches distfiles inside it) before it can run in the
declare-first flow. That mode, and its network policy, is a
core interface decision; the slot does not pretend otherwise.

## Official clean-room wrappers

Debian `sbuild`, Arch devtools (`makechrootpkg`/`archbuild`),
and Alpine `abuild rootbld` are the official ways to build in
a clean root. They own root preparation themselves:

- `sbuild --chroot-mode=unshare` (mmdebstrap tarball, user
  namespaces, rootless on a Debian/Ubuntu host; schroot for
  cross/arch variants). No podman/docker mode.
- devtools: `mkarchroot` + `makechrootpkg` via
  `systemd-nspawn`; root always, Arch host, rolling root.
- `abuild rootbld`: bubblewrap chroot on an Alpine host;
  in a container it needs `--privileged` or a custom seccomp
  profile.

Nesting any of them inside the engine container duplicates
isolation and needs privileges that defeat it. They fit a
provider-owns-root execution mode (host process, no engine
container), which is a core interface addition, not a backend
build command. Until that mode exists, the prepared-root
delegation above is the supported path; it is the same shape
obs-build uses for Arch/apk recipes.

## Rejected

- obs-build: a whole alternative engine (Perl/shell, OBS
  metadata); reference only.
- nfpm/fpm/cargo-deb: staged-tree packagers, no source build,
  no build-dependency handling. Wrong layer.
- melange/apko: declarative YAML apk builds, Wolfi-first, no
  APKBUILD compatibility. A separate backend if melange
  recipes become a real input; never translate.
- pbuilder/cowbuilder: root-required, superseded by
  sbuild-unshare.
- debuild: wrapper layer; `dpkg-buildpackage` is the machine
  interface.

## Signing

Keys never enter the build root. Deb builds unsigned;
`.changes`/`.dsc` signing is the caller's step outside. Arch
signing is detached, post-build. `abuild` requires a key to
sign packages and index: use an ephemeral per-build key
generated inside the root, return its public key with the
artifacts, and re-sign with the real key after return. A
long-lived packager key is never injected.

Dependency declarations carry the plain package name plus the
relation verbatim as constraint; the distro tool (apt,
pacman) resolves alternatives, restrictions, and versions.
Toolchain metapackages (`build-essential`, `base-devel`) are
declared dependencies, once: a recipe-declared unconditional
entry covers the synthetic one. Declaration names are unique
— a repeated deb822 field, package paragraph, `.SRCINFO`
pkgname, or source-input name with a different origin is
refused rather than resolved first-wins, and the target
architecture must be a concrete arch/distro token, not
`any`/`all`/`noarch`. Build cwd: source root for deb (`.changes` lands in its
parent), recipe directory for arch/apk. The prepared root is
a target-architecture root; cross-building is unsupported.
Builds run as a non-root builder user (makepkg/abuild refuse
root).

The parser crates pull a large transitive tree (alpm-srcinfo
includes its PKGBUILD bridge, unused here); that is the price
of the official Arch parser and is stated, not hidden.
