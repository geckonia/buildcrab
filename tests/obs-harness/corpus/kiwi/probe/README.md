# Kiwi corpus probe

Corpus fixtures for the kiwi dual-run leg, in the smoke/full
shape the other backends use: `buildcrab-hello` (oem image,
arch-filtered EFI packages), `buildcrab-extra` (primary oem
among iso, build-type and delete/uninstall package sets),
`buildcrab-failing` (oem image with no kernel or bootloader
package), and `buildcrab-unresolvable` (image package no
repository provides). The backend unit tests declare every
fixture, so the shapes stay modelled; the harness legs
consume them and no entry is claimed.

Stock shape, probed with the installed obs-build parser
(`Build::Kiwi::show`, deps and imagetype fields) on each
fixture for x86_64 and aarch64:

- Package `arch` filters judge the wanted platform:
  hello deps carry `grub2-x86_64-efi` for x86_64 and
  `grub2-arm64-efi` for aarch64, never both.
- Stock deps add virtuals beside the bootstrap/image
  packages: `kiwi-image:<type>` (schema 5.6 and later),
  `kiwi-filesystem:ext4`, and
  `kiwi-packagemanager:zypper`. The engine declaration
  carries the same virtuals for its chosen type.
- Stock collects every type and ignores build-type,
  delete, and uninstall package sets for the scheduler
  pool: extra deps carry `kiwi-image:iso` and
  `kiwi-image:oem` with imagetype `iso oem`, and not
  `isolinux`. Kiwi-ng still installs the matching
  build-type set and deletes the delete/uninstall sets,
  so those packages (`grub2`, `vim`, `nano` in extra)
  also sit in the image set or the stock build fails
  with no provider for them. The engine builds one
  `--type`, so it declares the primary type's virtuals
  and the matching build-type set only; unbuilt types
  contribute no virtuals: intentional divergence from
  stock, stated here and in the design; the comparator
  artifact shape is #185.
- The oem image set carries `dracut` and
  `dracut-kiwi-oem-repart`: kiwi-ng refuses the oem
  type without the repart module package in the image
  list, and without `dracut` itself the initrd system
  is not implemented in the image root. With both,
  stock kiwi-ng builds the hello image root and
  creates `buildcrab-hello.x86_64-1.0.0.raw`, the
  modelled artifact name shape, then fails at
  `losetup` in the rootless harness venue, which has
  no usable loop device (#271). Failing reaches the
  same venue failure; unresolvable is scheduler
  unresolvable naming its missing package. No clean
  dual-run report exists yet, so no artifact suffix
  set beyond the observed `.raw` name, sidecar, or
  bundle meta is observed evidence.

Every fixture carries the one modelled repository
shape, `<repository type="rpm-md"><source
path="obsrepositories:/"/></repository>`: the scheduler
expands that pseudo-url to the project repository
search path for the kiwi image pool, and without it the
pool is empty and every image package is unresolvable
however the project path and download-on-demand pool
are provisioned. The engine accepts exactly that shape
and passes `--ignore-repos-used-for-build` so kiwi-ng
never fetches the pseudo-url; every other repository
shape refuses by name. The scheduler dispatches the
job with repeated `--kiwi-parameter` values carrying
the kiwi-ng repository wiring (`--ignore-repos`, then
`--add-repo dir:///./repos/<project>/<repository>`
with `--add-repotype rpm-md` and `--add-repoprio`
1, 2, ... for the project and auxiliary
repositories); the adapter judges that sequence whole
and the plan carries it to kiwi-ng in the stock
`build-recipe-kiwi` translation shape
(`--ignore-repos-used-for-build` once, one
`--add-repo <source>,rpm-md,,<priority>` per repository
after `--target-dir`), any other kiwi
parameter refusing by name. Container postprocess is
modelled for the docker/oci types in stock
`postprocess_kiwi_containers` shape: the bundle
container archive uncompresses
(`.docker.tar.xz`/`.oci.tar.xz` to `.docker.tar`/
`.oci.tar`, `.sha256` regenerated beside the
uncompressed name when the compressed sidecar
exists) and `<stem>.docker.containerinfo`/
`<stem>.oci.containerinfo` is written in stock
`Build::Kiwi::showcontainerinfo` shape, probed
against the installed obs-build parser (sorted keys,
three-space indent; name, first-preferences version,
release, `OBS-Milestone`/`OBS-Imagerepo` fields,
disturl/buildtime, archive file). Stock silently
removes an empty/failed containerinfo and succeeds
with no archive at all; the modelled step fails
closed instead, a deliberate divergence. Container
SBOM from the saved archive stays refused (#234).

The corpus legs are wired: the kiwi backend in
`corpus.sh` (smoke/full tiers, projects, recipe, package
files, tumbleweed x86_64 and factory-aarch64 aarch64
variants; the real tier pins the upstream
kiwi-descriptions Tumbleweed container description),
`corpus/kiwi.conf` with the auxiliary Tumbleweed project
per leg (the aarch64 auxiliary carrying the ports
repository identity) pathing the reduced config whose
top-level `kiwi-image:oem`/`iso` substitutes resolve the
stock virtuals, fixture provisioning, and comparator
wiring that digest-compares image artifacts in the
modelled stock shape: <image>.<arch>-<version>[-Build<release>]
with the primary suffixes, tar bundles, .sha256
sidecars, and bundle meta (modern kiwi-ng result
bundle channel/packages/verified/milestone, legacy
-<imgtype> meta fallback)
stock build-recipe-kiwi collects. The -Build stamp
drops only as the arm verified _buildenv release, a
sidecar must pair with its primary digest, success
requires a primary artifact, and any unmodelled name
diffs instead of normalizing. Stock kiwi writes no
Wrote or deliberate-failure marker, so the log judges
by started/building/finished and result. The kiwi
buildinfo carries the same package once as a
`noinstall` image-pool bdep and once as a
`preinstall`/`notmeta` build-root bdep; both entries
are modelled evidence, an exact repeat is not. The
reduced auxiliary config defines `%qemu_tools` for
the fixture arch ahead of the `kiwi-image:iso`
Substitute referencing it, as the source config's
`%ifarch` does; the reduction drops that conditional.
The aarch64 leg's dual-run evidence is the same
prep-evidence shape as x86_64: differences report, no
entry is claimed. Left for the claiming change: a
loop-capable venue (#271), then a clean full-tier
dual-run against stock obs-build observing that
shape; the scheduler `--kiwi-parameter` wiring the
engine arm refused on is modelled, so the arms can
compare, claimed or not. The claimed entry, README status, and
integration status move only with that report.
