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
  delete, and uninstall package sets: extra deps carry
  `kiwi-image:iso` and `kiwi-image:oem` with imagetype
  `iso oem`, and neither `grub2` nor `isolinux`. The
  engine builds one `--type`, so it declares the primary
  type's virtuals and the matching build-type set only;
  unbuilt types contribute no virtuals: intentional
  divergence from stock, stated here and in the design;
  the comparator artifact shape is #185.
- Failing and unresolvable parse clean in stock; their
  expected results (kiwi-ng failure, scheduler
  unresolvable) are leg assertions to prove, not probe
  results. Hello carries a kernel and EFI packages as the
  smallest plausible bootable oem set; whether kiwi-ng
  completes it is likewise leg evidence, not assumed here.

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
shape refuses by name.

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
by started/building/finished and result. The aarch64
leg's dual-run evidence is the same prep-evidence
shape as x86_64: differences report, no entry is
claimed. Left for the claiming change: a clean
full-tier dual-run against stock obs-build observing
that shape. The claimed entry, README status, and
integration status move only with that report.
