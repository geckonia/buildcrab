# Kiwi corpus probe

Corpus fixtures for the kiwi dual-run leg, in the smoke/full
shape the other backends use: `buildcrab-hello` (oem image,
arch-filtered EFI packages), `buildcrab-extra` (primary oem
among iso, build-type and delete/uninstall package sets),
`buildcrab-failing` (oem image with no kernel or bootloader
package), and `buildcrab-unresolvable` (image package no
repository provides). The backend unit tests declare every
fixture, so the shapes stay modelled; no harness leg consumes
them yet and no entry is claimed.

Stock shape, probed with the installed obs-build parser
(`Build::Kiwi::show`, deps and imagetype fields) on each
fixture for x86_64 and aarch64:

- Package `arch` filters judge the wanted platform:
  hello deps carry `grub2-x86_64-efi` for x86_64 and
  `grub2-arm64-efi` for aarch64, never both.
- Stock deps add virtuals the engine declaration does not
  carry: `kiwi-image:<type>`, `kiwi-filesystem:ext4`, and
  `kiwi-packagemanager:zypper` beside the bootstrap/image
  packages. The dual-run leg must judge whether the
  scheduler-resolved closure covers the engine plan or the
  declaration grows the virtuals.
- Stock collects every type and ignores build-type,
  delete, and uninstall package sets: extra deps carry
  `kiwi-image:iso` and `kiwi-image:oem` with imagetype
  `iso oem`, and neither `grub2` nor `isolinux`. The
  engine declares the primary type and the matching
  build-type set only.
- Failing and unresolvable parse clean in stock; their
  expected results (kiwi-ng failure, scheduler
  unresolvable) are leg assertions to prove, not probe
  results. Hello carries a kernel and EFI packages as the
  smallest plausible bootable oem set; whether kiwi-ng
  completes it is likewise leg evidence, not assumed here.

Wiring left for the claiming change: the kiwi backend in
`corpus.sh` (tiers, project, recipe, package files,
variant), `corpus/kiwi.conf`, fixture provisioning, the
comparator artifact shape for kiwi images, and a clean
full-tier dual-run against stock obs-build. The claimed
entry, README status, and integration status move only
with that report.
