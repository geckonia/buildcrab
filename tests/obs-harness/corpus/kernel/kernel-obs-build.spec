Name:           kernel-obs-build
Version:        1.0
Release:        1
Summary:        Fixture kernel-obs-build for the factory-i586 harness leg
License:        MIT
ExclusiveArch:  x86_64

%description
Fixture stub built in the kernel auxiliary project so a
built x86_64 binary exports to i586 under the stock
ExportFilter, the shape stock Factory gets from building
both arches in one project. Download-on-demand binaries
do not cross that filter, so the auxiliary download alone
provides no kernel-obs-build to the i586 resolution pool.
The harness worker builds in a chroot; no VM boots this.

%prep

%build

%install
mkdir -p %{buildroot}/boot
echo fixture > %{buildroot}/boot/vmlinuz-obs-build

%files
/boot/vmlinuz-obs-build
