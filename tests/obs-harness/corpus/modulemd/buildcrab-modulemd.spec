Name:           buildcrab-modulemd
Version:        1.0
Release:        1
Summary:        Modulemd sidecar corpus package for the buildcrab OBS harness
License:        MIT
BuildArch:      noarch

%description
Exercises the modulemd sidecar end to end: the
_modulemd.yaml beside this spec stamps into
OTHER/_modulemd.yaml with the built NEVRAs, the package
licenses, and the disturl component ref.

%prep
%build
%install
mkdir -p %{buildroot}/usr/share/doc/%{name}
printf "buildcrab modulemd\n" > %{buildroot}/usr/share/doc/%{name}/README

%files
%dir /usr/share/doc/%{name}
/usr/share/doc/%{name}/README
