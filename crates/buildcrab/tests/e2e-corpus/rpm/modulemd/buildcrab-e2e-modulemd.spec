Name:           buildcrab-e2e-modulemd
Version:        1.2.3
Release:        1
Summary:        Live e2e corpus module package
License:        Apache-2.0
BuildArch:      noarch
Source0:        hello.txt

%description
Minimal module package for the fixture corpus: the
_modulemd.yml sidecar beside this spec stamps into
OTHER/_modulemd.yaml with the built NEVRAs.

%prep

%build
/usr/bin/buildcrab-e2e-dep

%install
install -D -m 0644 %{SOURCE0} %{buildroot}%{_datadir}/buildcrab-e2e-modulemd/hello.txt

%files
%{_datadir}/buildcrab-e2e-modulemd/hello.txt
