Name:           buildcrab-e2e-hello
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

%install
install -D -m 0644 %{SOURCE0} %{buildroot}%{_datadir}/buildcrab-e2e-hello/hello.txt

%files
%{_datadir}/buildcrab-e2e-hello/hello.txt
