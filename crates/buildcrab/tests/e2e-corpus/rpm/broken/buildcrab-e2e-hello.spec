Name:           buildcrab-e2e-hello
Version:        1.2.3
Release:        1
Summary:        Live e2e corpus package, deliberately broken
License:        Apache-2.0
BuildArch:      noarch
Source0:        hello.txt

%description
Broken corpus case: %install fails, so rpmbuild must fail and no
artifact may be collected.

%prep

%build
/usr/bin/buildcrab-e2e-dep

%install
echo "buildcrab-e2e deliberate failure" >&2
exit 3

%files
%{_datadir}/buildcrab-e2e-hello/hello.txt
