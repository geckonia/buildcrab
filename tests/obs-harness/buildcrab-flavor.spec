%define flavor @BUILD_FLAVOR@
Name:           buildcrab-flavor%{?flavor:-%{flavor}}
Version:        1.0
Release:        1
Summary:        Multibuild flavor corpus package for the buildcrab OBS harness
License:        MIT
BuildArch:      noarch

%description
Multibuild flavor package for the buildcrab OBS harness corpus:
the build only succeeds when the flavor macro carries the
dispatched flavor, and the payload records it.

%prep
%build
test "%{flavor}" = extra
printf 'flavor=%{flavor}\n' > flavor.txt

%install
mkdir -p %{buildroot}%{_datadir}/buildcrab-flavor
install -m 0644 flavor.txt %{buildroot}%{_datadir}/buildcrab-flavor/flavor.txt

%files
%dir %{_datadir}/buildcrab-flavor
%{_datadir}/buildcrab-flavor/flavor.txt
