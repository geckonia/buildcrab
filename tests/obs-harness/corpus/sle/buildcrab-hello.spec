Name:           buildcrab-hello
Version:        1.0
Release:        1
Summary:        Smoke package for the buildcrab OBS harness
License:        MIT
BuildArch:      noarch

%description
Smoke package for the buildcrab OBS harness: the smallest
build that exercises scheduler dispatch, the worker, and
the build engine end to end. The payload records the
macro identity the build config supplied, so a dual-run
comparison proves the identity reached rpmbuild.

%prep
%build
%install
mkdir -p %{buildroot}%{_docdir}/%{name}
printf 'suse_version=%s sle_version=%s is_opensuse=%s\n' \
    '%{?suse_version}' '%{?sle_version}' '%{?is_opensuse}' \
    > %{buildroot}%{_docdir}/%{name}/identity

%files
%dir %{_docdir}/%{name}
%{_docdir}/%{name}/identity
