Name:           buildcrab-hello
Version:        1.0
Release:        1
Summary:        Smoke package for the buildcrab OBS harness
License:        MIT

%description
Smoke package for the buildcrab OBS harness: the smallest
build that exercises scheduler dispatch, the worker, and
the build engine end to end. No BuildArch is declared, so
the package builds for the scheduler target architecture;
the payload records the target cpu macro rpmbuild
resolved, so a dual-run comparison proves the cross
target reached rpmbuild instead of the host architecture.

%prep
%build
%install
mkdir -p %{buildroot}%{_docdir}/%{name}
printf 'target_cpu=%s\n' '%{_target_cpu}' \
    > %{buildroot}%{_docdir}/%{name}/identity

%files
%dir %{_docdir}/%{name}
%{_docdir}/%{name}/identity
