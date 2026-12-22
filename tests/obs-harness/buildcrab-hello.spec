Name:           buildcrab-hello
Version:        1.0
Release:        1
Summary:        Smoke package for the buildcrab OBS harness
License:        MIT
BuildArch:      noarch

%description
Smoke package for the buildcrab OBS harness: the smallest build
that exercises scheduler dispatch, the worker, and the build
engine end to end.

%prep
%build
%install
mkdir -p %{buildroot}/usr/share/doc/%{name}
printf 'buildcrab harness smoke\n' > %{buildroot}/usr/share/doc/%{name}/README

%files
%dir /usr/share/doc/%{name}
/usr/share/doc/%{name}/README

