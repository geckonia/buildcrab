Name:           buildcrab-unresolvable
Version:        1.0
Release:        1
Summary:        Unresolvable corpus package for the buildcrab OBS harness
License:        MIT
BuildArch:      noarch
BuildRequires:  buildcrab-nonexistent-dependency

%description
BuildRequires nothing provides: the scheduler-side corpus
control. No worker dispatch happens for this package.

%prep
%build
%install
mkdir -p %{buildroot}/usr/share/doc/%{name}
printf 'never built\n' > %{buildroot}/usr/share/doc/%{name}/README

%files
%dir /usr/share/doc/%{name}
/usr/share/doc/%{name}/README

