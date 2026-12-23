Name:           buildcrab-genbuildreqs
Version:        1.0
Release:        1
Summary:        Dynamic build-requires corpus package for the buildcrab OBS harness
License:        MIT
BuildArch:      noarch
BuildRequires:  bash

%description
Exercises %generate_buildrequires end to end: the generated
set adds a constraint on the static bash and coreutils from
the base root, so the build succeeds in both arms and
OTHER/_generated_buildreqs carries the additional set.

%generate_buildrequires
echo "bash >= 1"
echo coreutils

%prep
%build
%install
mkdir -p %{buildroot}/usr/share/doc/%{name}
printf "buildcrab genbuildreqs\n" > %{buildroot}/usr/share/doc/%{name}/README

%files
%dir /usr/share/doc/%{name}
/usr/share/doc/%{name}/README
