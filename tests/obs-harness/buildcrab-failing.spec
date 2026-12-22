Name:           buildcrab-failing
Version:        1.0
Release:        1
Summary:        Failing corpus package for the buildcrab OBS harness
License:        MIT
BuildArch:      noarch

%description
Build fails in %build by design: the corpus control for the
failure stage and log shape.

%prep
%build
echo "buildcrab harness deliberate failure" >&2
exit 1

%install
%files

