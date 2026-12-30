Name:           buildcrab-extra-content
Version:        1.0
Release:        0
Summary:        Minimal corpus extra product content
License:        MIT
BuildRequires:  bash coreutils
# The extra flavor product identity (flavor name
# override in the recipe) cpeid, URL-quoted as release
# packages spell it.
Provides:       product-cpeid() = cpe%3A%2Fo%3Aexample%3Abuildcrab%2Dextra%2Dextra%3A1.0

%description
Fixture-local minimal product content package for the
dual-run corpus. The product composer links built
binaries from the repository path projects, so the
corpus content is built in the auxiliary project
rather than resolved from download-on-demand metadata.

%prep
%build
%install
mkdir -p %{buildroot}/usr/share/buildcrab-extra-content
echo 'buildcrab-extra-content' > %{buildroot}/usr/share/buildcrab-extra-content/hello.txt

%files
%dir /usr/share/buildcrab-extra-content
/usr/share/buildcrab-extra-content/hello.txt

%changelog
* Tue Dec 29 2026 Tomáš Chvátal <tomas.chvatal@gmail.com> - 1.0-0
- Corpus fixture content.
