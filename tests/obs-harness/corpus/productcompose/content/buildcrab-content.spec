Name:           buildcrab-content
Version:        1.0
Release:        0
Summary:        Minimal corpus product content
License:        MIT
BuildRequires:  bash coreutils

%description
Fixture-local minimal product content package for the
dual-run corpus. The product composer links built
binaries from the repository path projects, so the
corpus content is built in the auxiliary project
rather than resolved from download-on-demand metadata.

%prep
%build
%install
mkdir -p %{buildroot}/usr/share/buildcrab-content
echo 'buildcrab-content' > %{buildroot}/usr/share/buildcrab-content/hello.txt

%files
%dir /usr/share/buildcrab-content
/usr/share/buildcrab-content/hello.txt

%changelog
* Tue Dec 29 2026 Tomáš Chvátal <tomas.chvatal@gmail.com> - 1.0-0
- Corpus fixture content.
