Name:           buildcrab-e2e-hello
Version:        1.2.3
Release:        1
Summary:        Live e2e corpus package
License:        Apache-2.0
BuildArch:      noarch
Source0:        hello.txt

%description
Minimal real package for the live e2e corpus: one payload file,
built by rpmbuild inside the prepared root.

%prep

%build
/usr/bin/buildcrab-e2e-dep

%install
install -D -m 0644 %{SOURCE0} %{buildroot}%{_datadir}/buildcrab-e2e-hello/hello.txt

%files
%{_datadir}/buildcrab-e2e-hello/hello.txt
