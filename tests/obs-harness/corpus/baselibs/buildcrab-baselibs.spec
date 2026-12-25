Name:           buildcrab-baselibs
Version:        1.0
Release:        1
Summary:        Baselibs corpus package for the buildcrab OBS harness
License:        MIT

%description
Library package with an update-alternatives %ghost symlink
and a pkgconfig file. Full-tier dual-run corpus package:
on x86_64 baselibs generation is the stock no-op, and the
generation shape is compared once a baselibs architecture
joins the corpus.

%prep

%build

%install
mkdir -p %{buildroot}%{_libdir}/buildcrab-baselibs
mkdir -p %{buildroot}%{_libdir}/pkgconfig
echo payload > %{buildroot}%{_libdir}/buildcrab-baselibs/libbuildcrab-baselibs.so.1.0
ln -s libbuildcrab-baselibs.so.1.0 %{buildroot}%{_libdir}/buildcrab-baselibs/libbuildcrab-baselibs.so.1
ln -s /etc/alternatives/libbuildcrab-baselibs.so.1 %{buildroot}%{_libdir}/libbuildcrab-baselibs.so.1
echo pc > %{buildroot}%{_libdir}/pkgconfig/buildcrab-baselibs.pc

%files
%dir %{_libdir}/buildcrab-baselibs
%{_libdir}/buildcrab-baselibs/libbuildcrab-baselibs.so.1.0
%{_libdir}/buildcrab-baselibs/libbuildcrab-baselibs.so.1
%ghost %{_libdir}/libbuildcrab-baselibs.so.1
%{_libdir}/pkgconfig/buildcrab-baselibs.pc
