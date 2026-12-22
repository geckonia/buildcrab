Name:           buildcrab-python
Version:        1.0
Release:        1
Summary:        Python corpus package for the buildcrab OBS harness
License:        MIT
BuildArch:      noarch
BuildRequires:  python3-base

%description
Noarch Python package with install scriptlets, for the
buildcrab OBS harness corpus.

%prep
cat > buildcrab_python.py <<'EOF'
"""Corpus module for the buildcrab OBS harness."""


def message():
    return "buildcrab harness python"
EOF

%build
python3 -m py_compile buildcrab_python.py

%install
mkdir -p %{buildroot}%{_datadir}/buildcrab-python
install -m 0644 buildcrab_python.py %{buildroot}%{_datadir}/buildcrab-python/

%post
echo "buildcrab-python installed" >/dev/null

%preun
echo "buildcrab-python removed" >/dev/null

%files
%dir %{_datadir}/buildcrab-python
%{_datadir}/buildcrab-python/buildcrab_python.py

