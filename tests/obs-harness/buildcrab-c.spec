Name:           buildcrab-c
Version:        1.0
Release:        1
Summary:        C corpus package for the buildcrab OBS harness
License:        MIT
BuildRequires:  gcc

%description
Small C compile with a subpackage and debuginfo, for the
buildcrab OBS harness corpus.

%package devel
Summary:        Development files for buildcrab-c
Requires:       %{name} = %{version}-%{release}

%description devel
Development files for buildcrab-c.

%prep
cat > hello.c <<'EOF'
#include <stdio.h>
int main(void) { puts("buildcrab harness c"); return 0; }
EOF
cat > hello.h <<'EOF'
#pragma once
#define BUILDCRAB_HARNESS_C 1
EOF

%build
%{__cc} %{optflags} -g -o buildcrab-c hello.c

%install
mkdir -p %{buildroot}%{_bindir} %{buildroot}%{_includedir}
install -m 0755 buildcrab-c %{buildroot}%{_bindir}/buildcrab-c
install -m 0644 hello.h %{buildroot}%{_includedir}/hello.h

%files
%{_bindir}/buildcrab-c

%files devel
%{_includedir}/hello.h

