Name:           buildcrab-sccache
Version:        1.0
Release:        1
Summary:        Sccache corpus package for the buildcrab OBS harness
License:        MIT
BuildRequires:  gcc

%description
C compile through the sccache compiler wrapper for the
buildcrab OBS harness corpus: the build only succeeds when
the compiler environment names sccache.

%prep
cat > hello.c <<'EOF'
#include <stdio.h>
int main(void) { puts("buildcrab harness sccache"); return 0; }
EOF

%build
case "${CC:-}" in
*sccache*) ;;
*) echo "CC does not name sccache: ${CC:-unset}" >&2; exit 1 ;;
esac
${CC} %{optflags} -g -c hello.c -o hello.o
${CC} %{optflags} -g -o buildcrab-sccache hello.o

%install
mkdir -p %{buildroot}%{_bindir}
install -m 0755 buildcrab-sccache %{buildroot}%{_bindir}/buildcrab-sccache

%files
%{_bindir}/buildcrab-sccache
