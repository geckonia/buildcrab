Name:           org.freedesktop.Sdk-v24.08
Version:        24.08
Release:        0
Summary:        Minimal corpus flatpak SDK runtime
License:        MIT
BuildArch:      x86_64
BuildRequires:  bash coreutils tar gzip gawk flatpak ostree

%description
Fixture-local minimal SDK runtime for the dual-run corpus:
the tools the corpus manifests invoke, assembled from the
same Tumbleweed closure both arms build against, in the
tarball shape obs-build unpacks into /var/lib/flatpak.
Not a freedesktop SDK; the corpus modules install files
and need no toolchain beyond a shell and coreutils.

%prep
%build
%install
root=%{buildroot}/var/lib/flatpak/tars
stage=$(mktemp -d)
mkdir -p "$stage/build/usr/bin" "$stage/build/usr/lib64" \
    "$stage/build/usr/etc" "$stage/build/files" \
    "$stage/build/var" "$root"
for tool in sh bash install mkdir cp cat chmod ln rm \
    tar gzip env printf test true false; do
    cp -a "/usr/bin/$tool" "$stage/build/usr/bin/$tool" \
        2>/dev/null || cp -a "/bin/$tool" \
        "$stage/build/usr/bin/$tool"
done
for tool in "$stage"/build/usr/bin/*; do
    ldd "$tool" | awk '/=> \// {print $3} /^\// {print $1}' \
        | while read -r lib; do
            cp -aL "$lib" "$stage/build/usr/lib64/"
        done
done
cp -a /lib64/ld-linux-x86-64.so.2 "$stage/build/usr/lib64/"
ln -s lib64 "$stage/build/usr/lib"
printf '/usr/lib64\n' > "$stage/build/usr/etc/ld.so.conf"
/sbin/ldconfig -f "$stage/build/usr/etc/ld.so.conf" \
    -C "$stage/build/usr/etc/ld.so.cache" \
    "$stage/build/usr/lib64"
cat > "$stage/build/usr/etc/os-release" <<'OSR'
NAME="buildcrab corpus runtime"
ID=org.freedesktop.sdk
VERSION_ID=24.08
OSR
cat > "$stage/build/metadata" <<'META'
[Runtime]
name=org.freedesktop.Sdk
runtime=org.freedesktop.Platform/x86_64/24.08
sdk=org.freedesktop.Sdk/x86_64/24.08
META
# A hand-assembled deploy directory is invisible to
# flatpak: it lists only installs carrying its binary
# deploy record. Export the runtime to a throwaway ostree
# repo and install it into a throwaway user installation;
# the tarball is that installed runtime directory, the
# shape obs-build unpacks into /var/lib/flatpak/runtime.
ostree --repo="$stage/repo" init --mode=archive-z2
flatpak build-export --runtime "$stage/repo" \
    "$stage/build" 24.08
export HOME="$stage/home"
export XDG_DATA_HOME="$HOME/.local/share"
export XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$HOME"
flatpak remote-add --user --no-gpg-verify corpus \
    "file://$stage/repo"
flatpak install --user -y --no-deps corpus \
    org.freedesktop.Sdk/x86_64/24.08
tar -czf "$root/org.freedesktop.Sdk-24.08.tar.gz" \
    -C "$HOME/.local/share/flatpak/runtime" \
    org.freedesktop.Sdk
rm -rf "$stage"

%files
%dir /var/lib/flatpak
%dir /var/lib/flatpak/tars
/var/lib/flatpak/tars/org.freedesktop.Sdk-24.08.tar.gz

%changelog
* Wed Dec 23 2026 Tomáš Chvátal <tomas.chvatal@gmail.com> - 24.08-0
- Corpus fixture runtime.
