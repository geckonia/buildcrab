#!/usr/bin/env python3
"""Extract comparator evidence from one downloaded binary.

Usage: snapshot-extract.py <binary> <meta-out> <payload-out>

Format dispatch is by filename suffix, the same dispatch
dualrun-compare.py applies to the snapshot layout:

    .deb             ar archive; meta is the control file plus
                     a digest line per other control member
                     (maintainer scripts, conffiles, md5sums),
                     payload rows from the data tar
    .pkg.tar.zst     meta is .PKGINFO plus a digest line for
    .pkg.tar.xz      .INSTALL when present, payload rows from
    .pkg.tar.gz      the tar minus .PKGINFO/.MTREE/.BUILDINFO
                     (.MTREE carries mtimes, .BUILDINFO the
                     build directory and date)
    .flatpak         bundle imported into a throwaway ostree
                     repository; meta is the ref plus the app
                     metadata file, payload rows from
                     `ostree ls -R -C`

Payload rows are the common shape the comparator validates:
`path size mode digest [target]`, path absolute, size ASCII
decimal, mode octal, digest sha256 hex or `-` for entries
with no content (directories, symlinks, devices). Rows are
sorted by path. Uids/gids and mtimes never reach the rows:
they name the build user and clock, not the package.

Every failure is a named error and a nonzero exit with no
partial evidence written: a malformed binary, an unsupported
compression, or a missing tool (zstd, flatpak, ostree) is
missing evidence the comparator diffs, never a fabricated
meta/payload pair. Subprocesses run with a timeout so a
crafted binary cannot hang the driver.
"""

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

TIMEOUT_SECONDS = 120


class ExtractError(Exception):
    """Named extraction failure; the message is the verdict."""


def run_tool(argv, data=None):
    try:
        result = subprocess.run(
            argv,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as error:
        raise ExtractError(
            f"required tool {argv[0]!r} not found; "
            "evidence cannot be extracted"
        ) from error
    except subprocess.TimeoutExpired as error:
        raise ExtractError(
            f"tool {argv[0]!r} timed out after {TIMEOUT_SECONDS}s"
        ) from error
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ExtractError(
            f"tool {argv[0]!r} failed ({result.returncode}): {detail!r}"
        )
    return result.stdout


def decompress(name, data):
    """Tar bytes for a possibly compressed tar member."""
    if name.endswith((".tar",)):
        return data
    if name.endswith(".zst"):
        return run_tool(["zstd", "-dc", "-q"], data)
    # gz/xz/bz2 are stdlib tarfile modes; hand the bytes back
    # and let open_tar pick the mode from the name.
    return data


def open_tar(name, data):
    if name.endswith(".zst"):
        data = decompress(name, data)
        mode = "r:"
    elif name.endswith(".gz"):
        mode = "r:gz"
    elif name.endswith(".xz"):
        mode = "r:xz"
    elif name.endswith(".bz2"):
        mode = "r:bz2"
    elif name.endswith(".tar"):
        mode = "r:"
    else:
        raise ExtractError(f"unsupported tar compression in {name!r}")
    try:
        return tarfile.open(fileobj=io.BytesIO(data), mode=mode)
    except tarfile.TarError as error:
        raise ExtractError(f"{name!r} is not a readable tar: {error!r}") from error


def payload_rows(members):
    """Sorted common-shape rows from (path, TarInfo, bytes|None)."""
    rows = []
    for path, info, content in members:
        if not path.startswith("/"):
            path = "/" + path
        mode = format(info.mode & 0o7777, "04o")
        if info.isfile():
            digest = hashlib.sha256(content or b"").hexdigest()
            rows.append(f"{path} {info.size} {mode} {digest}")
        elif info.issym():
            rows.append(f"{path} 0 {mode} - {info.linkname}")
        elif info.islnk():
            rows.append(f"{path} 0 {mode} - {info.linkname}")
        else:
            rows.append(f"{path} 0 {mode} -")
    return sorted(rows)


def tar_members(tar, skip=()):
    members = []
    try:
        for info in tar.getmembers():
            name = info.name
            while name.startswith("./"):
                name = name[2:]
            if not name or name in skip:
                continue
            content = None
            if info.isfile():
                handle = tar.extractfile(info)
                if handle is None:
                    raise ExtractError(f"tar member {name!r} unreadable")
                content = handle.read()
            members.append((name, info, content))
    except tarfile.TarError as error:
        raise ExtractError(f"tar member list unreadable: {error!r}") from error
    return members


def extract_deb(path):
    data = path.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        raise ExtractError(f"{path.name!r} is not an ar archive (.deb)")
    members = {}
    offset = 8
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        if header[58:60] != b"`\n":
            raise ExtractError(f"{path.name!r} ar member header malformed")
        name = header[0:16].decode("ascii", "replace").strip().rstrip("/")
        size_text = header[48:58].decode("ascii", "replace").strip()
        if not size_text.isdigit() or not size_text.isascii():
            raise ExtractError(f"{path.name!r} ar member size malformed")
        size = int(size_text)
        members[name] = data[offset + 60:offset + 60 + size]
        if len(members[name]) != size:
            raise ExtractError(f"{path.name!r} ar member {name!r} truncated")
        offset += 60 + size + (size % 2)
    control_name = next(
        (name for name in members if name.startswith("control.tar")), None
    )
    data_name = next(
        (name for name in members if name.startswith("data.tar")), None
    )
    if control_name is None or data_name is None:
        raise ExtractError(
            f"{path.name!r} lacks control.tar/data.tar members: "
            f"{sorted(members)!r}"
        )
    control_members = tar_members(open_tar(control_name, members[control_name]))
    control = None
    extra = []
    for name, info, content in control_members:
        if name == "control":
            control = (content or b"").decode("utf-8", "replace")
        elif info.isfile():
            digest = hashlib.sha256(content or b"").hexdigest()
            extra.append(f"Control-File: {name} {digest}")
    if control is None:
        raise ExtractError(f"{path.name!r} control tar lacks the control file")
    meta = control.rstrip("\n") + "\n" + "".join(
        line + "\n" for line in sorted(extra)
    )
    rows = payload_rows(tar_members(open_tar(data_name, members[data_name])))
    return meta, rows


def extract_arch(path):
    members = tar_members(
        open_tar(path.name, path.read_bytes()),
        skip=(".MTREE", ".BUILDINFO"),
    )
    pkginfo = None
    extra = []
    payload = []
    for name, info, content in members:
        if name == ".PKGINFO":
            pkginfo = (content or b"").decode("utf-8", "replace")
        elif name == ".INSTALL":
            digest = hashlib.sha256(content or b"").hexdigest()
            extra.append(f"install-script = {digest}")
        else:
            payload.append((name, info, content))
    if pkginfo is None:
        raise ExtractError(f"{path.name!r} lacks .PKGINFO")
    meta = pkginfo.rstrip("\n") + "\n" + "".join(
        line + "\n" for line in sorted(extra)
    )
    return meta, payload_rows(payload)


def extract_flatpak(path):
    for tool in ("flatpak", "ostree"):
        if shutil.which(tool) is None:
            raise ExtractError(
                f"required tool {tool!r} not found; "
                "flatpak bundle evidence cannot be extracted"
            )
    with tempfile.TemporaryDirectory(prefix="dualrun-flatpak-") as tmp:
        repo = str(Path(tmp) / "repo")
        run_tool(["ostree", f"--repo={repo}", "init", "--mode=archive-z2"])
        run_tool(["flatpak", "build-import-bundle", repo, str(path)])
        refs = run_tool(["ostree", f"--repo={repo}", "refs"]).decode(
            "utf-8", "replace"
        ).split()
        if len(refs) != 1:
            raise ExtractError(
                f"{path.name!r} imported refs are not exactly one: {refs!r}"
            )
        ref = refs[0]
        metadata = run_tool(
            ["ostree", f"--repo={repo}", "cat", ref, "/metadata"]
        ).decode("utf-8", "replace")
        listing = run_tool(
            ["ostree", f"--repo={repo}", "ls", "-R", "-C", ref]
        ).decode("utf-8", "replace")
    rows = []
    for line in listing.splitlines():
        # mode uid gid size checksum... path; directories carry
        # a second (dirmeta) checksum. Uids/gids name the build
        # user and are dropped.
        fields = line.split()
        if len(fields) < 6:
            raise ExtractError(f"ostree ls row malformed: {line!r}")
        mode_text, size, digest, entry_path = (
            fields[0],
            fields[3],
            fields[4],
            fields[-1],
        )
        mode_digits = "".join(char for char in mode_text if char in "01234567")
        if not mode_digits or not size.isdigit() or not size.isascii():
            raise ExtractError(f"ostree ls row malformed: {line!r}")
        rows.append(
            f"{entry_path} {size} {mode_digits[-4:].zfill(4)} {digest}"
        )
    meta = f"ref={ref}\n" + metadata.rstrip("\n") + "\n"
    return meta, sorted(rows)


def extract(path):
    name = path.name
    if name.endswith(".deb"):
        return extract_deb(path)
    if name.endswith((".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz")):
        return extract_arch(path)
    if name.endswith(".flatpak"):
        return extract_flatpak(path)
    raise ExtractError(
        f"unsupported binary format {name!r}: no extractor for this suffix"
    )


def main(argv):
    if len(argv) != 4:
        print(
            "usage: snapshot-extract.py <binary> <meta-out> <payload-out>",
            file=sys.stderr,
        )
        return 2
    binary, meta_out, payload_out = (Path(arg) for arg in argv[1:])
    try:
        meta, rows = extract(binary)
    except ExtractError as error:
        print(f"snapshot-extract: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"snapshot-extract: {binary}: {error!r}", file=sys.stderr)
        return 1
    # Write both or neither: partial evidence would compare as
    # a present-but-wrong meta/payload pair instead of missing.
    for out, text in (
        (meta_out, meta),
        (payload_out, "".join(row + "\n" for row in rows)),
    ):
        tmp = out.with_name(out.name + ".tmp")
        tmp.write_text(text)
        os.replace(tmp, out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
