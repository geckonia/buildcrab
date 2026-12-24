#!/usr/bin/env python3
# bubblewrap replacement for the OBS worker build root.
#
# The build root is a chroot, and the kernel refuses user
# namespace creation to a chrooted process
# (create_user_ns: current_chrooted() is -EPERM), so
# flatpak-builder's module sandbox dies in bwrap before
# running anything. The builder already runs as root in
# the worker's mount namespace, where a mount namespace
# needs no user namespace: drop --unshare-user (and the
# --uid/--gid/--disable-userns that only apply inside
# it) and exec the real bwrap with every other argument
# unchanged. The sandbox keeps its mount/network/pid
# isolation; only the uid mapping is gone, in a
# throwaway build root. Installed over the build root's
# /usr/bin/bwrap by call-flatpak-builder-shim.sh, with
# the real binary kept beside it as bwrap-real.
#
# flatpak passes its bwrap arguments through --args FD
# (NUL-separated on that descriptor), not argv, and
# other arguments reference further inherited
# descriptors by /proc/self/fd/N, so the filter is
# Python: it rewrites the args stream without closing
# or renumbering any inherited descriptor.
import os
import sys
import tempfile

DROP = {b"--unshare-user", b"--unshare-user-try",
        b"--disable-userns"}
DROP_WITH_ARG = {b"--uid", b"--gid"}


def write_all(handle, data):
    """Every byte to handle, however short each write is.

    os.write may accept only part of the buffer (a full
    pipe, a signal boundary); a single call would hand
    bwrap a truncated args stream or payload file.
    """
    view = memoryview(data)
    while view:
        try:
            written = os.write(handle, view)
        except OSError as error:
            sys.exit(
                "bwrap-shim: write failed: "
                f"{error.strerror or error!r}"
            )
        if written <= 0:
            sys.exit("bwrap-shim: write made no progress")
        view = view[written:]


def parse_int(value, what, base=10, maximum=2**31 - 1):
    """A non-negative integer argument, or a named refusal.

    Descriptor and mode arguments arrive as bytes from
    flatpak; a malformed one is a shim refusal naming the
    argument, never a ValueError traceback. The digit
    count is bounded before int() (an unbounded digit run
    trips Python's conversion limit as a traceback, and
    no descriptor or mode carries more digits than its
    maximum plus leading zeros), and a refusal echoes
    only a bounded prefix of the value, never the whole
    unbounded token.
    """
    digits = b"0123456789" if base == 10 else b"01234567"
    shown = value[:32].decode("utf-8", "replace")
    if len(value) > 32:
        shown += f"...({len(value)} bytes)"
    if not value or any(byte not in digits for byte in value):
        article, name = (
            ("a", "decimal") if base == 10 else ("an", "octal")
        )
        sys.exit(
            f"bwrap-shim: {what} is not {article} {name} "
            f"integer: {shown!r}"
        )
    significant = value.lstrip(b"0") or b"0"
    max_digits = len(format(maximum, "d" if base == 10 else "o"))
    if len(value) > 16 or len(significant) > max_digits:
        sys.exit(
            f"bwrap-shim: {what} is out of range: {shown!r}"
        )
    number = int(significant, base)
    if number > maximum:
        sys.exit(
            f"bwrap-shim: {what} is out of range: {shown!r}"
        )
    return number


def filtered(args):
    kept = []
    skip = False
    for index, arg in enumerate(args):
        if skip:
            skip = False
            continue
        if arg == b"--":
            kept.extend(args[index:])
            break
        if arg in DROP:
            continue
        if arg in DROP_WITH_ARG:
            if index + 1 >= len(args):
                sys.exit(f"bwrap-shim: {arg.decode()} "
                         "without argument")
            skip = True
            continue
        kept.append(arg)
    return kept


def refuse_io(what, error):
    """A descriptor failure as a bounded named refusal.

    An invalid or unreadable descriptor is flatpak handing
    the shim a shape it cannot honour; the refusal names
    the argument and the errno, never a traceback.
    """
    sys.exit(
        f"bwrap-shim: {what} cannot be read: "
        f"{error.strerror or error!r}"
    )


def exec_real(argv):
    try:
        os.execv(b"/usr/bin/bwrap-real", argv)
    except OSError as error:
        sys.exit(
            "bwrap-shim: cannot exec /usr/bin/bwrap-real: "
            f"{error.strerror or error!r}"
        )


def main():
    argv = [os.fsencode(arg) for arg in sys.argv[1:]]
    args_fd = None
    rest = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == b"--args":
            if index + 1 >= len(argv):
                sys.exit("bwrap-shim: --args needs a "
                         "descriptor")
            args_fd = parse_int(argv[index + 1],
                                "--args descriptor")
            index += 2
            continue
        if arg == b"--":
            rest.extend(argv[index:])
            break
        rest.append(arg)
        index += 1
    rest = filtered(rest)
    if args_fd is None:
        exec_real([b"bwrap-real"] + rest)
    data = b""
    try:
        while True:
            chunk = os.read(args_fd, 65536)
            if not chunk:
                break
            data += chunk
    except OSError as error:
        refuse_io("--args descriptor", error)
    # An empty descriptor carries zero arguments, not one
    # empty argument; a lone NUL is one empty argument.
    if not data:
        stream_args = []
    elif data.endswith(b"\0"):
        stream_args = data.split(b"\0")[:-1]
    else:
        stream_args = data.split(b"\0")
    stream = filtered(stream_args)
    # bwrap closes inherited descriptors it does not
    # recognise from argv before processing the --args
    # stream's fd-referencing options, so materialise
    # those payloads to files and bind the paths instead.
    # Every materialised file is tracked from allocation:
    # any later refusal (a subsequent argument's bad
    # descriptor or mode, an unreadable payload, a failed
    # exec) unlinks them all instead of leaking bwrap-data
    # files into TMPDIR.
    materialised = []
    created = []
    try:
        index = 0
        while index < len(stream):
            arg = stream[index]
            if arg == b"--":
                # Command arguments follow verbatim: a
                # --file there names no descriptor.
                materialised.extend(stream[index:])
                break
            if arg in (b"--ro-bind-data", b"--bind-data",
                       b"--ro-bind-fd", b"--bind-fd",
                       b"--file") and index + 2 < len(stream):
                fd = parse_int(stream[index + 1],
                               f"{arg.decode()} descriptor")
                dest = stream[index + 2]
                # Validate the descriptor and any --perms
                # mode before allocating the file they
                # would materialise into.
                try:
                    os.fstat(fd)
                except OSError as error:
                    refuse_io(f"{arg.decode()} descriptor",
                              error)
                mode = None
                if (len(materialised) >= 2
                        and materialised[-2] == b"--perms"):
                    mode = parse_int(
                        materialised[-1], "--perms mode",
                        base=8, maximum=0o7777)
                handle, path = tempfile.mkstemp(
                    prefix="bwrap-data-")
                created.append(path)
                try:
                    # --ro-bind-fd descriptors are O_PATH;
                    # reopen through /proc/self/fd to read
                    # the payload.
                    try:
                        source = os.open(
                            f"/proc/self/fd/{fd}", os.O_RDONLY)
                    except OSError as error:
                        refuse_io(
                            f"{arg.decode()} descriptor", error)
                    try:
                        while True:
                            try:
                                chunk = os.read(source, 65536)
                            except OSError as error:
                                refuse_io(
                                    f"{arg.decode()} descriptor",
                                    error)
                            if not chunk:
                                break
                            write_all(handle, chunk)
                    finally:
                        os.close(source)
                finally:
                    os.close(handle)
                bind = (b"--ro-bind"
                        if arg.startswith(b"--ro-")
                        else b"--bind")
                # --perms only applies to the file-creating
                # option it precedes; a bind is not one, so
                # carry the mode on the materialised file.
                if mode is not None:
                    os.chmod(path, mode)
                    del materialised[-2:]
                materialised.extend(
                    [bind, os.fsencode(path), dest])
                index += 3
                continue
            materialised.append(arg)
            index += 1
        stream = materialised
        handle, path = tempfile.mkstemp(prefix="bwrap-args-")
        created.append(path)
        try:
            # Zero surviving arguments rewrite to zero
            # bytes: a trailing NUL alone would introduce
            # an empty one.
            write_all(
                handle,
                b"\0".join(stream) + b"\0" if stream else b"",
            )
            os.lseek(handle, 0, os.SEEK_SET)
        except BaseException:
            os.close(handle)
            raise
        os.unlink(path)
        created.remove(path)
        # bwrap reads --args from the descriptor number it
        # is given; pass the filtered stream on a fresh one
        # and leave every inherited descriptor untouched.
        # Python marks inherited descriptors
        # non-inheritable; flatpak's
        # --ro-bind-fd/--file/--seccomp descriptors must
        # survive the exec into the real bwrap.
        for fd in os.listdir("/proc/self/fd"):
            try:
                os.set_inheritable(int(fd), True)
            except (OSError, ValueError):
                pass
        exec_real([b"bwrap-real", b"--args",
                   str(handle).encode()] + rest)
    except BaseException as error:
        for path in created:
            try:
                os.unlink(path)
            except OSError:
                pass
        if isinstance(error, OSError):
            # Allocation, chmod, and descriptor listing
            # failures are the same bounded refusal as a
            # descriptor read failure, never a traceback.
            sys.exit(
                "bwrap-shim: cannot materialise arguments: "
                f"{error.strerror or error!r}"
            )
        raise


if __name__ == "__main__":
    main()
