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
# This harness shim models only the stock-arm
# flatpak-builder shapes the e2e comparison emits and
# refuses shapes outside that contract instead of
# modelling them. That is deliberately narrower than
# the production Rust bwrap shim
# (crates/buildcrab/src/bwrap_shim.rs), which hoists
# live-descriptor stream options such as --bind-fd
# into argv: flatpak-builder does not emit --bind-fd,
# so here it refuses rather than hoisting. Divergence
# from the Rust shim on shapes flatpak does not emit
# is intentional; a shape flatpak starts emitting
# gets modelled here instead of refused.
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

# bwrap option arity: the filter is argv-aware, so a
# value that happens to spell an option (a --setenv value
# of --unshare-user) is consumed as a value, never
# dropped. An option outside this table, or a bare
# argument before --, refuses: flatpak handing the shim a
# shape it does not model must not silently rewrite the
# sandbox argv.
DROP = {b"--unshare-user", b"--unshare-user-try",
        b"--disable-userns"}
DROP_WITH_ARG = {b"--uid", b"--gid"}
OPTION_ARITY = {
    b"--unshare-net": 0, b"--unshare-pid": 0,
    b"--unshare-ipc": 0, b"--unshare-uts": 0,
    b"--unshare-cgroup": 0, b"--unshare-cgroup-try": 0,
    b"--unshare-all": 0, b"--share-net": 0,
    b"--die-with-parent": 0, b"--new-session": 0,
    b"--clearenv": 0, b"--as-pid-1": 0,
    b"--level-prefix": 0,
    b"--ro-bind": 2, b"--bind": 2, b"--dev-bind": 2,
    b"--ro-bind-try": 2, b"--bind-try": 2,
    b"--dev-bind-try": 2, b"--symlink": 2,
    b"--setenv": 2, b"--file": 2, b"--bind-data": 2,
    b"--ro-bind-data": 2, b"--ro-bind-fd": 2,
    b"--bind-fd": 2, b"--remount-ro": 1,
    b"--proc": 1, b"--dev": 1, b"--tmpfs": 1,
    b"--mqueue": 1, b"--dir": 1, b"--chdir": 1,
    b"--unsetenv": 1, b"--hostname": 1,
    b"--cap-add": 1, b"--cap-drop": 1,
    b"--perms": 1, b"--seccomp": 1, b"--block-fd": 1,
    b"--sync-fd": 1, b"--info-fd": 1,
    b"--json-status-fd": 1, b"--lock-file": 1,
    b"--userns": 1, b"--userns2": 1, b"--pidns": 1,
    b"--exec-label": 1, b"--file-label": 1,
    b"--argv0": 1,
}
FD_OPTIONS = {b"--ro-bind-data", b"--bind-data",
              b"--ro-bind-fd", b"--bind-fd", b"--file"}
# The process that invoked the shim, recorded in main:
# --die-with-parent must track it across the fork below.
ORIGINAL_PPID = None
# Termination dispositions recorded when main arms its
# materialisation handler, so exec_real forwards with
# the inherited dispositions, not main's handler.
ARMED_TERMINATION = None
# The private (0700) directory materialised payloads live
# in, created by main's allocate: a payload's backing
# file is never world-readable through TMPDIR, whatever
# mode the bind carries inside the sandbox. Removed by
# the same cleanup that unlinks the payloads.
PRIVATE_DIR = None
# --unshare-all without its user namespace, in bwrap's
# own equivalence order (user-try dropped).
UNSHARE_ALL = [b"--unshare-ipc", b"--unshare-pid",
               b"--unshare-net", b"--unshare-uts",
               b"--unshare-cgroup-try"]


def option_arity(arg):
    if arg in DROP:
        return 0
    if arg in DROP_WITH_ARG:
        return 1
    if arg in OPTION_ARITY:
        return OPTION_ARITY[arg]
    sys.exit(
        "bwrap-shim: unmodelled bwrap option "
        f"{arg[:32].decode('utf-8', 'replace')!r}; refusing"
    )


def filtered(args):
    kept = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == b"--":
            kept.extend(args[index:])
            break
        arity = option_arity(arg)
        if index + arity >= len(args) and arity:
            sys.exit(f"bwrap-shim: {arg.decode()} "
                     "without argument")
        if arg == b"--unshare-all":
            # Passing it through would request a user
            # namespace again in the chroot. Expand to the
            # non-user namespaces; --share-net stays in
            # place, and bwrap honours it against an
            # earlier --unshare-net while an earlier
            # --share-net loses to the expanded one, so
            # the order semantics survive the expansion.
            kept.extend(UNSHARE_ALL)
        elif arg not in DROP and arg not in DROP_WITH_ARG:
            kept.extend(args[index:index + 1 + arity])
        index += 1 + arity
    return kept


def has_option(args, name):
    """name in option position, before any -- tail."""
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == b"--":
            break
        if arg == name:
            return True
        index += 1 + option_arity(arg)
    return False


# Mount/file operations: an intervening one ends the
# pending state for this guard, so a materialised
# option after it no longer detaches the mode (the
# operation itself stays in position, and bwrap judges
# a --perms before an operation that does not take
# it). Settings and flags
# (--die-with-parent, --setenv, --chdir, the unshare
# family, ...) are not operations: bwrap keeps --perms
# pending across them for the next operation, however
# many intervene.
OPERATION_OPTIONS = {
    b"--ro-bind", b"--bind", b"--dev-bind",
    b"--ro-bind-try", b"--bind-try", b"--dev-bind-try",
    b"--symlink", b"--remount-ro", b"--proc", b"--dev",
    b"--tmpfs", b"--mqueue", b"--dir", b"--lock-file",
}


def refuse_detached_perms(before, stream):
    """Refuse a --perms split from a materialised option.

    The argv before --args and the stream are one
    sequence in bwrap's parse, so --perms stays pending
    across non-operation options on either side of the
    boundary until an operation consumes it. The
    materialised bind cannot carry the mode; only an
    in-stream --perms immediately before the option is
    carried, by applying it to the copied file.
    --bind-fd keeps its own refusal in the
    materialisation loop. A value spelling an option is
    consumed by its option's arity, never mistaken for
    an option; a -- command tail ends each scan.
    """
    pending = 0
    adjacent = False
    for tokens, in_stream in ((before, False),
                              (stream, True)):
        index = 0
        while index < len(tokens):
            arg = tokens[index]
            if arg == b"--":
                break
            if arg == b"--perms":
                pending += 1
                adjacent = in_stream
            elif (in_stream and arg in FD_OPTIONS
                    and arg != b"--bind-fd"):
                # Adjacency carries only the adjacent
                # pair, which materialisation truncates;
                # an earlier --perms still pending
                # beside it would be left before the
                # bind, so it refuses too.
                if pending and (not adjacent or pending > 1):
                    sys.exit(
                        "bwrap-shim: --perms before a "
                        "materialised descriptor option "
                        "is unsupported; refusing")
                pending = 0
                adjacent = False
            elif arg in FD_OPTIONS or arg in OPERATION_OPTIONS:
                pending = 0
                adjacent = False
            else:
                adjacent = False
            index += 1 + option_arity(arg)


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


def termination_dispositions(die_with_parent=False):
    """Termination signals and which ones the shim arms.

    A signal inherited as ignored (SIGINT/SIGQUIT for a
    background job) or with a caller's handler does not
    terminate the shim, so it needs no forwarding or
    cleanup handler and its disposition is left alone.
    Python's own default SIGINT handler is not a
    caller's handler: it terminates the shim
    (KeyboardInterrupt) and would orphan the child or
    leak the payload, so it counts as the default
    disposition. The exception is SIGTERM under
    --die-with-parent: the parent-death signal must be
    deliverable to the handler even if SIGTERM was
    inherited ignored or handled.
    """
    import signal

    termination = (signal.SIGTERM, signal.SIGINT,
                   signal.SIGHUP, signal.SIGQUIT)
    originals = {signum: signal.getsignal(signum)
                 for signum in termination}
    installed = [
        signum for signum in termination
        if originals[signum] == signal.SIG_DFL
        or (signum == signal.SIGINT
            and originals[signum]
            == signal.default_int_handler)
        or (die_with_parent and signum == signal.SIGTERM)
    ]
    return termination, originals, installed


def cleanup_created(created):
    """Unlink materialised payloads and their private
    directory, best-effort: every cleanup path (the
    supervisor after waitpid, main's termination handler
    and refusal path) removes both, so neither payload
    nor its 0700 directory leaks into TMPDIR."""
    global PRIVATE_DIR
    for path in created:
        try:
            os.unlink(path)
        except OSError:
            pass
    if PRIVATE_DIR is not None:
        try:
            os.rmdir(PRIVATE_DIR)
        except OSError:
            pass
        PRIVATE_DIR = None


def exec_real(argv, created=(), die_with_parent=False):
    if not created:
        try:
            os.execv(b"/usr/bin/bwrap-real", argv)
        except OSError as error:
            sys.exit(
                "bwrap-shim: cannot exec /usr/bin/bwrap-real: "
                f"{error.strerror or error!r}"
            )
        return
    # Materialised payload files must not leak into TMPDIR
    # per invocation: fork, wait, unlink, and exit with
    # bwrap's status (128+signal on a signal death).
    # Forking makes this shim a supervisor: a direct
    # termination signal to the shim must kill the child,
    # reap it and unlink, instead of orphaning the
    # sandbox with its payload on disk. That forwarding
    # applies whenever the shim forks; only tracking the
    # builder's death is gated on --die-with-parent.
    # An inherited SIGCHLD=SIG_IGN (it survives exec)
    # auto-reaps the forked child: waitpid loses its
    # status and its pid is recyclable before pidfd_open
    # runs, defeating the pid-safe forwarding below.
    # Reset to the default disposition before forking.
    import signal

    def cleanup():
        cleanup_created(created)

    original_chld = signal.getsignal(signal.SIGCHLD)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    # The bwrap child's pidfd once forked: forwarding
    # through it can never signal a reused pid, unlike
    # os.kill(child_pid) after waitpid reaps the child
    # and its pid becomes recyclable during cleanup.
    child_fd = []
    received = []
    if ARMED_TERMINATION is not None:
        termination, originals, installed = \
            ARMED_TERMINATION
    else:
        termination, originals, installed = \
            termination_dispositions(die_with_parent)
    # Block termination while the supervisor is armed:
    # a signal landing before the fork or before the
    # pidfd exists stays pending and is delivered to
    # the handler once forwarding can act on it, and
    # the child restores its inherited mask below.
    # Until the block lands, main's materialisation
    # handler still owns the signal and cleans up.
    inherited_mask = signal.pthread_sigmask(
        signal.SIG_BLOCK, termination)
    if installed and not (
            hasattr(os, "pidfd_open")
            and hasattr(signal, "pidfd_send_signal")):
        cleanup()
        sys.exit(
            "bwrap-shim: no pidfd support to forward "
            "termination to the forked bwrap; refusing"
        )

    def forward(signum, _frame):
        received.append(signum)
        if child_fd:
            try:
                signal.pidfd_send_signal(
                    child_fd[0], signal.SIGKILL)
            except OSError:
                pass

    for signum in installed:
        signal.signal(signum, forward)
    if die_with_parent:
        # bwrap --die-with-parent watches this shim once
        # it forks, not the builder that invoked it:
        # track the original parent's death
        # (PR_SET_PDEATHSIG) and kill the bwrap child
        # when it lands, instead of leaving the sandbox
        # running past its builder.
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, int(signal.SIGTERM)) != 0:
            cleanup()
            sys.exit(
                "bwrap-shim: cannot track parent death "
                "for --die-with-parent; refusing"
            )
        if (ORIGINAL_PPID is not None
                and os.getppid() != ORIGINAL_PPID):
            # The builder died before the fork; the
            # sandbox must not start at all.
            cleanup()
            sys.exit(128 + signal.SIGTERM)
    try:
        pid = os.fork()
    except OSError as error:
        cleanup()
        sys.exit(
            "bwrap-shim: cannot fork to run bwrap: "
            f"{error.strerror or error!r}; refusing"
        )
    if pid == 0:
        # The forwarding handlers and blocked mask are
        # the supervisor's, not bwrap's: restore the
        # inherited dispositions and mask before exec,
        # so a termination signal pending for the child
        # acts with its original disposition.
        for signum in installed:
            # A caught handler (Python's default SIGINT
            # handler included) must not run in the child
            # before exec: restore the default disposition
            # so a pending signal terminates it as bwrap
            # would inherit. An inherited ignore survives.
            signal.signal(
                signum,
                signal.SIG_IGN
                if originals[signum] == signal.SIG_IGN
                else signal.SIG_DFL)
        # The supervisor's SIGCHLD reset is not bwrap's:
        # restore the inherited disposition (ignore
        # survives, a caught handler becomes default).
        signal.signal(
            signal.SIGCHLD,
            signal.SIG_IGN
            if original_chld == signal.SIG_IGN
            else signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_SETMASK,
                               inherited_mask)
        try:
            os.execv(b"/usr/bin/bwrap-real", argv)
        except OSError as error:
            os.write(
                2,
                b"bwrap-shim: cannot exec /usr/bin/bwrap-real: "
                + (error.strerror or repr(error)).encode()
                + b"\n",
            )
            os._exit(127)
        # Only a mocked execv returns here; the real one
        # replaced the child.
        os._exit(0)
    # The supervisor owns copies of every descriptor passed
    # to bwrap (--info-fd, --block-fd, the args stream,
    # payload descriptors): holding them until waitpid
    # returns blocks EOF on a pipe bwrap closed its writer
    # of, deadlocking a caller that reads the startup
    # record to EOF before releasing --block-fd. Close
    # every descriptor above the standard three; the child
    # keeps its copies, and the supervisor needs none of
    # them to wait, forward through the pidfd opened
    # below, or unlink the payloads.
    try:
        passed = os.listdir("/proc/self/fd")
    except OSError:
        passed = []
    for name in passed:
        try:
            fd = int(name)
        except ValueError:
            continue
        if fd > 2:
            try:
                os.close(fd)
            except OSError:
                pass
    if installed:
        try:
            child_fd.append(os.pidfd_open(pid))
        except OSError as error:
            # Without the pid-safe handle the forwarding
            # handler cannot be armed: kill and reap the
            # child (still ours and unreaped, so os.kill
            # cannot hit a reused pid), unlink, and
            # refuse rather than run the sandbox
            # untracked.
            try:
                os.kill(pid, 9)
            except OSError:
                pass
            while True:
                try:
                    os.waitpid(pid, 0)
                    break
                except InterruptedError:
                    continue
            cleanup()
            sys.exit(
                "bwrap-shim: cannot open pidfd to "
                "forward termination to the forked "
                f"bwrap: {error.strerror or error!r}; "
                "refusing"
            )
    # Forwarding is armed: deliver any termination
    # signal that landed while it was blocked. An
    # inherited blocked mask must not keep an installed
    # signal pending forever either, or the sandbox
    # would outlive the shim's termination; signals
    # left alone return to their inherited mask state.
    signal.pthread_sigmask(
        signal.SIG_SETMASK,
        inherited_mask - set(installed))
    while True:
        try:
            _, status = os.waitpid(pid, 0)
            break
        except InterruptedError:
            continue
    # Retire the forwarding target immediately upon
    # reaping, before cleanup: a second SIGTERM during
    # the unlink loop signals nothing, and the pidfd
    # already made the reap transition itself safe
    # against pid reuse.
    if child_fd:
        try:
            os.close(child_fd.pop())
        except OSError:
            pass
    cleanup()
    if received:
        sys.exit(128 + received[0])
    if os.WIFEXITED(status):
        sys.exit(os.WEXITSTATUS(status))
    sys.exit(128 + os.WTERMSIG(status))


def main():
    global ORIGINAL_PPID
    ORIGINAL_PPID = os.getppid()
    argv = [os.fsencode(arg) for arg in sys.argv[1:]]
    args_fd = None
    # Argv either side of --args, kept apart so the
    # stream keeps its position between them: options
    # before --args precede the stream (a --perms
    # there modifies the stream's first operation).
    before = []
    after = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == b"--args":
            if args_fd is not None:
                sys.exit("bwrap-shim: multiple --args "
                         "descriptors; refusing")
            if index + 1 >= len(argv):
                sys.exit("bwrap-shim: --args needs a "
                         "descriptor")
            args_fd = parse_int(argv[index + 1],
                                "--args descriptor")
            index += 2
            continue
        rest = after if args_fd is not None else before
        if arg == b"--":
            rest.extend(argv[index:])
            break
        # Consume whole options by arity: --args counts
        # only in option position, never as an option
        # value (--setenv NAME --args keeps --args as the
        # environment value, and the -- after it starts
        # the command).
        arity = option_arity(arg)
        if arity and index + arity >= len(argv):
            sys.exit(f"bwrap-shim: {arg.decode()} "
                     "without argument")
        rest.extend(argv[index:index + 1 + arity])
        index += 1 + arity
    before = filtered(before)
    after = filtered(after)
    if args_fd is None:
        exec_real([b"bwrap-real"] + before)
        return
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
    refuse_detached_perms(before, stream)
    die_with_parent = (
        has_option(before, b"--die-with-parent")
        or has_option(after, b"--die-with-parent")
        or has_option(stream, b"--die-with-parent"))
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
    # Arm termination cleanup before materialising: a
    # direct termination signal mid-copy must unlink
    # every payload allocated so far and exit
    # 128+signal, not die with the default action and
    # leak bwrap-data files into TMPDIR. exec_real
    # replaces this handler with child forwarding once
    # it forks; until then no child exists to forward
    # to. Inherited ignored/custom dispositions are
    # left alone, as in exec_real.
    global ARMED_TERMINATION
    import signal

    ARMED_TERMINATION = termination_dispositions(
        die_with_parent)
    _termination, _originals, installed = \
        ARMED_TERMINATION

    terminating = []

    def terminate(signum, _frame):
        # First invocation wins. CPython runs handlers
        # for signals already tripped at Python level
        # sequentially regardless of the OS mask, so
        # blocking alone cannot stop a queued handler
        # firing inside the cleanup except block and
        # skipping its unlink loop; queued invocations
        # return instead. Unlink here as well as in
        # the except block: a first invocation landing
        # between except entry on a non-signal refusal
        # and its mask block would otherwise raise
        # past the unlink loop. Allocation is tracked
        # under a blocked mask, so every allocated
        # payload is in created before this can run.
        if terminating:
            return
        terminating.append(signum)
        signal.pthread_sigmask(signal.SIG_BLOCK,
                               installed)
        cleanup_created(created)
        raise SystemExit(128 + signum)

    for signum in installed:
        signal.signal(signum, terminate)

    def allocate(prefix):
        # Track the file from allocation: block
        # termination across mkdtemp/mkstemp and the
        # append, so a signal landing between them cannot
        # leak a file (or its directory) the cleanup does
        # not know about. It is delivered, and cleans up,
        # on mask restore. Payloads live in a private
        # 0700 directory: the backing file's mode is the
        # sandbox bind mode, and a world-readable bind
        # must not make the payload world-readable through
        # TMPDIR for the whole build.
        global PRIVATE_DIR
        previous = signal.pthread_sigmask(
            signal.SIG_BLOCK, installed)
        try:
            if PRIVATE_DIR is None:
                PRIVATE_DIR = tempfile.mkdtemp(
                    prefix="bwrap-private-")
            handle, path = tempfile.mkstemp(
                prefix=prefix, dir=PRIVATE_DIR)
            created.append(path)
            return handle, path
        finally:
            signal.pthread_sigmask(
                signal.SIG_SETMASK, previous)

    try:
        index = 0
        # The previous option in option position: --perms
        # applies only when it immediately precedes a
        # file-creating option, and a value spelling
        # --perms (e.g. --setenv --perms 0644) is not it.
        previous_option = None
        while index < len(stream):
            arg = stream[index]
            if arg == b"--":
                # Command arguments follow verbatim: a
                # --file there names no descriptor.
                materialised.extend(stream[index:])
                break
            if arg in FD_OPTIONS and index + 2 < len(stream):
                if arg == b"--bind-fd":
                    # A descriptor bind is write-through
                    # and may name a directory; copying
                    # bytes into a 0444 file loses both.
                    # Refuse the shape instead of silently
                    # binding a copy. Intentional harness
                    # contract difference: the production
                    # Rust shim hoists --bind-fd into argv
                    # (see the header); flatpak-builder
                    # does not emit it, so the harness
                    # does not model it.
                    sys.exit(
                        "bwrap-shim: --bind-fd descriptor "
                        "bind cannot be materialised "
                        "without losing write-through and "
                        "directory semantics; refusing")
                fd = parse_int(stream[index + 1],
                               f"{arg.decode()} descriptor")
                dest = stream[index + 2]
                # Validate the descriptor and any --perms
                # mode before allocating the file they
                # would materialise into.
                try:
                    info = os.fstat(fd)
                except OSError as error:
                    refuse_io(f"{arg.decode()} descriptor",
                              error)
                if info.st_mode & 0o170000 != 0o100000:
                    # Materialising copies bytes into a
                    # regular file, so every materialised
                    # option requires a regular-file
                    # descriptor: a device would bind as
                    # its copied bytes (/dev/null as an
                    # empty file), and a FIFO, device or
                    # directory can block the copy loop
                    # or never reach EOF. Refuse before
                    # allocating the file.
                    sys.exit(
                        f"bwrap-shim: {arg.decode()} "
                        "descriptor is not a regular "
                        "file; refusing")
                mode = None
                if (previous_option == b"--perms"
                        and len(materialised) >= 2
                        and materialised[-2] == b"--perms"):
                    mode = parse_int(
                        materialised[-1], "--perms mode",
                        base=8, maximum=0o7777)
                handle, path = allocate("bwrap-data-")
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
                        or arg == b"--file"
                        else b"--bind")
                # --perms only applies to the file-creating
                # option it precedes; a bind is not one, so
                # carry the mode on the materialised file.
                # A --file payload is sandbox-local in
                # stock bwrap: binding the materialised
                # file writable would leak sandbox writes
                # into the root TMPDIR file, so --file
                # binds read-only with the mode's write
                # bits stripped, --perms or not.
                if mode is not None:
                    os.chmod(
                        path,
                        mode & ~0o222
                        if arg == b"--file" else mode)
                    del materialised[-2:]
                elif arg == b"--ro-bind-fd":
                    # A descriptor bind carries the source
                    # file's own permission bits in stock
                    # bwrap: preserve them on the copy
                    # (an owner-only source stays
                    # owner-only) instead of widening it
                    # to world-readable. The private
                    # directory bounds who can reach the
                    # backing file either way.
                    os.chmod(path, info.st_mode & 0o7777)
                elif arg != b"--bind-data":
                    # A --file/--ro-bind-data payload must
                    # not become a writable bind of the
                    # leaked materialised file.
                    os.chmod(path, 0o444)
                materialised.extend(
                    [bind, os.fsencode(path), dest])
                previous_option = arg
                index += 3
                continue
            previous_option = arg
            arity = option_arity(arg)
            materialised.extend(stream[index:index + 1 + arity])
            index += 1 + arity
        stream = materialised
        handle, path = allocate("bwrap-args-")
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
        if not created:
            # No materialised payload keeps the private
            # directory alive past the exec: the args
            # descriptor is open and unlinked, so the
            # directory goes now instead of leaking empty.
            cleanup_created(created)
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
        exec_real([b"bwrap-real"] + before + [b"--args",
                   str(handle).encode()] + after, created,
                  die_with_parent)
    except BaseException as error:
        # Cleanup must run to completion: a second
        # termination signal here must not interrupt
        # the unlink loop and leak the rest.
        signal.pthread_sigmask(signal.SIG_BLOCK,
                               installed)
        cleanup_created(created)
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
