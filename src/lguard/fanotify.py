"""fanotify through ctypes (no third-party modules).

Two listeners:

Fanotify   marks whole filesystems for FAN_CLOSE_WRITE: the kernel reports
           every file that was open for writing and has just been closed, on
           the entire filesystem, without per-directory watches (inotify
           would need millions). Where the kernel can (5.0+), it also reports
           programs being started (FAN_OPEN_EXEC).
DirEvents  (Linux 5.9+) reports names that appear by rename and names that
           disappear: a download moved into place when it finishes gives no
           close-write event, and ransomware deletes the originals. On older
           kernels it is simply not available and the daemon falls back to
           re-checking folders.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import struct

FAN_CLOEXEC = 0x01
FAN_NONBLOCK = 0x02
FAN_CLASS_NOTIF = 0x00
FAN_UNLIMITED_QUEUE = 0x10

FAN_MARK_ADD = 0x01
FAN_MARK_MOUNT = 0x10
FAN_MARK_IGNORED_MASK = 0x20
FAN_MARK_IGNORED_SURV_MODIFY = 0x40
FAN_MARK_FILESYSTEM = 0x100

FAN_CLOSE_WRITE = 0x08
FAN_OPEN_EXEC = 0x1000                      # Linux 5.0+
FAN_MOVED_FROM = 0x40
FAN_MOVED_TO = 0x80
FAN_DELETE = 0x200
FAN_ONDIR = 0x40000000
FAN_REPORT_DFID_NAME = 0x400 | 0x800        # FAN_REPORT_DIR_FID | FAN_REPORT_NAME
FAN_EVENT_INFO_TYPE_DFID_NAME = 2
O_PATH = 0o10000000
FAN_Q_OVERFLOW = 0x4000
FAN_NOFD = -1
AT_FDCWD = -100

_META = struct.Struct("=IBBHQii")   # event_len, vers, reserved, metadata_len, mask, fd, pid

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
_libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
_libc.open_by_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]


# Errors of read() that are about the listener or this process, not about one file.
_BROKEN = {errno.EBADF, errno.EFAULT, errno.EINVAL, errno.EMFILE, errno.ENFILE, errno.ENOMEM}
# The file was deleted before its event was read (or there was nothing to read).
_GONE = {errno.ENOENT, errno.ESTALE, errno.EAGAIN}


class Fanotify:
    def __init__(self, unlimited_queue: bool = True):
        flags = FAN_CLASS_NOTIF | FAN_CLOEXEC | (FAN_UNLIMITED_QUEUE if unlimited_queue else 0)
        event_flags = os.O_RDONLY | os.O_LARGEFILE | os.O_CLOEXEC | os.O_NOATIME
        fd = _libc.fanotify_init(flags, event_flags)
        if fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, f"fanotify_init: {os.strerror(e)}")
        self.fd = fd
        self.exec_events = True         # until a kernel refuses FAN_OPEN_EXEC
        # Files of this very process that must never come back as an event
        # descriptor (see protect()).
        self._protected_paths: set[str] = set()
        self._protected_inodes: set[tuple[int, int]] = set()
        self.kept: list[int] = []       # descriptors of protected files that did arrive

    def protect(self, paths) -> None:
        """Keep these files out of the event stream.

        An event arrives as a descriptor the kernel opened in this process,
        and it has to be closed. Closing ANY descriptor of a file drops every
        POSIX lock the process holds on that file - also the locks SQLite
        holds on the inventory and its -wal/-shm. The next process to close
        the inventory then believes it is the last user, deletes the log, and
        the inventory is damaged. So events on these files are switched off
        in the kernel (an ignore mark on the inode), and should one arrive
        anyway its descriptor is kept open instead of closed (read()).

        Call it after the files exist and before any filesystem is marked;
        calling again picks up files that appeared since."""
        for path in paths:
            self._protected_paths.add(path)
            try:
                st = os.stat(path)
            except OSError:
                continue
            key = (st.st_dev, st.st_ino)
            if key in self._protected_inodes:
                continue
            self._protected_inodes.add(key)
            for mask in (FAN_CLOSE_WRITE | FAN_OPEN_EXEC, FAN_CLOSE_WRITE):
                r = _libc.fanotify_mark(self.fd, FAN_MARK_ADD | FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY,
                                        mask, AT_FDCWD, path.encode())
                if r == 0:
                    break

    def is_protected(self, path: str | None, st: os.stat_result | None) -> bool:
        """Is this event about one of the protected files themselves?

        The name alone does not tell: a container with Lguard inside has an
        inventory of its own, and its events carry the same name as seen from
        in there. Taken for ours, every one of them left a descriptor open
        here, until the service restarted itself."""
        if st is not None and (st.st_dev, st.st_ino) in self._protected_inodes:
            return True
        if path not in self._protected_paths:
            return False
        if st is None:
            return True                         # cannot tell: keep it, that is always safe
        try:
            real = os.stat(path)                # looks at the name only, opens nothing
        except OSError:
            return True
        if (real.st_dev, real.st_ino) != (st.st_dev, st.st_ino):
            return False                        # the same name in somebody else's file tree
        self._protected_inodes.add((st.st_dev, st.st_ino))      # ours, created a moment ago
        return True

    def mark(self, path: str) -> str:
        """Watch the filesystem containing `path` (falls back to the mount
        for filesystems that refuse filesystem marks, e.g. FUSE)."""
        for mask in ([FAN_CLOSE_WRITE | FAN_OPEN_EXEC] if self.exec_events else []) + [FAN_CLOSE_WRITE]:
            for how, flag in (("filesystem", FAN_MARK_FILESYSTEM), ("mount", FAN_MARK_MOUNT)):
                r = _libc.fanotify_mark(self.fd, FAN_MARK_ADD | flag, mask, AT_FDCWD, path.encode())
                if r == 0:
                    return how
                e = ctypes.get_errno()
                if e not in (errno.EINVAL, errno.EXDEV, errno.ENODEV, errno.EOPNOTSUPP):
                    raise OSError(e, f"fanotify_mark {path}: {os.strerror(e)}")
            if mask & FAN_OPEN_EXEC:
                self.exec_events = False
        raise OSError(errno.EOPNOTSUPP, f"fanotify cannot watch {path}")

    def read(self):
        """Yield (path | None, pid, overflow, first bytes, what) for each
        event, what = "write", "start" (a program being run) or both joined
        by "+"; closes event fds.

        The kernel opens the file of an event only now. When that fails, and
        no other event was waiting in front of it, the whole read fails with
        the error of that one file, and its event is used up. That is no
        reason to stop: a file that is gone needs no check, and one that
        could not be opened is left to the next sweep (an overflow)."""
        try:
            buf = os.read(self.fd, 256 * 1024)
        except OSError as e:
            if e.errno in _BROKEN:
                raise
            if e.errno not in _GONE:
                yield None, 0, True, b"", ""
            return
        off = 0
        while off + _META.size <= len(buf):
            event_len, vers, _r, mlen, mask, fd, pid = _META.unpack_from(buf, off)
            if event_len < _META.size:
                break
            off += event_len
            if mask & FAN_Q_OVERFLOW:
                yield None, 0, True, b"", ""
                continue
            if fd < 0:
                continue
            what = "+".join(w for w, bit in (("write", FAN_CLOSE_WRITE), ("start", FAN_OPEN_EXEC)) if mask & bit)
            magic = b""
            path, st = None, None
            try:
                st = os.fstat(fd)
                path = os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                pass
            if self.is_protected(path, st):
                self.kept.append(fd)            # never closed: see protect()
                continue
            try:
                if path and mask & FAN_CLOSE_WRITE:
                    magic = os.pread(fd, 8, 0)  # costs nothing: the file is already open
            except OSError:
                path = None
            finally:
                os.close(fd)
            # A file that was deleted meanwhile has no name any more. (The
            # kernel marks it by appending " (deleted)" to the old name, but a
            # file may really be called that: the link count tells.)
            if path and st is not None and st.st_nlink > 0:
                yield path, pid, False, magic, what

    def close(self):
        os.close(self.fd)


class DirEvents:
    """Names moved into place, moved away or deleted, on whole filesystems.

    Events arrive as (folder handle, name) instead of an open descriptor; the
    handle is turned back into a path with open_by_handle_at()."""

    def __init__(self):
        flags = FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_UNLIMITED_QUEUE | FAN_REPORT_DFID_NAME
        fd = _libc.fanotify_init(flags, os.O_RDONLY)
        if fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, f"fanotify_init (names): {os.strerror(e)}")     # EINVAL before Linux 5.9
        self.fd = fd
        # Nothing here keeps a folder open between events: an open folder
        # would make its disk impossible to unmount (USB sticks).
        self.roots: list[str] = []
        self._by_fsid: dict[bytes, str] = {}

    def mark(self, path: str):
        mask = FAN_MOVED_TO | FAN_MOVED_FROM | FAN_DELETE | FAN_ONDIR
        r = _libc.fanotify_mark(self.fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, mask, AT_FDCWD, path.encode())
        if r != 0:
            e = ctypes.get_errno()
            raise OSError(e, f"fanotify_mark (names) {path}: {os.strerror(e)}")
        if path not in self.roots:
            self.roots.append(path)

    def unmark(self, path: str):
        if path in self.roots:
            self.roots.remove(path)
        self._by_fsid = {k: v for k, v in self._by_fsid.items() if v != path}

    def _dir_path(self, fsid: bytes, handle: bytes, fds: dict) -> str | None:
        known = self._by_fsid.get(fsid)
        for root in ([known] if known else list(self.roots)):
            if root not in fds:
                try:
                    fds[root] = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                except OSError:
                    continue
            fd = _libc.open_by_handle_at(fds[root], handle, O_PATH | os.O_CLOEXEC)
            if fd < 0:
                continue
            try:
                self._by_fsid[fsid] = root
                return os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                return None
            finally:
                os.close(fd)
        return None

    def read(self):
        """Read one batch of events. Returns a list of (what, path, pid,
        is_dir): what is "moved_to", "moved_from" or "delete";
        (None, None, 0, False) on queue overflow."""
        fds: dict[str, int] = {}
        try:
            return list(self._read(fds))
        finally:
            for fd in fds.values():
                os.close(fd)

    def _read(self, fds):
        buf = os.read(self.fd, 256 * 1024)
        off = 0
        while off + _META.size <= len(buf):
            event_len, vers, _r, mlen, mask, fd, pid = _META.unpack_from(buf, off)
            if event_len < _META.size:
                break
            end = off + event_len
            info = off + mlen
            off = end
            if mask & FAN_Q_OVERFLOW:
                yield None, None, 0, False
                continue
            while info + 4 <= end:
                itype, _pad, ilen = struct.unpack_from("=BBH", buf, info)
                if ilen < 4:
                    break
                if itype == FAN_EVENT_INFO_TYPE_DFID_NAME:
                    fsid = bytes(buf[info + 4:info + 12])
                    hbytes, _htype = struct.unpack_from("=Ii", buf, info + 12)
                    hend = info + 20 + hbytes
                    handle = bytes(buf[info + 12:hend])
                    name = bytes(buf[hend:info + ilen]).split(b"\0", 1)[0]
                    d = self._dir_path(fsid, handle, fds)
                    if d and name and not d.endswith(" (deleted)"):
                        path = os.path.join(d, name.decode("utf-8", "surrogateescape"))
                        # Quick changes to one name arrive as ONE event with
                        # several bits (moved here and deleted at once).
                        for bit, what in ((FAN_MOVED_TO, "moved_to"), (FAN_MOVED_FROM, "moved_from"), (FAN_DELETE, "delete")):
                            if mask & bit:
                                yield what, path, pid, bool(mask & FAN_ONDIR)
                info += ilen

    def close(self):
        os.close(self.fd)
