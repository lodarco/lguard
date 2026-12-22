"""Disk priority (the kernel's I/O class) of a thread or of another program.

Lguard reads whole files. Read at the ordinary priority, one big new file
competes for the disk with whatever the person is doing; read at the idle
class it only gets the disk when nobody else wants it. The class belongs to
a thread, so a scan worker can change its own without touching the others.

Everything here is best effort: on a kernel or an architecture without the
call nothing changes and nothing fails."""
from __future__ import annotations

import contextlib
import ctypes
import os
import platform

BEST_EFFORT, IDLE = 2, 3
_WHO_PROCESS = 1                       # "process" in the kernel's words; it means one thread
_SHIFT = 13
# (ioprio_set, ioprio_get) per architecture
_NR = {"x86_64": (251, 252), "aarch64": (30, 31), "armv7l": (314, 315), "i686": (289, 290),
       "ppc64le": (273, 274), "s390x": (282, 283), "riscv64": (30, 31)}.get(platform.machine())
_libc = None


def _call(nr: int, *args) -> int:
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    return _libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) for a in args])


def value(cls: int, level: int = 4) -> int:
    return (cls << _SHIFT) | (0 if cls == IDLE else level)


def cls_of(raw: int) -> int:
    """The class in a raw priority (the rest is the level inside it)."""
    return raw >> _SHIFT


def get(tid: int = 0) -> int | None:
    """The raw priority of a thread (0 = the calling one); None if unknown."""
    if _NR is None:
        return None
    try:
        v = _call(_NR[1], _WHO_PROCESS, tid)
    except (OSError, AttributeError, ValueError):
        return None
    return v if v >= 0 else None


def put(raw: int, tid: int = 0) -> bool:
    """Set the raw priority of a thread (0 = the calling one)."""
    if _NR is None:
        return False
    try:
        return _call(_NR[0], _WHO_PROCESS, tid, raw) == 0
    except (OSError, AttributeError, ValueError):
        return False


@contextlib.contextmanager
def calm():
    """Inside the block the calling thread reads at the idle class; what it
    had before comes back afterwards, whatever happens in between."""
    old = get()
    changed = old is not None and cls_of(old) != IDLE and put(value(IDLE))
    try:
        yield changed
    finally:
        if changed:
            put(old)


def threads_of(pid: int) -> list[int]:
    try:
        return [int(t) for t in os.listdir(f"/proc/{pid}/task")]
    except (OSError, ValueError):
        return []


def lift(pid: int) -> dict[int, int]:
    """Every thread of another program to the ordinary class. Returns what
    each had, for settle(). Threads it starts later inherit the new class."""
    before = {}
    for tid in threads_of(pid):
        old = get(tid)
        if old is not None and put(value(BEST_EFFORT), tid):
            before[tid] = old
    return before


def settle(pid: int, before: dict[int, int]):
    """Undo lift(): threads that existed get back what they had, threads
    started meanwhile get what the program's first thread had."""
    if not before:
        return
    default = before.get(pid, next(iter(before.values())))
    for tid in threads_of(pid):
        put(before.get(tid, default), tid)
