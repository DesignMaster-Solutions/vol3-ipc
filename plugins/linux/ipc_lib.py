# vol3-ipc: the pure part of the IPC plugins (no Volatility imports), so it can be tested on its own.
# Text formats are those of the kernel (ipc/shm.c, ipc/msg.c, ipc/sem.c sysvipc_*_proc_show and ipc/mqueue.c
# mqueue_read_file), identical in 5.10, 6.1 and 6.12 on 64-bit.
# Copyright 2026 Alan De Bortolo, Design Master Solutions LLC. Licensed under the Volatility Software License 1.0.

from typing import Dict, Iterable, List, Sequence, Tuple

PAGE_SIZE = 4096
SHM_DEST = 0o1000
SHM_LOCKED = 0o2000
SIGEV_SIGNAL = 0
IPC_SEM_IDS, IPC_MSG_IDS, IPC_SHM_IDS = 0, 1, 2  # index of ipc_namespace.ids[]

# 64-bit headers (BITS_PER_LONG > 32), printed by ipc_init_proc_interface() before the first object
SHM_HEADER = ("       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime"
              "      dtime      ctime                   rss                  swap")
MSG_HEADER = ("       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime"
              "      ctime")
SEM_HEADER = "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime"


def s32(v: int) -> int:
    """C int from a raw 32-bit value (%d of key_t and of the ipc id)."""
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


def u32(v: int) -> int:
    return v & 0xFFFFFFFF


def u64(v: int) -> int:
    return v & 0xFFFFFFFFFFFFFFFF


def shm_line(d: Dict) -> str:
    """One line of /proc/sysvipc/shm: "%10d %10d  %4o %21lu %5u %5u  %5lu %5u %5u %5u %5u %10llu %10llu %10llu
    %21lu %21lu" (rss and swap are page counts times PAGE_SIZE)."""
    return ("%10d %10d  %4o %21d %5d %5d  %5d %5d %5d %5d %5d %10d %10d %10d %21d %21d" % (
        s32(d["key"]), s32(d["id"]), d["mode"] & 0xFFFF, u64(d["size"]), u32(d["cpid"]), u32(d["lpid"]),
        u64(d["nattch"]), u32(d["uid"]), u32(d["gid"]), u32(d["cuid"]), u32(d["cgid"]), u64(d["atime"]),
        u64(d["dtime"]), u64(d["ctime"]), u64(d["rss_pages"] * PAGE_SIZE), u64(d["swap_pages"] * PAGE_SIZE)))


def msg_line(d: Dict) -> str:
    """One line of /proc/sysvipc/msg."""
    return "%10d %10d  %4o  %10d %10d %5d %5d %5d %5d %5d %5d %10d %10d %10d" % (
        s32(d["key"]), s32(d["id"]), d["mode"] & 0xFFFF, u64(d["cbytes"]), u64(d["qnum"]), u32(d["lspid"]),
        u32(d["lrpid"]), u32(d["uid"]), u32(d["gid"]), u32(d["cuid"]), u32(d["cgid"]), u64(d["stime"]),
        u64(d["rtime"]), u64(d["ctime"]))


def sem_line(d: Dict) -> str:
    """One line of /proc/sysvipc/sem; otime is get_semotime(): the latest sem_otime of the set."""
    return "%10d %10d  %4o %10d %5d %5d %5d %5d %10d %10d" % (
        s32(d["key"]), s32(d["id"]), d["mode"] & 0xFFFF, u32(d["nsems"]), u32(d["uid"]), u32(d["gid"]),
        u32(d["cuid"]), u32(d["cgid"]), u64(semotime(d["otimes"])), u64(d["ctime"]))


def semotime(otimes: Sequence[int]) -> int:
    """get_semotime(): sems[0].sem_otime, replaced by any later one."""
    res = otimes[0] if otimes else 0
    for t in otimes[1:]:
        if t > res:
            res = t
    return res


def mq_text(qsize: int, notify_owner: bool, sigev_notify: int, sigev_signo: int, notify_pid: int) -> str:
    """The text of /dev/mqueue/<name> (mqueue_read_file), without the final newline."""
    notify = sigev_notify if notify_owner else 0
    signo = sigev_signo if notify_owner and sigev_notify == SIGEV_SIGNAL else 0
    return "QSIZE:%-10d NOTIFY:%-5d SIGNO:%-5d NOTIFY_PID:%-6d" % (u64(qsize), s32(notify), s32(signo), s32(notify_pid))


def pid_nr_ns(level: int, numbers: Sequence[Tuple[int, int]], ns_level: int, ns: int) -> int:
    """pid_nr_ns(): the number of a struct pid (level, [(nr, ns address) per level]) seen from a pid namespace
    (its level and address); 0 when the pid is not visible there (or there is no pid)."""
    if numbers and ns_level <= level and ns_level < len(numbers) and numbers[ns_level][1] == ns:
        return numbers[ns_level][0]
    return 0


def msg_chunks(m_ts: int, header_size: int, seg_header_size: int, page: int = PAGE_SIZE) -> List[int]:
    """Sizes of the pieces of a message of m_ts bytes (load_msg/store_msg): first DATALEN_MSG bytes after the
    msg_msg header, then DATALEN_SEG bytes after each msg_msgseg header."""
    first, seg = page - header_size, page - seg_header_size
    out = [min(m_ts, first)]
    left = m_ts - out[0]
    while left > 0:
        out.append(min(left, seg))
        left -= out[-1]
    return out


def shm_content(size: int, pages: Dict[int, bytes], page: int = PAGE_SIZE) -> Tuple[bytes, List[int]]:
    """The bytes of a shared memory segment from its page-cache pages {index: content}: pages that are not in the
    page cache (never touched: shmem holes read as zeros) are zeros. Returns (content, indexes of the pages that
    were not in memory)."""
    n = (size + page - 1) // page
    buf = bytearray(n * page)
    missing = []
    for i in range(n):
        data = pages.get(i)
        if data is None:
            missing.append(i)
        else:
            buf[i * page:i * page + min(len(data), page)] = data[:page]
    return bytes(buf[:size]), missing


def mq_order(nodes: Iterable[Tuple[int, List]]) -> List[Tuple[int, object]]:
    """Messages of a POSIX queue in the order mq_receive() returns them: highest priority first (rightmost node of
    the rb-tree), FIFO inside a priority (msg_list head first). nodes: (priority, [messages in list order])."""
    out = []
    for prio, msgs in sorted(nodes, key=lambda n: -n[0]):
        out.extend((prio, m) for m in msgs)
    return out


def preview(data: bytes, n: int = 40) -> str:
    """Printable start of a payload, the rest as '.'."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:n])


def mode_flags(mode: int) -> str:
    """dest / locked flags of a shm segment mode."""
    out = []
    if mode & SHM_DEST:
        out.append("dest")
    if mode & SHM_LOCKED:
        out.append("locked")
    return ",".join(out)


def walk_list(head: int, first: int, next_of, limit: int = 100000) -> Iterable[int]:
    """Addresses of the list_head entries of a circular list (head excluded), stops on a loop or a NULL."""
    seen = set()
    node = first
    while node and node != head and node not in seen and len(seen) < limit:
        seen.add(node)
        yield node
        node = next_of(node)
