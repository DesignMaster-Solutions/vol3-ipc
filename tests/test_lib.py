"""ipc_lib on its own: the kernel's text formats (checked against the lines the guests printed on 5.10, 6.1 and
6.12), message segmentation, shm holes, mqueue order and pid namespaces. Needs only sample/expected/."""
import glob
import os
import re

import pytest

import ipc_lib as L
from conftest import ROOT

SERIALS = sorted(glob.glob(os.path.join(ROOT, "sample", "expected", "serial-*.log")))


def native(name):
    """Every /proc/sysvipc/<name> line (header excluded) the guests printed, on every kernel."""
    out = []
    for s in SERIALS:
        for x in open(s, encoding="utf-8", errors="replace"):
            m = re.match(rf"TRUTH proc ns=\w+ file={name} \|(.*)$", x.rstrip("\r\n"))
            if m and "key" not in m.group(1):
                out.append(m.group(1))
    return out


def headers(name):
    return {m.group(1) for s in SERIALS for x in open(s, encoding="utf-8", errors="replace")
            for m in [re.match(rf"TRUTH proc ns=\w+ file={name} \|(.*key.*)$", x.rstrip("\r\n"))] if m}


def test_there_are_serial_logs_for_the_three_kernels():
    assert len(SERIALS) == 3
    assert len(native("shm")) == 12 and len(native("msg")) == 9 and len(native("sem")) == 6


@pytest.mark.parametrize("name,header", [("shm", L.SHM_HEADER), ("msg", L.MSG_HEADER), ("sem", L.SEM_HEADER)])
def test_headers_are_the_kernel_ones(name, header):
    assert headers(name) == {header}


def test_shm_line_rebuilds_every_line_the_kernel_printed():
    for line in native("shm"):
        f = [int(x, 8) if i == 2 else int(x) for i, x in enumerate(line.split())]
        d = dict(zip(("key", "id", "mode", "size", "cpid", "lpid", "nattch", "uid", "gid", "cuid", "cgid", "atime",
                      "dtime", "ctime"), f))
        d.update(rss_pages=f[14] // L.PAGE_SIZE, swap_pages=f[15] // L.PAGE_SIZE)
        assert L.shm_line(d) == line


def test_msg_line_rebuilds_every_line_the_kernel_printed():
    for line in native("msg"):
        f = [int(x, 8) if i == 2 else int(x) for i, x in enumerate(line.split())]
        d = dict(zip(("key", "id", "mode", "cbytes", "qnum", "lspid", "lrpid", "uid", "gid", "cuid", "cgid", "stime",
                      "rtime", "ctime"), f))
        assert L.msg_line(d) == line


def test_sem_line_rebuilds_every_line_the_kernel_printed():
    for line in native("sem"):
        f = [int(x, 8) if i == 2 else int(x) for i, x in enumerate(line.split())]
        d = dict(zip(("key", "id", "mode", "nsems", "uid", "gid", "cuid", "cgid"), f))
        d.update(otimes=[0, f[8]], ctime=f[9])
        assert L.sem_line(d) == line


def test_formats_print_c_types():
    d = dict(key=0xFFFFFFFF, id=0x80000000, mode=0o1600, size=1, cpid=0, lpid=0, nattch=0, uid=65534, gid=65534,
             cuid=0, cgid=0, atime=0, dtime=0, ctime=0, rss_pages=0, swap_pages=3)
    line = L.shm_line(d)
    assert line.split()[:3] == ["-1", "-2147483648", "1600"]  # key_t and id are %d of an int
    assert line.endswith(" " * 16 + "12288")  # swap pages times PAGE_SIZE, %21lu
    assert L.sem_line(dict(key=1, id=1, mode=0o600, nsems=2, uid=0, gid=0, cuid=0, cgid=0, otimes=[],
                           ctime=0)).split()[8] == "0"


def test_semotime_is_the_latest_operation():
    assert L.semotime([5, 9, 7]) == 9
    assert L.semotime([9, 5]) == 9
    assert L.semotime([0, 0, 4]) == 4
    assert L.semotime([]) == 0


def test_mq_text_is_the_kernel_text():
    assert L.mq_text(240, False, 1, 12, 0) == "QSIZE:240        NOTIFY:0     SIGNO:0     NOTIFY_PID:0     "
    assert L.mq_text(0, True, 0, 12, 90) == "QSIZE:0          NOTIFY:0     SIGNO:12    NOTIFY_PID:90    "
    assert L.mq_text(7, True, 1, 12, 90) == "QSIZE:7          NOTIFY:1     SIGNO:0     NOTIFY_PID:90    "  # SIGEV_NONE
    assert L.mq_text(1, True, 2, 10, 1234567) == "QSIZE:1          NOTIFY:2     SIGNO:0     NOTIFY_PID:1234567"


def test_mq_text_matches_every_dev_mqueue_file_of_the_guests():
    seen = 0
    for s in SERIALS:
        for x in open(s, encoding="utf-8", errors="replace"):
            m = re.match(r"TRUTH mqfile ns=\w+ name=\S+ \|(.*)$", x.rstrip("\r\n"))
            if m:
                q, n, sig, pid = (int(v) for v in re.findall(r":(\d+)", m.group(1)))
                assert L.mq_text(q, bool(pid), n, sig, pid) == m.group(1)
                seen += 1
    assert seen == 12


def test_msg_chunks_follow_load_msg():
    # msg_msg header 48 bytes: 4048 bytes in the first page, msg_msgseg header 8: 4088 in the next ones
    assert L.msg_chunks(0, 48, 8) == [0]
    assert L.msg_chunks(4048, 48, 8) == [4048]
    assert L.msg_chunks(4049, 48, 8) == [4048, 1]
    assert L.msg_chunks(6000, 48, 8) == [4048, 1952]
    assert L.msg_chunks(8192, 48, 8) == [4048, 4088, 56]
    assert L.msg_chunks(8136, 48, 8) == [4048, 4088]


def test_shm_content_fills_holes_with_zeros():
    page = 4
    data, missing = L.shm_content(10, {0: b"abcd", 2: b"ijkl"}, page)
    assert data == b"abcd\0\0\0\0ij" and missing == [1]
    data, missing = L.shm_content(9, {1: b"efghXX"}, page)
    assert data == b"\0\0\0\0efgh\0" and missing == [0, 2]
    assert L.shm_content(0, {}, page) == (b"", [])
    assert L.shm_content(8, {0: b"ab"}, page) == (b"ab\0\0\0\0\0\0", [1])


def test_mq_order_highest_priority_first_fifo_inside():
    nodes = [(1, ["low"]), (9, ["urgent"]), (5, ["mid", "mid2"])]
    assert L.mq_order(nodes) == [(9, "urgent"), (5, "mid"), (5, "mid2"), (1, "low")]
    assert L.mq_order([]) == []


def test_pid_nr_ns_sees_only_its_level():
    nums = [(120, 0xA), (3, 0xB)]  # global pid 120, pid 3 in a child pid namespace
    assert L.pid_nr_ns(1, nums, 0, 0xA) == 120
    assert L.pid_nr_ns(1, nums, 1, 0xB) == 3
    assert L.pid_nr_ns(1, nums, 1, 0xC) == 0  # another namespace at the same level
    assert L.pid_nr_ns(0, nums[:1], 1, 0xB) == 0  # a parent's pid is not visible from a child namespace
    assert L.pid_nr_ns(0, [], 0, 0xA) == 0
    assert L.pid_nr_ns(1, nums[:1], 1, 0xB) == 0  # level says 1, only level 0 could be read


def test_mode_flags():
    assert L.mode_flags(0o1640) == "dest"
    assert L.mode_flags(0o3600) == "dest,locked"
    assert L.mode_flags(0o2600) == "locked"
    assert L.mode_flags(0o640) == ""


def test_preview_is_printable():
    assert L.preview(b"ab\ncd\x00\x7f~ ", 40) == "ab.cd..~ "
    assert L.preview(b"x" * 50, 4) == "xxxx"
    assert L.preview(b"x" * 50) == "x" * 40


def test_walk_list_stops_at_head_null_and_loops():
    nxt = {1: 2, 2: 3, 3: 100}
    assert list(L.walk_list(100, 1, nxt.get)) == [1, 2, 3]
    assert list(L.walk_list(100, 100, nxt.get)) == []
    assert list(L.walk_list(100, 1, {1: 2, 2: 0}.get)) == [1, 2]
    assert list(L.walk_list(100, 1, {1: 2, 2: 1}.get)) == [1, 2]
    assert list(L.walk_list(100, 1, lambda a: a + 1, limit=5)) == [1, 2, 3, 4, 5]


def test_s32_u32_u64():
    assert (L.s32(0x7FFFFFFF), L.s32(0x80000000), L.s32(-1)) == (2147483647, -2147483648, -1)
    assert (L.u32(-1), L.u64(-1)) == (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
