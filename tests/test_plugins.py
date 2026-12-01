"""The table and --dump modes against what the guest did, and the sha256 of every payload it stored."""
import hashlib
import os

import pytest

from conftest import needs_sample, sha256s, tagged, vol

pytestmark = needs_sample


def inum(ns_text):
    return int(ns_text.split("[")[1].rstrip("]"))


@pytest.fixture(scope="module")
def out_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("dump")


@pytest.fixture(scope="module")
def shm(out_dir):
    return vol("linux.ipc.SysVShm", "--dump", out_dir=out_dir)


@pytest.fixture(scope="module")
def msg(out_dir):
    return vol("linux.ipc.SysVMsg", "--dump", out_dir=out_dir)


@pytest.fixture(scope="module")
def mq(out_dir):
    return vol("linux.ipc.PosixMqueue", "--dump", out_dir=out_dir)


def file_sha(out_dir, row):
    return hashlib.sha256(open(os.path.join(out_dir, row["File"]), "rb").read()).hexdigest()


def test_every_shm_segment_with_its_contents(shm, out_dir):
    sums = sha256s()
    got = {(r["NS"], r["ShmId"]): r for r in shm}
    want = tagged("shm")
    assert len(got) == len(want) == 4
    for t in want:
        r = got[(inum(t["ns"]), int(t["id"]))]
        assert (r["Size"], r["Cpid"], r["Lpid"], r["Nattch"]) == (int(t["size"]), int(t["pid"]), int(t["pid"]), 1)
        assert r["SHA256"] == sums[t["payload"]] == file_sha(out_dir, r), t["payload"]
        assert r["Creator"] == t["role"]


def test_segment_with_untouched_pages_is_read_as_the_process_sees_it(shm):
    b = next(t for t in tagged("shm") if t["label"] == "B")
    r = next(r for r in shm if r["NS"] == inum(b["ns"]) and r["ShmId"] == int(b["id"]))
    assert (r["PagesNotInMemory"], r["RssPages"]) == (2, 2)  # pages 1 and 3 were never written


def test_removed_segment_still_attached_is_listed_with_dest(shm):
    rm = tagged("shmrmid")[0]
    c = next(t for t in tagged("shm") if t["id"] == rm["id"] and t["role"] == rm["role"])
    r = next(r for r in shm if r["NS"] == inum(c["ns"]) and r["ShmId"] == int(c["id"]))
    assert (r["Key"], r["Flags"], r["Nattch"]) == ("0x00000000", "dest", 1)
    assert [x["Flags"] for x in shm].count("dest") == 1


def queued(role_filter=None):
    """{(ns inum, msqid): [(type, size, payload)]} still queued: what was sent minus what was received again
    (msgrcv by type takes the first message of that type)."""
    out = {}
    for t in tagged("msg"):
        out.setdefault((inum(t["ns"]), int(t["id"])), []).append((int(t["type"]), int(t["size"]), t["payload"]))
    ns_of = {int(t["id"]): inum(t["ns"]) for t in tagged("msg") if t["role"] == "ipc-msg"}
    for t in tagged("msgrcv"):
        lst = out[(ns_of[int(t["id"])], int(t["id"]))]
        lst.remove(next(m for m in lst if m[0] == int(t["type"])))
    return out


def test_every_queued_message_in_order_with_its_body(msg, out_dir):
    sums = sha256s()
    want = queued()
    got = {}
    for r in msg:
        got.setdefault((r["NS"], r["MsqId"]), []).append(r)
    assert set(got) == set(want)
    for k, msgs in want.items():
        rows = sorted(got[k], key=lambda r: r["N"])
        assert [(r["Type"], r["Size"]) for r in rows] == [(t, s) for t, s, _ in msgs], k
        assert [r["SHA256"] for r in rows] == [sums[p] for _, _, p in msgs], k
        assert all(r["SHA256"] == file_sha(out_dir, r) for r in rows)
    assert sum(len(v) for v in want.values()) == 6


def test_large_messages_use_their_segments(msg):
    segs = {r["Size"]: r["Segments"] for r in msg}
    assert (segs[100], segs[6000], segs[8192]) == (0, 1, 2)


def test_message_received_before_the_dump_is_gone(msg):
    gone = {sha256s()[p] for p in ("init.msg.Q1.1",)}
    assert not gone & {r["SHA256"] for r in msg}


def test_queue_table_counts_and_pids():
    rows = vol("linux.ipc.SysVMsg")
    want = queued()
    sender = {(inum(t["ns"]), int(t["id"])): int(t["pid"]) for t in tagged("msgq")}
    rcv = tagged("msgrcv")[0]
    for r in rows:
        msgs = want[(r["NS"], r["MsqId"])]
        assert (r["QNum"], r["CBytes"]) == (len(msgs), sum(s for _, s, _ in msgs))
        received = r["Rtime"] != 0
        assert (r["Lspid"], r["Lrpid"]) == (sender[(r["NS"], r["MsqId"])],
                                            sender[(r["NS"], r["MsqId"])] if received else 0)
    assert [r["MsqId"] for r in rows if r["Rtime"]] == [int(rcv["id"])]
    assert len(rows) == 3


def test_semaphore_values_and_last_pids():
    rows = {(r["NS"], r["SemId"]): r for r in vol("linux.ipc.SysVSem")}
    want = tagged("sem")
    assert len(rows) == len(want) == 2
    for t in want:
        r = rows[(inum(t["ns"]), int(t["id"]))]
        assert (r["Values"], r["Pids"], r["NSems"]) == (t["vals"], t["pids"], int(t["nsems"]))
        assert r["Key"] == t["key"]


def test_posix_queues_attributes_and_notification():
    rows = {(r["NS"], r["Name"]): r for r in vol("linux.ipc.PosixMqueue")}
    want = tagged("mq")
    assert len(rows) == len(want) == 4
    for t in want:
        r = rows[(inum(t["ns"]), t["queue"])]
        sent = [m for m in tagged("mqmsg") if m["ns"] == t["ns"] and m["queue"] == t["queue"]]
        assert (r["MaxMsg"], r["MsgSize"], r["CurMsgs"]) == (int(t["maxmsg"]), int(t["msgsize"]), len(sent))
        assert r["QSize"] == sum(int(m["size"]) for m in sent)
    n = tagged("mqnotify")[0]
    idle = next(r for (ns, name), r in rows.items() if name == n["queue"] and r["NotifyPid"])
    assert (idle["NotifyPid"], idle["Signo"]) == (int(n["pid"]), int(n["signo"]))
    assert sum(1 for r in rows.values() if r["NotifyPid"]) == 1


def test_posix_messages_in_receive_order_with_their_bodies(mq, out_dir):
    sums = sha256s()
    by_q = {}
    for t in tagged("mqmsg"):
        by_q.setdefault((inum(t["ns"]), t["queue"]), []).append(t)
    got = {}
    for r in mq:
        got.setdefault((r["NS"], r["Name"]), []).append(r)
    assert set(got) == set(by_q)
    for k, sent in by_q.items():
        order = sorted(sent, key=lambda t: (-int(t["prio"]), int(t["n"])))  # highest first, FIFO inside
        rows = sorted(got[k], key=lambda r: r["N"])
        assert [(r["Priority"], r["Size"]) for r in rows] == [(int(t["prio"]), int(t["size"])) for t in order], k
        assert [r["SHA256"] for r in rows] == [sums[t["payload"]] for t in order], k
        assert all(r["SHA256"] == file_sha(out_dir, r) for r in rows)
    big = next(r for r in mq if r["Size"] == 5000)
    assert big["Segments"] == 1


def test_same_keys_in_two_namespaces_are_kept_apart(shm, msg, mq):
    ns = {inum(t["ns"]) for t in tagged("shm")}
    assert len(ns) == 2
    for rows, key in ((shm, "Key"), (msg, "Key"), (mq, "Name")):
        per_ns = {n: {r[key] for r in rows if r["NS"] == n} for n in ns}
        a, b = per_ns.values()
        assert a & b  # 0x1a2b3c01, 0x1a2b3c11 and /jobs exist in both
