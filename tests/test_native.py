"""--ipcs and --files against the text the live guest read from /proc/sysvipc/* and /dev/mqueue/*, line by line,
in each IPC namespace."""
import pytest

from conftest import native_truth, needs_sample, ns_inum, vol

pytestmark = needs_sample


@pytest.mark.parametrize("plugin,name", [("SysVShm", "shm"), ("SysVMsg", "msg"), ("SysVSem", "sem")])
def test_ipcs_is_the_proc_sysvipc_text_of_each_namespace(plugin, name):
    proc, _ = native_truth()
    rows = vol(f"linux.ipc.{plugin}", "--ipcs")
    for label, inum in ns_inum().items():
        got = [r["Line"] for r in rows if r["NS"] == inum]
        assert got == proc[(label, name)], (label, name)
    assert {r["NS"] for r in rows} == set(ns_inum().values())


def test_files_is_the_dev_mqueue_text_of_each_queue():
    _, mq = native_truth()
    inum = ns_inum()
    rows = vol("linux.ipc.PosixMqueue", "--files")
    got = {(label, r["Name"]): r["Text"] for r in rows
           for label in inum if inum[label] == r["NS"]}
    assert got == mq
    assert len(mq) == 4
    for label, n in inum.items():  # in the order ls /dev/mqueue prints them, as the guest read them
        assert [r["Name"] for r in rows if r["NS"] == n] == [
            name for (lb, name) in mq if lb == label]


def test_pid_option_keeps_only_that_namespace():
    from conftest import tagged
    ns2 = int(tagged("done")[-1]["pid"])  # ipc-ns2 is the last role
    rows = vol("linux.ipc.SysVShm", "--ipcs", "--pid", str(ns2))
    assert {r["NS"] for r in rows} == {ns_inum()["ns2"]} and len(rows) == 2
    assert {r["NSPid"] for r in rows} == {ns2}
