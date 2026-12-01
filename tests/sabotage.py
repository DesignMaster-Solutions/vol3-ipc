"""Breaks the plugins on purpose, one defect at a time, and checks that the memory tests notice each one.
A sabotage that leaves every test green is a hole in the tests, unless every plugin prints exactly what it printed
before on this sample (an "equivalent" sabotage: the broken branch is not taken on this kernel).
Needs the memory sample (see sample/README.md). Usage: .venv/bin/python tests/sabotage.py [name filter]
Run it per kernel with KVER/IPC_WORK as for pytest."""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = "linux/ipc.py"
LIB = "linux/ipc_lib.py"
SABOTAGES = [
    ("creator pid read from the last pid", P, "cpid=self.pidnr(int(shp.shm_cprid), view)",
     "cpid=self.pidnr(int(shp.shm_lprid), view)"),
    ("rss counted in huge pages", P, "rss_pages=nrpages if shmem else nrpages * 512",
     "rss_pages=nrpages * 512 if shmem else nrpages"),
    ("swap read from the inode instead of shmem_inode_info", P,
     'inode.vol.offset - self.shmem_vfs_off).swapped', 'inode.vol.offset).swapped'),
    ("creator comm not read", P, "creator = int(shp.shm_creator)", "creator = 0"),
    ("message segments read without skipping their header", P, "self.layer.read(seg + self.seg_hdr, c)",
     "self.layer.read(seg, c)"),
    ("second message segment never followed", P, "seg = int(self.obj(\"msg_msgseg\", seg).next)", "pass"),
    ("mqueue priorities in tree order", P, "L.mq_order(nodes)]", "[(p, m) for p, ms in nodes for m in ms]]"),
    ("mqueue list read from the rb_node", P, "leaf + self.tree_list_off)", "leaf)"),
    ("mqueue names in dcache order", P, "sorted(root.get_subdirs(), key=lambda d: d.d_name.name_as_str())",
     "root.get_subdirs()"),
    ("pid option ignored", P, "r.namespaces(tasks, bool(pids))", "r.namespaces(tasks, False)"),
    ("namespace pid view not taken from its task", P, 'd["view"] = self.task_view(task)', "pass"),
    ("only the global pid level read", P, "for i in range(level + 1):", "for i in range(1):"),
    ("kern_ipc_perm taken as the object start on every type", P, "int(ptr) - self.perm_off[type_name]",
     "int(ptr) - 8"),
    ("semaphore array stride of 32 bytes", P, "self.sems_off + i * self.sem_size", "self.sems_off + i * 32"),
    ("cuid read from uid", P, '"cuid": int(p.cuid.val)', '"cuid": int(p.uid.val)'),
    ("lrpid read from lspid", P, "lrpid=self.pidnr(int(q.q_lrpid), view)", "lrpid=self.pidnr(int(q.q_lspid), view)"),
    ("notify signo read from sigev_notify", P, '"sigev_signo": int(info.notify.sigev_signo)',
     '"sigev_signo": int(info.notify.sigev_notify)'),
    ("shm key printed unsigned", LIB, '"%10d %10d  %4o %21d', '"%10u %10d  %4o %21d'),
    ("shm rss in pages", LIB, "u64(d[\"rss_pages\"] * PAGE_SIZE)", "u64(d[\"rss_pages\"])"),
    ("msg line misses the double space before cbytes", LIB, '"%10d %10d  %4o  %10d', '"%10d %10d  %4o %10d'),
    ("sem otime from the first semaphore", LIB, "u64(semotime(d[\"otimes\"]))", "u64(d[\"otimes\"][0])"),
    ("mqueue signo shown without a signal notification", LIB,
     "signo = sigev_signo if notify_owner and sigev_notify == SIGEV_SIGNAL else 0", "signo = 0"),
    ("first message chunk of a whole page", LIB, "first, seg = page - header_size", "first, seg = page"),
    ("shm holes dropped", LIB, "            missing.append(i)\n", "            missing.append(i)\n            continue\n"),
]


def outputs(plugins):
    """Text output of every plugin mode on the sample, the way the tests run them."""
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from conftest import ELF, WORK
    d = tempfile.mkdtemp()
    runs = [["linux.ipc.SysVShm"], ["linux.ipc.SysVShm", "--ipcs"], ["linux.ipc.SysVShm", "--dump"],
            ["linux.ipc.SysVMsg"], ["linux.ipc.SysVMsg", "--ipcs"], ["linux.ipc.SysVMsg", "--dump"],
            ["linux.ipc.SysVSem"], ["linux.ipc.SysVSem", "--ipcs"], ["linux.ipc.PosixMqueue"],
            ["linux.ipc.PosixMqueue", "--files"], ["linux.ipc.PosixMqueue", "--dump"]]
    out = [subprocess.run([os.path.join(ROOT, ".venv", "bin", "vol"), "-q", "-r", "json", "-o", d, "-p", plugins,
                           "-s", os.path.join(WORK, "isf"), "-f", ELF, *p], capture_output=True, text=True).stdout
           for p in runs]
    shutil.rmtree(d)
    return out


if __name__ == "__main__":
    holes = equivalent = 0
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    for name, f, old, new in SABOTAGES:
        if only not in name:
            continue
        d = tempfile.mkdtemp()
        shutil.copytree(os.path.join(ROOT, "plugins"), os.path.join(d, "plugins"))
        path = os.path.join(d, "plugins", f)
        src = open(path).read()
        assert src.count(old) == 1, f"anchor not unique/found: {name}"
        open(path, "w").write(src.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                            os.path.join(ROOT, "tests", "test_native.py"), os.path.join(ROOT, "tests", "test_plugins.py")],
                           env={**os.environ, "IPC_PLUGINS": os.path.join(d, "plugins")},
                           capture_output=True, text=True)
        caught = r.returncode != 0
        same = not caught and outputs(os.path.join(d, "plugins")) == outputs(os.path.join(ROOT, "plugins"))
        equivalent += same
        holes += not caught and not same
        last = [x for x in r.stdout.splitlines() if x.startswith("FAILED")][:1]
        verdict = "CAUGHT" if caught else "SAME  " if same else "MISSED"
        print(f"{verdict}  {name}  {last[0][7:100] if last else ''}", flush=True)
        shutil.rmtree(d)
    ran = sum(only in s[0] for s in SABOTAGES)
    print(f"{ran - holes - equivalent}/{ran - equivalent} sabotages caught"
          + (f", {equivalent} equivalent on this sample (same output of every plugin mode)" if equivalent else ""))
    sys.exit(1 if holes else 0)
