# vol3-ipc: System V IPC and POSIX message queues from Linux memory, per IPC namespace.
#   linux.ipc.SysVShm      every shared memory segment (--ipcs: the exact /proc/sysvipc/shm text; --dump: contents)
#   linux.ipc.SysVMsg      every message queue (--messages: the queued messages; --ipcs; --dump: message bodies)
#   linux.ipc.SysVSem      every semaphore set with the value and last pid of each semaphore (--ipcs)
#   linux.ipc.PosixMqueue  every POSIX message queue (--files: the /dev/mqueue/<name> text; --messages; --dump)
# Copyright 2026 Alan De Bortolo, Design Master Solutions LLC. Licensed under the Volatility Software License 1.0.

import hashlib
import logging
import os
import sys
from typing import Dict, Iterator, List, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux
from volatility3.plugins.linux import pslist

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipc_lib as L  # noqa: E402

vollog = logging.getLogger(__name__)


class Reader:
    """Reads IPC namespaces and their objects into plain dicts."""

    def __init__(self, context: interfaces.context.ContextInterface, kernel_name: str):
        self.context = context
        self.vmlinux = context.modules[kernel_name]
        self.layer = context.layers[self.vmlinux.layer_name]
        t = self.vmlinux.get_type
        self.perm_off = {n: t(n).relative_child_offset(f) for n, f in
                         (("shmid_kernel", "shm_perm"), ("msg_queue", "q_perm"), ("sem_array", "sem_perm"))}
        self.msg_hdr, self.seg_hdr = t("msg_msg").size, t("msg_msgseg").size
        self.m_list_off = t("msg_msg").relative_child_offset("m_list")
        self.sems_off, self.sem_size = t("sem_array").relative_child_offset("sems"), t("sem").size
        self.numbers_off, self.upid_size = t("pid").relative_child_offset("numbers"), t("upid").size
        self.shmem_vfs_off = t("shmem_inode_info").relative_child_offset("vfs_inode")
        self.mq_vfs_off = t("mqueue_inode_info").relative_child_offset("vfs_inode")
        self.tree_rb_off = t("posix_msg_tree_node").relative_child_offset("rb_node")
        self.tree_list_off = t("posix_msg_tree_node").relative_child_offset("msg_list")
        self.shmem_fops = self.vmlinux.get_absolute_symbol_address("shmem_file_operations")
        self.init_ns = self.vmlinux.get_absolute_symbol_address("init_ipc_ns")

    def obj(self, type_name: str, addr: int):
        return self.vmlinux.object(object_type=type_name, offset=addr, absolute=True)

    def next_of(self, addr: int) -> int:
        return int(self.obj("list_head", addr).next)

    # ---- namespaces and pids -----------------------------------------------------------------------------------
    def namespaces(self, tasks, only_tasks: bool) -> List[Dict]:
        """Every IPC namespace a task is in (plus init_ipc_ns unless only the namespaces of some pids are asked):
        [{"addr", "inum", "pid": first task in it, "view": (level, pid ns) of that task}] in discovery order."""
        found: Dict[int, Dict] = {}
        if not only_tasks:
            found[self.init_ns] = {"addr": self.init_ns, "pid": 0, "view": (0, 0)}
        for task in tasks:
            try:
                if not task.nsproxy:
                    continue
                addr = int(task.nsproxy.ipc_ns)
                d = found.setdefault(addr, {"addr": addr, "pid": 0, "view": (0, 0)})
                if not d["pid"]:
                    d["pid"] = int(task.pid)
                    d["view"] = self.task_view(task)
            except exceptions.InvalidAddressException as e:
                vollog.info(f"pid {task.pid}: {e}")
        for d in found.values():
            ns = self.obj("ipc_namespace", d["addr"])
            d["ns"] = ns
            d["inum"] = int(ns.ns.inum)
        return list(found.values())

    def task_view(self, task) -> Tuple[int, int]:
        """(level, address) of the task's active pid namespace: the pid numbers are shown as it would see them."""
        level, nums = self.pid_numbers(int(task.thread_pid))
        return (level, nums[level][1]) if nums else (0, 0)

    def pid_numbers(self, addr: int) -> Tuple[int, List[Tuple[int, int]]]:
        if not addr:
            return 0, []
        level = int(self.obj("pid", addr).level)
        nums = []
        for i in range(level + 1):
            u = self.obj("upid", addr + self.numbers_off + i * self.upid_size)
            nums.append((int(u.nr), int(u.ns)))
        return level, nums

    def pidnr(self, addr: int, view: Tuple[int, int]) -> int:
        level, nums = self.pid_numbers(addr)
        if view == (0, 0) and nums:  # init_ipc_ns with no task listed: the initial pid namespace
            view = (0, nums[0][1])
        return L.pid_nr_ns(level, nums, view[0], view[1])

    # ---- System V ----------------------------------------------------------------------------------------------
    def objects(self, ns, which: int, type_name: str) -> Iterator:
        """The objects of one ipc_ids of a namespace, in idr order (the order of /proc/sysvipc)."""
        for ptr in ns.ids[which].ipcs_idr.get_entries():
            yield self.obj(type_name, int(ptr) - self.perm_off[type_name])

    @staticmethod
    def perm(p) -> Dict:
        return {"key": int(p.key), "id": int(p.id), "mode": int(p.mode), "uid": int(p.uid.val),
                "gid": int(p.gid.val), "cuid": int(p.cuid.val), "cgid": int(p.cgid.val), "deleted": bool(p.deleted)}

    def shm(self, shp, view) -> Dict:
        d = self.perm(shp.shm_perm)
        filp = shp.shm_file.dereference()
        inode = filp.f_inode.dereference()
        nrpages = int(inode.i_mapping.nrpages)
        shmem = int(filp.f_op) == self.shmem_fops
        # shortcut: SHM_HUGETLB segments are counted as 2 MiB pages and their contents are not read; untested
        d.update(size=int(shp.shm_segsz), cpid=self.pidnr(int(shp.shm_cprid), view),
                 lpid=self.pidnr(int(shp.shm_lprid), view), nattch=int(shp.shm_nattch), atime=int(shp.shm_atim),
                 dtime=int(shp.shm_dtim), ctime=int(shp.shm_ctim), rss_pages=nrpages if shmem else nrpages * 512,
                 swap_pages=int(self.obj("shmem_inode_info", inode.vol.offset - self.shmem_vfs_off).swapped)
                 if shmem else 0, shmem=shmem, inode=inode, ino=int(inode.i_ino))
        creator = int(shp.shm_creator)
        d["creator"] = utility.array_to_string(self.obj("task_struct", creator).comm) if creator else ""
        return d

    def shm_content(self, d) -> Tuple[bytes, List[int]]:
        if not d["shmem"]:
            return b"", []
        pages = {}
        for idx, data in d["inode"].get_contents():
            pages[idx] = data
        return L.shm_content(d["size"], pages)

    def msg_queue(self, q, view) -> Dict:
        d = self.perm(q.q_perm)
        d.update(cbytes=int(q.q_cbytes), qnum=int(q.q_qnum), qbytes=int(q.q_qbytes),
                 lspid=self.pidnr(int(q.q_lspid), view), lrpid=self.pidnr(int(q.q_lrpid), view),
                 stime=int(q.q_stime), rtime=int(q.q_rtime), ctime=int(q.q_ctime))
        d["messages"] = self.msg_list(q.q_messages)
        return d

    def msg_list(self, head) -> List[Dict]:
        out = []
        for node in L.walk_list(head.vol.offset, int(head.next), self.next_of):
            out.append(self.msg(node - self.m_list_off))
        return out

    def msg(self, addr: int) -> Dict:
        m = self.obj("msg_msg", addr)
        size = int(m.m_ts)
        return {"addr": addr, "type": int(m.m_type), "size": size, "next": int(m.next),
                "segments": len(L.msg_chunks(size, self.msg_hdr, self.seg_hdr)) - 1}

    def msg_data(self, m: Dict) -> bytes:
        """msg_msg text and the msg_msgseg chain after it (store_msg)."""
        chunks = L.msg_chunks(m["size"], self.msg_hdr, self.seg_hdr)
        out = [self.layer.read(m["addr"] + self.msg_hdr, chunks[0])]
        seg = m["next"]
        for c in chunks[1:]:
            if not seg:
                raise exceptions.InvalidAddressException(self.layer.name, 0, "message segment chain ends early")
            out.append(self.layer.read(seg + self.seg_hdr, c))
            seg = int(self.obj("msg_msgseg", seg).next)
        return b"".join(out)

    def sem_array(self, sma, view) -> Dict:
        d = self.perm(sma.sem_perm)
        n = int(sma.sem_nsems)
        sems = [self.obj("sem", sma.vol.offset + self.sems_off + i * self.sem_size) for i in range(n)]
        d.update(nsems=n, ctime=int(sma.sem_ctime), values=[int(s.semval) for s in sems],
                 pids=[self.pidnr(int(s.sempid), view) for s in sems], otimes=[int(s.sem_otime) for s in sems])
        return d

    # ---- POSIX message queues ----------------------------------------------------------------------------------
    def mqueues(self, ns, view) -> Iterator[Dict]:
        """The files of the namespace's mqueue superblock (ipc_ns->mq_mnt), as /dev/mqueue lists them."""
        if not ns.mq_mnt:
            return
        root = ns.mq_mnt.mnt_sb.s_root.dereference()
        for dentry in sorted(root.get_subdirs(), key=lambda d: d.d_name.name_as_str()):  # as ls /dev/mqueue
            if not dentry.d_inode:
                continue
            inode = dentry.d_inode.dereference()
            if not inode.is_reg:  # a property in Volatility 2.28
                continue
            info = self.obj("mqueue_inode_info", inode.vol.offset - self.mq_vfs_off)
            owner = int(info.notify_owner)
            yield {"name": dentry.d_name.name_as_str(), "ino": int(inode.i_ino), "mode": int(inode.i_mode) & 0o7777,
                   "uid": int(inode.i_uid.val), "gid": int(inode.i_gid.val), "maxmsg": int(info.attr.mq_maxmsg),
                   "msgsize": int(info.attr.mq_msgsize), "curmsgs": int(info.attr.mq_curmsgs),
                   "qsize": int(info.qsize), "owner": bool(owner), "sigev_notify": int(info.notify.sigev_notify),
                   "sigev_signo": int(info.notify.sigev_signo), "notify_pid": self.pidnr(owner, view),
                   "messages": self.mq_messages(info)}

    def mq_messages(self, info) -> List[Dict]:
        nodes = []
        for rb in info.msg_tree.get_nodes():
            leaf = int(rb) - self.tree_rb_off
            head = self.obj("list_head", leaf + self.tree_list_off)
            prio = int(self.obj("posix_msg_tree_node", leaf).priority)
            nodes.append((prio, self.msg_list(head)))
        return [dict(m, prio=p) for p, m in L.mq_order(nodes)]


def _requirements():
    return [
        requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel64"]),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
        requirements.VersionRequirement(name="linuxutils", component=linux.LinuxUtilities, version=(2, 0, 0)),
        requirements.ListRequirement(name="pid", element_type=int, optional=True,
                                     description="Only the IPC namespaces of these process IDs"),
    ]


def _flag(name, description):
    return requirements.BooleanRequirement(name=name, default=False, optional=True, description=description)


class _Base(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    def namespaces(self):
        r = Reader(self.context, self.config["kernel"])
        pids = self.config.get("pid")
        tasks = pslist.PsList.list_tasks(self.context, self.config["kernel"], pslist.PsList.create_pid_filter(pids))
        return r, r.namespaces(tasks, bool(pids))

    def dump(self, name: str, data: bytes) -> Tuple[str, str]:
        with self.open(name) as f:
            f.write(data)
            fname = f.preferred_filename
        return fname, hashlib.sha256(data).hexdigest()

    @staticmethod
    def safe(gen):
        """Rows of one namespace; a broken structure is logged, the other namespaces still print."""
        try:
            yield from gen
        except exceptions.InvalidAddressException as e:
            vollog.warning(f"unreadable IPC structure: {e}")


HEAD = [("NS", int), ("NSPid", int)]


class SysVShm(_Base):
    """System V shared memory segments per IPC namespace (shmget): /proc/sysvipc/shm and the segment contents."""

    @classmethod
    def get_requirements(cls):
        return _requirements() + [_flag("ipcs", "Print the exact /proc/sysvipc/shm text of each namespace"),
                                  _flag("dump", "Write the contents of every segment (from the page cache)")]

    def _rows(self, r, n):
        if self.config.get("ipcs"):
            yield (L.SHM_HEADER,)
        for shp in r.objects(n["ns"], L.IPC_SHM_IDS, "shmid_kernel"):
            d = r.shm(shp, n["view"])
            if self.config.get("ipcs"):
                yield (L.shm_line(d),)
                continue
            row = (f"{L.u32(d['key']):#010x}", d["id"], f"{d['mode'] & 0o777:o}", d["size"], d["cpid"], d["lpid"],
                   d["nattch"], d["uid"], d["gid"], L.mode_flags(d["mode"]) or "-", d["creator"] or "-",
                   d["rss_pages"], d["swap_pages"], d["ino"])
            if self.config.get("dump"):
                data, missing = r.shm_content(d)
                fname, sha = self.dump(f"shm-ns{n['inum']}-id{d['id']}-key{L.u32(d['key']):08x}.bin", data)
                row += (len(missing), sha, fname)
            yield row

    def _generator(self):
        r, nss = self.namespaces()
        for n in nss:
            for row in self.safe(self._rows(r, n)):
                yield 0, (n["inum"], n["pid"]) + row

    def run(self):
        if self.config.get("ipcs"):
            return renderers.TreeGrid(HEAD + [("Line", str)], self._generator())
        cols = HEAD + [("Key", str), ("ShmId", int), ("Perms", str), ("Size", int), ("Cpid", int), ("Lpid", int),
                       ("Nattch", int), ("Uid", int), ("Gid", int), ("Flags", str), ("Creator", str),
                       ("RssPages", int), ("SwapPages", int), ("Inode", int)]
        if self.config.get("dump"):
            cols += [("PagesNotInMemory", int), ("SHA256", str), ("File", str)]
        return renderers.TreeGrid(cols, self._generator())


class SysVMsg(_Base):
    """System V message queues per IPC namespace (msgget): /proc/sysvipc/msg and the messages still queued."""

    @classmethod
    def get_requirements(cls):
        return _requirements() + [_flag("ipcs", "Print the exact /proc/sysvipc/msg text of each namespace"),
                                  _flag("messages", "List the queued messages"),
                                  _flag("dump", "List the queued messages and write each message body")]

    def _rows(self, r, n):
        if self.config.get("ipcs"):
            yield (L.MSG_HEADER,)
        for q in r.objects(n["ns"], L.IPC_MSG_IDS, "msg_queue"):
            d = r.msg_queue(q, n["view"])
            if self.config.get("ipcs"):
                yield (L.msg_line(d),)
            elif self.config.get("messages") or self.config.get("dump"):
                for i, m in enumerate(d["messages"]):
                    data = r.msg_data(m)
                    row = (d["id"], f"{L.u32(d['key']):#010x}", i, m["type"], m["size"], m["segments"],
                           L.preview(data))
                    if self.config.get("dump"):
                        row += self.dump(f"msg-ns{n['inum']}-id{d['id']}-{i}-type{m['type']}.bin", data)[::-1]
                    yield row
            else:
                yield (f"{L.u32(d['key']):#010x}", d["id"], f"{d['mode'] & 0o777:o}", d["cbytes"], d["qnum"],
                       d["qbytes"], d["lspid"], d["lrpid"], d["uid"], d["gid"], d["stime"], d["rtime"], d["ctime"])

    def _generator(self):
        r, nss = self.namespaces()
        for n in nss:
            for row in self.safe(self._rows(r, n)):
                yield 0, (n["inum"], n["pid"]) + row

    def run(self):
        if self.config.get("ipcs"):
            return renderers.TreeGrid(HEAD + [("Line", str)], self._generator())
        if self.config.get("messages") or self.config.get("dump"):
            cols = HEAD + [("MsqId", int), ("Key", str), ("N", int), ("Type", int), ("Size", int),
                           ("Segments", int), ("Preview", str)]
            if self.config.get("dump"):
                cols += [("SHA256", str), ("File", str)]
            return renderers.TreeGrid(cols, self._generator())
        return renderers.TreeGrid(HEAD + [("Key", str), ("MsqId", int), ("Perms", str), ("CBytes", int),
                                          ("QNum", int), ("QBytes", int), ("Lspid", int), ("Lrpid", int),
                                          ("Uid", int), ("Gid", int), ("Stime", int), ("Rtime", int),
                                          ("Ctime", int)], self._generator())


class SysVSem(_Base):
    """System V semaphore sets per IPC namespace (semget): /proc/sysvipc/sem and every semaphore's value."""

    @classmethod
    def get_requirements(cls):
        return _requirements() + [_flag("ipcs", "Print the exact /proc/sysvipc/sem text of each namespace")]

    def _rows(self, r, n):
        if self.config.get("ipcs"):
            yield (L.SEM_HEADER,)
        for sma in r.objects(n["ns"], L.IPC_SEM_IDS, "sem_array"):
            d = r.sem_array(sma, n["view"])
            if self.config.get("ipcs"):
                yield (L.sem_line(d),)
            else:
                yield (f"{L.u32(d['key']):#010x}", d["id"], f"{d['mode'] & 0o777:o}", d["nsems"],
                       ",".join(map(str, d["values"])), ",".join(map(str, d["pids"])), d["uid"], d["gid"],
                       L.semotime(d["otimes"]), d["ctime"])

    def _generator(self):
        r, nss = self.namespaces()
        for n in nss:
            for row in self.safe(self._rows(r, n)):
                yield 0, (n["inum"], n["pid"]) + row

    def run(self):
        if self.config.get("ipcs"):
            return renderers.TreeGrid(HEAD + [("Line", str)], self._generator())
        return renderers.TreeGrid(HEAD + [("Key", str), ("SemId", int), ("Perms", str), ("NSems", int),
                                          ("Values", str), ("Pids", str), ("Uid", int), ("Gid", int),
                                          ("Otime", int), ("Ctime", int)], self._generator())


class PosixMqueue(_Base):
    """POSIX message queues per IPC namespace (mq_open): the /dev/mqueue/<name> text and the queued messages."""

    @classmethod
    def get_requirements(cls):
        return _requirements() + [_flag("files", "Print the text of /dev/mqueue/<name> for every queue"),
                                  _flag("messages", "List the queued messages in mq_receive() order"),
                                  _flag("dump", "List the queued messages and write each message body")]

    def _rows(self, r, n):
        for q in r.mqueues(n["ns"], n["view"]):
            if self.config.get("files"):
                yield (q["name"], L.mq_text(q["qsize"], q["owner"], q["sigev_notify"], q["sigev_signo"],
                                            q["notify_pid"]))
            elif self.config.get("messages") or self.config.get("dump"):
                for i, m in enumerate(q["messages"]):
                    data = r.msg_data(m)
                    row = (q["name"], i, m["prio"], m["size"], m["segments"], L.preview(data))
                    if self.config.get("dump"):
                        row += self.dump(f"mq-ns{n['inum']}-{q['name']}-{i}-prio{m['prio']}.bin", data)[::-1]
                    yield row
            else:
                yield (q["name"], q["ino"], f"{q['mode']:o}", q["uid"], q["gid"], q["maxmsg"], q["msgsize"],
                       q["curmsgs"], q["qsize"], q["notify_pid"],
                       q["sigev_signo"] if q["owner"] and q["sigev_notify"] == L.SIGEV_SIGNAL else 0)

    def _generator(self):
        r, nss = self.namespaces()
        for n in nss:
            for row in self.safe(self._rows(r, n)):
                yield 0, (n["inum"], n["pid"]) + row

    def run(self):
        if self.config.get("files"):
            return renderers.TreeGrid(HEAD + [("Name", str), ("Text", str)], self._generator())
        if self.config.get("messages") or self.config.get("dump"):
            cols = HEAD + [("Name", str), ("N", int), ("Priority", int), ("Size", int), ("Segments", int),
                           ("Preview", str)]
            if self.config.get("dump"):
                cols += [("SHA256", str), ("File", str)]
            return renderers.TreeGrid(cols, self._generator())
        return renderers.TreeGrid(HEAD + [("Name", str), ("Inode", int), ("Mode", str), ("Uid", int), ("Gid", int),
                                          ("MaxMsg", int), ("MsgSize", int), ("CurMsgs", int), ("QSize", int),
                                          ("NotifyPid", int), ("Signo", int)], self._generator())
