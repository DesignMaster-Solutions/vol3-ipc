# vol3-ipc: System V IPC and POSIX message queues from Linux memory

Four Volatility 3 plugins that recover the kernel's inter-process communication objects that live outside any file
on disk: System V shared memory segments (`shmget`), message queues (`msgget`) and semaphore sets (`semget`), and
POSIX message queues (`mq_open`). For each IPC namespace they show what `ipcs -a` and `ls /dev/mqueue` would show, and
what the live system does not give for free: the **contents** of every shared memory segment and of every message
still queued, the creator and last pids, and segments already removed (`IPC_RMID`) but still attached. One mode of
each plugin prints the text the kernel itself writes to `/proc/sysvipc/{shm,msg,sem}` and to `/dev/mqueue/<name>`,
so the output is diffed against a live system line by line.

Entry to the 2026 Volatility Plugin Contest, separate from our vol3-io-uring, vol3-cbpf, vol3-keyring and
vol3-fsnotify entries.

| Plugin | What it shows |
|---|---|
| `linux.ipc.SysVShm` | Every shared memory segment per IPC namespace: key, id, permissions, size, creator and last pid, attach count, owner, `dest` (removed with `IPC_RMID`, still attached, key already reset to 0) and `locked` flags, the creator's process name while it lives, pages resident and in swap, and the shmem inode. `--ipcs` prints `/proc/sysvipc/shm` exactly as the kernel would (including `rss` and `swap`); `--dump` writes each segment's contents, read from its page cache, with never-touched pages as zeros (as the process would read them) and their count. |
| `linux.ipc.SysVMsg` | Every message queue: key, id, permissions, bytes and messages queued, queue limit, last sender and receiver pid, times. `--messages` lists the messages in queue order (type, size, number of `msg_msgseg` segments, printable preview); `--dump` writes each body, joining the `msg_msg` and its segments; `--ipcs` prints `/proc/sysvipc/msg`. |
| `linux.ipc.SysVSem` | Every semaphore set with the current value and the last pid of each semaphore; `--ipcs` prints `/proc/sysvipc/sem` (the `otime` the kernel computes from all semaphores). |
| `linux.ipc.PosixMqueue` | Every POSIX message queue of each namespace's mqueue filesystem: name, inode, mode, owner, `mq_maxmsg`, `mq_msgsize`, messages and bytes queued, and the process registered with `mq_notify()` and its signal. `--files` prints the text of `cat /dev/mqueue/<name>` (`QSIZE NOTIFY SIGNO NOTIFY_PID`); `--messages` lists the messages in the order `mq_receive()` would return them (highest priority first, FIFO inside a priority); `--dump` writes each body. |

Every row starts with `NS` (the IPC namespace inode, as in `/proc/<pid>/ns/ipc`) and `NSPid` (a process in that
namespace, 1 for the initial one). `--pid` keeps only the namespaces of some processes. All plugins take `-r json`;
`--dump` writes into Volatility's output directory (`-o`).

## Forensic applications

| What the plugins recover | Why it matters |
|---|---|
| Contents of shared memory segments | Data handed between processes, or parked there, without ever touching the disk. `ipcs` and `/proc/sysvipc/shm` only give size and owner; reading it live needs `shmat` by a process with permission. |
| Messages still queued (SysV and POSIX), with type or priority | What one process sent and the receiver had not read at dump time: commands, job descriptions, partial results. |
| Segments removed with `IPC_RMID` and still attached (`dest`) | They no longer have a key and disappear from the system when the last process detaches; the data is still in memory until then. |
| Creator, last attach/detach, last send/receive pids, semaphore last pids | Ties each object to processes, including processes that have already exited (the kernel keeps the pid). |
| Objects of every IPC namespace | Containers (`unshare -i`, Docker, Kubernetes pods) have their own IPC objects, invisible from the host's `ipcs`. Same keys in two namespaces are kept apart. |
| `mq_notify()` registrations | Which process asked to be signalled (and with which signal) when a queue gets a message. |
| The exact `/proc/sysvipc/*` and `/dev/mqueue/*` text | Same format as the live system, so existing parsers and analysts' habits apply to memory. |

## Install and run

Requires Volatility 3 (tested with 2.28.2) and the kernel's ISF. Use the plugin directory with `-p`:

```
git clone https://github.com/DesignMaster-Solutions/vol3-ipc
vol -p vol3-ipc/plugins -s <isf dir> -f memory.elf linux.ipc.SysVShm
vol -p vol3-ipc/plugins -s <isf dir> -f memory.elf -o out linux.ipc.SysVShm --dump
vol -p vol3-ipc/plugins -s <isf dir> -f memory.elf linux.ipc.SysVMsg --messages
vol -p vol3-ipc/plugins -s <isf dir> -f memory.elf linux.ipc.SysVSem --ipcs
vol -p vol3-ipc/plugins -s <isf dir> -f memory.elf linux.ipc.PosixMqueue --files --pid 92
```

Or copy `plugins/linux/ipc.py` and `ipc_lib.py` into `volatility3/framework/plugins/linux/`. Real output on the three
kernels is in [docs/usage.md](docs/usage.md); how it works and what it does not do is in
[docs/writeup.md](docs/writeup.md).

## Output formats

- `SysVShm`: `NS NSPid Key ShmId Perms Size Cpid Lpid Nattch Uid Gid Flags Creator RssPages SwapPages Inode`;
  `--dump` adds `PagesNotInMemory SHA256 File`. `Key` is hex as `ipcs` prints it, `Perms` octal.
- `SysVMsg`: `NS NSPid Key MsqId Perms CBytes QNum QBytes Lspid Lrpid Uid Gid Stime Rtime Ctime`;
  `--messages`: `NS NSPid MsqId Key N Type Size Segments Preview` (`N` = position in the queue, 0 = next to be
  received), `--dump` adds `SHA256 File`.
- `SysVSem`: `NS NSPid Key SemId Perms NSems Values Pids Uid Gid Otime Ctime`; `Values` and `Pids` are per semaphore,
  comma-separated.
- `PosixMqueue`: `NS NSPid Name Inode Mode Uid Gid MaxMsg MsgSize CurMsgs QSize NotifyPid Signo`;
  `--messages`: `NS NSPid Name N Priority Size Segments Preview`, `--dump` adds `SHA256 File`.
- `--ipcs`: `NS NSPid Line`, the header line then one line per object, in the kernel's order (idr index).
  `--files`: `NS NSPid Name Text`, queues sorted by name as `ls` shows them. The text keeps the kernel's trailing
  spaces (`%-6d` of `NOTIFY_PID`).
- Times are seconds since the epoch, as the kernel stores them. Uids and gids are the kernel's (initial user
  namespace) values.

## Validation

`sample/` builds a benign guest (Alpine userland in QEMU, three Debian kernels: 5.10.223, 6.1.190, 6.12.115) that
creates a known population of objects and prints, before the dump, `/proc/sysvipc/*` and every `/dev/mqueue/<name>`
as each of its two IPC namespaces sees them, the sha256 of every payload it stored, and what each process did
(see [sample/README.md](sample/README.md)). The tests compare the plugins with that truth:

- `tests/test_native.py`: `--ipcs` equals `/proc/sysvipc/shm`, `msg` and `sem` and `--files` equals
  `/dev/mqueue/<name>`, every line, in order, in both namespaces (19 lines per kernel); `--pid` keeps one namespace.
- `tests/test_plugins.py`: the sha256 of every segment and every queued message (SysV and POSIX, 16 payloads) equals
  the guest's, both in the output and in the dumped file; the segment with untouched pages (2 pages not in memory),
  the removed-but-attached segment (`dest`, key 0), the message received before the dump is absent, messages with 1
  and 2 segments, POSIX order by priority, `mq_notify` pid and signal, semaphore values and pids, queue counters and
  pids, and the same keys and names in both namespaces kept apart.
- `tests/test_lib.py`: rebuilds every `/proc/sysvipc` and `/dev/mqueue` line of the three serial logs from its
  numbers, plus C integer semantics, message chunking, holes, priority order, pid namespaces and the list walk.
  No sample needed.
- `tests/sabotage.py`: plants 24 defects in the plugin and the library one at a time and requires the memory tests to
  fail on each (or every plugin's output to be unchanged on that kernel). `tests/run_mutmut.sh`: mutation testing of
  `ipc_lib`. Results: see [docs/writeup.md](docs/writeup.md#validation).

```
sample/fetch.sh                      # release samples + ISFs into sample/work*, sha256 checked
.venv/bin/pytest tests -rs
KVER=6.12.115+deb13.1-cloud-amd64 IPC_WORK=$PWD/sample/work-6.12 .venv/bin/pytest tests -rs
KVER=5.10.0-32-cloud-amd64 IPC_WORK=$PWD/sample/work-5.10 .venv/bin/pytest tests -rs
```

| Kernel | `/proc/sysvipc` and `/dev/mqueue` lines equal | Contents (sha256) | Tables |
|---|---|---|---|
| Debian 6.1.190 (`6.1.0-54-cloud-amd64`) | 19/19 | 16/16 | tested |
| Debian 6.12.115 (`6.12.115+deb13.1-cloud-amd64`) | 19/19 | 16/16 | tested |
| Debian 5.10.223 (`5.10.0-32-cloud-amd64`) | 19/19 | 16/16 | tested |

## What it does not read

- **Shared memory pages in swap.** Pages swapped out are not in the page cache; they are counted (`SwapPages`, as
  `/proc` does) and dumped as zeros. The guests have no swap, so this path is untested.
- **`SHM_HUGETLB` segments.** Detected (their file is not shmem); `rss` is computed for 2 MiB pages and contents are
  not dumped. Untested.
- **Pids are shown as the namespace's first process sees them** (its pid namespace); a pid not visible there is 0,
  as in `/proc`. Uids/gids are not translated through user namespaces.
- **Messages being copied at dump time** (a sender or receiver in the middle of `msgsnd`/`msgrcv`) may be incomplete;
  a broken segment chain is reported and that namespace's remaining rows are skipped with a warning.
- Only x86-64 was tested (4 KiB pages; the 64-bit `/proc/sysvipc/shm` header).

## Kernel structures used

`ipc_namespace` (`ids[3]`, `mq_mnt`, `ns.inum`) from `init_ipc_ns` and every task's `nsproxy->ipc_ns`; `ipc_ids.ipcs_idr`
(walked with Volatility's `IDR`/xarray support); `kern_ipc_perm` (`key`, `id`, `mode`, `uid`, `gid`, `cuid`, `cgid`)
embedded in `shmid_kernel` (`shm_file`, `shm_nattch`, `shm_segsz`, `shm_atim/dtim/ctim`, `shm_cprid`, `shm_lprid`,
`shm_creator`), `msg_queue` (`q_stime/rtime/ctime`, `q_cbytes`, `q_qnum`, `q_qbytes`, `q_lspid`, `q_lrpid`,
`q_messages`) and `sem_array` (`sem_ctime`, `sem_nsems`, `sems[]`: `semval`, `sempid`, `sem_otime`); `msg_msg`
(`m_list`, `m_type`, `m_ts`, `next`, text after the header) and `msg_msgseg` (`next`, text after it);
`file.f_inode`/`f_op` (compared with `shmem_file_operations`), `inode.i_mapping` page cache (Volatility's
`inode.get_contents()`), `address_space.nrpages`, `shmem_inode_info.swapped`; the mqueue superblock's root dentry
children, `mqueue_inode_info` (`attr`, `qsize`, `notify`, `notify_owner`, `msg_tree` rb-tree of
`posix_msg_tree_node` with `priority` and `msg_list`); `pid` (`level`, `numbers[]`) and `task_struct.thread_pid`.
Formats: `sysvipc_shm_proc_show` (ipc/shm.c), `sysvipc_msg_proc_show` (ipc/msg.c), `sysvipc_sem_proc_show`
(ipc/sem.c), `mqueue_read_file` (ipc/mqueue.c), identical in 5.10, 6.1 and 6.12.

## Troubleshooting

- **No rows.** No IPC objects in that namespace (`ipcs` would be empty too), or `--pid` selected a process whose
  namespace has none. Without `--pid` the initial namespace is always listed, with its header in `--ipcs` mode.
- **`PagesNotInMemory` > 0.** Pages never written (shmem holes read as zeros, exactly what the process would read) or
  swapped out (`SwapPages` > 0). The dump has zeros there either way.
- **`unreadable IPC structure` warning.** A pointer in that namespace could not be read (smeared dump, object freed
  mid-dump); the other namespaces are still printed.
- **Symbol errors.** The ISF must match the kernel exactly (`vol banners.Banners` shows the banner). Build it with
  `dwarf2json linux --elf vmlinux-<version> --system-map System.map-<version>`; Debian ships the vmlinux in
  `linux-image-<version>-dbg`. The structures used are all in a normal dwarf2json ISF (including `shmid_kernel` and
  `mqueue_inode_info`, which are private to ipc/).
- **A paging error on a QEMU dump.** Dump with `-cpu ...,la57=off` (Volatility needs 4-level paging).

License: Volatility Software License 1.0 (see LICENSE.txt).
