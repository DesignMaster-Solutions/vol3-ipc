# vol3-ipc: write-up

## Why

System V IPC (shared memory, message queues, semaphores; `sysvipc(7)`) and POSIX message queues (`mq_overview(7)`)
are kernel objects that no file on disk backs. A segment created with `shmget()` lives in an internal shmem file
that no directory points to; a message sent with `msgsnd()` or `mq_send()` sits in kernel memory until someone
receives it. They are still widely used: PostgreSQL allocates a System V segment at startup (PostgreSQL
documentation, "Managing Kernel Resources"), Oracle Database installations size their System V limits through
`kernel.shmmax`/`shmall`/`sem`, and container runtimes give each container its own IPC namespace (Docker `--ipc`,
Kubernetes `hostIPC`).

On a live system, `ipcs` (util-linux) and `/proc/sysvipc/{shm,msg,sem}` (`proc(5)`) list the objects of the caller's
namespace only, with metadata only: the contents of a segment or of a queued message are not shown, and reading them
requires attaching or receiving, which changes the evidence (attach counts and times, or the message is gone).
`/dev/mqueue` (once mounted) shows one line per POSIX queue (`QSIZE`, `NOTIFY`, `SIGNO`, `NOTIFY_PID`), again
without the messages. After power-off nothing is left.

Volatility 3 has no plugin for any of these (the develop tree was checked on 2026-12-01: no `ipc`, `sysv`, `shm` or
`mqueue` plugin; no third-party plugin found on GitHub either). Memory is the only place where an examiner can see
all namespaces at once, the data itself, segments already removed but still attached, and the pids of processes
that have since exited.

## What the plugins show

One plugin per object type, all per IPC namespace (`NS` = the namespace inode, as `/proc/<pid>/ns/ipc` shows it):
`linux.ipc.SysVShm`, `SysVMsg`, `SysVSem` and `PosixMqueue`. Each has a table mode with the fields an analyst
filters on, a native mode that prints exactly what the kernel would print to `/proc/sysvipc/*` or
`/dev/mqueue/<name>` in that namespace (`--ipcs`, `--files`), and, where there is data, `--messages` and `--dump`
(contents to files, with their sha256 in the output). Examples with real output: [usage.md](usage.md).

## Design

- **Namespaces.** `init_ipc_ns` plus the `nsproxy->ipc_ns` of every task, deduplicated; `--pid` keeps the namespaces
  of some processes. For each namespace the first task found is the "viewer": pids are translated into its pid
  namespace with the kernel's `pid_nr_ns()` rule (`pid->numbers[ns->level]` if `numbers[level].ns` is that
  namespace, else 0), which is what `/proc/sysvipc` does for the reader.
- **System V objects.** `ipc_namespace.ids[]` (sem, msg, shm) hold an `idr` whose entries point to the
  `kern_ipc_perm` embedded in `sem_array`, `msg_queue` and `shmid_kernel`. Volatility already walks idr/xarray
  (`IDR.get_entries()`), so the plugin only subtracts the member offset. Idr order is index order, the order
  `sysvipc_find_ipc()` prints.
- **Shared memory contents.** `shm_file` is a shmem file (compared with `shmem_file_operations`); its inode's page
  cache gives the resident pages through Volatility's `inode.get_contents()`. The segment is rebuilt at its exact
  size with missing pages as zeros: a shmem hole reads as zeros, so that is what the process would see. `rss` is
  `i_mapping->nrpages` and `swap` is `shmem_inode_info.swapped`, as `shm_add_rss_swap()` computes them.
- **Messages.** A message is a `msg_msg` with up to `PAGE_SIZE - sizeof(msg_msg)` bytes right after the header and a
  chain of `msg_msgseg` with `PAGE_SIZE - sizeof(msg_msgseg)` bytes each (`load_msg()`/`store_msg()` in
  ipc/msgutil.c). The header sizes come from the ISF. SysV queues keep messages on `q_messages`; POSIX queues keep
  them in `mqueue_inode_info.msg_tree`, an rb-tree of `posix_msg_tree_node` (one per priority, each with a FIFO
  `msg_list`). `mq_receive()` takes the rightmost node first, so the plugin lists highest priority first and FIFO
  inside a priority.
- **POSIX queues.** Each namespace has its own internal mqueue mount (`ipc_ns->mq_mnt`); its root dentry's children
  are the queues, and each inode sits inside a `mqueue_inode_info`. The `/dev/mqueue/<name>` text is
  `mqueue_read_file()`'s `snprintf` with the same conditions on `notify_owner` and `SIGEV_SIGNAL`.
- **Pure library.** Formats, C integer conversions (`%d` of `key_t`, `%lu` of sizes), message chunking, hole
  filling, priority order and `pid_nr_ns` live in `ipc_lib.py` without Volatility imports, so they are tested and
  mutation-tested on their own.
- **Versions.** The structures and formats used are the same in 5.10, 6.1 and 6.12 (field names checked in the three
  ISFs; `shmid_kernel.mlock_user` became `mlock_ucounts` and is not used). All offsets come from the ISF.

## Validation

The sample guest (see [../sample/README.md](../sample/README.md)) builds 4 shared memory segments (one with pages
never written, one removed while attached), 3 message queues (6 messages still queued, one received before the dump,
messages with 1 and 2 segments), 2 semaphore sets, 4 POSIX queues (priorities, a 5000-byte message, an `mq_notify`
registration) across two IPC namespaces that reuse the same keys and names. Before the dump it prints the kernel's
own text from each namespace and the sha256 of every payload.

On each of the three kernels:

- `--ipcs` and `--files` equal the guest's `/proc/sysvipc/{shm,msg,sem}` and `/dev/mqueue/*`: 19 of 19 lines, both
  namespaces, including `rss` of the segment with holes, `SHM_DEST` in the mode, `otime` of the semaphore set and
  the trailing spaces of the mqueue text.
- The 16 payloads still in the kernel match their sha256 (in the output and in the dumped files); the received
  message is absent.
- The table modes match what each role did (counts, pids, values, notification, order).

Tests that pass on the first run prove little, so two checks make them fail on purpose:

- `tests/sabotage.py`: 24 defects planted one at a time in `ipc.py` and `ipc_lib.py` (wrong pid field, wrong offset
  or stride, segments read without skipping their header, the second segment never followed, priorities in tree
  order, names in dcache order, `--pid` ignored, a different `printf` width, ...). Full run on each of the three kernels (logs identical in verdicts): 16 of the 17 non-equivalent sabotages caught,
  7 equivalent on these samples, 1 missed: listing the POSIX queues in dcache order instead of `ls` order, because
  `test_files...` compared a dict. The test now also checks the order, and that sabotage was then caught on 6.1.
  One of the "equivalent" ones (dropping shm holes) turned out to be a no-op edit and was replaced by "holes not
  zeroed", caught on 6.1. The 6 remaining equivalents are real limits of the sample, not of the tests: creator and
  last pid are the same process; there is no swap; there is a single pid namespace (two sabotages of the pid
  view); every object is owned by root (cuid = uid); every key is positive (the unsigned-key sabotage is caught by
  `test_lib.py` instead).
- `tests/run_mutmut.sh` (mutmut 3.8.1 on `ipc_lib.py`): 263 mutants killed and 5 timeouts (endless loops in the
  list walk and message chunking, detected) on the first run. Of the 5 survivors, two were real gaps, now covered by
  asserts seen failing against the mutant first: `pid_nr_ns` with fewer `numbers[]` than its level, and the default
  preview length. The other three are equivalent: `t > res` to `t >= res` in the maximum, and the 100000-entry loop
  limit of the list walk (two mutants).
- During development the suite also caught a real mistake of ours: calling `inode.is_reg()` as a method (it is a
  property in Volatility 2.28) broke the mqueue listing, and `test_files_is_the_dev_mqueue_text_of_each_queue`
  failed until it was reverted.

## Limits

- Shared memory pages in swap are counted but dumped as zeros; `SHM_HUGETLB` segments are recognised but their
  contents are not dumped and their `rss` assumes 2 MiB pages. Neither is exercised by the samples.
- Uids and gids are shown as kernel values (initial user namespace), not translated per user namespace.
- A message caught in the middle of `msgsnd`/`msgrcv` may be incomplete; a broken segment chain stops that
  namespace with a warning.
- x86-64 only (tested), 4 KiB pages assumed for message chunking and holes.
- No plugin works without the ISF (there is no scanner fallback): the structures are found from `init_ipc_ns` and
  the task list.
