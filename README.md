# vol3-ipc: SysV IPC and POSIX message queue plugins for Volatility 3

Status: in development for the 2026 Volatility Plugin Contest.

Linux keeps System V shared memory segments, message queues and semaphore sets, and POSIX message queues,
entirely in kernel memory: none of them is a file on disk, and their contents vanish at power-off. Volatility 3 has
no plugin for any of them.

## Planned scope

- `linux.ipc.SysVShm`: every shared memory segment per IPC namespace (key, id, owner, mode, size, creator and last
  pid, attach count, segments marked for removal but still attached); `--ipcs` prints the exact
  `/proc/sysvipc/shm` text of the running kernel; `--dump` writes each segment's contents.
- `linux.ipc.SysVMsg`: every message queue and the messages still queued (type, size, contents, including the
  segments of messages larger than a page); `--ipcs` reproduces `/proc/sysvipc/msg`.
- `linux.ipc.SysVSem`: every semaphore set with the current value of each semaphore; `--ipcs` reproduces
  `/proc/sysvipc/sem`.
- `linux.ipc.PosixMqueue`: every POSIX message queue per IPC namespace with the `/dev/mqueue/<name>` text
  (QSIZE, NOTIFY, SIGNO, NOTIFY_PID) and the queued messages by priority.

Validation: reproducible memory samples (Debian 5.10, 6.1 and 6.12) from a benign guest that prints its own ground
truth (`/proc/sysvipc/*`, `/dev/mqueue/*` and the sha256 of every payload) before the dump.

## License

Volatility Software License 1.0 (see LICENSE), same as Volatility 3.
