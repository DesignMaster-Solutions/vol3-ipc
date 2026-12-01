# Memory samples

Three dumps of the same benign guest: Debian 12 `6.1.0-54-cloud-amd64` (6.1.190-1), Debian 13
`6.12.115+deb13.1-cloud-amd64` (6.12.115-2) and Debian 11 `5.10.0-32-cloud-amd64` (5.10.223-1). The dumps and their
ISFs are assets of release v1.0.0 (`fetch.sh` downloads them and checks every sha256); the uncompressed sha256 are
in `expected/ipc-<kernel>.elf.sha256` and the ground truth the tests compare against is
`expected/serial-<kernel>.log` (the `TRUTH` lines).

## What the guest runs

`guest/init` is PID 1 of an Alpine 3.20 userland (plus `util-linux-misc` for `nsenter`). It mounts the mqueue
filesystem on `/dev/mqueue` and starts `guest/ipc_demo.c` in these roles. Every payload is a readable, deterministic
text (`<tag> <offset>` lines) and is also written to `/run/payload/<name>` so its sha256 can be printed. Nothing
reads secrets or talks to the network.

| Process | What it does |
|---|---|
| `ipc-shm` | Three segments, kept attached: `A` (key `0x1a2b3c01`, 8 KiB, filled), `B` (`0x1a2b3c02`, 3 pages + 100 bytes, only pages 0 and 2 written: pages 1 and 3 are never in memory), `C` (`0x1a2b3c03`, 4 KiB, filled, then `IPC_RMID` while attached: mode `SHM_DEST`, key reset to 0) |
| `ipc-msg` | Queue `Q1` (`0x1a2b3c11`): types 1, 2, 1 (40, 64, 200 bytes), then `msgrcv` of type 2 takes the second one out. Queue `Q2` (`0x1a2b3c12`): 6000 bytes (one `msg_msgseg`), 8192 bytes (two), 100 bytes. Then exits: its pids stay recorded |
| `ipc-sem` | Set `0x1a2b3c21` with 3 semaphores set to 1, 5, 42 and a `semop` +1 on the third (43); a private set with one semaphore at 7. Then exits |
| `ipc-mq` | `/jobs` (maxmsg 8, msgsize 256) with priorities 1, 9, 5, 5; `/bulk` (msgsize 8192) with one 5000-byte message; `/idle` empty, with `mq_notify(SIGEV_SIGNAL, SIGUSR2)` registered by this process, which stays alive |
| `ipc-ns2` | `unshare(CLONE_NEWIPC \| CLONE_NEWNS)`, mounts its own mqueue, then the same keys and names again: shm `0x1a2b3c01` (attached), queue `0x1a2b3c11` with one message, `/jobs` with one message. Stays alive so the namespace lives |

Then the guest prints `ps`, `/proc/sysvipc/{shm,msg,sem}` and every `/dev/mqueue/<name>` as seen from each namespace
(`ipc-truth`, run directly and through `nsenter -t <ipc-ns2> -i -m`), the namespace inode, the sha256 of every
payload and `GUEST_READY_FOR_DUMP`. Each role also prints what it did (`TRUTH shm`, `msg`, `msgrcv`, `sem`, `mq`,
`mqmsg`, `mqnotify`).

## Rebuilding

Requirements: Docker with linux/amd64 emulation. QEMU runs in TCG mode (no KVM); `-cpu max,la57=off` because the
kernel is built with `X86_5LEVEL=y` and Volatility needs 4-level paging in the dump. About a minute per kernel once
the kernel packages are downloaded.

```
./build_sample.sh        # 6.1, writes work/: ipc-<KVER>.elf, serial-<KVER>.log, isf/linux/<KVER>.json.xz
WORK=$PWD/work-6.12 SUITE=trixie KVER=6.12.115+deb13.1-cloud-amd64 ./build_sample.sh
WORK=$PWD/work-5.10 SUITE=bullseye TOOLS_SUITE=bookworm KVER=5.10.0-32-cloud-amd64 ./build_sample.sh
```

The builder downloads the Debian kernel and its `-dbg` package and runs dwarf2json once per work dir; files already
there (`vmlinuz-*`, `vmlinux-*`, `isf/linux/*.json.xz`) are reused. For 5.10 the QEMU image is bookworm
(`TOOLS_SUITE`) and only the kernel comes from bullseye. PIDs, times, namespace inodes and the dump hash change on
every rebuild; the tests read them from the serial log.
