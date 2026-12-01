import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "plugins", "linux"))

KVER = os.environ.get("KVER", "6.1.0-54-cloud-amd64")
SERIAL = os.path.join(ROOT, "sample", "expected", f"serial-{KVER}.log")
WORK = os.environ.get("IPC_WORK", os.path.join(ROOT, "sample", "work"))
ELF = os.path.join(WORK, f"ipc-{KVER}.elf")
VOL = os.path.join(ROOT, ".venv", "bin", "vol")
PLUGINS = os.environ.get("IPC_PLUGINS", os.path.join(ROOT, "plugins"))  # tests/sabotage.py points it elsewhere
needs_sample = pytest.mark.skipif(not os.path.exists(ELF), reason="memory sample not built/downloaded")


def truth_lines():
    """TRUTH lines the guest printed before the dump, without the prefix and the console's \\r."""
    return [x.rstrip("\r\n")[6:] for x in open(SERIAL, encoding="utf-8", errors="replace") if x.startswith("TRUTH ")]


def kv(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))


def tagged(tag):
    return [kv(x) for x in truth_lines() if x.startswith(tag + " ")]


def ns_inum():
    """{'init': inum, 'ns2': inum} from the guest's readlink /proc/self/ns/ipc."""
    out = {}
    for x in truth_lines():
        m = re.match(r"nsinode ns=(\w+) ipc:\[(\d+)\]", x)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def native_truth():
    """{(ns label, 'shm'|'msg'|'sem'): [lines of /proc/sysvipc/<f>]} and {(ns label, name): /dev/mqueue text}."""
    proc, mq = {}, {}
    for x in truth_lines():
        m = re.match(r"proc ns=(\w+) file=(\w+) \|(.*)$", x)
        if m:
            proc.setdefault((m.group(1), m.group(2)), []).append(m.group(3))
        m = re.match(r"mqfile ns=(\w+) name=(\S+) \|(.*)$", x)
        if m:
            mq[(m.group(1), m.group(2))] = m.group(3)
    return proc, mq


def sha256s():
    """{payload name: sha256} as the guest computed them."""
    out = {}
    for x in truth_lines():
        m = re.match(r"sha256 ([0-9a-f]{64})  (\S+)$", x)
        if m:
            out[m.group(2)] = m.group(1)
    return out


def vol(plugin, *args, out_dir=None):
    cmd = [VOL, "-q", "-r", "json", "-p", PLUGINS, "-s", os.path.join(WORK, "isf"), "-f", ELF]
    if out_dir:
        cmd += ["-o", str(out_dir)]
    out = subprocess.run(cmd + [plugin, *args], capture_output=True, text=True, check=True).stdout
    return json.loads(out[out.index("["):])
