"""Measure t and x by worker count on a trusted archive with unique file names."""
import argparse
import hashlib
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


def select_cores(count):
    """Linux: select one logical CPU per visible physical core and check quotas."""
    if not hasattr(os, "sched_getaffinity") or count < 1:
        raise ValueError("Physical core selection requires Linux and a positive count")
    quota_path = Path("/sys/fs/cgroup/cpu.max")
    if not quota_path.exists():
        raise ValueError("A cgroup v2 CPU quota is required to validate this measurement")
    quota, period = quota_path.read_text().split()
    if quota != "max" and int(quota) < count * int(period):
        raise ValueError(f"CPU quota {int(quota)/int(period):g} below requested {count}")
    cpus = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        directory = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        identity = tuple(int((directory / key).read_text())
                         for key in ("physical_package_id", "core_id"))
        if min(identity) < 0:
            raise ValueError("CPU topology unavailable")
        cpus.setdefault(identity, cpu)
    if len(cpus) < count:
        raise ValueError(f"Only {len(cpus)} distinct cores available")
    selected = set(list(cpus.values())[:count])
    os.sched_setaffinity(0, selected)
    if os.sched_getaffinity(0) != selected:
        raise RuntimeError("CPU affinity was not applied")
    print(f"Visible cores: {count}, logical CPU IDs: {sorted(selected)}, cpu.max: {quota} {period}")


def manifest(folder):
    files = {}
    for path in sorted(folder.rglob("*")):
        if path.is_file():
            with path.open("rb") as f:
                files[path.relative_to(folder)] = hashlib.file_digest(f, "sha256").digest()
    if not files:
        raise ValueError("No files extracted")
    return files


def run(command, extract):
    with tempfile.TemporaryDirectory(dir=args.root) as name:
        start = time.perf_counter_ns()
        subprocess.run(command + ([name + "/"] if extract else []), check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        ms = (time.perf_counter_ns() - start) / 1e6
        return ms, manifest(Path(name)) if extract else None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--reference", default="unrar")
    parser.add_argument("--rust", default="target/release/OtterUnrar")
    parser.add_argument("--baseline", help="Compare a previous Rust binary at the same thread counts")
    parser.add_argument("--root", default=None)
    parser.add_argument("--physical-cores", type=int, help="Pin to N distinct cores on Linux")
    parser.add_argument("--threads", type=int, nargs="+", default=[1, 2, 4, 8])
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("runs must be positive")
    if not all(1 <= n <= 64 for n in args.threads):
        parser.error("threads must be between 1 and 64")
    if args.physical_cores is not None:
        try:
            select_cores(args.physical_cores)
        except (ValueError, OSError) as error:
            parser.error(str(error))
    for action in ("t", "x"):
        programs = [[args.reference, action, "-inul", args.archive]]
        for binary in filter(None, [args.baseline, args.rust]):
            programs += [[binary, action, f"-mt{n}", args.archive] for n in args.threads]
        samples = [[] for _ in programs]
        for i in range(args.runs + 1):
            for offset in range(len(programs)):
                index = (i + offset) % len(programs)
                ms, hashes = run(programs[index], action == "x")
                if i == offset == 0:
                    expected = hashes
                elif hashes != expected:
                    raise ValueError(f"Different output for {programs[index]}")
                if i:
                    samples[index].append(round(ms, 2))
        for command, times in zip(programs, samples):
            print(*command[:-1], statistics.median(times), "ms", times, flush=True)
        if expected:
            print(len(expected), "files verified by SHA-256", flush=True)
