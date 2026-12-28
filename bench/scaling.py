"""Measure t and x by worker count on a trusted archive with unique file names."""
import argparse
import hashlib
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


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
    parser.add_argument("--root", default=None)
    parser.add_argument("--threads", type=int, nargs="+", default=[1, 2, 4, 8])
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("runs must be positive")
    for action in ("t", "x"):
        programs = [[args.reference, action, "-inul", args.archive]]
        programs += [[args.rust, action, f"-mt{n}", args.archive] for n in args.threads]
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
