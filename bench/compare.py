"""Compare extracted bytes, median verification time and peak RSS on Linux."""
import argparse
import hashlib
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import re
import time


def measure(command, output, sample_memory=False):
    start = time.perf_counter_ns()
    peak = 0
    with subprocess.Popen(command, stdout=output, stdin=subprocess.DEVNULL) as process:
        if sample_memory:
            time.sleep(0.001)
            status = Path(f"/proc/{process.pid}/status")
            while process.poll() is None:
                try:
                    match = re.search(r"^VmHWM:\s+(\d+)", status.read_text(), re.M)
                except (FileNotFoundError, ProcessLookupError):
                    break
                if match:
                    peak = max(peak, int(match.group(1)))
                time.sleep(0.001)
        process.wait()
    if process.returncode:
        raise subprocess.CalledProcessError(process.returncode, command[:2])
    return (time.perf_counter_ns() - start) / 1e6, peak / 1024


def compare(args, archive):
    expected = None
    programs = [args.reference, *args.binary]
    timings = [[] for _ in programs]
    password = os.getenv("RAR_BENCH_PASSWORD")
    options = ["-p" + password] if password else []
    for i, program in enumerate(programs):
        flags = ["-inul"] if i == 0 else []
        with tempfile.TemporaryFile() as extracted:
            measure([program, "p", *flags, *options, archive], extracted)
            extracted.seek(0)
            digest = hashlib.file_digest(extracted, "sha256").hexdigest()
        if expected is not None and digest != expected:
            raise ValueError(f"{program}: SHA-256 mismatch for {archive}")
        expected = digest

    peaks = [measure([program, "t", *options, archive], subprocess.DEVNULL, True)[1]
             for program in programs]
    for run in range(args.runs):
        for j in range(len(programs)):
            i = (j + run) % len(programs)
            command = [programs[i], "t", *options, archive]
            timings[i].append(measure(command, subprocess.DEVNULL)[0])
    print(archive, expected, flush=True)
    for program, samples, peak in zip(programs, timings, peaks):
        memory = f"{peak:.1f} MiB" if peak else "RSS unavailable"
        print(f"  {program}  {statistics.median(samples):.2f} ms  {memory}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", default="unrar")
    parser.add_argument("--binary", action="append", required=True)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("archives", nargs="+", type=Path)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    for archive in args.archives:
        compare(args, archive)
