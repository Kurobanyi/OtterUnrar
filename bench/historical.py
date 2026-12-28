"""Repeat the 256 MiB in-memory and single-file store CLI comparisons."""
import argparse
import hashlib
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time


def hashes(command):
    output = subprocess.check_output([*command, "256"], text=True)
    results = {}
    for line in output.splitlines():
        match = re.match(r"(CRC32|BLAKE2sp [14]T) .*?:\s*([\d.]+) ms.*hash=(\w+)$", line)
        if match:
            name, ms, digest = match.groups()
            results[name] = float(ms), digest
    if (len(results) != 3 or results["BLAKE2sp 1T"][1] != results["BLAKE2sp 4T"][1]
            or len(results["BLAKE2sp 1T"][1]) != 64):
        raise ValueError(output)
    return results


def cli(binary, action, archive):
    with tempfile.TemporaryDirectory() as directory:
        command = [binary, action, archive]
        if action == "x":
            command.append(directory + "/")
        start = time.perf_counter_ns()
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        ms = (time.perf_counter_ns() - start) / 1e6
        digest = None
        if action == "x":
            file, = (f for f in Path(directory).rglob("*") if f.is_file())
            if file.stat().st_size != 128 * 1024**2:
                raise ValueError("Expected one 128 MiB file")
            with file.open("rb") as data:
                digest = hashlib.file_digest(data, "sha256").hexdigest()
        return {action: (ms, digest)}


def compare(run, count, mib):
    samples = [{}, {}]
    expected = None
    for iteration in range(count + 1):
        for i in (0, 1) if iteration % 2 == 0 else (1, 0):
            result = run(i)
            digests = {key: value[1] for key, value in result.items()}
            if expected is None:
                expected = digests
            if digests != expected:
                raise ValueError(f"Digest mismatch: {digests} != {expected}")
            if iteration:
                for key, (ms, _) in result.items():
                    samples[i].setdefault(key, []).append(ms)
    for key, digest in expected.items():
        print(key, digest or "", flush=True)
        for label, sample in zip(("C++", "Rust"), samples):
            ms = statistics.median(sample[key])
            print(f"  {label} {ms:.2f} ms {mib * 1000 / ms:.1f} MiB/s",
                  [round(x, 2) for x in sample[key]], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference")
    parser.add_argument("archive", type=Path)
    parser.add_argument("--rust", default="target/release/OtterUnrar")
    parser.add_argument("--cpp", default="bench/cpp_hash_bench")
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    commands = [[args.cpp], [args.rust, "bench"]]
    compare(lambda i: hashes(commands[i]), args.runs, 256)
    for action in ("t", "x"):
        compare(lambda i: cli([args.reference, args.rust][i], action, args.archive), args.runs, 128)
