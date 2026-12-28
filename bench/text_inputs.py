"""Generate deterministic plain-text inputs for the short-match benchmark.

In a new directory, run this script, then use RAR 7.30 to prepare the archives:
  rar a -ma5 -m3 -md4m logs04.rar logs04.txt
  rar a -ma5 -m3 -md4m words04.rar words04.txt
  rar a -m1 -md128k -s- -mt2 tiny04.rar tiny04
"""
from pathlib import Path
import random


def write_inputs():
    rng = random.Random(2026)
    with open("logs04.txt", "x", encoding="ascii", newline="\n") as out:
        for i in range(420_000):
            out.write(
                '{"id":%d,"user":%d,"time":%d,"page":"/catalog/%d",'
                '"status":%d,"size":%d,"duration":%d}\n'
                % (i, rng.randrange(10000), 1730000000 + i, rng.randrange(2500),
                   rng.choice([200, 200, 200, 304, 404]), rng.randrange(60000),
                   rng.randrange(500))
            )
    with open("words04.txt", "xb") as out:
        words = [rng.randbytes(rng.randrange(3, 13)).hex().encode() for _ in range(17000)]
        for _ in range(2700):
            out.write(b" ".join(rng.choices(words, k=1024)) + b"\n")
    directory = Path("tiny04")
    directory.mkdir()
    with open("logs04.txt", "rb") as source:
        for i in range(3000):
            (directory / str(i)).write_bytes(source.read(4096))


if __name__ == "__main__":
    write_inputs()
