#!/usr/bin/env python3
"""Check the counting simulator against the implementation.

Feeds the same loss patterns to sim.py and to pathdelta's `replay` binary,
which runs the protocol on real SHA-256 trees and verifies every delivered
path against the root. The path nodes sent and the recoveries must agree
exactly, for every mode and pattern.

Run:  cargo build --release --manifest-path pathdelta/Cargo.toml
      python3 experiments/crosscheck.py
"""
import os
import random
import subprocess

import sim

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPLAY = os.path.join(ROOT, "pathdelta", "target", "release", "replay")

TREES = [  # name, height, node bytes, leaf stride, messages
    ("XMSS h=10", 10, 32, 1, 1 << 10),
    ("Ax tree", 19, 24, 16, 18000),
]
CHANNELS = [(0.0, None), (0.10, None), (0.10, 8), (0.30, 4)]
MODES = [("fb", "ours", None), ("dx", "dxmss_len", None)] + [("k", "ours_k", k) for k in (1, 2, 4, 8)]


def main():
    rng = random.Random(3)
    checked = 0
    for name, h, nbytes, stride, n in TREES:
        indices = [stride * i for i in range(n)]
        for p, burst in CHANNELS:
            lost = sim.losses(n, p, burst, rng)
            flags = "".join("1" if x else "0" for x in lost)
            for mode, kind, k in MODES:
                costs, recov = sim.run(h, indices, lost, kind, k)
                args = [REPLAY, str(h), str(nbytes), str(stride), str(n), mode] + ([str(k)] if k else [])
                out = subprocess.run(args, input=flags, capture_output=True, text=True, check=True).stdout
                assert out.split() == [str(sum(costs)), str(recov)], (name, p, burst, mode, k, out, sum(costs), recov)
                checked += 1
    print(f"simulator and implementation agree on {checked} runs")


if __name__ == "__main__":
    main()
