#!/usr/bin/env python3
"""Offline sanity check for multi-group result-index mapping (no CKKS)."""
import argparse

DIM = 64
SLOTS = 8192
SUBDIM = DIM // 2
BLOCK = SLOTS // SUBDIM
GROUP = BLOCK * SUBDIM


def check(n: int):
    assert n >= 1
    groups = (n + GROUP - 1) // GROUP
    for g in range(groups):
        start, end = g * GROUP, min((g + 1) * GROUP, n)
        occupied = bytearray(SLOTS)
        for i in range(end - start):
            slot = (i % BLOCK) * SUBDIM + i // BLOCK
            if not (0 <= slot < SLOTS) or occupied[slot]:
                raise AssertionError(f"collision or overflow in group {g}, index {i}")
            occupied[slot] = 1
        assert sum(occupied) == end - start
    print(f"PASS: {n:,} records / {groups} groups / {GROUP:,} per group; no slot collision")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, default=101746)
    args = ap.parse_args()
    check(args.records)
