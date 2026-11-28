#!/usr/bin/env python3
"""Pure NumPy check of HE-Cossim's packing and score compression layout.

This does NOT test CKKS encryption; it only tests slot arrangement and rotation math.
"""
import argparse
import numpy as np
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path("data"))
    args = ap.parse_args()
    d = np.loadtxt(args.data_dir / "database.csv", delimiter=",", ndmin=2)
    q = np.loadtxt(args.data_dir / "query.csv", delimiter=",", ndmin=1)
    assert d.shape[1] == q.size == 32
    slots = 8192
    subdim = 16
    batch_size = slots // subdim
    query_packed = np.tile(q, slots // q.size)
    expanded = []
    for half in range(2):
        mask = np.tile(
            np.r_[np.zeros(half * subdim), np.ones(subdim), np.zeros(32 - (half + 1) * subdim)],
            slots // 32,
        )
        part = query_packed * mask
        expanded.append(part + np.roll(part, subdim if half == 0 else -subdim))

    out = np.zeros(slots)
    for block in range((len(d) + batch_size - 1) // batch_size):
        block_data = d[block * batch_size : (block + 1) * batch_size]
        products = np.zeros(slots)
        for half in range(2):
            packed = np.zeros(slots)
            for j, row in enumerate(block_data):
                packed[j * subdim : (j + 1) * subdim] = row[half * subdim : (half + 1) * subdim]
            products += packed * expanded[half]
        for rotation in (1, 2, 4, 8):
            products += np.roll(products, -rotation)
        products[np.arange(slots) % subdim != 0] = 0
        out += np.roll(products, block)
    actual = np.array([out[(i % batch_size) * subdim + (i // batch_size)] for i in range(len(d))])
    reference = d @ q
    error = np.max(np.abs(actual - reference))
    print(f"records={len(d)}  batches={(len(d)+batch_size-1)//batch_size}")
    print(f"max slot-layout error = {error:.3g}")
    assert error < 1e-10
    print("PASS: input expansion + HE-Cossim + compression layout matches plaintext cosine")


if __name__ == "__main__":
    main()
