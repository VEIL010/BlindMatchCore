#!/usr/bin/env python3
"""Verify the 64D, 2-way Blind-Match packing/compression math using NumPy.

This is a PLAINTEXT slot-layout test, not a CKKS cryptographic test.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np


SLOTS = 8192
DIM = 64
HALF = DIM // 2
BATCH_SIZE = SLOTS // HALF
MAX_RECORDS = BATCH_SIZE * HALF  # 8192: compression packs <=32 blocks


def check_layout(db: np.ndarray, q: np.ndarray) -> tuple[float, int]:
    if db.ndim != 2 or db.shape[1] != DIM or q.shape != (DIM,):
        raise ValueError(f"Expected database Nx{DIM} and one {DIM}D query")
    if not 1 <= len(db) <= MAX_RECORDS:
        raise ValueError(f"64D test handles 1..{MAX_RECORDS} records; got {len(db)}")

    # The original client-side feature vector repeats once every DIM slots.
    repeated = np.tile(q, SLOTS // DIM)
    expanded = []
    for half in range(2):
        mask = np.tile(
            np.r_[np.zeros(half * HALF), np.ones(HALF), np.zeros(DIM - (half + 1) * HALF)],
            SLOTS // DIM,
        )
        ct = repeated * mask
        # Rotations have the opposite sign from Lattigo Rotate in numpy.roll.
        expanded.append(ct + np.roll(ct, HALF if half == 0 else -HALF))

    blocks = (len(db) + BATCH_SIZE - 1) // BATCH_SIZE
    packed_scores = np.zeros(SLOTS, dtype=np.float64)
    for block in range(blocks):
        db_part = db[block * BATCH_SIZE : (block + 1) * BATCH_SIZE]
        mult = np.zeros(SLOTS, dtype=np.float64)
        for half in range(2):
            packed = np.zeros(SLOTS, dtype=np.float64)
            packed[: len(db_part) * HALF] = db_part[:, half * HALF : (half + 1) * HALF].ravel()
            mult += packed * expanded[half]
        for shift in (1, 2, 4, 8, 16):
            mult += np.roll(mult, -shift)
        mult[np.arange(SLOTS) % HALF != 0] = 0
        packed_scores += np.roll(mult, block)

    locations = (np.arange(len(db)) % BATCH_SIZE) * HALF + (np.arange(len(db)) // BATCH_SIZE)
    actual = packed_scores[locations]
    expected = db @ q
    return float(np.max(np.abs(actual - expected))), blocks


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--data-dir', type=Path, default=Path('data/diabetes/sample-64'))
    args = parser.parse_args()
    db = np.loadtxt(args.data_dir / 'database.csv', delimiter=',', ndmin=2)
    q = np.loadtxt(args.data_dir / 'query.csv', delimiter=',', ndmin=1)
    error, blocks = check_layout(db, q)
    print(f'Diabetes 64D: records={len(db)}, blocks={blocks}, max layout error={error:.3g}')
    if error > 1e-10:
        raise AssertionError(f'64D layout mismatch: {error}')
    print('PASS: 64D expansion + HE-Cossim score compression layout matches plaintext')


if __name__ == '__main__':
    main()
