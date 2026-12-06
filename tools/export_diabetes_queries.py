#!/usr/bin/env python3
"""Export the 20 preprocessed Diabetes sample queries individually (no DB overwrite)."""
from __future__ import annotations

import argparse
from pathlib import Path
import numpy as np


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path,
                        default=Path.home() / 'CyperCare/preprocessing/data/processed/diabetes-64-sample')
    parser.add_argument('--out-dir', type=Path, default=Path('data/diabetes/sample-64/queries'))
    args = parser.parse_args()
    queries = np.load(args.source / 'queries.npy', allow_pickle=False)
    if queries.ndim != 2 or queries.shape[1] != 64 or not np.isfinite(queries).all():
        raise ValueError(f'Expected finite N x 64 matrix, got {queries.shape}')
    if not np.allclose(np.linalg.norm(queries, axis=1), 1.0, atol=1e-6):
        raise ValueError('Queries must be L2 normalized')
    args.out_dir.mkdir(parents=True, exist_ok=True)
    for index, query in enumerate(queries):
        np.savetxt(args.out_dir / f'query_{index:02d}.csv', query[np.newaxis], delimiter=',', fmt='%.17g')
    print(f'Exported {len(queries)} individual 64D queries to {args.out_dir}')


if __name__ == '__main__':
    main()
