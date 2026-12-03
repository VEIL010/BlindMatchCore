#!/usr/bin/env python3
"""Separate Heart (32D) and Diabetes (64D) experiment inputs and results.

Run from the BlindMatchCore repository with the preprocessing venv Python.
Does not modify existing Go code, original pipeline outputs, or overwrite exports.
Diabetes full dataset is deliberately not duplicated because the CKKS engine
still supports only 32D and at most 8192 records.
"""
from __future__ import annotations

import argparse
import csv
import json
import shutil
from pathlib import Path

import numpy as np


def export_dataset(src: Path, dest: Path, expected_name: str, expected_dim: int) -> None:
    if not (src / 'database.npy').is_file():
        print(f"SKIP {expected_name}: missing {src / 'database.npy'}")
        return

    db = np.load(src / 'database.npy', allow_pickle=False)
    queries = np.load(src / 'queries.npy', allow_pickle=False)
    with (src / 'database_ids.csv').open(newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        if 'record_id' not in (reader.fieldnames or []):
            raise ValueError(f'{src}: database_ids.csv needs a record_id column')
        ids = [row['record_id'] for row in reader]

    if db.ndim != 2 or queries.ndim != 2:
        raise ValueError(f'{src}: expected two-dimensional vectors')
    if db.shape[1] != expected_dim or queries.shape[1] != expected_dim:
        raise ValueError(f'{src}: expected {expected_dim}D; found DB {db.shape}, queries {queries.shape}')
    if not len(db) or not len(queries) or len(ids) != len(db):
        raise ValueError(f'{src}: empty data or record-ID count mismatch')
    if not np.isfinite(db).all() or not np.isfinite(queries).all():
        raise ValueError(f'{src}: non-finite values')
    if not np.allclose(np.linalg.norm(db, axis=1), 1, atol=1e-6):
        raise ValueError(f'{src}: DB vectors are not normalized')
    if not np.allclose(np.linalg.norm(queries, axis=1), 1, atol=1e-6):
        raise ValueError(f'{src}: queries are not normalized')

    meta_path = src / 'metadata.json'
    if meta_path.exists():
        metadata = json.loads(meta_path.read_text(encoding='utf-8'))
        if metadata.get('dataset') != expected_name:
            raise ValueError(f'{src}: metadata dataset mismatch: {metadata.get("dataset")}')

    dest.mkdir(parents=True, exist_ok=True)
    outputs = [dest / 'database.csv', dest / 'query.csv', dest / 'ids.txt']
    present = [p.exists() for p in outputs]
    if any(present):
        if not all(present):
            raise FileExistsError(f'{dest}: partial export exists; back it up or complete it manually')
        print(f'SKIP {expected_name}: export already exists in {dest}; existing files preserved')
        return

    # First query (#0) for a reproducible initial test. Future queries are
    # exported independently, not mixed with another dataset's results.
    np.savetxt(outputs[0], db, delimiter=',', fmt='%.17g')
    np.savetxt(outputs[1], queries[:1], delimiter=',', fmt='%.17g')
    outputs[2].write_text('\n'.join(ids) + '\n', encoding='utf-8')
    info = {
        'dataset': expected_name,
        'source': str(src.resolve()),
        'database_records': int(len(db)),
        'query_records_available': int(len(queries)),
        'exported_query_index': 0,
        'dimension': expected_dim,
        'status': 'inputs prepared; CKKS validation separate',
    }
    (dest / 'experiment_info.json').write_text(json.dumps(info, indent=2), encoding='utf-8')
    print(f'OK {expected_name}: {len(db)} records x {expected_dim}D, {len(queries)} queries -> {dest}')


def copy_if_absent(source: Path, target: Path) -> None:
    if not source.exists():
        return
    if target.exists():
        print(f'KEEP existing {target}')
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.is_dir():
        shutil.copytree(source, target)
    else:
        shutil.copy2(source, target)
    print(f'PRESERVED {source} -> {target}')


def main() -> None:
    ap = argparse.ArgumentParser(description='Separate Heart and Diabetes experiments safely')
    ap.add_argument('--pipeline-root', type=Path, default=Path.home() / 'CyperCare/preprocessing/data/processed')
    ap.add_argument('--data-root', type=Path, default=Path('data'))
    args = ap.parse_args()

    root = args.data_root
    heart = root / 'heart'
    diabetes = root / 'diabetes'
    (heart / 'results').mkdir(parents=True, exist_ok=True)
    (diabetes / 'results').mkdir(parents=True, exist_ok=True)

    # Historical Heart experiments at the data/ root, if present.
    copy_if_absent(root / 'bench20', heart / 'bench20')
    copy_if_absent(root / 'ckks_results.json', heart / 'results/ckks_results.json')

    export_dataset(args.pipeline_root / 'heart', heart, 'heart', 32)
    export_dataset(args.pipeline_root / 'diabetes-64-sample', diabetes / 'sample-64', 'diabetes', 64)

    full = args.pipeline_root / 'diabetes'
    if (full / 'database.npy').exists():
        info = json.loads((full / 'metadata.json').read_text(encoding='utf-8'))
        print(f'Diabetes FULL remains at {full} ({info.get("registered_records", "?")} records x {info.get("padded_dimension", "?")}D)')
    print('DONE. Run the existing 32D heart-match with -data-dir data/heart.')
    print('DO NOT run the 32D heart-match binary on Diabetes 64D inputs.')


if __name__ == '__main__':
    main()
