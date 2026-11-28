#!/usr/bin/env python3
"""Convert the trusted local Medical-Data-Pipeline outputs into the demo's CSV input.

No original identifying patient attributes are exported. The intended dataset is
UCI Heart Disease research data, not real patient records.
"""
import argparse
import csv
from pathlib import Path

import numpy as np


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pipeline-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("data"))
    ap.add_argument("--query-index", type=int, default=0)
    args = ap.parse_args()

    database = np.load(args.pipeline_dir / "database.npy", allow_pickle=False)
    queries = np.load(args.pipeline_dir / "queries.npy", allow_pickle=False)
    with (args.pipeline_dir / "database_ids.csv").open(newline="", encoding="utf-8") as file:
        ids = [row["record_id"] for row in csv.DictReader(file)]

    if database.ndim != 2 or queries.ndim != 2 or database.shape[1] != 32 or queries.shape[1] != 32:
        raise ValueError("32-dimensional database.npy and queries.npy are required")
    if len(ids) != len(database):
        raise ValueError(f"Record IDs ({len(ids)}) != database rows ({len(database)})")
    if not (0 <= args.query_index < len(queries)):
        raise ValueError("--query-index is out of range")
    if not np.isfinite(database).all() or not np.isfinite(queries).all():
        raise ValueError("Non-finite entries in pipeline vectors")
    if not np.allclose(np.linalg.norm(database, axis=1), 1.0, atol=1e-6):
        raise ValueError("Database vectors must be L2 normalized")
    if not np.isclose(np.linalg.norm(queries[args.query_index]), 1.0, atol=1e-6):
        raise ValueError("Query vector must be L2 normalized")

    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "database.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerows([[format(float(v), ".17g") for v in row] for row in database])
    with (args.out / "query.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([format(float(v), ".17g") for v in queries[args.query_index]])
    with (args.out / "ids.txt").open("w", encoding="utf-8") as file:
        file.write("\n".join(ids) + "\n")
    print(f"Export complete: {len(ids)} records x 32 dimensions; query #{args.query_index}")
    print(f"Files saved under: {args.out.resolve()}")


if __name__ == "__main__":
    main()
