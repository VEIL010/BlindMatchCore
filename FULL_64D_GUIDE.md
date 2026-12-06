# Diabetes 64D — Full Dataset CKKS Experiment

This adds **`cmd/diabetes-full/main.go`** without modifying `cmd/heart-match/main.go` or `cmd/diabetes-match/main.go`.

The dataset remains at `~/CyperCare/preprocessing/data/processed/diabetes`; the program streams `database_vectors.csv` rather than copying the entire dataset. It reads `query_vectors.csv` and `database_ids.csv` from the same folder. Requires 64D L2-normalized vectors and the existing Go + Lattigo v5 module.

## Install

```bash
cd ~/CyperCare/BlindMatchCore
unzip -o ~/Downloads/CyperCare_Diabetes_Full_64D.zip -d .
~/CyperCare/preprocessing/.venv/bin/python tools/check_full_layout.py --records 101746
go build -mod=mod -o diabetes-full ./cmd/diabetes-full
```

Make sure the new binary is ignored by Git:

```bash
grep -qxF '/diabetes-full' .gitignore || printf '\n/diabetes-full\n' >> .gitignore
```

## First test — across the 8,192 record boundary

```bash
./diabetes-full \
  -pipeline-dir "$HOME/CyperCare/preprocessing/data/processed/diabetes" \
  -query-index 0 \
  -max-records 8193 \
  -topk 5 \
  -output data/diabetes/results/check_8193.json
```

This tests the first 8,193 **full-dataset** records across two independent ciphertext-score groups. Results may differ from the earlier 1,004-record sample, because that sample used a separately fitted preprocessor.

## Full dataset — 101,746 registered records

```bash
./diabetes-full \
  -pipeline-dir "$HOME/CyperCare/preprocessing/data/processed/diabetes" \
  -query-index 0 \
  -topk 5 \
  -output data/diabetes/results/full_query_00.json
```

Expected groups: `ceil(101746 / 8192) = 13` (12 full groups and one partial group). For every group, each of up to 32 record blocks is represented by two encrypted 64D-half DB ciphertexts, with 256 records per block. After HE-Cossim and decryption, the program collects the scores and ranks all records globally. **It does not decrypt individual database records.**

The result is still a **single-process, local CKKS prototype**. The secret key resides in this process; client/server separation is NOT implemented. The encrypted DB is freshly generated on each run; the reported timings are per run and not end-to-end service latency. There is no guarantee the full-dataset Top-5 ranking will match exactly in the presence of close scores. The program reports errors and any mismatches.

The JSON report stays under `data/`, which is Git-ignored. Do not commit generated medical vectors or keys.

## Next

If the full query succeeds, repeat other query indices `0..19`, summarize Top-5 agreement and error, then implement separate client and HE server roles.
