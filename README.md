# CyperCare | BlindMatchCore

**Blind-Match 기반 CKKS 암호화 의료 유사 기록 검색 프로토타입**

> 본 저장소는 [Blind-Match (CIKM 2024)](https://github.com/hm-choi/blind-match)의 **Input Ciphertext Expansion 및 HE-Cossim / CCM** 연산 구조를 참고하여, 의료 데이터를 대상으로 1:N 암호화 유사도 검색을 실험한 연구·수업용 구현입니다. 원본 저장소를 그대로 실행한 것이 아니라 **32차원 데이터에 맞게 재구현한 단일 프로세스 프로토타입**입니다.

## 1. Overview

CyperCare는 의료 기록을 수치 벡터로 변환하고, 동형암호(Homomorphic Encryption, HE)를 이용해 벡터를 복호화하지 않은 상태에서 유사도를 계산하는 시스템을 목표로 합니다.

현재 BlindMatchCore는 **Go + Lattigo v5의 CKKS**를 사용하여 질의 벡터와 등록 DB 벡터를 모두 암호화하고, 암호문 간 유사도 연산을 수행한 후 복호화된 점수를 평문 Cosine Similarity와 비교합니다.

- **Dataset:** UCI Heart Disease (Cleveland)
- **Database:** 283 records
- **Queries:** 20개 전처리 완료; 현재 검증 결과는 첫 번째 질의(Query #0) 1개 기준
- **Vector dimension:** 32 (인코딩 26차원 + zero padding 6차원)
- **Normalization:** L2 normalization
- **HE library:** Lattigo v5 (`v5.0.2`)
- **Method:** CKKS + 2-way Input Ciphertext Expansion + HE-Cossim/CCM-style score compression

## 2. Architecture

```text
Medical-Data-Pipeline
  └── UCI Heart Disease → preprocessing → L2-normalized 32D vectors
                                │
                                ▼
                      tools/export_heart.py
                                │
                      database.csv / query.csv / ids.txt
                                │
                                ▼
                        BlindMatchCore (Go)
          ┌─────────────────────┴─────────────────────┐
          │                                           │
     Query encryption                           DB encryption
        (CKKS)                                     (CKKS)
          │                                           │
          └──────────────┬────────────────────────────┘
                         ▼
             Input Ciphertext Expansion
                      (2 × 16D)
                         ▼
                HE-Cossim / CCM-style
              ciphertext score reduction
                         ▼
                 Decrypt similarity scores
                         ▼
            Compare plaintext vs. CKKS Top-K
                         ▼
                  JSON experiment report
```

현재 모든 단계는 **하나의 로컬 프로세스에서 실행**합니다. 독립적인 클라이언트·서버 통신, 서버의 비밀키 격리, Medical-Search-API 연결은 아직 구현되지 않았습니다.

## 3. Repository Structure

```text
BlindMatchCore/
├── cmd/
│   └── heart-match/
│       └── main.go          # CKKS 키 생성, 암호화, 매칭, 복호화 및 평가
├── tools/
│   ├── export_heart.py      # 기존 전처리 산출물을 CSV 입력으로 변환
│   └── test_layout.py       # NumPy 기반 슬롯 배치·압축 수학 검증
├── go.mod
├── go.sum
├── .gitignore
└── README.md
```

로컬 실행 시 생성되는 `data/`, `heart-match` 실행 파일은 Git에 업로드하지 않습니다. 프로젝트에 별도로 존재하는 `server/` 참조 코드는 이번 `cmd/heart-match` 실행 경로에 포함되지 않습니다.

## 4. Requirements

- macOS 또는 Linux
- Go 1.21 이상
- Python 3 및 NumPy (CyperCare `preprocessing/.venv` 이용)
- `preprocessing/data/processed/heart/`에 생성된 `database.npy`, `queries.npy`, `database_ids.csv`

본 구현은 **OpenFHE가 아닌 Lattigo**를 사용하므로 OpenFHE/CMake 설치는 필요하지 않습니다.

## 5. Getting Started

### Step 1. Go 의존성 설치 및 빌드

```bash
cd ~/CyperCare/BlindMatchCore

go version
go mod download github.com/tuneinsight/lattigo/v5@v5.0.2
go build -mod=mod -o heart-match ./cmd/heart-match
```

> `server/`에 포함된 원본 참조 코드가 존재하지 않는 `github.com/blind_match/...` 모듈을 import하는 경우, 루트에서 `go mod tidy`를 실행하면 실패할 수 있습니다. 위 명령어처럼 **`cmd/heart-match`만 선택하여 빌드**합니다.

### Step 2. 전처리 데이터 변환

```bash
cd ~/CyperCare/BlindMatchCore
source ~/CyperCare/preprocessing/.venv/bin/activate

python tools/export_heart.py \
  --pipeline-dir "$HOME/CyperCare/preprocessing/data/processed/heart" \
  --out data \
  --query-index 0

python tools/test_layout.py --data-dir data

deactivate
```

변환 결과:

```text
Export complete: 283 records x 32 dimensions; query #0
records=283  batches=1
PASS: input expansion + HE-Cossim + compression layout matches plaintext cosine
```

이 `PASS`는 **NumPy를 이용한 슬롯 배치 수학 검증**이며 CKKS 암호화 연산의 성공 여부를 의미하지 않습니다.

### Step 3. CKKS 암호화 검색 실행

```bash
cd ~/CyperCare/BlindMatchCore

./heart-match \
  -data-dir data \
  -topk 5 \
  -output data/ckks_results.json
```

실행 시 질의와 DB를 암호화하고, 암호문 연산 결과를 복호화하여 평문 검색 결과와 비교합니다. JSON 보고서는 `data/ckks_results.json`에 생성됩니다.

다른 전처리 Query를 시험하려면 `--query-index`를 바꾸어 **데이터를 다시 export한 뒤** `./heart-match`를 재실행합니다.

## 6. Experiment Results

**실행 환경:** 사용자의 Mac 로컬 실행 1회, Query #0, 283 × 32D, Top-5 (2026-11-28). 아래 결과는 **단일 질의에 대한 관측값**이며 전체 질의·여러 실행의 통계가 아닙니다.

| Metric | Result |
|---|---:|
| Top-5 exact order | **true (5/5 일치)** |
| Maximum absolute error | `9.3808994e-05` |
| Mean absolute error | `2.4910906e-05` |
| Key generation | `109 ms` |
| Query encryption | `4 ms` |
| DB encryption | `8 ms` |
| HE matching | `21 ms` |
| Decryption | `2 ms` |

### Top-5 comparison

| Rank | Record ID | Plain cosine | CKKS cosine | Absolute error |
|---:|---|---:|---:|---:|
| 1 | H00113 | 0.92767655 | 0.92765755 | 1.9e-05 |
| 2 | H00173 | 0.84618275 | 0.84617343 | 9.3e-06 |
| 3 | H00145 | 0.71273322 | 0.71276197 | 2.9e-05 |
| 4 | H00091 | 0.70768000 | 0.70772167 | 4.2e-05 |
| 5 | H00269 | 0.69781688 | 0.69779733 | 2.0e-05 |

`Top-5 exact order: true`는 **이 실험에서 평문과 CKKS의 상위 5개 순서가 같았다**는 의미입니다. 모든 Query에서의 정확도나 임상적 유사성을 입증하는 지표는 아닙니다. CKKS는 근사 동형암호이므로 결과에 작은 수치 오차가 발생할 수 있습니다.

## 7. Current Status & Roadmap

- [x] 283개 기록 × 32차원 벡터 입력
- [x] NumPy 기반 Input Expansion / 압축 레이아웃 검증
- [x] CKKS 질의·DB 암호화
- [x] 2-way Input Ciphertext Expansion
- [x] 암호문 유사도 계산 및 점수 압축
- [x] Query #0의 평문 vs CKKS Top-5 순서 일치
- [ ] 20개 Query 전체 반복 평가 및 오차·시간 통계
- [ ] 독립 클라이언트/서버 분리 및 비밀키 격리
- [ ] 암호문 직렬화·HTTP 전송
- [ ] Medical-Search-API의 `ckks-hec3` 엔진 연결
- [ ] Interface에서 암호화 검색 실행
- [ ] 원본 논문의 추가 입력 확장 설정 및 다중 클러스터 성능 비교

## 8. Security & Limitations

이 저장소는 **연구용 프로토타입이며 실제 환자 정보를 처리하거나 의료 서비스에 배포할 수 있는 수준의 시스템이 아닙니다.**

1. 현재 **비밀키 생성과 복호화가 검색 연산과 동일한 프로세스에 존재**합니다. 실제 서버-클라이언트 간 비밀키 격리가 구현된 것은 아닙니다.
2. 현재 프로그램은 실험용으로 평문 DB와 Query를 로컬에서 읽고 평문 기준 점수를 계산합니다. 암호화 검색 결과를 평가하기 위한 구조입니다.
3. 입력은 UCI 연구용 공개 데이터셋으로 준비한 벡터이며, 암호화만으로 접근제어·인증·전송구간 보안이 완성되는 것은 아닙니다.
4. 원본 Blind-Match의 전체 최적화 및 클러스터 아키텍처를 재현한 것은 아닙니다.

## 9. Related Repositories

- [Medical-Data-Pipeline](https://github.com/VEIL010/Medical-Data-Pipeline): 의료 데이터 전처리
- [Medical-Search-API](https://github.com/VEIL010/Medical-Search-API): 평문 검색 API 및 암호화 검색 연동 예정
- [Interface-](https://github.com/VEIL010/Interface-): 의료 기록 검색 UI

## 10. References & Usage

- Choi et al., **Blind-Match: Efficient Homomorphic Encryption-Based 1:N Matching for Privacy-Preserving Biometric Identification**, CIKM 2024 — [Official repository](https://github.com/hm-choi/blind-match) · [Paper](https://arxiv.org/abs/2408.06167)
- [Lattigo v5](https://github.com/tuneinsight/lattigo)
- [UCI Heart Disease Dataset](https://archive.ics.uci.edu/dataset/45/heart+disease)

원본 Blind-Match README에는 **비상업적 사용만 허용**한다고 명시되어 있습니다. 원본 구현에 기반한 부분을 재사용·공개·배포하기 전에는 해당 이용조건을 확인해야 합니다.
