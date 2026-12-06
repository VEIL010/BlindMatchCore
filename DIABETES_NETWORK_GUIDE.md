# Diabetes 101,746건 CKKS Client/Server 전수 검색 (실험용)

이 기능은 기존 `cmd/ckks-client`, Heart 32D 및 Diabetes 1,004건 샘플을 **수정하지 않고** 별도 명령어 `cmd/diabetes-network`로 추가했습니다. **실제 CKKS Client/Server에서 암호문 유사도 계산**을 수행하며, 전처리된 Diabetes 기록을 최대 8,192건씩 순차 등록하고 검색합니다. 기록 전체를 한 번에 서버에 올리지 않습니다.

> 이 코드는 localhost 연구용 MVP입니다. 인증/TLS가 없고, 등록과 검색이 같은 로컬 클라이언트 프로세스에서 순차적으로 실행됩니다. 실제 의료 데이터를 넣거나 서버를 인터넷에 노출하지 마세요.

## 원리

```text
Medical-Data-Pipeline (Diabetes 64D · 등록 101,746건)
  ├─ database_vectors.csv, database_ids.csv, query_vectors.csv
  ▼
로컬 diabetes-network 클라이언트
  ├─ CKKS 키 생성 (개인키는 클라이언트 메모리에만 보유)
  ├─ DB 1~8,192건 선택 → 암호화 → 서버 세션 등록
  ├─ Query 암호화 → 서버로 전송
  ▼
CKKS Server
  └─ 암호문 기반 HE-Cossim 실행 → 암호화된 점수 반환
  ▼
로컬 클라이언트
  ├─ 묶음 점수 복호화 → 누적 Top-K · 평문 기준값 비교
  ├─ /v1/release로 서버 세션 해제
  └─ 다음 묶음 반복 → 최종 Top-K 및 JSON 보고서 저장
```

기존 `ckks-server`에 **`POST /v1/release`**를 추가해 묶음이 끝날 때마다 세션을 해제합니다. 또한 응답 `elapsed_ms`는 순수 서버 HE-Cossim 계산 시간을 나타냅니다. 설정/데이터 업로드/네트워크 시간을 포함하지 않습니다. 별도의 기존 `ckks-client` 명령어는 그대로 동작합니다.

## 준비

전처리 저장소에서 다음 결과가 먼저 필요합니다.

```bash
cd ~/CyperCare/preprocessing
source .venv/bin/activate
python preprocess.py --dataset diabetes --query-count 20
python check_vectors.py --data-dir data/processed/diabetes
```

`metadata.json`에서 `dataset=diabetes`, `padded_dimension=64`인지 확인합니다. 이 명령은 기존 출력 폴더를 다시 생성하므로, 이미 데이터가 있다면 **재실행할 필요가 없습니다.**

## 1. 새 서버/클라이언트 빌드

```bash
cd ~/CyperCare/BlindMatchCore
go build -mod=mod -o ckks-server ./cmd/ckks-server
go build -mod=mod -o diabetes-network ./cmd/diabetes-network
go test -mod=mod ./internal/ckksnet ./cmd/diabetes-network
```

**기존에 실행 중인 ckks-server는 종료하고, 새 버전으로 다시 실행해야** `/v1/release` 엔드포인트가 적용됩니다. 서버를 재시작하면 기존 Heart/Diabetes 샘플 세션은 사라지므로 기존 CLI를 검색하려면 다시 `setup`하세요.

## 2. 서버 실행 (터미널 A)

```bash
cd ~/CyperCare/BlindMatchCore
./ckks-server
```

## 3. 단계별 검증 (터미널 B)

```bash
cd ~/CyperCare/BlindMatchCore

# 128건 (구조 확인)
./diabetes-network -max-records 128 \
  -output data/diabetes/results/network_128.json

# 1,004건 (기존 샘플 크기와 동일한 수량을 첫 1004행에서 확인)
./diabetes-network -max-records 1004 \
  -output data/diabetes/results/network_1004.json

# 16,384건 (서버 세션 2묶음 처리와 자동 삭제 확인)
./diabetes-network -max-records 16384 \
  -output data/diabetes/results/network_16384.json

# 101,746건 전체 (검증 후 실행, 13묶음 처리)
./diabetes-network -max-records 0 \
  -output data/diabetes/results/network_full.json
```

각 명령은 새로운 임시 CKKS 키를 생성하며, 비밀키는 저장하거나 서버에 전송하지 않습니다. `-max-records 1004`는 **전체 데이터의 첫 1,004행**이며, 기존 `sample-64` 폴더의 무작위 샘플과 반드시 동일한 데이터가 아닙니다. 서로 다른 샘플을 직접 정확도 비교에 사용하지 마세요.

## 결과 해석

보고서에는 다음이 기록됩니다.

- `top_k`: CKKS 유사도 점수 기준 최종 상위 기록
- `plaintext_top_k`: **동일한 묶음·동일 Query**의 평문 코사인 유사도 기준 결과
- `top_k_exact_order`, `top_k_overlap`: 순위까지 같은지 / Top-K에 몇 개가 겹치는지
- `mean_absolute_score_error`, `max_absolute_score_error`: CKKS 복호화 점수와 평문 점수 간 오차
- `batches`: 묶음별 암호화·업로드·서버 HE 연산·검색 왕복·복호화 시간 및 HTTP 본문 크기
- `total_wall_ms`: 전체 명령의 벽시계 시간 (키 생성 전 준비와 CSV 파싱 일부는 제외)

## 주의사항

1. **전수 검색은 아직 Mac 환경에서 실측 검증하지 않았습니다.** 128 → 1,004 → 16,384건을 먼저 실행해 출력과 시간을 확인하세요.
2. 서버는 여전히 한 번에 최대 8,192건을 암호화 상태로 보유합니다. 101,746건은 순차 처리하므로, 여러 Query를 반복 검색할 때 DB를 매번 다시 등록하는 비용이 있습니다. 영구 저장·멀티 그룹 재사용은 후속 최적화입니다.
3. 64D 전용입니다. `metadata.json`의 `padded_dimension`이 64가 아니면 중단합니다.
4. 보고서의 바이트 수는 HTTP **JSON 본문 크기**이며 TCP, HTTP 헤더, TLS 오버헤드는 포함하지 않습니다.
5. `-query-index 0`이 기본값입니다. 다른 질의를 검증하려면 `-query-index 1`처럼 변경합니다.
6. `data/`와 생성된 JSON, 개인키, 원본 의료 데이터는 Git에 올리지 마세요.

이 실험이 실제로 동작하면 다음 단계는 **Interface에 Diabetes 입력 폼을 추가하고, 무거운 전체 DB 검색은 웹 요청에서 즉시 실행하지 않도록 별도의 작업 관리 구조**로 연동하는 것입니다.
