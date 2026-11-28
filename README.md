# CyperCare · Blind-Match 기반 32D 의료 유사 기록 검색 (Lattigo v5)

**연구/수업용 프로토타입. 공식 Blind-Match 구현에서 알고리즘 구성을 참고했습니다.**

참고: https://github.com/hm-choi/blind-match (Choi et al., *Blind-Match*, CIKM 2024).
원본 README는 **비상업적 사용만 허용**한다고 명시합니다. 적용·배포 전 원저작자의 이용조건을 확인하세요.

## 차이점

원본은 Go + **Lattigo v5**, Linux, 생체 정보 64D/128D, 클라이언트 `.so`, 복수 클러스터를 기준으로 합니다. 이 실험은 Mac에서 직접 Go 프로그램을 실행하며, UCI Heart Disease 전처리 벡터 **32차원 × 283개**를 사용합니다. ONNX 이미지 인식은 불필요합니다.

원본 `server/cluster1/blind_match/he_module.go` 의 **Input Ciphertext Expansion + HE_Cossim** 구조를 32D에 맞게 이식했습니다. 1개의 질의 암호문을 마스킹/회전으로 **2개의 16D 질의 암호문으로 확장**(LOG_NUM_INPUT_CTXT=1)한 다음, **암호화된 DB와의 내적 → 회전 합산 → 마스킹 → 결과 압축**을 구현합니다. 8,192개 CKKS 슬롯을 사용하여 하나의 블록에 512개의 32D 기록을 담으며, 283개의 기록은 2개의 DB 암호문(16D 절반마다 1개)에 담습니다. 전체 점수는 압축된 결과 암호문 하나로 복호화합니다.

**아직 빠진 것:** 더 큰 입력 암호문 확장 수준(LOG_NUM_INPUT_CTXT>1)과 비교·최적화, 독립 클라이언트/서버 경계, 요청 암호문 직렬화, 검색 API 연결, 서버로부터의 비밀키 분리, 성능 최적화. **완성된 Blind-Match 전체 시스템이나 배포 가능한 의료보안 서비스라고 주장하지 않습니다.**

## 사전 요구사항

- macOS Apple Silicon / Intel (또는 Linux)
- Go 1.21+ (`go version`). 원본 소스가 고정한 `github.com/tuneinsight/lattigo/v5 v5.0.2`를 사용합니다.
- Python + NumPy (기존 preprocessing 가상환경)
- `~/CyperCare/preprocessing/data/processed/heart/`의 `database.npy`, `queries.npy`, `database_ids.csv`

이 코드는 **OpenFHE CMake를 사용하지 않습니다.** 이전 OpenFHE 예제와 혼합하지 마세요.

## 설치

```bash
cd ~/CyperCare
# 기존 BlindMatchCore 폴더가 있으면 git clone 생략
git clone https://github.com/VEIL010/BlindMatchCore.git
cd BlindMatchCore
# 이 ZIP 압축 해제 후 go.mod, cmd/, tools/, README.md, .gitignore 를 복사
# (기존 저장소 파일에 변경 사항이 있다면 먼저 git status 확인)
go version
go mod tidy
```

## 1. 전처리된 283개 데이터 내보내기

```bash
cd ~/CyperCare/BlindMatchCore
source ~/CyperCare/preprocessing/.venv/bin/activate
python tools/export_heart.py \
  --pipeline-dir "$HOME/CyperCare/preprocessing/data/processed/heart" \
  --out data
python tools/test_layout.py --data-dir data
```

`PASS: input expansion ... matches plaintext cosine`이 출력되어야 합니다. 이는 **레이아웃을 NumPy로 검사한 결과이며 CKKS 실행 검증은 아닙니다**.

## 2. 암호화된 1:N 검색 실행

```bash
cd ~/CyperCare/BlindMatchCore
go run ./cmd/heart-match -data-dir data -topk 5 -output data/ckks_results.json
```

이 코드의 암호화 매칭은 원본 연구의 `HE_Cossim` 및 Input Ciphertext Expansion(LOG_NUM_INPUT_CTXT=1)을 단일 프로세스로 구현한 것입니다. 출력에서 5개 기록의 CKKS 복호화 점수와 평문 점수, 오차, 순위 일치 여부, 실행 시간을 확인합니다.

**설치/빌드 상태:** 작성 환경에 Go 1.23이 있지만 Lattigo v5 의존성을 다운로드할 인터넷 접근이 없어 실제 `go run` 컴파일 및 암호화 연산 검증은 수행하지 못했습니다. Mac에서 컴파일 오류가 나오면 로그를 확인하고 해당 API 차이를 수정해야 합니다.

## 보안 경계

실험은 공개 연구 데이터만 다룹니다. 민감한 실제 의료 기록은 사용하지 마세요.

- 현재 **한 프로세스에 비밀키와 평가 엔진이 함께 존재**합니다. 암호화 매칭 흐름을 실험할 뿐, 서버와 키 격리의 실제 보안성을 보장하지 않습니다.
- 실제 분리 시 **클라이언트만 비밀키를 보유**, 서버는 공개키/평가기 및 암호화된 DB만 받도록 설계해야 합니다.
- 원본 일부 코드는 서버에서 비밀키 파일도 불러오므로, 보안 요구사항에 따라 그대로 재사용하지 마세요.
- `data/`는 Git에 올리지 않습니다. `data/`가 `.gitignore`로 제외됩니다.

## 다음 구현 단계

1. 위 32D/283개 CKKS Top-5 순위 확인
2. 복호화 키 없는 독립 Go cluster 서버 + client CLI 분리
3. `/v1/search`의 `ckks-hec3` 와 HTTP(base64 암호문) 연결
4. 원본 논문의 다중 확장 수준(LOG_NUM_INPUT_CTXT>1) 비교 및 HE-C³ 최적화
5. C 화면에서 `plaintext` / `ckks-hec3` 선택 및 성능·Top-K 비교
