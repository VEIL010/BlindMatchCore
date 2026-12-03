# CyperCare: 실제 프로세스 분리 MVP (Heart 32D + Diabetes sample 64D)

## 목표

- `ckks-client`는 CKKS 키를 생성해 개인키(`secret.key`)를 로컬에 보관한다.
- 등록할 의료 DB와 검색 Query를 Client가 암호화한 다음 HTTP로 Server에 전송한다.
- `ckks-server`는 **개인키를 받지 않고** 암호화된 DB, 재선형화키, Galois 회전키로 HE-Cossim을 계산한다.
- Server는 **점수가 담긴 암호문**을 반환한다. Client가 복호화하고 Top-K를 정렬한다.
- 기존 `heart-match`, `diabetes-match`, `diabetes-full` 명령어와 코드는 수정하지 않는다.

**중요:** 이것은 localhost 연구/학습용 MVP로, 실제 병원 배포용 보안 시스템이 아니다.

## 1. 코드 설치

ZIP 파일을 다운로드한 상태에서:

```bash
cd ~/CyperCare/BlindMatchCore
unzip -o ~/Downloads/CyperCare_ClientServer_MVP.zip -d .

for item in '/data/' '/ckks-client' '/ckks-server' '/secret.key' '/public.key' '/session.json'; do
  grep -qxF "$item" .gitignore || printf '%s\n' "$item" >> .gitignore
done

go build -mod=mod -o ckks-server ./cmd/ckks-server
go build -mod=mod -o ckks-client ./cmd/ckks-client
go test -mod=mod ./internal/ckksnet
```

현재 프로젝트의 `go.mod`는 `module github.com/VEIL010/BlindMatchCore`이고 Lattigo v5.0.2를 사용한다. `go mod tidy`는 사용하지 않는다(기존 다른 server 소스의 import 문제가 있을 수 있음).

## 2. 터미널 1: 서버 시작

```bash
cd ~/CyperCare/BlindMatchCore
./ckks-server
```

예상: `CKKS-only evaluation server listening at http://127.0.0.1:8300 (no private key)`.

## 3. 터미널 2: Heart 32D 암호화 DB 등록

```bash
cd ~/CyperCare/BlindMatchCore
./ckks-client setup \
  -dim 32 \
  -data-dir data/heart \
  -state-dir data/client/heart
```

`data/heart/database.csv`와 `data/heart/ids.txt`가 필요하다. `setup`은 개인키와 공개키를 `data/client/heart/`에 저장하고, 서버에는 평가키와 암호화된 DB 블록만 전송한다.

## 4. Heart 검색 (Client에서만 결과 복호화)

```bash
./ckks-client search \
  -state-dir data/client/heart \
  -query-file data/heart/query.csv \
  -verify-data-dir data/heart \
  -topk 5 \
  -output data/heart/results/client_server_query_00.json
```

- `-verify-data-dir`는 실험용으로 클라이언트에서 평문 Top-5도 비교한다. 이 파일은 서버에 전송되지 않는다.
- `Top-5 exact order vs plaintext reference: true`가 예상되지만, CKKS 근사 오차로 반드시 참이 되는 것은 아니다.
- `-verify-data-dir`를 생략하면 로컬 DB 평문 없이도 암호화 Query의 결과를 복호화하고 Top-K를 낼 수 있다. (로컬 `session.json`의 레코드 ID 매핑은 사용함.)

## 5. Diabetes 64D 샘플 (1004건)

같은 서버가 실행 중인 상태에서:

```bash
./ckks-client setup \
  -dim 64 \
  -data-dir data/diabetes/sample-64 \
  -state-dir data/client/diabetes-sample64

./ckks-client search \
  -state-dir data/client/diabetes-sample64 \
  -query-file data/diabetes/sample-64/query.csv \
  -verify-data-dir data/diabetes/sample-64 \
  -topk 5 \
  -output data/diabetes/results/client_server_sample_query_00.json
```

Heart와 Diabetes는 서로 다른 SessionID/암호화키/DB를 사용한다.

## 처리 위치와 데이터 공개 범위

| 데이터/연산 | Client | Server |
| --- | --- | --- |
| 평문 의료 Query | 보유 | 수신하지 않음 |
| 등록용 평문 DB | 등록 시 보유 | 수신하지 않음 |
| 개인키 (`secret.key`) | 보유 | 수신하지 않음 |
| 공개키/평가키 | 생성/보유 | 평가키만 수신 |
| 암호화 Query와 DB | 암호화 | 수신/연산 |
| 암호화 유사도 점수 | 수신 | 생성/전송 |
| 결과 복호화/Top-K | 수행 | 수행하지 않음 |

## 실험적 한계와 보안 주의

- **현재 MVP의 세션당 DB 최대 크기는 8192개**이다. `diabetes-full`의 101,746개 전수 검색을 네트워크로 수행하는 기능은 아직 추가되지 않았다. 서버에 다중 그룹 결과 스트리밍과 암호화 DB의 디스크 저장을 추가해야 한다.
- 서버의 암호화 DB와 평가키는 **메모리에만 저장**된다. 서버를 종료하면 세션이 사라진다. 서버 재실행 후 `ckks-client setup`을 다시 실행하면 같은 로컬 키를 재사용해 새 세션을 만들 수 있다.
- 인증, TLS, 영구 저장, 멀티유저 키 관리, 암호문 입력 검증, 의료정보 접근 통제, 통신량 평가 및 운영 보안 감사는 아직 구현되지 않았다.
- 데모 서버는 `127.0.0.1:8300` 전용이다. **외부 네트워크로 공개하지 말 것.**
- `data/client/*/secret.key`는 절대로 GitHub, 카카오톡, 메일, 공유 서버에 보내지 말 것. `data/`를 `.gitignore` 처리한다.
- DB를 Client에서 암호화해 등록하기 때문에 이 MVP의 Client는 등록 시 DB 평문을 볼 수 있다. 실제 병원 환경은 **데이터 소유자의 등록 과정과 검색 사용자 키 관리**를 따로 설계해야 한다.
- 암호화된 데이터라도 레코드 수와 회전 키 등 메타데이터는 서버에 보인다. HE-Cossim이 서버 유출 가능한 모든 정보를 숨긴다는 뜻은 아니다.

## 다음 단계

1. Heart/Diabetes 샘플에서 실제 client-server Top-K 동작 검증.
2. 요청/응답 바이트 수, 네트워크 지연, 서버 메모리·암호화 DB 등록 시간 측정.
3. 암호화 DB 디스크 저장 및 8192개 단위 다중 그룹 연산 + 결과 스트리밍.
4. Diabetes 전체 101,746건 Client/Server 검색 검증.
5. Medical-Search-API와 웹 Interface 연동.
