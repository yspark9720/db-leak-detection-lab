# 네트워크 이상 탐지 랩

가짜 DB 서버에서 고객 정보가 빠져나가면 찾아내 Grafana에 경보를 띄우는 Docker Compose 랩입니다.
Zeek이 연결 크기를, pgaudit이 누가 어느 테이블을 몇 건 읽었는지를 기록하고, Python 탐지기가 평소와 비교합니다.
기록은 Vector와 Kafka를 거쳐 탐지기로 가고, 결과는 PostgreSQL에 쌓여 Grafana 화면과 경보가 됩니다.

![유출부터 경보까지](docs/leak-to-alert.gif)

앱 서버 주소에서 가짜 고객 20만 건(약 35 MB)을 한 번에 빼간 녹화입니다. 약 10초 뒤 탐지되고 약 20초 뒤 경보가 떴습니다.
실제 Grafana 화면의 일부만 잘라 2배속으로 붙였고, 맨 윗줄과 오른쪽 아래 글씨는 설명으로 넣은 것입니다.

![전체 흐름도](nad-flow.png)

- 고객 정보와 트래픽은 모두 만들어 낸 가짜입니다. 실제 업무망의 오탐률은 아직 모릅니다.
- 탐지는 통계와 규칙으로 합니다. 머신러닝은 쓰지 않습니다.
- 시험 결과와 아직 놓치는 것: [공격 시나리오](docs/stage3-results.md), [탐지 보완](docs/stage5-results.md). 5 KB씩 빼가는 느린 유출 같은 일부 결과는 가상 기록으로 잰 것입니다.

<details>
<summary>네트워크까지 글로 보기</summary>

```
client, batch, staff ──> db (가짜 고객 20만 건)      lab 망: 외부·호스트 차단
            │ 같은 네트워크 네임스페이스에서 관찰   └─ 감사 로그(pgaudit) ─┐
          zeek ──conn.log, conn_delta.log──────────> vector ──> kafka      pipe 망: 외부·호스트 차단
                                                          │ zeek.conn_delta, zeek.conn, db.audit
                                          detector (Python: 10초 집계 + 이상 점수)
                                                          │
                                          store (결과 저장용 PostgreSQL)
                                                          ├──> agent (사건 조사, 보고서) ──> claude-door ──> Claude API
                                                          │                                  (선택, 평소 닫힘)
                                          grafana (그래프 + 경보 + 보고서) ──> 127.0.0.1:3000
```

</details>

## 실행

필요한 것은 Docker Desktop(**Docker Engine 28 이상**, `docker version`으로 확인), 남는 메모리 약 1 GB, 디스크 약 5 GB입니다.
윈도우 11과 Docker Engine 28.3에서 확인했습니다. 맥과 리눅스에서는 아직 실행해 보지 않았습니다.

1. `.env.example`을 `.env`로 복사하고(`cp .env.example .env`) `change-me`를 모두 바꿉니다. 비밀번호는 영문과 숫자로만 정합니다.
   `.env`는 `.gitignore`에 있어 저장소에 올라가지 않습니다.
2. `docker compose up -d --build`로 시작합니다. 처음에는 이미지를 내려받느라 인터넷이 필요하고 시간이 걸립니다.
3. 1분쯤 뒤 http://127.0.0.1:3000/d/nad-main 을 엽니다. 계정은 `admin`, 비밀번호는 `.env`의 `GRAFANA_PASSWORD`입니다.
4. 유출을 한 번 일으켜 봅니다. 약 20초 뒤 경보가 뜨고, 1분 안에 http://127.0.0.1:3000/d/nad-reports 에 조사 보고서가 나옵니다.

   ```
   docker compose exec -T client psql -qAt -o /dev/null -c "SELECT * FROM customers"
   ```

- 처음 켜면 DB를 만드는 관리자(`postgres`) 작업이 "계정 오용"으로 한 번 뜹니다. 정상입니다.
- 비밀번호는 처음 시작할 때 저장됩니다. 나중에 `.env`만 바꾸면 접속이 안 되므로, 바꾸려면 초기화하고 다시 시작합니다.
- 윈도우의 Git Bash에서는 컨테이너 안의 경로가 바뀌어 일부 명령이 실패합니다. 먼저 `export MSYS_NO_PATHCONV=1`을 치거나 PowerShell을 씁니다.
- 3000번 포트를 이미 쓰고 있으면 `docker-compose.yml`의 `127.0.0.1:3000:3000`에서 앞의 `3000`만 바꿉니다. 경보 문구에 적힌 주소는 `grafana/provisioning/alerting/nad.yaml`에 있습니다.
- 랩은 `172.31.250.0/24`~`172.31.252.0/24`를 씁니다. 쓰던 망(VPN 등)과 겹치면 `docker-compose.yml`, `config/`, `scenarios/run.sh`, `tests/simulate.py`의 주소를 함께 바꿉니다.

| 할 일 | 명령 |
|---|---|
| 시작, PC를 껐다 켠 뒤 다시 시작 | `docker compose up -d` |
| 상태 | `docker compose ps -a` (`grafana-guard`는 `Exited (0)`이 정상) |
| 중지 (데이터 유지) | `docker compose down` |
| 초기화 (랩 데이터 전부 삭제) | `docker compose down -v` |
| 탐지 기록 보기 | `docker compose logs -f detector` |
| Kafka 메시지 5건 보기 | `docker compose exec kafka /opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server kafka:9092 --topic zeek.conn --from-beginning --max-messages 5` |

Grafana 화면: [그래프](http://127.0.0.1:3000/d/nad-main), [경보](http://127.0.0.1:3000/alerting/list), [조사 보고서](http://127.0.0.1:3000/d/nad-reports)

Grafana만 따로 재시작할 때도 `docker compose restart grafana`를 씁니다. `docker restart`로 재시작하면
`grafana-guard`가 다시 돌지 않아 Grafana의 외부 차단이 풀립니다.

## 탐지 방식

1. Zeek이 열린 연결마다 5초 간격으로, 그리고 연결이 끝날 때 그 사이 오간 바이트 수를 `conn_delta.log`에 남깁니다.
2. detector가 상대 IP별로 10초 단위로 "DB가 보낸 양"을 더합니다.
3. 그 IP의 정상 구간 360개(약 1시간, 되도록 10분 이상 지난 것)와 비교해 점수를 매깁니다. 점수는 로그로 바꾼 전송량이
   평소 중앙값에서 얼마나 떨어졌는지(MAD 기준)이고, 6을 넘고 100 KB를 넘으면 이상입니다.
4. 이상·의심 구간은 비교 기준에 넣지 않습니다. 공격이 "평소"로 학습되는 것을 막기 위해서입니다.
5. 비교할 구간이 30개(약 5분)가 안 되면 고정 기준 5 MB를 씁니다. 처음 보는 IP는 전체 IP의 기록과 비교합니다.

| 종류 | 판단 방법 |
|---|---|
| 대량 유출 | 10초 전송량이 위 기준을 넘음 |
| 느린 유출 | 매 구간 `점수 - 2`를 누적해 20을 넘음. 잠깐 튀는 정상 트래픽은 다시 빠지고, 조금씩 계속 많은 것만 쌓임 |
| 나눠서 유출 | 모든 주소를 합친 양에 위 두 가지를 똑같이 적용. 한 주소가 80% 이상이면 제외 |
| 낯선 접속 | 승인 목록(`config/known_peers.toml`)에 없는 주소 |
| 시간 외 접속 | 승인된 주소가 허용 시간 밖에 접속 (한국 시간, 시간을 정해 둔 주소만) |
| 포트 스캔 | 한 주소가 10분 안에 서로 다른 포트 5개 이상 시도 |
| 계정 오용 | DB 계정이 계정 목록(`config/known_accounts.toml`)에 없거나, 거기 적히지 않은 주소나 프로그램에서 쓰임 |
| 낯선 조회 | 계정이 개인정보 테이블을 평소와 다른 규모로 조회. 규모는 1~10건, 11~1,000건, 1,000건 초과로 나누고, 지난 5주에 그 규모로 조회한 날이 3일이 안 되면 알림. 그 계정의 기록이 3일 이상 쌓인 뒤부터 판단 |
| 하루 합계 초과 | 최근 24시간 합계가 이전 주들의 같은 24시간보다 40% 넘게 많음. 주소별 전송량(최소 3 MB 초과)과 계정별 개인정보 조회 건수(최소 300건 초과)를 봄. 같은 내용은 하루에 한 번만 알림 |
| 로그인 반복 실패 | 한 주소에서 10분 안에 5번 이상. 비밀번호가 틀리면 DB가 218바이트만 보내고 끊는 점(정상 접속은 최소 633바이트)으로 구분하며 내용은 보지 않음 |

**같은 시간대 비교.** "대량 유출" 기준을 넘어도, 같은 주소가 지난 4주 중 3주의 같은 요일·시각(앞뒤 10분)이나 지난 7일 중
5일의 같은 시각에 비슷한 양을 보냈다면 예정된 작업으로 기록만 하고 알리지 않습니다. 야간 백업이 여기에 해당합니다.
오늘 양이 그때의 1.5배를 넘으면 그대로 알립니다.

- 새 랩에서는 비교할 기록이 없어 정기 작업도 처음에는 "대량 유출"로 뜹니다. 야간 백업은 5일, 평일 보고서는 첫 주, 월요일 보고서는 3주 동안입니다.
- "하루 합계 초과"는 하루치 기록이 3일 이상 쌓인 뒤부터 판단합니다. 3주가 쌓이기 전에는 최근 며칠과 비교합니다.
- 월말 정산처럼 매주 있지 않은 큰 작업은 계속 뜹니다.
- 백업 서버에서 백업과 같은 시각에 백업보다 적은 양을 빼가면 가려질 수 있습니다.

### 계정 목록

어떤 DB 계정을 어디서 무엇으로 써도 되는지는 `config/known_accounts.toml`에 적습니다. 개인정보 테이블과 허용 시간도 여기서 정합니다.
저장하면 몇 초 안에 반영되고, 잘못 쓰면 아래 승인 목록과 똑같이 직전 내용을 씁니다.

### DB 조회 기록 (감사 로그)

DB의 pgaudit이 테이블을 읽거나 바꿀 때마다 한 줄씩 남깁니다. 저장하는 것은 시각, 계정, 주소와 포트, 프로그램 이름, 테이블, 명령 종류, 건수이고,
누구의 연결인지 알기 위해 로그인도 한 줄씩 남깁니다.

- **쿼리 내용과 조회한 값은 남기지 않습니다.** 값이 섞일 수 있는 DB 오류 메시지도 로그에서 뺐습니다. 그래서 "어느 고객을 봤는지"는 알 수 없습니다.
- 상담원처럼 원래 고객을 한 명씩 보는 계정이 평소 범위에서 몰래 보면 경보는 뜨지 않습니다. 기록은 남으므로 사람이 확인할 수 있습니다.
- **건수가 안 남는 조회가 있습니다.** 조금씩 나눠 받다가 중간에 끊거나 취소(롤백)로 끝내면 DB가 아무 기록도 남기지 않고, SQL 커서(`DECLARE CURSOR`)로
  읽으면 테이블과 건수가 빠집니다. DBeaver의 전체 내보내기도 기록에 남지 않은 적이 있습니다. 그래서 detector가 끝난 연결마다 전송량과 기록된 건수를 견줘,
  500 KB가 넘는데 기록된 건수로 설명되지 않으면(1건에 1 KB 초과) "건수 모름"으로 계정, 프로그램, 전송량을 남깁니다. 보고서에도 맞지 않는다고 적습니다.
  이런 조회는 건수를 모르므로 "낯선 조회"와 계정별 "하루 합계 초과"에는 들어가지 않습니다. 500 KB보다 작으면 놓칩니다.
- 위 비교는 연결이 끝나야 합니다. 열어 둔 연결에서는 보고서가 의심 구간의 전송량과 건수만 견줍니다.
- `count(*)`처럼 결과가 한 줄인 집계는 1건으로 기록됩니다.
- 프로그램 이름은 접속하는 쪽이 적는 값이라 속일 수 있습니다.
- DB 관리자(superuser)는 이 기록을 끌 수 있습니다. 끄면 5분 뒤 "조회 기록 멈춤" 경보가 뜹니다. 관리자 계정은 일부러 계정 목록에 넣지 않아, DB 안에서 직접 작업해도 "계정 오용"이 뜹니다.

### 승인 목록

DB에 접속해도 되는 주소는 `config/known_peers.toml`에 적습니다. 허용 시간도 여기서 정합니다.

- 저장하면 몇 초 안에 반영됩니다. 재시작은 필요 없습니다.
- 잘못 쓰면 직전 목록을 그대로 쓰고 `docker compose logs --tail 20 detector`에 `ERROR`로 이유를 남깁니다.
  파일이 잘못된 상태로 랩을 시작하면 detector가 켜지지 않습니다.
- 자동 등록은 없습니다. 새로 설치한 랩도 이 파일에 적힌 주소만 승인합니다.

기준값은 `detector/detector.py` 위쪽에 있습니다. 고친 뒤 `docker compose up -d --build detector`로 반영합니다.
`zeek/`나 `vector/`의 설정을 고쳤다면 `docker compose restart zeek vector`, `grafana/provisioning/`은 `docker compose restart grafana`입니다.

| 경보 | 뜻 |
|---|---|
| DB 이상 행동 의심 | 최근 2분 안에 위 표의 탐지가 있음. 종류, 주소, 계정별로 따로 뜨고, 멈추면 약 2분 뒤 꺼짐 ("하루 합계 초과"는 1시간) |
| 조회 기록 멈춤 | 5분 넘게 DB 조회 기록이 없음. 이때는 계정 오용이나 낯선 조회를 알 수 없음 |
| 탐지 파이프라인 멈춤 | 2분 넘게 새 기록이 없음. 이때는 유출이 있어도 경보가 뜨지 않음 |

경보는 Grafana 화면에만 뜹니다. 외부 접속을 막아 두어 메일이나 메신저로는 보내지 않습니다.

## 조사 보고서 (보안 에이전트)

탐지가 생기면 agent가 주변 기록을 찾아보고, 사람이 읽을 보고서를 씁니다. **제안만 하고, 차단이나 설정 변경은 하지 않습니다.**

![조사 보고서](docs/stage4-report.jpg)

맨 위 녹화의 유출을 두고 agent가 실제로 쓴 보고서입니다. `172.31.250.30`은 그때 열어 둔 DBeaver 통로입니다.

1. 5분 안에 이어진 탐지는 한 사건으로 묶습니다.
2. 첫 탐지 약 30~40초 뒤 첫 보고서를 씁니다. 새로운 종류나 주소가 나타나면, 길어지면 30분마다, 끝나면(5분 동안 조용하면) 고쳐 씁니다.
3. 아래 증거를 읽기 전용으로 모읍니다. agent의 DB 계정은 기록을 고치거나 지울 수 없고 보고서만 쓸 수 있습니다.

| 탐지 | 모으는 증거 |
|---|---|
| 공통 | 그 주소에서 쓴 DB 계정, 프로그램, 테이블, 조회 건수. 승인 여부와 메모, 처음 접속한 때, 이전 탐지, 탐지가 일어난 순서 |
| 유출 3종 | 의심 구간에 나간 양, 10초 최고치, 평소 양. 고객 정보라면 몇 건 분량인지 (1건 약 175바이트) |
| 나눠서 유출 | 합계의 5% 이상을 받은 주소들 |
| 포트 스캔 | 시도한 포트, 데이터를 보낸 포트 |
| 로그인 반복 실패 | 실패 횟수, 실패가 시작된 뒤 접속에 성공했는지 |

| 위험도 | 기준 |
|---|---|
| 심각 | 유출이면서 다음 중 하나: 승인되지 않은 주소, 같은 주소의 정찰 기록(포트 스캔·로그인 실패), 5 MB 이상 |
| 높음 | 그 밖의 유출, 하루 합계 초과, 계정 오용. 또는 승인되지 않은 주소가 로그인 실패 뒤 접속에 성공 |
| 보통 | 나머지 |

### Claude로 쓰기 (선택)

기본은 내장 규칙(정해진 문장)이고, 외부로 아무것도 보내지 않습니다. API 키를 넣으면 같은 증거를 Claude가 읽고 씁니다.
**실제 Claude 응답으로는 아직 시험하지 않았습니다.**

1. [Claude Console](https://platform.claude.com/)에서 API 키를 만들고 월 사용 한도를 정합니다.
2. `.env`에 `ANTHROPIC_API_KEY=키`와 `COMPOSE_PROFILES=claude`를 넣습니다.
3. `docker compose up -d --no-deps agent claude-door`

끄려면 `docker compose rm -sf claude-door`를 하고 `.env`에서 두 줄을 지운 뒤 `docker compose up -d --no-deps agent`를 합니다.

- 보내는 것은 증거 요약뿐입니다: 주소, DB 계정, 시각, 전송량, 조회 건수, 탐지 이름, 승인 목록의 메모. 보낸 내용은 store의 `report.facts`에 그대로 남습니다.
- 밖으로 나가는 길은 `claude-door`뿐이고 `api.anthropic.com`만 연결합니다. agent만 이 통로에 닿을 수 있습니다.
- Claude가 답하지 못하면 내장 규칙으로 씁니다. 하루 40번까지만 부르고, 위험도를 위 기준보다 낮출 수 없습니다.
- 모델과 지시문은 `agent/claude_writer.py`에, 증거와 기준은 `agent/agent.py`에 있습니다. 고친 뒤 `docker compose up -d --build --no-deps agent`로 반영합니다.

## DBeaver로 가짜 DB 보기

통로(`db-door`)는 평소에 닫혀 있습니다. 볼 때만 열고, 다 보면 닫습니다. 이 PC에서만 접속할 수 있고, DB는 여전히 밖으로 나가지 못합니다.

| 할 일 | 명령 |
|---|---|
| 열기 | `docker compose up -d --no-deps db-door` |
| 닫기 | `docker compose rm -sf db-door` |

DBeaver 새 연결(PostgreSQL): Host `127.0.0.1`, Port `15432`, Database `shop`, Username `app`, Password는 `.env`의 `DB_APP_PASSWORD`.

- 탐지기에는 `172.31.250.30`으로 보입니다. 승인 목록에 없는 주소라 "낯선 접속"이, 쇼핑몰 앱의 계정을 다른 곳에서 쓰는 것이라 "계정 오용"이 뜹니다.
  앞의 것은 `config/known_peers.toml`에, 뒤의 것은 `config/known_accounts.toml`에 등록하면 멈춥니다.
- 승인해도 양은 계속 감시하므로, DBeaver가 접속할 때 읽는 자료형 목록(약 100 KB)만으로도, 또 많은 행을 불러오거나 내보내면 "대량 유출" 경보가 뜹니다.
- 통로가 열려 있으면 공격 시나리오는 실행되지 않습니다. `docker compose down`을 할 때도 먼저 닫습니다.

## DBeaver로 결과 저장소 보기

탐지 결과가 쌓이는 `store`도 같은 방식의 통로(`store-door`)로 봅니다. 평소에는 닫혀 있고, 이 PC에서만, 읽기만 됩니다.

| 할 일 | 명령 |
|---|---|
| 열기 | `docker compose up -d --no-deps store-door` |
| 닫기 | `docker compose rm -sf store-door` |

DBeaver 새 연결(PostgreSQL): Host `127.0.0.1`, Port `15433`, Database `nad`, Username `grafana`, Password는 `.env`의 `STORE_READER_PASSWORD` (Grafana 로그인용 `GRAFANA_PASSWORD`가 아닙니다).

- 표: `finding`(탐지 기록), `audit_event`(DB 조회 기록), `slot_stat`(10분 합계), `habit`(계정별 조회 습관), `window_stat`(10초 구간별 양과 점수), `flow_delta`(5초 간격 전송량), `conn_seen`(끝난 연결), `report`(사건 보고서).
- `slot_stat`과 `habit`은 5주, `report`는 계속, 나머지는 7일 보관합니다. 시각은 UTC로 저장되고 DBeaver는 보통 PC 시간대로 보여 줍니다.
- Zeek은 가짜 DB만 보므로, 여기서 아무리 많이 조회해도 경보가 뜨지 않고 공격 시나리오도 막지 않습니다.
- `docker compose down`을 할 때는 먼저 닫습니다.

## 정상 업무 흉내

| 컨테이너 | 하는 일 (한국 시간) | DB 계정 |
|---|---|---|
| `client` | 쇼핑몰 앱. 1~4초마다 작은 조회와 주문 | `app` |
| `batch` | 매일 2시 전체 백업, 평일 10시 보고서(1만 건), 월요일 10시 30분 주간 보고서(4만 건), 월말 18시 30분 정산(10만 건) | `batch`, `report` |
| `staff` | 상담원 2명. 평일 9~18시에 고객을 한 명씩 조회 | `cs01`, `cs02` |

지금 바로 돌려 보려면 `docker compose exec batch bash /work.sh backup`처럼 씁니다 (`backup`, `daily`, `weekly`, `closing`).

## 가상 기록으로 시험

랩을 켜고 1시간쯤 지난 뒤, `docker compose run --rm simulate` 뒤에 `normal`, `attacks`, `totals`, `drip` 중 하나를 붙입니다. 몇 주치 가상 업무 기록을 만들어
detector 코드로 돌리고 오탐과 놓친 것을 셉니다. 메모리에만 있는 임시 DB(`sim-db`)를 쓰므로 실제 결과에는 섞이지 않습니다.
실제 결과에서는 평소 전송량만 읽습니다. 끝나면 `docker compose rm -sf sim-db`로 정리합니다.
기준값을 고쳤다면 `docker compose build simulate`를 먼저 합니다. 결과는 [docs/stage5-results.md](docs/stage5-results.md)에 있습니다.

## 공격 시나리오

`scenarios/run.sh`를 랩 안의 컨테이너로 실행합니다. 해킹 도구 없이 bash와 psql만 쓰고, 가짜 DB만 대상으로 합니다.
`insider`는 앱 서버(client)와 같은 주소, `attacker`는 처음 보는 주소, `swarm`은 여러 주소입니다.

| 시나리오 | 명령 |
|---|---|
| 한 번에 빼가기 | `docker compose exec -T client psql -qAt -o /dev/null -c "SELECT * FROM customers"` |
| 천천히 빼가기 (10초마다 40 KB, 180초) | `docker compose run --rm --no-deps insider slow 40 180` |
| 나눠 빼가기 (주소 6개, 120초) | `docker compose up --no-deps --scale swarm=6 swarm` 후 `docker compose rm -sf swarm` |
| 낯선 접속 | `docker compose run --rm --no-deps attacker peek` |
| 비밀번호 틀리기 | `docker compose run --rm --no-deps insider guess 10` |
| 포트 훑기 | `docker compose run --rm --no-deps insider scan` |

결과는 [docs/stage3-results.md](docs/stage3-results.md)에 있습니다.

## 규칙

- 허락받지 않은 서버와 망에는 연결하지 않습니다. 이 랩 안에서만 씁니다.
- 공격 도구는 `lab` 망 안의 컨테이너로만 실행합니다.
- 패킷 본문은 저장하지 않습니다. Zeek은 연결 단위 크기 기록만 남깁니다. PostgreSQL·HTTP 분석기는 쿼리나 내용이 로그에 남으므로 켜지 않습니다.

## 알아둘 점

- 유출량은 `resp_bytes`(DB가 보낸 바이트)로 봅니다.
- `conn.log`는 연결이 **끝날 때** 기록됩니다. 오래 열어 둔 연결은 `conn_delta.log`로 잡습니다.
- `db/accounts.sh`를 고쳤거나 예전 버전에서 올라왔다면 `docker compose exec db bash /docker-entrypoint-initdb.d/20-accounts.sh`를 한 번 실행합니다. 새 랩은 자동입니다.
- 정상 업무량이 영구히 늘면 "느린 유출"이 계속 뜹니다. 확인한 뒤
  `docker compose exec store psql -U nad -d nad -c "UPDATE window_stat SET suspect=false, buildup=0"`으로 새 양을 평소로 인정합니다.
- 로그인 실패 판단은 바이트 수 기준이라, DB 접속에 TLS를 켜면 `detector.py`와 `agent.py`의 `FAILED_LOGIN_BYTES`를 다시 재야 합니다.
  로그인 기록에서 프로그램 이름을 자르는 `vector/lab.yaml`도 함께 확인합니다.
- Zeek을 재시작하면 두 로그가 새로 시작됩니다. 이미 보낸 기록은 Kafka에 72시간 남습니다.
