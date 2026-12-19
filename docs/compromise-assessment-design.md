# usn-ca: 과거 침해 흔적 점검 도구 설계 (초안 v0.1)

상태: 설계 검토용. 코드 없음. 구현 전 승인 필요.

## 1. 목적

Defender 같은 백신은 "지금 악성 파일이 있는가"를 본다. `usn-ca`는 다른 질문에 답한다.

1. 이 PC나 서버에 누군가 몰래 자리를 잡았는가 (지속성)
2. 언제 무엇이 실행됐는가 (실행 이력)
3. 누가 언제 로그인했고 권한을 얻었는가 (계정)
4. 어떤 프로그램이 데이터를 밖으로 보냈는가 (유출 정황)
5. 비밀 파일(SSH 키, 클라우드 자격증명, 브라우저 로그인 DB)에 누가 접근했는가
6. 로그 삭제나 백신 무력화 같은 흔적 지우기가 있었는가

### 하지 않는 것

- 실시간 감시 (`usn guard`의 역할)
- 악성 파일 삭제나 치료 (읽기 전용 도구)
- 유출된 데이터의 내용 확정 (정황만 제시하고, 증명했다고 쓰지 않는다)
- 네트워크 전송 (보고서는 로컬에만 저장)

## 2. 원칙

| 원칙 | 구체적 규칙 |
|---|---|
| 읽기 전용 | 모든 원본을 공유 읽기 모드로 연다. 레지스트리·로그·파일을 쓰거나 지우지 않는다. |
| 오프라인 | 점검 중에는 네트워크를 쓰지 않는다. 위협 정보는 이미 받아 둔 서명된 `.usnpack`만 사용한다. 사용자가 `intel update`를 직접 실행할 때만 예외. |
| 증거 보존 | 읽은 원본마다 경로, 크기, 수정 시각, BLAKE3 해시를 기록한다. |
| 커버리지 공개 | 읽은 출처, 권한 부족으로 건너뛴 출처, 없는 출처를 보고서에 모두 적는다. 발견 0건이 "깨끗함"으로 오해되지 않게 한다. |
| 개인정보 | 기본값은 `usn-privacy` StrictAnonymous. 사용자명, IP, 이메일, 토큰을 가린 뒤 저장한다. |
| 서명 | 보고서와 증거 목록을 하이브리드 서명(Ed25519 + ML-DSA-65)으로 서명해 사후 변조를 확인할 수 있게 한다. |
| 초경량 | 단일 실행 파일. 기존 `usn` 대비 증가분 1MB 이하가 목표. 무거운 의존성 금지. |
| 백신과 충돌 없음 | 악성 샘플 문자열을 디스크에 쓰지 않는다. 테스트 픽스처는 `usn_sbk::fixtures` 방식으로 인코딩한다. |

## 3. 점검 대상 (artifact)

단계: P1은 첫 버전, P2와 P3은 이후 버전.

### Windows

| 질문 | 출처 | 보이는 것 | 권한 | 단계 |
|---|---|---|---|---|
| 지속성 | Run/RunOnce (HKLM, HKCU), Startup 폴더 | 로그인 시 자동 실행 | 사용자 / 관리자(HKLM) | P1 |
| 지속성 | 서비스 (`HKLM\SYSTEM\CurrentControlSet\Services`) | 임시 폴더나 사용자 폴더의 서비스 바이너리 | 사용자 | P1 |
| 지속성 | 예약 작업 (`C:\Windows\System32\Tasks` XML) | 숨겨진 작업, 인코딩된 명령 | 관리자 | P1 |
| 지속성 | IFEO Debugger, Winlogon Shell/Userinit, AppInit_DLLs | 접근성 백도어, 로그인 하이재킹 | 사용자 | P1 |
| 지속성 | WMI 이벤트 구독 | 파일 없는 지속성 | 관리자 | P2 |
| 실행 | Security 4688, PowerShell 4104 (스크립트 블록) | 실행된 명령과 스크립트 본문 | 관리자 | P1 |
| 실행 | Prefetch, Amcache.hve, BAM | 과거 실행 프로그램과 시각 | 관리자 | P2 |
| 계정 | Security 4624/4625/4672/4720 | 로그인, 실패, 관리자 권한, 계정 생성 | 관리자 | P1 |
| 흔적 지우기 | Security 1102, System 104 | 로그 삭제 | 관리자 | P1 |
| 흔적 지우기 | Defender Operational 1116/5001/5007 | 탐지, 실시간 보호 꺼짐, 설정 변경 | 관리자 | P1 |
| 서비스 설치 | System 7045 | 새 서비스 설치 시각과 경로 | 관리자 | P1 |
| 유출 정황 | SRUM (`SRUDB.dat`) | 프로그램별 송신 바이트(약 30일) | 관리자 | P3 |
| 유출 정황 | 현재 연결과 수신 대기 포트 | 지금 열린 외부 연결 | 사용자 | P1 |
| 비밀 접근 | `.ssh`, `.aws`, 브라우저 `Login Data`의 접근 시각 | 마지막 접근 정황(신뢰도 낮음) | 사용자 | P2 |
| 파일 변경 | NTFS USN 저널 | 파일 생성, 삭제, 이름 변경 이력 | 관리자 | P3 |

### Linux

| 질문 | 출처 | 단계 |
|---|---|---|
| 지속성 | `/etc/cron*`, `/var/spool/cron`, systemd unit(시스템과 사용자), `rc.local`, `/etc/profile.d`, 셸 rc 파일 | P1 |
| 지속성 | `/etc/ld.so.preload`, `authorized_keys` 변경, UID 0 계정 추가, sudoers | P1 |
| 실행·명령 | 셸 history (`agent_firewall`로 위험 명령 판정) | P1 |
| 계정 | `auth.log` / `secure`, `wtmp` / `btmp` / `lastlog` | P1 |
| 커널 | `/proc/modules`, 로드된 eBPF 프로그램 | P2 |
| 네트워크 | `/proc/net/tcp*` 현재 연결 | P1 |
| 로그 | journald 바이너리 로그 | P2 |

### macOS

| 질문 | 출처 | 단계 |
|---|---|---|
| 지속성 | LaunchAgents/LaunchDaemons, 로그인 항목 | P2 |
| 권한 | TCC.db (화면 녹화, 전체 디스크 접근 권한 부여) | P2 |
| 로그 | 통합 로그, 격리(quarantine) 이벤트 DB | P3 |

## 4. 판정 방식

각 발견 항목의 형식:

```text
Finding {
  id            예: CA-WIN-AUTORUN-USERPATH
  question      지속성 | 실행 | 계정 | 유출 | 비밀접근 | 흔적지우기
  attack        MITRE ATT&CK 기법 ID (예: T1547.001)
  severity      high | medium | low | info
  confidence    확인됨 | 정황 | 약한 정황
  when          출처의 타임스탬프 (UTC)
  evidence      출처 경로 + 해시 + 레코드 위치
  explanation   왜 의심스러운지 한 문장
}
```

판정은 세 갈래로 하고, 결과를 합친다.

1. **기준선 없는 규칙**
   - 사용자 쓰기 가능 경로(`%TEMP%`, `%APPDATA%`, `/tmp`, `/dev/shm`)에서 실행되는 자동 실행 항목이나 서비스
   - 서명되지 않은 자동 실행 바이너리 (Windows는 WinVerifyTrust로 확인)
   - 인코딩된 PowerShell, 다운로드 후 실행 명령. 4104 스크립트 블록과 셸 history를 `usn_sbk::agent_firewall`로 그대로 판정한다.
   - 로그 삭제(1102), Defender 실시간 보호 꺼짐, 새 관리자 계정
2. **위협 정보 대조**
   - 자동 실행 바이너리의 해시를 `usn-db`와 대조한다.
   - 해당 바이너리를 `usn-intel` YARA와 `SbkScanner::scan_bytes`로 검사한다.
   - 서명된 `.usnpack`만 사용한다.
3. **기준선 비교 (선택)**
   - 깨끗할 때 `baseline save`로 저장하고, 나중에 `baseline diff`로 새로 생긴 자동 실행 항목, 계정, 서비스를 찾는다.

### 유출 정황 판단

유출은 단일 증거로 확정할 수 없다. 같은 시간대(기본 ±30분)의 신호를 묶어 타임라인으로 보여 준다.

- 비밀 파일 접근 정황
- 같은 시간대에 실행된 낯선 프로세스
- 그 프로세스의 큰 송신량 (SRUM, P3)

세 신호가 모두 맞아도 `confidence = 정황`으로 표기하고, "유출됨"이라고 쓰지 않는다.

## 5. 보고서

- `report.json`: 기계 판독용. 발견 항목, 타임라인, 커버리지, 증거 목록 포함
- `report.md`: 사람용 요약. 결론, 높은 위험 항목, 커버리지 한계 순서
- `report.sig`: `HybridSigningKeypair`로 `report.json`과 증거 목록 해시에 서명
- 선택: `seal_symmetric`으로 보고서를 암호화 (공유 전 보관용)

## 6. 구조와 재사용

```text
crates/usn-forensic/          라이브러리 (새 크레이트)
  src/collect/windows.rs      레지스트리, 이벤트 로그 API, 작업 XML
  src/collect/linux.rs        cron, systemd, 로그, /proc
  src/collect/macos.rs        (P2)
  src/rules.rs                기준선 없는 규칙
  src/timeline.rs             시간순 병합과 상관 분석
  src/report.rs               JSON/MD 생성, 개인정보 마스킹, 서명
crates/usn-ca/                단독 exe (얇은 main)
usn-cli                       `usn forensic …` 하위 명령으로도 같은 라이브러리 호출
```

| 기존 크레이트 | 재사용 기능 |
|---|---|
| `usn-sbk` | `agent_firewall`(명령 판정), `SbkScanner::scan_bytes`(바이너리 검사), 프로세스 계보 감사 |
| `usn-intel` | YARA 엔진, 서명된 팩 적용 |
| `usn-db` | 위협 해시 조회 |
| `usn-privacy` | 보고서 마스킹 |
| `usn-crypto` | BLAKE3, 하이브리드 서명, 보고서 암호화 |
| `usn-selfprotect` | 실행 중인 `usn-ca` 자체 무결성 확인 |

### 새 의존성 후보 (승인 필요)

| 후보 | 용도 | 판단 |
|---|---|---|
| `windows-sys` (Microsoft 공식) | 레지스트리, `EvtQuery`(이벤트 로그), `WinVerifyTrust`(서명 확인) | P1에 필요. 바인딩만이라 가벼움 |
| `evtx` | 오프라인 `.evtx` 파일 파싱 (디스크 이미지 분석용) | P2. 라이브 시스템은 API로 충분 |
| 레지스트리 하이브 파서 | 오프라인 Amcache, 이미지 분석 | P2. 직접 구현 또는 크레이트 비교 후 결정 |
| ESE 파서 | SRUM | P3. 성숙한 Rust 구현이 적어 별도 조사 필요 |

## 7. CLI 초안

```text
usn-ca scan [--scope quick|standard|deep] [--since 30d]
            [--out DIR] [--privacy strict|pseudo|off]
            [--intel-pack latest.usnpack --pinned-key root.pub.json]
            [--sign-key report.key.json] [--no-elevate]
usn-ca baseline save --out baseline.json
usn-ca baseline diff --base baseline.json [--out DIR]
usn-ca verify DIR/report.json --pinned-key report.pub.json
usn-ca timeline DIR/report.json [--around 2026-12-01T03:00Z --window 30m]
```

| 종료 코드 | 의미 |
|---|---|
| 0 | 발견 없음, 커버리지 충분 |
| 1 | 발견 있음 |
| 2 | 권한 부족 등으로 커버리지 불충분 (발견 유무와 별개로 "판단 보류") |
| 3 | 실행 오류 |

`quick`은 지속성과 현재 연결만 본다(목표 1분 이내). `standard`는 이벤트 로그와 history를 추가한다. `deep`은 P2/P3 출처까지 본다.

## 8. 검증 계획 (구현 전 고정)

Research-Kit의 `experiment`/`evaluate` 기준을 따른다.

- **개발용 시나리오**: 깨끗한 VM에 무해한 표식(marker)으로 지속성, 계정 추가, 로그 삭제, 인코딩된 PowerShell 실행을 심는다. 실제 악성코드는 쓰지 않는다.
- **최종 시험(holdout)**: 개발용과 다른 기법으로 별도 시나리오를 만들고, 구현이 끝난 뒤 한 번만 실행한다.
- **통과 기준 (초안)**
  - P1 대상 기법 탐지율 100%
  - 깨끗한 개발 PC와 CI 러너에서 high 등급 오탐 0건
  - quick 1분 이내, 최대 메모리 100MB 이하
  - 원본 변경 0건 (실행 전후 해시 비교)
- **회귀 방지**: CI에서 Linux 시나리오를 컨테이너로 재현. Windows 시나리오는 러너 권한 범위 안에서만 실행한다.

## 9. 한계 (보고서에도 그대로 표시)

- 로그 보존 기간이 지난 사건은 보이지 않는다. 공격자가 로그를 지우면 삭제 사실(1102)만 남는다.
- 파일 접근 시각은 OS 설정에 따라 갱신되지 않을 수 있어 신뢰도가 낮다.
- 커널 루트킷은 사용자 영역 도구의 시야를 속일 수 있다. 신뢰할 수 있는 결과가 필요하면 깨끗한 매체로 부팅해 디스크 이미지를 점검하는 오프라인 모드(P2)를 쓴다.
- 관리자 권한이 없으면 Security 로그, Prefetch, 예약 작업 일부를 읽지 못한다. 이 경우 종료 코드 2로 알린다.
- 유출된 데이터의 내용은 알 수 없다. 정황만 제시한다.

## 10. 배포 방식: 설치 없는 포터블 점검 도구

목표는 "압축을 풀고 더블클릭하면 점검하고 보고서를 남기는" 단독 실행 도구다. 설치, 상주, 업데이트 서비스가 없다.

### 패키지 구성

```text
usn-ca-<버전>-windows-x64.zip
  usn-ca.exe              단일 실행 파일 (Authenticode 서명)
  usn-ca-scan.cmd         관리자 권한 요청 후 `usn-ca scan --scope standard` 실행
  intel/latest.usnpack    배포 시점의 서명된 위협 정보 (선택: 실행 시 최신 팩으로 교체)
  intel/root.pub.json     팩 서명 확인용 공개키
  README.txt              사용법, 수집 항목, 개인정보 처리, 한계
  SHA256SUMS + .sig       압축 내용 무결성 확인
```

Linux/macOS는 정적 단일 바이너리 + 실행 스크립트를 `tar.gz`로 묶는다.

### 실행 흐름

1. 더블클릭하면 무엇을 읽는지 화면에 먼저 보여 주고 동의를 받는다.
2. 관리자 권한을 요청한다. 거절해도 사용자 권한으로 가능한 범위만 점검하고 종료 코드 2로 표시한다.
3. 점검 결과를 실행 위치의 `usn-ca-report-<시각>\` 폴더에 저장하고, `report.md`를 기본 편집기로 연다.
4. 프로그램은 레지스트리, 서비스, 예약 작업, 시작 프로그램에 아무것도 등록하지 않는다. 폴더를 지우면 흔적이 남지 않는다.

### 백신과의 공존

- 실행 파일과 압축 파일에 코드 서명을 한다. 서명이 없는 보안 도구는 Defender와 SmartScreen에서 차단되기 쉽다.
- 악성 샘플이나 EICAR 문자열을 배포물에 넣지 않는다. 탐지 규칙은 서명된 `.usnpack` 안에만 둔다.
- 첫 릴리스 전에 Microsoft 보안 인텔리전스 포털에 오탐 분석을 요청해 평판을 쌓는다.
- 실시간 감시를 하지 않으므로 다른 백신과 충돌하지 않는다.

### 업데이트

- 실행 파일: 서명과 SLSA 증명이 붙은 GitHub 릴리스로만 배포한다. 자동 업데이트 기능은 넣지 않는다.
- 위협 정보: `usn-ca intel update`로 서명된 최신 팩을 받는다(사용자가 명시적으로 실행할 때만 네트워크 사용). 오프라인 PC는 다른 PC에서 받은 팩 파일을 복사해 쓴다.

## 11. 결정이 필요한 항목

1. 이름: `usn-ca` (Compromise Assessment) 유지 여부
2. 첫 버전 범위: Windows + Linux P1 (권장), 또는 Windows 먼저
3. `windows-sys` 의존성 추가 승인
4. 보고서 서명 키: 기존 intel 루트 키와 분리 (권장)
5. 코드 서명 인증서: 개인 OV 인증서, 또는 Azure Trusted Signing 같은 클라우드 서명 서비스 (비용 발생, 직접 결정 필요)
