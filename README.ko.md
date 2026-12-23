# byovd-guard (한국어)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

**BYOVD**(취약한 합법 드라이버 악용) 대응을 위한 **읽기 전용 호스트 점검 및 정책 생성** 도구입니다. **SilverFox / ValleyRAT + TrueSight.sys** 사례를 참조 프로파일로 포함합니다.

- **수집** — PowerShell 스크립트 하나(Windows PowerShell 5.1 이상)로 읽기 전용 스냅샷 생성: 커널 드라이버, 의심 파일, 디바이스 열기, 이벤트 로그.
- **스캔** — Python 스캐너가 스냅샷을 심각도별 파인딩으로 변환(Temp/Public 또는 비드라이버 확장자에서 드라이버 로드, 스테이징 경로, 드라이버 해시, `\\.\TrueSight` 열기, Sysmon 6 / 7045).
- **정책 생성** — 서명 기반 차단 파일 규칙을 포함한 WDAC(Windows Defender Application Control) 기본 정책(`SiPolicy` XML) 생성. 먼저 감사 모드에서 검증하세요.

드라이버를 설치·로드·구동하지 않습니다. 수집기와 스캐너는 읽기 전용이며 WDAC 출력은 텍스트입니다.

## 설치

```bash
pip install -e .            # 스캐너만; 런타임 서드파티 의존성 없음
```

수집기는 설치가 필요 없습니다.

## 빠른 시작

```powershell
# 1) 스냅샷 (읽기 전용, 일반 사용자 가능)
powershell -NoProfile -ExecutionPolicy Bypass -File .\collectors\collect-byovd.ps1 `
  -OutFile byovd-snapshot.json -Hash -Events

# 2) 스캔
python -m byovdguard scan byovd-snapshot.json
python -m byovdguard scan byovd-snapshot.json --json --out findings.json
python -m byovdguard catalog --json > catalog.json

# 3) WDAC 기본 정책 (ranchserv.jpg 차단, 항목 추가 가능)
python -m byovdguard wdac --deny-name ranchserv.jpg --out wdac-byovd.xml --audit
```

`scan`은 `--fail-on` 임계값(기본 `high`) 이상의 파인딩이 있으면 종료 코드 `1`, 없으면 `0`(`--fail-on never`는 항상 성공), 입력을 읽을 수 없으면 `2`.

## 탐지 범위

| ID | 심각도 | 내용 |
|---|---|---|
| `BYOVD-SVC-001` | high | 비드라이버 확장자(`.jpg` `.png` `.tmp` 등)의 커널 드라이버 |
| `BYOVD-SVC-002` | high | 이미지가 `\Windows\Temp`, `\Users\Public`, `\AppData\Local\Temp` 아래 |
| `BYOVD-SVC-003` | medium | 서비스 이름 `TCLService`(캠페인 별칭) |
| `BYOVD-FILE-001` | medium | 알려진 서명 드라이버 SHA-256과 일치(맥락 지표이며 차단 규칙이 아님) |
| `BYOVD-FILE-002` | high | 알려진 스테이징 경로(`C:\Windows\Temp\ranchserv.jpg`, `ranchserv.b64`) |
| `BYOVD-DEV-001` | high | `\\.\TrueSight` / `\Device\TrueSight` 열기 |
| `BYOVD-EVT-001` | high | Sysmon 6 `ImageLoaded`가 의심 경로/확장자 |
| `BYOVD-EVT-002` | high | 7045 서비스 설치 `ServiceFileName`이 의심 |

`TrueSight.sys`는 Adlice의 합법 서명 구성요소입니다. 해시 차단은 최후 수단이며 정상 설치를 망가뜨립니다. 자세한 내용은 [docs/silverfox-truesight.md](docs/silverfox-truesight.md).

## 스냅샷 형식

`byovdguard.snapshot/1` — `drivers`와 `files` 필수, `device_opens`와 `events` 선택. 전체 스키마는 [docs/snapshot.md](docs/snapshot.md).

## 저장소 구성

| 경로 | 설명 |
|---|---|
| `byovdguard/` | Python 패키지: catalog, scanner, WDAC 생성기, CLI |
| `byovdguard/data/av_processes.txt` | 캠페인 AV/EDR 대상 215개(고유 212개) |
| `collectors/collect-byovd.ps1` | 읽기 전용 PowerShell 스냅샷 수집기 |
| `rules/sigma/` | Sigma 규칙(드라이버 로드, 서비스 설치, 알려진 해시 로드) |
| `tests/` | 단위 테스트 36개 + hit/clean 스냅샷 |
| `docs/` | 위협 프로파일, 스냅샷 형식 |

## 범위 및 주의

- 승인된 관리·사고 대응을 위한 방어 도구입니다.
- WDAC 정책 설정 오류는 부팅 실패로 이어질 수 있습니다. 반드시 `--audit`로 시작하고 실험실에서 검증하며 복구 수단을 준비하세요.
- 탐지 결과는 사람의 판단을 위한 지표이며 자동 판정이 아닙니다. `TrueSight.sys`는 정상 Adlice RogueKiller 설치에도 존재합니다.

## 라이선스

Apache-2.0 — [LICENSE](LICENSE).
