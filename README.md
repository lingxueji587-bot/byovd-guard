# byovd-guard

[![CI](https://github.com/lingxueji587-bot/byovd-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/byovd-guard/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Read-only host triage and policy generation for **BYOVD** (bring your own
vulnerable driver) abuse, with the **SilverFox / ValleyRAT + TrueSight.sys**
case as the bundled reference profile.

- **Collect** — one PowerShell script (Windows PowerShell 5.1+ compatible) takes
  a read-only snapshot: kernel drivers, suspicious files, device opens and event
  log records.
- **Scan** — a Python scanner turns the snapshot into findings by severity
  (driver loaded from Temp/Public/non-driver extension, staging paths, driver
  hashes, `\\.\TrueSight` opens, Sysmon 6 / 7045 records).
- **Generate policy** — produce a Windows Defender Application Control (WDAC)
  base policy (`SiPolicy` XML) with a signature-based deny file rule, to be
  tested in audit mode first.

Nothing here installs, loads or drives a driver; the collector and scanner are
read-only, and WDAC output is text you deploy yourself.

## Install

```bash
pip install -e .            # scanner only; no third-party runtime dependency
```

The collector needs no installation.

## Quick start

```powershell
# 1) snapshot (read-only, works as a standard user)
powershell -NoProfile -ExecutionPolicy Bypass -File .\collectors\collect-byovd.ps1 `
  -OutFile byovd-snapshot.json -Hash -Events

# 2) scan
python -m byovdguard scan byovd-snapshot.json
python -m byovdguard scan byovd-snapshot.json --json --out findings.json
python -m byovdguard catalog --json > catalog.json

# 3) WDAC base policy (deny `ranchserv.jpg`, + anything else you add)
python -m byovdguard wdac --deny-name ranchserv.jpg --out wdac-byovd.xml --audit
```

`scan` exits `1` when a finding reaches the `--fail-on` threshold (default
`high`), `0` otherwise (`--fail-on never` never fails), `2` on unreadable input.

## Detection coverage

| ID | Severity | What it matches |
|---|---|---|
| `BYOVD-SVC-001` | high | Kernel driver image with a non-driver extension (`.jpg`, `.png`, `.tmp`, …) |
| `BYOVD-SVC-002` | high | Driver image path under `\Windows\Temp`, `\Users\Public`, `\AppData\Local\Temp` |
| `BYOVD-SVC-003` | medium | Driver service named `TCLService` (campaign alias) |
| `BYOVD-FILE-001` | medium | File hash equals the known signed driver SHA-256 (context indicator, **not** a block rule) |
| `BYOVD-FILE-002` | high | Known staging path (`C:\Windows\Temp\ranchserv.jpg`, `ranchserv.b64`) |
| `BYOVD-DEV-001` | high | Process opened `\\.\TrueSight` / `\Device\TrueSight` |
| `BYOVD-EVT-001` | high | Sysmon event 6 `ImageLoaded` from a suspicious path/extension |
| `BYOVD-EVT-002` | high | Event 7045 service install with a suspicious `ServiceFileName` |

`TrueSight.sys` is a legitimately signed Adlice component — blocking by hash is
a last resort and will break benign installs. See
[docs/silverfox-truesight.md](docs/silverfox-truesight.md).

## Snapshot format

`byovdguard.snapshot/1` — `drivers` + `files` required; `device_opens` and
`events` optional. Full schema and field semantics in
[docs/snapshot.md](docs/snapshot.md).

## Repository layout

| Path | Description |
|---|---|
| `byovdguard/` | Python package: catalog, scanner, WDAC generator, CLI |
| `byovdguard/data/av_processes.txt` | The campaign's 215-entry AV/EDR target list (212 unique names) |
| `collectors/collect-byovd.ps1` | Read-only PowerShell snapshot collector |
| `rules/sigma/` | Sigma rules (driver load, service install, known hash loaded) |
| `tests/` | 36 unit tests + hit/clean snapshots |
| `docs/` | Threat profile, snapshot format |

## Scope and caveats

- Defensive tooling for authorised administration and incident response.
- WDAC policies can break boot if wrongly configured: always deploy with
  `--audit` first, test on a lab machine, and keep a recovery path.
- Findings are indicators for a human, not an automatic verdict; `TrueSight.sys`
  also appears in legitimate Adlice RogueKiller installations.

## License

Apache-2.0 — see [LICENSE](LICENSE).
