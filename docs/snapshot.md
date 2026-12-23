# Snapshot format (`byovdguard.snapshot/1`)

A snapshot is a JSON object produced by `collectors/collect-byovd.ps1` or by
any other collector that emits the same shape. Only `drivers` and `files` are
required; the remaining sections may be omitted.

```json
{
  "schema": "byovdguard.snapshot/1",
  "host": "PC-01",
  "collected_at": "2026-12-23T00:00:00Z",
  "drivers": [
    {
      "name": "TCLService",
      "display_name": "TCL Service",
      "state": "Running",
      "start_mode": "Auto",
      "image_path": "C:\\Windows\\Temp\\ranchserv.jpg",
      "service_type": "Kernel Driver"
    }
  ],
  "files": [
    {
      "path": "C:\\Windows\\Temp\\ranchserv.jpg",
      "sha256": "1db3ff6e4c3a22a8c34c05328de28e076564166d06fc8cb8ba00d2276c414f3a",
      "size": 28272
    }
  ],
  "device_opens": [
    { "device": "\\\\.\\TrueSight", "process": "rundll32.exe", "pid": 4242 }
  ],
  "events": [
    {
      "channel": "Microsoft-Windows-Sysmon/Operational",
      "event_id": 6,
      "event_data": { "ImageLoaded": "C:\\Windows\\Temp\\x.jpg", "Hashes": "SHA256=..." }
    },
    {
      "channel": "System",
      "event_id": 7045,
      "event_data": { "ServiceName": "TCLService", "ServiceFileName": "C:\\Windows\\Temp\\ranchserv.jpg" }
    }
  ]
}
```

## Sections

| Section | Used by | Notes |
|---|---|---|
| `drivers` | `BYOVD-SVC-001/002/003` | Kernel-mode services. `image_path` may use `\SystemRoot\`, `\??\`, `%SystemRoot%` or quotes — paths are normalised by the scanner. |
| `files` | `BYOVD-FILE-001/002` | Path + SHA-256 of interesting files (collector hashes temp/public dirs with `-Hash`). |
| `device_opens` | `BYOVD-DEV-001` | One entry per open of `\\.\TrueSight` / `\Device\TrueSight` (from ETW or audit telemetry). |
| `events` | `BYOVD-EVT-001/002` | Sysmon 6 (`driver_load`) and System 7045 (`service_install`). `event_data` keys are matched case-insensitively: `ImageLoaded`, `ServiceFileName` / `image_path`. |

Unknown sections are ignored, so collectors can add extra fields.

## Collector

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\collectors\collect-byovd.ps1 `
  -OutFile byovd-snapshot.json -Hash -Events
```

- Read-only: registry read of `HKLM\SYSTEM\CurrentControlSet\Services\*`,
  `Win32_SystemDriver`, optional file hashing, optional event log reads.
- `-Hash` hashes top-level files up to `-MaxFileMB` (default 64) in
  `C:\Windows\Temp`, `%TEMP%`, `%LOCALAPPDATA%\Temp` and `C:\Users\Public`.
- `-Events` reads the last 200 System 7045 and Sysmon 6 events (missing log is
  not an error).
- Run as a standard user for collection; run the scanner on the result.

## Exit codes (`scan`)

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (default `high`), or `--fail-on never` |
| 1 | At least one finding at or above the threshold |
| 2 | Invalid input (unreadable snapshot, bad WDAC parameters) |
