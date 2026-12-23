# Threat profile: SilverFox / ValleyRAT — TrueSight.sys BYOVD

Reference case behind byovd-guard v0.1.0. Source analysis:
`SILVERFOX_BYOVD_20261214.md` and `SILVERFOX_IOC_LIST_20261217.md` in the
SilverFox handoff.

## What happened

The SilverFox / ValleyRAT loader drops `image.dll` (from `image.png`), which
stages a *legitimately signed* kernel driver to disk and loads it as a service:

| Item | Value |
|---|---|
| Driver | Adlice Software `TrueSight.sys` 2.0.2 (RogueKiller anti-rootkit module) |
| SHA-256 | `1db3ff6e4c3a22a8c34c05328de28e076564166d06fc8cb8ba00d2276c414f3a` |
| Size | 28,272 bytes (PE32+ x64, native subsystem) |
| Staging path | `C:\Windows\Temp\ranchserv.jpg` (base64 precursor `ranchserv.b64`, 37,698 bytes) |
| Service | `TCLService` (`KERNEL_DRIVER`, auto start) |
| Device | `\Device\TrueSight` / `\DosDevices\TrueSight` → user-mode `\\.\TrueSight` |
| Authenticode | Valid Symantec/Thawte timestamped signature (p7b sha256 `76b53560…c52cfa`) |

Because the driver is validly signed, DSE / driver signature enforcement does
not object. The payload opens `\\.\TrueSight` and sends IOCTLs that terminate
AV/EDR processes that regular user-mode APIs cannot touch.

## IOCTL dispatch (9 codes)

`DeviceType = 0x22 (FILE_DEVICE_UNKNOWN)`, `Method = 0 (METHOD_BUFFERED)`.

| IOCTL | Function | Notes |
|---|---|---|
| `0x22DC00` | `0x700` | |
| `0x22E000` | `0x800` | |
| `0x22E004` | `0x801` | |
| `0x22E008` | `0x802` | |
| `0x22E00C` | `0x803` | |
| `0x22E010` | `0x804` | |
| `0x22E014` | `0x805` | |
| `0x22E018` | `0x806` | |
| `0x22E044` | `0x811` | terminate process by PID (4-byte in, 8-byte out) |

The driver imports `ZwTerminateProcess`, `ZwOpenProcess`, `MmMapLockedPagesSpecifyCache`,
`KeInsertQueueApc`, `ZwDeleteKey`, `IoCreateFile` and friends — the usual
kill/APC/registry surface of this class of tool.

## Detection guidance — do not block by hash or name alone

`TrueSight.sys` is a **legitimate commercial component** that ships with
Adlice RogueKiller. Blocking its hash or file name globally will hit benign
installations. Match on context instead:

1. A kernel driver image whose file extension is not a driver extension
   (`.jpg`, `.png`, `.tmp`, …) or whose image path is under `Temp`, `Users\Public`
   or `AppData\Local\Temp`.
2. Service `TCLService` whose image is such a file (byovd-guard profile match).
3. `C:\Windows\Temp\ranchserv.jpg` / `ranchserv.b64` present on disk.
4. A user-mode process opening `\\.\TrueSight` at the same time as AV/EDR
   processes disappear (the bundled 215-entry process list is the campaign's
   target list, 212 unique names).
5. `schtasks /Create … /RU "SYSTEM"` task (`Task1`) that adds a
   `Defender\Exclusions\Paths` registry value, then deletes itself.
6. `MicrosoftEdgeUpdateTask*` scheduled tasks with a `PT1M` trigger created via
   `ITaskService`.

## What byovd-guard does with this profile

- `byovdguard scan` evaluates a host snapshot (drivers, files, device opens,
  events) against the rules above (`BYOVD-SVC-*`, `BYOVD-FILE-*`, `BYOVD-DEV-*`,
  `BYOVD-EVT-*`).
- `byovdguard wdac` generates a WDAC base policy with kernel-mode deny rules;
  the default rule denies the staging file name `ranchserv.jpg`. Add your own
  names/hashes with `--deny-name` / `--deny-hash`. Test in audit mode first.
- `rules/sigma/` ships three Sigma rules (driver load from temp / non-driver
  extension, service installation with a temp or non-driver image, and the
  known driver hash as a context indicator).

References:
- Adlice RogueKiller (legitimate vendor of the abused component).
- SilverFox handoff: `SILVERFOX_BYOVD_20261214.md`, `SILVERFOX_IOC_LIST_20261217.md`,
  `SILVERFOX_TAD_DELIVERY_20261214.md` §25/§34/§35.
