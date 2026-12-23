"""Snapshot scanner for byovd-guard.

A snapshot is the JSON produced by collectors/collect-byovd.ps1 (schema
``byovdguard.snapshot/1``) or anything with the same shape::

    {
      "host": "PC-01",
      "collected_at": "2026-12-23T00:00:00Z",
      "drivers": [{"name", "display_name", "state", "start_mode",
                   "image_path", "service_type"}],
      "files":   [{"path", "sha256", "size"}],
      "device_opens": [{"device", "process", "pid"}],
      "events":  [{"channel", "event_id", "event_data": {...}}]
    }

Only ``drivers`` and ``files`` are required sections; the rest may be absent.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any
import json
from pathlib import Path

from . import catalog

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    evidence: str
    detail: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_path(raw: str) -> str:
    """Lower-case a Windows path and resolve the usual kernel spellings."""
    p = (raw or "").strip().strip('"').strip("'").lower()
    for prefix in ("\\??\\", "\\\\?\\"):
        if p.startswith(prefix):
            p = p[len(prefix):]
            break
    for var, repl in (
        ("%systemroot%", r"c:\windows"),
        ("%windir%", r"c:\windows"),
        ("%systemdrive%", "c:"),
        ("%temp%", r"c:\windows\temp"),
    ):
        p = p.replace(var, repl)
    if p.startswith("\\systemroot") and (len(p) == 11 or p[11] in "\\/"):
        p = r"c:\windows" + p[len("\\systemroot"):]
    p = p.replace("/", "\\")
    return p


def extension_of(path: str) -> str:
    base = normalize_path(path).rsplit("\\", 1)[-1]
    if "." in base:
        return "." + base.rsplit(".", 1)[1]
    return ""


def is_suspicious_location(path: str) -> bool:
    p = normalize_path(path)
    return any(line + "\\" in p for line in catalog.SUSPICIOUS_DRIVER_DIRS)


def suspicious_driver_image(image_path: str) -> tuple[bool, str]:
    """Return (suspicious, reason) for a kernel driver's image path."""
    p = normalize_path(image_path)
    if not p:
        return False, ""
    ext = extension_of(p)
    if ext in catalog.SUSPICIOUS_DRIVER_EXTS:
        return True, f"non-driver extension {ext}"
    if is_suspicious_location(p):
        return True, "image lives in a temporary/public directory"
    return False, ""


_REMEDIATION = (
    "Treat the host as possibly compromised by a BYOVD loader: capture volatile "
    "state, check the service image file and hash, look for the SilverFox "
    "articacts (C:\\Windows\\Temp\\ranchserv.jpg, Defender exclusions, "
    "MicrosoftEdgeUpdateTask* tasks) and block by context, not by the signed "
    "driver's hash alone."
)


def scan_snapshot(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(f: Finding) -> None:
        key = (f.id, f.evidence)
        if key not in seen:
            seen.add(key)
            findings.append(f)

    for drv in snapshot.get("drivers") or []:
        if not isinstance(drv, dict):
            continue
        name = str(drv.get("name") or drv.get("service_name") or "")
        image = str(
            drv.get("image_path") or drv.get("path_name") or drv.get("path") or ""
        )
        state = str(drv.get("state") or "")
        label = f"{name}: {image} ({state or 'state unknown'})" if image else name

        suspicious, reason = suspicious_driver_image(image)
        if suspicious and extension_of(image) in catalog.SUSPICIOUS_DRIVER_EXTS:
            add(
                Finding(
                    "BYOVD-SVC-001",
                    "high",
                    "Kernel driver image uses a non-driver file extension",
                    evidence=label,
                    detail=reason,
                    remediation=_REMEDIATION,
                )
            )
        if is_suspicious_location(image):
            add(
                Finding(
                    "BYOVD-SVC-002",
                    "high",
                    "Kernel driver image is stored in a temporary or public directory",
                    evidence=label,
                    detail="Drivers should live under System32\\drivers; staging in "
                    "Temp/Public is a classic BYOVD landing pattern.",
                    remediation=_REMEDIATION,
                )
            )
        if name and name.strip().lower() in catalog.KNOWN_SERVICE_NAMES:
            add(
                Finding(
                    "BYOVD-SVC-003",
                    "medium",
                    "Service name matches the SilverFox TrueSight profile (TCLService)",
                    evidence=label,
                    detail="Context match only: confirm the ImagePath and the loaded "
                    "driver before acting.",
                    remediation=_REMEDIATION,
                )
            )

    for f in snapshot.get("files") or []:
        if not isinstance(f, dict):
            continue
        path = str(f.get("path") or "")
        sha = str(f.get("sha256") or "").strip().lower()
        if sha in catalog.DRIVER_HASHES:
            meta = catalog.DRIVER_HASHES[sha]
            add(
                Finding(
                    "BYOVD-FILE-001",
                    "medium",
                    "Hash of a known signed driver abused as BYOVD is present on disk",
                    evidence=f"{path} (sha256 {sha})" if path else sha,
                    detail=f"{meta['label']}. {meta['note']}",
                    remediation="Do not block by hash alone. Correlate with the service "
                    "image path, device opens and AV process termination.",
                )
            )
        norm = normalize_path(path)
        if norm in catalog.LANDING_PATHS:
            add(
                Finding(
                    "BYOVD-FILE-002",
                    "high",
                    "Known SilverFox BYOVD landing path exists",
                    evidence=path,
                    detail="ranchserv.jpg is the driver staged by the SilverFox "
                    "image.dll loader; ranchserv.b64 is its base64 precursor.",
                    remediation=_REMEDIATION,
                )
            )

    for ev in snapshot.get("device_opens") or []:
        if not isinstance(ev, dict):
            continue
        dev = str(ev.get("device") or "").strip().lower()
        if dev in {d.lower() for d in catalog.DEVICE_PATHS}:
            who = str(ev.get("process") or "")
            pid = ev.get("pid")
            evidence = f"{dev}" + (f" opened by {who}" + (f" (pid {pid})" if pid else "") if who else "")
            add(
                Finding(
                    "BYOVD-DEV-001",
                    "high",
                    "User-mode process opened a device exposed by the TrueSight driver",
                    evidence=evidence,
                    detail="\\\\.\\TrueSight is the user-visible device; IOCTL "
                    "0x22E044 terminates processes by PID.",
                    remediation=_REMEDIATION,
                )
            )

    for ev in snapshot.get("events") or []:
        if not isinstance(ev, dict):
            continue
        try:
            eid = int(ev.get("event_id") or 0)
        except (TypeError, ValueError):
            continue
        data = ev.get("event_data") if isinstance(ev.get("event_data"), dict) else ev
        if eid == 6:
            image = str(data.get("ImageLoaded") or data.get("image_loaded") or "")
            bad, reason = suspicious_driver_image(image)
            if image and bad:
                add(
                    Finding(
                        "BYOVD-EVT-001",
                        "high",
                        "Driver load event for an image with a suspicious path or extension",
                        evidence=image,
                        detail=reason,
                        remediation=_REMEDIATION,
                    )
                )
        elif eid == 7045:
            svc_img = str(
                data.get("ServiceFileName") or data.get("image_path") or ""
            )
            bad, reason = suspicious_driver_image(svc_img)
            if svc_img and bad:
                add(
                    Finding(
                        "BYOVD-EVT-002",
                        "high",
                        "Service installation event with a suspicious driver image",
                        evidence=svc_img,
                        detail=reason,
                        remediation=_REMEDIATION,
                    )
                )

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.id, f.evidence))
    return findings


def counts(findings: list[Finding]) -> dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    out["total"] = len(findings)
    return out


def load_snapshot(path: str | Path) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8-sig")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("snapshot must be a JSON object")
    return data


def render_text(snapshot: dict[str, Any], findings: list[Finding], source: str = "") -> str:
    lines = [
        f"byovd-guard {catalog.VERSION} - profile {catalog.PROFILE}",
        f"snapshot: {source or '(inline)'}",
        f"host: {snapshot.get('host', '?')}  drivers: {len(snapshot.get('drivers') or [])}"
        f"  files: {len(snapshot.get('files') or [])}"
        f"  events: {len(snapshot.get('events') or [])}",
    ]
    if not findings:
        lines.append("No BYOVD indicators found.")
        return "\n".join(lines)
    for f in findings:
        lines.append(f"[{f.severity}] {f.id}  {f.title}")
        lines.append(f"    evidence: {f.evidence}")
        if f.detail:
            lines.append(f"    detail:   {f.detail}")
    c = counts(findings)
    lines.append(
        "summary: " + " ".join(f"{k}={c[k]}" for k in SEVERITIES) + f" total={c['total']}"
    )
    return "\n".join(lines)
