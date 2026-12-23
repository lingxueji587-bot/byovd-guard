"""Static knowledge for byovd-guard (v0.1.0).

The reference profile is the SilverFox / ValleyRAT abuse of Adlice Software's
signed TrueSight.sys driver (an anti-rootkit component of RogueKiller) as a
bring-your-own-vulnerable-driver primitive.  See docs/silverfox-truesight.md.
"""
from __future__ import annotations

from pathlib import Path

VERSION = "0.1.0"
SNAPSHOT_SCHEMA = "byovdguard.snapshot/1"
PROFILE = "silverfox-truesight"

#: Device object paths the driver exposes; the user-mode path is \\.\TrueSight.
DEVICE_PATHS = (
    r"\Device\TrueSight",
    r"\DosDevices\TrueSight",
    r"\\.\TrueSight",
)

#: IOCTL codes dispatched by TrueSight.sys (DeviceType 0x22, METHOD_BUFFERED).
#: The mapped value is the low-level Function code encoded in the IOCTL.
IOCTLS = {
    0x22DC00: "0x700",
    0x22E000: "0x800",
    0x22E004: "0x801",
    0x22E008: "0x802",
    0x22E00C: "0x803",
    0x22E010: "0x804",
    0x22E014: "0x805",
    0x22E018: "0x806",
    0x22E044: "0x811",  # terminate process by PID: 4-byte input, 8-byte output
}

#: SHA-256 of the driver as observed in the campaign.
#: This is a LEGITIMATE, validly signed Adlice component.  It is a context
#: indicator only -- never block or alert on the hash alone.
DRIVER_HASHES = {
    "1db3ff6e4c3a22a8c34c05328de28e076564166d06fc8cb8ba00d2276c414f3a": {
        "label": "TrueSight.sys 2.0.2 (Adlice Software / RogueKiller anti-rootkit module)",
        "size": 28272,
        "authenticode_p7b_sha256": (
            "76b535609147c0db726a6405e2f7a47fecb3222b9d0d1c1075138ccfbfc52cfa"
        ),
        "note": "Legitimate signed driver; judge by context, not by hash.",
    }
}

#: Paths the campaign used to stage the driver on disk (lower-case, normalised).
LANDING_PATHS = (
    r"c:\windows\temp\ranchserv.jpg",
    r"c:\windows\temp\ranchserv.b64",
)

#: Extensions that have no business being the image of a kernel driver.
SUSPICIOUS_DRIVER_EXTS = frozenset(
    {
        ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tif", ".tiff", ".webp",
        ".tmp", ".txt", ".bin", ".dat", ".log", ".db", ".bak", ".old",
    }
)

#: Directory fragments that are suspicious as the home of a kernel driver.
SUSPICIOUS_DRIVER_DIRS = (
    r"\windows\temp",
    r"\users\public",
    r"\appdata\local\temp",
)

#: Service name registered by the SilverFox chain for the BYOVD stage.
KNOWN_SERVICE_NAMES = frozenset({"tclservice"})

#: Process names the SilverFox image.dll targets with the driver (context).
AV_PROCESS_FILE = Path(__file__).with_name("data") / "av_processes.txt"


def _av_entries() -> list[str]:
    try:
        text = AV_PROCESS_FILE.read_text(encoding="utf-8")
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line.lower())
    return out


def av_process_names() -> frozenset[str]:
    """Return the lower-cased AV process names bundled with the profile."""
    return frozenset(_av_entries())


def av_process_entries() -> int:
    """Number of raw entries in the bundled list (215; 212 unique)."""
    return len(_av_entries())


def catalog_dict() -> dict:
    return {
        "tool": "byovdguard",
        "version": VERSION,
        "profile": PROFILE,
        "device_paths": list(DEVICE_PATHS),
        "ioctls": {f"0x{code:X}": fn for code, fn in sorted(IOCTLS.items())},
        "driver_hashes": DRIVER_HASHES,
        "landing_paths": list(LANDING_PATHS),
        "suspicious_driver_extensions": sorted(SUSPICIOUS_DRIVER_EXTS),
        "suspicious_driver_dirs": list(SUSPICIOUS_DRIVER_DIRS),
        "known_service_names": sorted(KNOWN_SERVICE_NAMES),
        "av_process_count": len(av_process_names()),
        "av_process_entries": av_process_entries(),
    }
