"""
IDS-style packet/log inspection: simple rules for lateral movement, exfiltration, privilege abuse.
Runs alongside ML models for defense-in-depth.
"""

from typing import Dict, List, Any, Optional

from schemas import LogEvent


def _evt(e: LogEvent) -> Dict[str, Any]:
    return {
        "command": (e.command or e.cmd or "").lower(),
        "bytes_uploaded": e.bytes_uploaded or e.upload_bytes or 0,
        "bytes_downloaded": e.bytes_downloaded or e.download_bytes or 0,
        "privilege_escalation": e.privilege_escalation,
        "root_access": e.root_access,
        "file_path": (e.file_path or e.path or ""),
    }


# Suspicious command patterns (simplified)
SUSPICIOUS_CMDS = [
    "nc ", "ncat ", "netcat ",
    "scp ", "rsync ", "curl ", "wget ",
    "sudo ", "su ",
    "passwd", "shadow", "/etc/",
    "base64 -d", "base64 -w",
    "crontab", "at ",
]


def ids_inspect(events: List[LogEvent]) -> List[str]:
    """
    Run IDS-style rules on log batch. Returns list of rule names triggered.
    """
    triggered: List[str] = []
    for e in events:
        ev = _evt(e)
        cmd = ev["command"]
        up = ev["bytes_uploaded"]
        down = ev["bytes_downloaded"]

        if ev["privilege_escalation"] or ev["root_access"]:
            triggered.append("privilege_escalation")

        for s in SUSPICIOUS_CMDS:
            if s in cmd:
                triggered.append(f"suspicious_command:{s.strip()}")

        if up > 50_000_000:  # 50 MB upload
            triggered.append("large_upload_exfil")

        if "scp " in cmd or "rsync " in cmd:
            triggered.append("potential_exfil_scp_rsync")

    return list(dict.fromkeys(triggered))
