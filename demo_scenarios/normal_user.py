"""
Demo 1: Normal user behavior.
- Work-hour logins (9–17)
- Common commands: ls, git, cat, make
- No privilege escalation, small uploads/downloads
- Expected: low risk score, no alerts.
"""

import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client_agent.agent import send_batch, make_event, DEFAULT_USER, DEFAULT_HOST


async def main():
    base = os.getenv("SOC_SERVER", "http://localhost:8000")
    events = [
        make_event("ls -la", hour=9),
        make_event("cd ~/project && git status", hour=9),
        make_event("git pull origin main", bytes_downloaded=500, hour=10),
        make_event("cat src/main.py", file_path="/home/user/project/src/main.py", hour=10),
        make_event("make test", hour=11),
        make_event("git commit -am 'fix lint'", hour=11),
        make_event("git push", bytes_uploaded=200, hour=12),
    ]
    out = await send_batch(base, events, DEFAULT_USER, DEFAULT_HOST)
    print("Risk score:", out.get("risk_score"))
    print("Severity:", out.get("severity"))
    print("Is threat:", out.get("is_threat"))
    print("Reasons:", out.get("reasons", [])[:3])
    assert not out.get("is_threat"), "Normal user should not be flagged as threat"


if __name__ == "__main__":
    asyncio.run(main())
