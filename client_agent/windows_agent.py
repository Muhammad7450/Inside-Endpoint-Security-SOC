"""
Production Windows Agent - Monitors REAL employee activity
Collects: PowerShell commands, File access, USB activity, Network traffic
Sends to Central SOC Server for AI analysis

Install as Windows Service for production use.
"""

import os
import sys
import json
import time
import socket
import getpass
import platform
import subprocess
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Any, Optional
import httpx

# Configuration
SOC_SERVER = os.environ.get("SOC_SERVER", "http://localhost:8000")
POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "10"))  # seconds (faster for USB/file detection)
LOG_FILE = Path(os.environ.get("AGENT_LOG", "agent.log"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class WindowsActivityCollector:
    """Collects real activity from Windows system."""
    
    def __init__(self):
        self.user_id = getpass.getuser()
        self.host_id = socket.gethostname()
        self.session_id = f"{self.user_id}-{int(time.time())}"
        self.last_event_time = datetime.now()
        self.last_usb_drives = set()  # Track previous USB drives
        self.last_file_check = {}  # Track file operations
        
    def _ts(self) -> str:
        return datetime.now(timezone.utc).isoformat()
    
    def get_powershell_history(self) -> List[Dict[str, Any]]:
        """Get recent PowerShell command history."""
        events = []
        try:
            # PowerShell history file location
            ps_history = Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt"
            
            if ps_history.exists():
                with open(ps_history, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()[-50:]  # Last 50 commands
                    
                for cmd in lines:
                    cmd = cmd.strip()
                    if cmd:
                        # Check for suspicious patterns
                        is_priv_esc = any(x in cmd.lower() for x in [
                            "runas", "admin", "elevated", "bypass", 
                            "executionpolicy", "set-executionpolicy"
                        ])
                        is_sensitive = any(x in cmd.lower() for x in [
                            "password", "credential", "secret", "token",
                            "sam", "ntds", "mimikatz", "dump"
                        ])
                        
                        events.append({
                            "timestamp": self._ts(),
                            "user_id": self.user_id,
                            "host_id": self.host_id,
                            "session_id": self.session_id,
                            "event_type": "powershell_command",
                            "command": cmd[:500],  # Limit command length
                            "privilege_escalation": is_priv_esc,
                            "root_access": is_sensitive,
                            "hour": datetime.now().hour,
                        })
        except Exception as e:
            logger.warning(f"PowerShell history error: {e}")
        
        return events[-10:]  # Last 10 commands
    
    def get_recent_file_access(self) -> List[Dict[str, Any]]:
        """Get recently accessed files from Windows Recent folder."""
        events = []
        try:
            recent_folder = Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent"
            
            if recent_folder.exists():
                files = sorted(recent_folder.glob("*.lnk"), key=os.path.getmtime, reverse=True)[:20]
                
                for f in files:
                    file_path = str(f.stem)
                    # Check for sensitive file access
                    is_sensitive = any(x in file_path.lower() for x in [
                        "password", "credential", "secret", "private",
                        "confidential", "salary", "ssn", "credit"
                    ])
                    
                    events.append({
                        "timestamp": self._ts(),
                        "user_id": self.user_id,
                        "host_id": self.host_id,
                        "session_id": self.session_id,
                        "event_type": "file_access",
                        "file_path": file_path,
                        "privilege_escalation": False,
                        "root_access": is_sensitive,
                        "hour": datetime.now().hour,
                    })
        except Exception as e:
            logger.warning(f"File access error: {e}")
        
        return events[:5]
    
    def get_network_connections(self) -> List[Dict[str, Any]]:
        """Get active network connections using netstat."""
        events = []
        try:
            result = subprocess.run(
                ["netstat", "-n", "-o"],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            lines = result.stdout.strip().split("\n")[4:]  # Skip headers
            
            external_connections = 0
            total_bytes = 0
            
            for line in lines:
                parts = line.split()
                if len(parts) >= 4:
                    remote = parts[2] if len(parts) > 2 else ""
                    # Count external (non-local) connections
                    if not remote.startswith(("127.", "0.0.0.0", "[::]", "*")):
                        external_connections += 1
            
            # Report if many external connections (potential exfil)
            if external_connections > 10:
                events.append({
                    "timestamp": self._ts(),
                    "user_id": self.user_id,
                    "host_id": self.host_id,
                    "session_id": self.session_id,
                    "event_type": "network_activity",
                    "command": f"Active external connections: {external_connections}",
                    "bytes_uploaded": external_connections * 1000,  # Estimate
                    "privilege_escalation": False,
                    "root_access": False,
                    "hour": datetime.now().hour,
                })
        except Exception as e:
            logger.warning(f"Network check error: {e}")
        
        return events
    
    def get_usb_activity(self) -> List[Dict[str, Any]]:
        """Check for USB device activity (potential data exfil)."""
        events = []
        try:
            import ctypes
            current_drives = set()
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            
            # Get current USB drives
            for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
                if bitmask & 1:
                    drive = f"{letter}:\\"
                    drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive)
                    # 2 = Removable drive (USB)
                    if drive_type == 2:
                        current_drives.add(drive)
                bitmask >>= 1
            
            # Detect NEW USB insertion (not in previous check)
            new_usb = current_drives - self.last_usb_drives
            
            if new_usb:
                for usb_drive in new_usb:
                    # Check if files are being copied to USB
                    try:
                        usb_path = Path(usb_drive)
                        if usb_path.exists():
                            # Count files and calculate size
                            file_count = 0
                            total_size = 0
                            for root, dirs, files in os.walk(usb_drive):
                                for file in files:
                                    try:
                                        file_path = Path(root) / file
                                        if file_path.exists():
                                            total_size += file_path.stat().st_size
                                            file_count += 1
                                    except:
                                        pass
                            
                            events.append({
                                "timestamp": self._ts(),
                                "user_id": self.user_id,
                                "host_id": self.host_id,
                                "session_id": self.session_id,
                                "event_type": "usb_insertion",
                                "command": f"USB device inserted: {usb_drive}",
                                "file_path": usb_drive,
                                "bytes_uploaded": total_size if total_size > 0 else 5000000,  # Flag potential exfil
                                "privilege_escalation": False,
                                "root_access": total_size > 10000000,  # Large files = suspicious
                                "hour": datetime.now().hour,
                            })
                            logger.info(f"🔌 USB INSERTED: {usb_drive} ({file_count} files, {total_size} bytes)")
                    except Exception as e:
                        logger.warning(f"USB file check error: {e}")
            
            # Update tracking
            self.last_usb_drives = current_drives
            
        except Exception as e:
            logger.warning(f"USB check error: {e}")
        
        return events
    
    def get_file_copy_operations(self) -> List[Dict[str, Any]]:
        """Monitor file copy operations to USB/external drives."""
        events = []
        try:
            import ctypes
            # Check all removable drives for recent file activity
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            
            for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
                if bitmask & 1:
                    drive = f"{letter}:\\"
                    drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive)
                    
                    if drive_type == 2:  # Removable drive
                        try:
                            usb_path = Path(drive)
                            if usb_path.exists():
                                # Get recently modified files (last 5 minutes)
                                now = time.time()
                                recent_files = []
                                
                                for root, dirs, files in os.walk(drive):
                                    for file in files:
                                        try:
                                            file_path = Path(root) / file
                                            if file_path.exists():
                                                mtime = file_path.stat().st_mtime
                                                # File modified in last 5 minutes
                                                if (now - mtime) < 300:
                                                    recent_files.append({
                                                        "path": str(file_path),
                                                        "size": file_path.stat().st_size,
                                                        "mtime": mtime
                                                    })
                                        except:
                                            pass
                                
                                if recent_files:
                                    total_size = sum(f["size"] for f in recent_files)
                                    file_list = ", ".join([Path(f["path"]).name for f in recent_files[:5]])
                                    
                                    # Check if this is new activity
                                    key = f"{drive}_{int(now/60)}"  # Per minute key
                                    if key not in self.last_file_check:
                                        events.append({
                                            "timestamp": self._ts(),
                                            "user_id": self.user_id,
                                            "host_id": self.host_id,
                                            "session_id": self.session_id,
                                            "event_type": "file_copy_usb",
                                            "command": f"Files copied to USB {drive}: {len(recent_files)} files",
                                            "file_path": file_list,
                                            "bytes_uploaded": total_size,
                                            "privilege_escalation": False,
                                            "root_access": total_size > 5000000,  # >5MB = suspicious
                                            "hour": datetime.now().hour,
                                        })
                                        logger.info(f"📁 FILE COPY DETECTED: {len(recent_files)} files ({total_size} bytes) to {drive}")
                                        self.last_file_check[key] = True
                        except Exception as e:
                            logger.debug(f"File copy check error for {drive}: {e}")
                
                bitmask >>= 1
            
            # Clean old file check entries (keep last 10 minutes)
            current_minute = int(time.time() / 60)
            self.last_file_check = {k: v for k, v in self.last_file_check.items() 
                                   if int(k.split('_')[1]) >= current_minute - 10}
            
        except Exception as e:
            logger.warning(f"File copy detection error: {e}")
        
        return events
    
    def get_running_applications(self) -> List[Dict[str, Any]]:
        """Track all running applications - what employee is using."""
        events = []
        try:
            result = subprocess.run(
                ["tasklist", "/FO", "CSV", "/V"],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            lines = result.stdout.strip().split("\n")[1:]  # Skip header
            app_names = set()
            
            for line in lines:
                try:
                    parts = line.split('","')
                    if len(parts) >= 1:
                        process_name = parts[0].strip('"').lower()
                        if process_name and process_name not in ["system", "idle", "svchost", "dwm", "csrss"]:
                            # Extract app name (remove .exe)
                            app_name = process_name.replace(".exe", "").title()
                            app_names.add(app_name)
                except:
                    continue
            
            # Log running applications
            if app_names:
                apps_list = ", ".join(sorted(app_names)[:10])  # Top 10 apps
                events.append({
                    "timestamp": self._ts(),
                    "user_id": self.user_id,
                    "host_id": self.host_id,
                    "session_id": self.session_id,
                    "event_type": "application_usage",
                    "command": f"Running applications: {apps_list}",
                    "file_path": apps_list,
                    "privilege_escalation": False,
                    "root_access": False,
                    "hour": datetime.now().hour,
                })
        except Exception as e:
            logger.warning(f"Application tracking error: {e}")
        
        return events
    
    def get_process_list(self) -> List[Dict[str, Any]]:
        """Check for suspicious running processes."""
        events = []
        suspicious_processes = [
            "mimikatz", "procdump", "psexec", "nmap", "wireshark",
            "fiddler", "burp", "metasploit", "cobalt", "powersploit"
        ]
        
        try:
            result = subprocess.run(
                ["tasklist", "/FO", "CSV"],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            for line in result.stdout.lower().split("\n"):
                for susp in suspicious_processes:
                    if susp in line:
                        events.append({
                            "timestamp": self._ts(),
                            "user_id": self.user_id,
                            "host_id": self.host_id,
                            "session_id": self.session_id,
                            "event_type": "suspicious_process",
                            "command": f"Suspicious process: {susp}",
                            "privilege_escalation": True,
                            "root_access": True,
                            "hour": datetime.now().hour,
                        })
                        break
        except Exception as e:
            logger.warning(f"Process check error: {e}")
        
        return events
    
    def get_login_activity(self) -> List[Dict[str, Any]]:
        """Track user login/logout activity."""
        events = []
        try:
            # Get current logged in user
            current_user = getpass.getuser()
            
            # Check Windows Event Log for login events (last hour)
            result = subprocess.run(
                ["wevtutil", "qe", "Security", "/q:*[System[EventID=4624]]", "/c:1", "/rd:true", "/f:text"],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            # If we can't read event log, just log current session
            if result.returncode == 0 and "4624" in result.stdout:
                events.append({
                    "timestamp": self._ts(),
                    "user_id": self.user_id,
                    "host_id": self.host_id,
                    "session_id": self.session_id,
                    "event_type": "user_login",
                    "command": f"User logged in: {current_user}",
                    "privilege_escalation": False,
                    "root_access": False,
                    "hour": datetime.now().hour,
                })
        except Exception as e:
            # Fallback: just log current user session
            events.append({
                "timestamp": self._ts(),
                "user_id": self.user_id,
                "host_id": self.host_id,
                "session_id": self.session_id,
                "event_type": "user_session",
                "command": f"Active user session: {self.user_id}",
                "privilege_escalation": False,
                "root_access": False,
                "hour": datetime.now().hour,
            })
        
        return events
    
    def collect_all(self) -> List[Dict[str, Any]]:
        """Collect all activity types."""
        events = []
        
        # Collect from all sources
        events.extend(self.get_login_activity())  # User login/session tracking
        events.extend(self.get_running_applications())  # What apps are open
        events.extend(self.get_powershell_history())
        events.extend(self.get_recent_file_access())
        events.extend(self.get_network_connections())
        events.extend(self.get_usb_activity())  # USB insertion detection
        events.extend(self.get_file_copy_operations())  # File copy to USB
        events.extend(self.get_process_list())  # Suspicious processes
        
        return events


class SOCClient:
    """Sends collected events to Central SOC Server."""
    
    def __init__(self, server_url: str):
        self.server_url = server_url.rstrip("/")
        
    def send_events(self, events: List[Dict[str, Any]], host_id: str) -> Optional[Dict]:
        """Send event batch to SOC server."""
        if not events:
            return None
            
        try:
            with httpx.Client(timeout=30.0) as client:
                response = client.post(
                    f"{self.server_url}/api/v1/logs/batch",
                    json={
                        "events": events,
                        "host_id": host_id,
                    }
                )
                response.raise_for_status()
                return response.json()
        except Exception as e:
            logger.error(f"Failed to send events: {e}")
            return None
    
    def health_check(self) -> bool:
        """Check if SOC server is reachable."""
        try:
            with httpx.Client(timeout=5.0) as client:
                response = client.get(f"{self.server_url}/health")
                return response.status_code == 200
        except:
            return False


def run_agent():
    """Main agent loop."""
    print("""
================================================================
       INSIDER THREAT DETECTION - WINDOWS AGENT
                   Production Version
================================================================
    """)
    
    collector = WindowsActivityCollector()
    client = SOCClient(SOC_SERVER)
    
    logger.info(f"Agent started - User: {collector.user_id}, Host: {collector.host_id}")
    logger.info(f"SOC Server: {SOC_SERVER}")
    logger.info(f"Poll Interval: {POLL_INTERVAL} seconds")
    
    # Check server connectivity
    if not client.health_check():
        logger.error(f"Cannot reach SOC server at {SOC_SERVER}")
        logger.info("Make sure the server is running and accessible")
        sys.exit(1)
    
    logger.info("Connected to SOC server successfully!")
    
    while True:
        try:
            # Collect activity
            events = collector.collect_all()
            
            if events:
                logger.info(f"Collected {len(events)} events")
                
                # Send to SOC
                result = client.send_events(events, collector.host_id)
                
                if result:
                    risk = result.get("risk_score", 0)
                    severity = result.get("severity", "Low")
                    is_threat = result.get("is_threat", False)
                    
                    logger.info(f"Analysis: Risk={risk:.1f}, Severity={severity}, Threat={is_threat}")
                    
                    if is_threat:
                        logger.warning(f"⚠️ THREAT DETECTED! Reasons: {result.get('reasons', [])}")
            else:
                logger.debug("No new events to send")
            
            # Wait before next collection
            time.sleep(POLL_INTERVAL)
            
        except KeyboardInterrupt:
            logger.info("Agent stopped by user")
            break
        except Exception as e:
            logger.error(f"Agent error: {e}")
            time.sleep(10)  # Wait before retry


if __name__ == "__main__":
    run_agent()
