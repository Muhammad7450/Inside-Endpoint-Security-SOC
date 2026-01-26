import json
import os
import socket
import getpass
import platform
import subprocess

CONFIG_FILE = "agent_config.json"


def get_pc_id():
    return socket.gethostname()


def get_system_username():
    return getpass.getuser()


def get_pc_info_windows():
    """
    Auto-detect PC information for Windows. Used at install/first run.
    Returns dict: computer_name, username, hostname, os_name, os_version, ip_address, domain.
    """
    info = {
        "computer_name": socket.gethostname(),
        "username": getpass.getuser(),
        "hostname": socket.gethostname(),
        "os_name": "Windows",
        "os_version": platform.version(),
        "ip_address": None,
        "domain": None,
    }
    try:
        info["os_version"] = f"{platform.system()} {platform.release()} ({platform.version()})"
    except Exception:
        pass
    try:
        # Get primary IPv4
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        info["ip_address"] = s.getsockname()[0]
        s.close()
    except Exception:
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            result = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                text=True,
                timeout=5,
                creationflags=creationflags,
            )
            for line in result.stdout.split("\n"):
                if "IPv4" in line:
                    parts = line.split(":")
                    if len(parts) >= 2:
                        info["ip_address"] = parts[1].strip()
                        break
        except Exception:
            pass
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        result = subprocess.run(
            ["wmic", "computersystem", "get", "domain", "/value"],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=creationflags,
        )
        for line in result.stdout.split("\n"):
            if line.strip().startswith("Domain="):
                info["domain"] = line.split("=", 1)[1].strip()
                break
    except Exception:
        pass
    return info

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return None

def save_config(config):
    with open(CONFIG_FILE, "w") as f:
        json.dump(config, f, indent=2)

def register_agent_interactive():
    print("\n" + "="*50)
    print("INSIDER THREAT AGENT - REGISTRATION")
    print("="*50)
    print("Please enter your employee details.\n")

    employee_id = input("Employee ID (e.g. EMP-101): ").strip()
    while not employee_id:
        employee_id = input("Employee ID is required: ").strip()

    employee_name = input("Full Name: ").strip()
    department = input("Department (IT, HR, Finance, etc): ").strip()
    
    role_input = input("Role (1=User, 2=Admin) [1]: ").strip()
    role = "Admin" if role_input == "2" else "User"

    pc_id = get_pc_id()
    username = get_system_username()

    config = {
        "employee_id": employee_id,
        "employee_name": employee_name,
        "username": username,
        "department": department,
        "role": role,
        "pc_id": pc_id
    }

    save_config(config)
    print("\nSuccessfully registered!")
    print(json.dumps(config, indent=2))
    print("="*50 + "\n")
    return config
