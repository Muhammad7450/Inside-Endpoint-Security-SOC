# Windows Agent Install – PC Info Auto-Detect

Agent install karne par **PC ki information automatically detect** hoti hai. Jab bhi **suspicious activity** hogi, SOC dashboard pe **is PC par yeh activity** clearly dikhegi (Computer name, User, IP).

---

## Quick Install (same PC / project folder)

1. **Folder open karein:**
   ```
   D:\younis\Cyzber\insider-threat-soc\client_agent
   ```

2. **Install + run:**
   - Double-click: **`install_agent.bat`**
   - Ya CMD/PowerShell mein:
     ```bat
     cd D:\younis\Cyzber\insider-threat-soc\client_agent
     install_agent.bat
     ```

3. **Pehle backend chalana zaroori hai** (same machine ya network par):
   ```bat
   cd D:\younis\Cyzber\insider-threat-soc\backend
   uvicorn main:app --host 0.0.0.0 --port 8000
   ```

4. **Agar SOC server dusri machine par hai** – install se pehle env set karein:
   ```bat
   set SOC_SERVER=http://SERVER_IP:8000
   install_agent.bat
   ```

---

## Kya auto-detect hota hai?

| Info           | Source                     | Dashboard pe dikhega      |
|----------------|----------------------------|----------------------------|
| Computer name  | `socket.gethostname()`     | **Is PC par:** COMPUTER01 |
| Username       | `getpass.getuser()`        | **User:** Abdul           |
| IP address     | Network / ipconfig         | **IP:** 192.168.1.10      |
| OS             | `platform`                 | (optional / extra)        |

Agar aapne **registration** kiya (employee name, department), to alert pe **Employee name (Department)** bhi dikhega.

---

## Optional: Employee registration

Agent pehli dafa chalane se pehle agar aap employee details dena chahte ho (name, department, ID):

```bat
cd D:\younis\Cyzber\insider-threat-soc
python -c "from client_agent import config; config.register_agent_interactive()"
```

Isse `agent_config.json` ban jata hai. Uske baad agent run karo – alerts pe yeh naam/department bhi dikhega.

---

## Dashboard pe kya dikhega?

Jab is PC par **suspicious activity** (USB copy, privilege escalation, etc.) hogi:

- **Live Alerts** mein:
  - **Is PC par activity:** `<ComputerName>`
  - **User:** `<Username>`
  - **IP:** `<IP address>`

Yahi PC identify karne ke liye use karein: **is PC par yeh activity hui hai**.
