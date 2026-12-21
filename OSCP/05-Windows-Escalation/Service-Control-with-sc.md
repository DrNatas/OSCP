---
title: Controlling Windows services with sc
description: Query, start, stop, and reconfigure Windows services locally or over an admin SMB session with the sc command.
tags:
  - oscp
  - windows
  - services
  - lateral-movement
  - privilege-escalation
---

# Controlling Windows services with sc

> SANS SEC560 — *Lateral Movement from Windows*

The **Service Controller (`sc`)** command lets an account with administrator privileges interact with services — query their status, start them, stop them, and reconfigure them.

- Runs **locally** by default.
- Prefix with `\\targetIP` to act on a **remote** host. This rides over an existing **admin SMB session** (e.g. one established with `net use` using administrative credentials).

> [!warning] In PowerShell, `sc` is **not** the Service Controller
> PowerShell ships `sc` as a built-in **alias for `Set-Content`**. So `sc query state= all` and `sc qc <name>` don't query services at all — they silently invoke `Set-Content` and produce **empty / useless output** (a classic time-waster).
> Call the binary explicitly instead:
> ```powershell
> sc.exe query state= all
> sc.exe qc <name>
> ```
> `cmd.exe` doesn't have this alias, so bare `sc` is fine there. When in doubt, always type `sc.exe`.

---

## Querying services

| Goal | Command |
|------|---------|
| List **running** services | `sc query` |
| List **all** services (running + stopped) | `sc query state= all` |
| Details for one service | `sc qc <service_name>` |
| Query a **remote** host | `sc \\TargetComputer query` |

> [!warning] Syntax quirk
> `sc` needs a **space *after* the `=`** and **no space before it** — `state= all`, not `state=all`. Same for `start= demand` below. This trips people up constantly.

### Reading `sc qc` output

```text
c:\> sc \\10.10.10.10 qc plugplay
[SC] QueryServiceConfig SUCCESS

SERVICE_NAME: plugplay
        TYPE               : 20  WIN32_SHARE_PROCESS
        START_TYPE         : 3   DEMAND_START
        ERROR_CONTROL      : 1   NORMAL
        BINARY_PATH_NAME   : C:\Windows\system32\svchost.exe ...
        LOAD_ORDER_GROUP   : PlugPlay
        TAG                : 0
        DISPLAY_NAME       : Plug and Play
        DEPENDENCIES       :
        SERVICE_START_NAME : LocalSystem
```

> [!tip] Privesc-relevant fields
> - **`BINARY_PATH_NAME`** → is it unquoted + spaced? Is the exe/dir writable?
> - **`SERVICE_START_NAME`** → `LocalSystem` means influencing this service = SYSTEM.
> - **`START_TYPE`** → `disabled` must be flipped to `demand` before you can start it.

---

## Starting & stopping services

```cmd
sc start <service_name>     # start a service
sc stop  <service_name>     # stop a service
```

If `sc qc` shows **`START_TYPE : ... DISABLED`**, you must enable it before starting:

```cmd
sc config <service_name> start= demand    # enable a disabled service (demand = Manual)
```

`demand` = **"Manual"** in the `services.msc` GUI.

---

## Determining the SERVICE_NAME

`sc` interacts with the **service name**, *not* the **Display Name**.
(e.g. Windows telnet → Display Name "Telnet" but `SERVICE_NAME` is `tlntsvr`.)

Three ways to find it:

1. **`sc`** — scroll the full list for `SERVICE_NAME:`
   ```cmd
   sc query state= all | more    # scroll the full list for SERVICE_NAME:
   ```
2. **Services GUI** — `services.msc` → right-click the service → **Properties** → "Service name" (top of the dialog).
3. **WMIC** — substring match on the display name:
   ```cmd
   wmic service where (displayname like "%telnet%") get name    # substring match on display name
   ```

---

## Finding a service from PowerShell

In PowerShell the `cmd`-style tools break in subtle ways, so prefer native cmdlets.

> [!warning] `wmic` quoting breaks in PowerShell
> PowerShell parses the `( ... )` in `where (displayname like "...")` as a grouping/subexpression, so the WHERE clause falls apart before `wmic` sees it. Wrap the **whole** clause in one quoted string:
> ```powershell
> wmic service where "displayname like '%smartermail%'" get name,displayname,pathname
> ```

**Search by binary path** — most reliable when you know where the product is installed (the service's display name may not contain the word you expect):

```powershell
Get-CimInstance Win32_Service | Where-Object { $_.PathName -like "*SmarterMail*" } | Select-Object Name,DisplayName,State,StartName,PathName
```

**Quick native search** by name or display name:

```powershell
Get-Service | ? { $_.Name -like "*smarter*" -or $_.DisplayName -like "*smarter*" -or $_.DisplayName -like "*mail*" }
```

### Resolve a listener PID to its service

Use [[OSCP/05-Windows-Escalation/Mapping-Ports-to-Processes|the Windows listener workflow]] to filter TCP/UDP endpoints and interpret bindings. Once you have an owner PID, resolve it to its process and registered Windows service:

```powershell
$ownerPid = 1876 # Replace with the PID from the listener inventory.
Get-Process -Id $ownerPid | Select-Object Id,Name,Path
Get-CimInstance Win32_Service | Where-Object ProcessId -eq $ownerPid | Select-Object Name,DisplayName,State,StartName,PathName
```

One PID may map to multiple service rows, or none for a standalone process. Compare `Name`, `PathName`, and `StartName` before choosing service-control actions.

> [!tip] If the path search comes back empty
> The product is installed but **not registered as a Windows service** — some deployments run the engine under an **IIS app pool** instead (look for an `inetpub` folder). Check:
> ```powershell
> Get-CimInstance Win32_Service | ? { $_.Name -like "*W3SVC*" -or $_.Name -like "*WAS*" }
> Import-Module WebAdministration; Get-ChildItem IIS:\AppPools
> Get-Process | ? { $_.Path -like "*SmarterMail*" }
> ```

---

## Quick reference

```cmd
# enumerate
sc query                              # running only
sc query state= all                   # everything
sc qc <name>                          # config detail (binary path, start name)
sc \\10.10.10.10 qc <name>            # remote (needs admin SMB session first)

# control
sc start <name>                       # start a service
sc stop  <name>                       # stop a service
sc config <name> start= demand        # enable a disabled service

# find the name
sc query state= all | more            # scroll for SERVICE_NAME:
wmic service where (displayname like "%foo%") get name    # substring match on display name (cmd.exe)
```

> [!note] PowerShell equivalents
> ```powershell
> sc.exe query state= all                                                                              # bare "sc" is Set-Content — use sc.exe
> Get-CimInstance Win32_Service | ? PathName -like "*foo*" | Select Name,DisplayName,State,StartName,PathName   # find by binary path
> Get-CimInstance Win32_Service | ? ProcessId -eq <pid> | Select Name,DisplayName,StartName,PathName            # service behind a listening PID
> ```

---

## Related

- [[OSCP/05-Windows-Escalation/05-Windows-Privilege-Escalation#Weak service permissions → repoint the binary|Repoint a writable service binary]] — abuse `sc config <svc> binpath=` to run your payload as the service account.
- [[OSCP/05-Windows-Escalation/05-Windows-Privilege-Escalation#Unquoted service path|Unquoted service path]] — plant an exe in a writable path segment.
- [[OSCP/Reference/Windows#Weak service permissions (accesschk)|Windows reference — weak service permissions]] · [[OSCP/Reference/Windows#Unquoted service paths|unquoted paths]].
- Phase guide: [[OSCP/05-Windows-Escalation/README|Windows privilege escalation]].
