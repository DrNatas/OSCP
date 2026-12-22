---
title: 5. Windows privilege escalation
description: 1. First pass — identify the starting account, host and session. 2. Windows
  identity and privileges — distinguish group membership, elevation and SYSTEM. 3.
  Services and installer policy — separate file access….
tags:
  - oscp
  - windows
  - privilege-escalation
  - phase-guide
---

# 5. Windows privilege escalation

[[OSCP/README|Main guide]] · [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Tools|Tools]] · [[#First pass|First-pass CLI]] · [[#Tool manuals|Tool manuals]] · [[OSCP/05-Windows-Escalation/Windows-Enumeration|Enumeration]] · [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Proof checklist|Checklist]]

Technique companion: [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation|Windows privilege escalation techniques]]. Worked examples: [[Writeups/HTB-Machines/Logging-Writeup|Logging]] and [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]].

## Technique notes

Self-contained notes for a full Windows escalation — commands and prerequisites live in each, so you do not need the Reference folder:

- [[OSCP/05-Windows-Escalation/Windows-Enumeration|Windows enumeration]] — orient the shell, generate leads
- [[OSCP/05-Windows-Escalation/Token-Privilege-Abuse|Token privilege abuse]] — SeImpersonate/Potato, SeBackup, SeTakeOwnership, SeDebug, WriteDACL
- [[OSCP/05-Windows-Escalation/Service-Abuse|Service exploitation]] — weak permissions, unquoted paths, DLL hijacking
- [[OSCP/05-Windows-Escalation/AlwaysInstallElevated|AlwaysInstallElevated]] — MSI as SYSTEM
- [[OSCP/05-Windows-Escalation/UAC-Bypass|UAC bypass]] — medium- to high-integrity
- [[OSCP/05-Windows-Escalation/Credential-Harvesting|Credential harvesting]] — stored creds, hives, LSASS
- [[OSCP/05-Windows-Escalation/Remote-Access|Remote access and credential reuse]] — RDP/WinRM, runas, pass-the-hash
- [[OSCP/05-Windows-Escalation/Kerberos TGT|Kerberos TGT acquisition]] — request, cache and use a ticket (`-k`, overpass-the-hash)
- [[OSCP/05-Windows-Escalation/AV-EDR-Bypass|AV/EDR bypass]] — AMSI, MSBuild, signed LOLBINs
- [[OSCP/05-Windows-Escalation/SQL-Privilege-Escalation|SQL privilege escalation]] — MSSQL to SYSTEM
- [[OSCP/05-Windows-Escalation/Service-Control-with-sc|Service control with sc]] · [[OSCP/05-Windows-Escalation/Mapping-Ports-to-Processes|Ports to processes]]

## Topics

1. [[#First pass|First pass]] — identify the starting account, host and session.
2. [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Windows identity and privileges|Windows identity and privileges]] — distinguish group membership, elevation and SYSTEM.
3. [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Services and installer policy|Services and installer policy]] — separate file access, service permissions and policy scope.
4. [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Scheduled tasks and persistence|Scheduled tasks and persistence]] — compare a task definition with its run history.
5. [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#BloodHound and domain scope|BloodHound and domain scope]] — separate local rights from directory relationships.
6. [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Credential evidence|Credential evidence]] — distinguish stored records, session material and network responses.
7. [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Proof checklist|Proof and cleanup]] — record the outcome and verify restoration.

## Tool manuals

| Task                  | CLI examples                                                               | Microsoft Learn                                                                                                                                                                                                                                                                                                       |
|-----------------------|----------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Identity and host     | [[#Current session|Current session]]                                        | [whoami](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/whoami) · [hostname](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/hostname) · [systeminfo](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/systeminfo) |
| Accounts and groups   | [[#Account context|Account context]]                                        | [net user](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/net-user) · [net localgroup](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc725622%28v=ws.11%29)                                                                    |
| Network configuration | [[#Network state|Network state]]                                            | [ipconfig](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/ipconfig) · [route](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/route_ws2008) · [netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat)  |
| Scheduled tasks       | [[#Task summary|Task summary]]                                              | [schtasks query](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-query) · [Get-ScheduledTaskInfo](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtaskinfo)                                                                                 |
| Listeners and process owners | [[OSCP/05-Windows-Escalation/Mapping-Ports-to-Processes|Map Windows listeners by PID]] | [Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection) · [Get-NetUDPEndpoint](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netudpendpoint) |
| Services                      | [[OSCP/05-Windows-Escalation/Service-Control-with-sc|Control services with sc]]          | [sc query](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-query) · [sc config](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-config)                                                                                                       |
| Evidence integrity    | [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Proof checklist|Evidence and cleanup]] | [Get-FileHash](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash)                                                                                                                                                                                                         |

## First pass

Use Command Prompt for the first four blocks. The final example uses PowerShell.

### Current session

```cmd
whoami /all      & REM Current token, groups, privileges and integrity level
hostname         & REM Computer name
systeminfo       & REM Windows edition, build and domain context
```

### Account context

```cmd
net user         & REM Account names on the local system
net localgroup   & REM Local group names
```

### Network state

```cmd
ipconfig /all    & REM Adapter and DNS configuration
route print      & REM Routing tables
netstat -ano     & REM Connections and listeners with process IDs
```

### Task summary

```cmd
schtasks /query /fo LIST /v  & REM Detailed task definitions and status
```

For a read-only example, check the built-in drive optimization task in PowerShell. Its availability depends on the Windows installation.

```powershell
Get-ScheduledTaskInfo -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' | Select-Object LastRunTime, LastTaskResult, NextRunTime  # Recent and scheduled activity
```

A schedule shows when a task is expected to run. Use the last result and matching events to document what actually happened.

## Build the prerequisite chain

| Finding                                   | Validate before acting                                                                        |
|-------------------------------------------|-----------------------------------------------------------------------------------------------|
| Writable service executable/configuration | ACL permits the needed change, service runs with useful rights, and you can trigger execution |
| Unquoted service path                     | A candidate path component is writable and restart/start conditions are achievable            |
| DLL loading behavior                      | Actual search/load path, writable location, architecture, and privileged trigger              |
| Scheduled task                            | Execution account, action, writable dependency, and next trigger                              |
| Token privilege                           | Specific technique's token, service, OS, and session prerequisites                            |
| Installer policy                          | Both relevant user and machine policy settings before considering AlwaysInstallElevated       |
| Credentials/configuration/history         | Correct identity and local/domain context; reuse against a specific service                   |

Use the [[OSCP/06-Active-Directory/README|AD workflow]] for directory permissions. Continue to the [[OSCP/05-Windows-Escalation/Windows-Privilege-Escalation#Proof checklist|proof checklist]] before closing the host record.

Record any service, task, ACL, account, or file changes with a cleanup action. Confirm the resulting identity and privilege level before marking success.
