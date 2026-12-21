---
title: Persistence
description: Windows persistence mechanisms that survive reboots and defender cleanup
  — registry, startup, scheduled tasks, services, and WMI event consumers.
tags:
  - oscp
  - persistence
  - windows
  - post-exploitation
  - red-team
  - reference
---

# Persistence

[[README#Practice exam workflow|Practice methodology]] · [[OSCP/Reference/00-Reference-Index|Reference index]]

> [!note] OSCP scope
> The exam does not require persistence, and leaving backdoors on exam hosts is unnecessary. Keep this for real engagements and red-team practice. The goal of persistence is to survive both **system reboots** and **defenders' actions**, so spread across more than one mechanism and blend in.

## Registry autoruns (HKCU — no admin needed)

```bat
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Updater /t REG_SZ /d "C:\path\payload.exe" /f    # run at logon
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v Updater /t REG_SZ /d "C:\path\payload.exe" /f # run once at next logon
reg add "HKCU\Software\Microsoft\Command Processor" /v AutoRun /t REG_SZ /d "C:\path\payload.exe" /f             # fires whenever cmd.exe starts
```

`HKLM\...\Run` is the machine-wide equivalent (needs admin). The legacy `Winlogon\Load` value also still runs at logon.

## Startup folder

No registry edits, and it survives VDI/profile refreshes:

```bat
copy payload.exe "%AppData%\Microsoft\Windows\Start Menu\Programs\Startup\"    # per-user startup
```

## Scheduled tasks

```bat
schtasks /create /tn "Updater" /tr "C:\path\payload.exe" /sc onlogon /ru SYSTEM    # at logon as SYSTEM
schtasks /create /tn "Updater" /tr "C:\path\payload.exe" /sc onstart /ru SYSTEM    # at boot
schtasks /create /tn "Updater" /tr "C:\path\payload.exe" /sc minute /mo 30         # every 30 minutes
```

Triggers include `ONSTART`, `ONLOGON`, `ONIDLE`; frequencies include `MINUTE`, `HOURLY`, `DAILY`. Can run as `SYSTEM`.

## Windows services

Start at boot with no user interaction and can run as `SYSTEM`:

```bat
sc create UpdaterSvc binPath= "C:\path\payload.exe" start= auto    # note the space after each '='
sc start UpdaterSvc                                                # start now (auto-starts on boot after)
```

## WMI event consumers

Fire a payload on a custom event — user login, a failed logon for a specific username, or a time trigger — which is harder to spot than a Run key. Build with a `__EventFilter` + `CommandLineEventConsumer` + `__FilterToConsumerBinding` (PowerShell `Set-WmiInstance` or tools like PowerLurk).

### Audit WMI subscriptions

In Windows PowerShell, match each binding’s `Filter` and `Consumer` references to the named objects. Compare the trigger and command with the host baseline.

```powershell
Get-WmiObject -Namespace root\subscription -Class __EventFilter              # the triggers (what fires a payload)
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer   # the payloads (command-line consumers only)
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding  # which trigger runs which payload
```

The second query covers only command-line consumers. A binding can reference a different consumer class.

## Scheduled tasks — legacy `at.exe`

Only on very old targets (Windows XP era). `at.exe` is removed or neutered on Vista+ — use `schtasks` there instead. MITRE T1053.002.

```bat
at HH:MM C:\path\payload.exe [args]    # schedule a one-off job
at <TASK_ID> /delete                    # remove it
```

## Poisoning existing scripts

Look for persistence already on the host that runs a script file (`.bat`, `.ps1`, logon scripts). If a normal user can modify one, repoint it at your payload — no new autorun to create or hide. MITRE T1037.

> Check the blast radius first: a script on a file server can run for many users — a rules-of-engagement issue on a real test, and noisy in the lab.

## Blending in

Choose service names, display names, and descriptions that match real software on the host rather than obvious strings. Mirror the naming of legitimate services already present, and avoid `C:\Windows\Temp` style paths for anything meant to last.

## See also

- [[OSCP/Reference/Windows|Windows enumeration and privilege escalation]] · [[OSCP/Reference/Shells|Shells and payloads]]
- [[OSCP/Reference/Engagement-Methodology|Engagement planning and methodology]] — where persistence sits in the attack phases
