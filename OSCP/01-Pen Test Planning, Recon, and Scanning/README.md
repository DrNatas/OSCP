---
title: 1. Pen test planning, recon, and scanning
description: Each topic starts with an independent Bash exercise.
tags:
  - oscp
  - planning
  - recon
  - phase-guide
---

# 1. Pen test planning, recon, and scanning

[[OSCP/README|Main guide]] · [[OSCP/02-Enumeration/README|Next: enumeration]]

## Study notes

### Planning and scope

- [[OSCP/01-Pen Test Planning, Recon, and Scanning/Defining-Terms|Defining Terms]] — distinguish observations from findings
- [[OSCP/01-Pen Test Planning, Recon, and Scanning/Pre-engagement|Pre-engagement]] — define scope and stop conditions
- [[OSCP/01-Pen Test Planning, Recon, and Scanning/Reconnaissance-Overview|Reconnaissance Overview]] — track sources and asset ownership

Continue to [[OSCP/02-Enumeration/README#Scanning and tool notes|scanning and tool notes]] for the practical exercises.

## CLI practice — check the local toolkit

```bash
for tool in bash python3 column nmap masscan nc eyewitness; do
    command -v "$tool" || echo "Missing $tool"
done
date -u '+%Y-%m-%dT%H:%M:%SZ'
```

Each topic starts with an independent Bash exercise. Run it on Kali in a fresh terminal. The examples use local files, sample records or loopback. The final line above gives a UTC timestamp for your notes.

## Lab setup

- [ ] Record the authorized targets, starting credentials, objective, and end time.
- [ ] Confirm the VPN address and route; use the VPN address for callbacks.
- [ ] Create a target note from the [[OSCP/08-Evidence-and-Reporting/Writeup-Templates/Writeup-Template|machine template]].
- [ ] Keep a terminal session for scans, one for the listener, and one for interaction.
- [ ] Reserve breaks and time to assemble evidence. Record a Metasploit target choice if you make one.

Run on Kali, replacing the example address and interface:

```bash
export TARGET=192.0.2.10
export LHOST=192.0.2.20
export LPORT=4444
mkdir -p "practice/$TARGET"/{scans,loot,exploits,images}
cd "practice/$TARGET"
ip -brief addr show tun0
ip route get "$TARGET"
script -q -a session.log
```

`exit` ends the recorded shell. Treat session logs and recovered credentials as private practice evidence. Before a new target, update the variables and working directory.

Use `DOMAIN`, `DC_IP`, and `DC_FQDN` in domain notes. Record the exact hostname separately from its IP; virtual hosts, TLS, and Kerberos can depend on names.

## Offense in depth — backup tools when one fails

Keep a second tool ready for each critical step so a single detection or quirk doesn't stall you:

| Task                      | Primary           | Backups                                                                  |
|---------------------------|-------------------|--------------------------------------------------------------------------|
| Windows remote exec       | `impacket-psexec` | `impacket-wmiexec` / `-smbexec` / `-dcomexec`, `PsExec.exe`, `wmic`, RDP |
| Kerberos attacks          | `impacket`        | `Rubeus.exe`, `mimikatz.exe`                                             |
| AD CS (certificate) abuse | `certipy-ad`      | `Certify.exe`                                                            |
| SYSTEM via token          | PrintSpoofer      | GodPotato, SharpEfsPotato, JuicyPotatoNG (`OSCP/exploits/`)              |

> [!tip] Before running a command, check the prompt so you know which shell you're in (`$`/`#`, `PS C:\>`, `C:\>`, `msf6 >`, `meterpreter >`) — syntax differs and wrong-shell errors waste time.

References: [[OSCP/Reference/Access-and-Transfers|tmux, transfers, and shells]], [[README#Exam rules|exam rules]], [[OSCP/Reference/AD-Tools|AD tools picker]]. For real-engagement scope, rules of engagement, and reporting discipline, see [[OSCP/Reference/Engagement-Methodology|engagement planning and methodology]].
