---
title: Engagement planning and methodology
description: Assessment types, attacker models, pre-engagement scope and rules of
  engagement, reporting discipline, and testing infrastructure for professional pentests.
tags:
  - oscp
  - methodology
  - pentest
  - scope
  - reporting
  - reference
---

# Engagement planning and methodology

> [!note] Scope of this page
> The OSCP exam fixes scope to supplied IPs, so the planning sections below matter most on real engagements. The attacker models, "five ways in", and reporting discipline still sharpen how you work a box.

> [!abstract] Mindset
> Balance two forces: **think like a hacker** (pragmatic, follow the promising lead) and **help defenders improve** (repeatable process, document as you go, minimize risk to production).

## Core definitions

See [[OSCP/01-Pen Test Planning, Recon, and Scanning/Defining-Terms|Defining Terms]].

## Assessment types

See [[OSCP/01-Pen Test Planning, Recon, and Scanning/Defining-Terms|Defining Terms]].

## Attacker models and frameworks

- **Simplified 3-phase attacker path:** Internal Access -> Privileges -> Actions on Objective.
- **The race:** once inside, attackers race to escalate; defenders cannot start racing until they *detect* the intrusion.
- **Defenders' three objectives:**
  1. Reduce ways attackers gain initial access (minimize 1FA services, macros, remote-support tools).
  2. Lower time to detect and respond (post-exploitation alerts, Canarytokens).
  3. Increase time for attackers to reach goals (remove low-hanging privilege-escalation fruit).
- **Lockheed Martin Cyber Kill Chain:** "break the chain, break the attack", but orgs often miss steps 1-2 and only detect at Delivery/Exploitation (3-4).
- **MITRE ATT&CK:** knowledge base mapping real-world *Tactics* -> *Techniques* -> *Procedures* and adversary *Groups* (<https://attack.mitre.org/>).

### Only five ways in

1. Employees who run code (phishing).
2. Remote connectivity (VPN / VDI / RDP).
3. Internal networks with DHCP (rogue devices).
4. Third-party software (supply chain).
5. Public-facing software (Exchange, MOVEit, JetBrains, and similar).

### Offense in depth

Think Strategy -> Tactics -> Techniques -> Procedures, and never rely on a single tool:

- Remote Windows execution: RDP, `wmic.exe`, `PsExec.exe`, Impacket `*exec.py`.
- Kerberos attacks: Rubeus, Impacket, Mimikatz.
- ADCS attacks: Certify, Certipy.

## Pre-engagement checklist

See [[OSCP/01-Pen Test Planning, Recon, and Scanning/Pre-engagement|Pre-engagement]].

## Reporting discipline

> [!important] Three rules of reporting
> 1. **You have to write a report** (clients pay for the report, not the test).
> 2. **Report as you go** (screenshots, command output, draft title and severity immediately).
> 3. **Never copy raw vuln-scanner output into the report** (always add business context).

See [[OSCP/08-Evidence-and-Reporting/README|Evidence and reporting]] for the reproducible-chain structure and evidence capture commands.

## Testing infrastructure

See [[OSCP/01-Pen Test Planning, Recon, and Scanning/Pre-engagement|Pre-engagement]].

## See also

- [[OSCP/01-Pen Test Planning, Recon, and Scanning/README|Pen Test Planning, Recon, and Scanning]] · [[OSCP/02-Enumeration/External-Recon|External recon (OSINT)]]
- [[OSCP/Reference/Network-Enumeration|Network and service enumeration]] · [[OSCP/08-Evidence-and-Reporting/README|Evidence and reporting]]
