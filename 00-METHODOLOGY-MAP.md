---
title: OSCP Methodology Map
description: The whole vault as one navigable tree, in kill-chain order. Start here.
tags: [oscp, methodology, map, index, moc]
---

# OSCP Methodology Map

**One tree for the whole vault.** This is the single place to see everything and jump straight to it — the kill chain top to bottom, with each technique and reference as a leaf. Prose guidance and exam rules live in the [repository guide](README.md); this page is the navigator.

> How to read it: work top to bottom (Enumeration → Access → Escalation → AD → Pivot → Loot → Report). **Technique notes** explain the *why* and the prerequisite chain; **reference** links jump to copy-paste syntax; **tools** links pick the right tool. Re-enumerate after every new credential, identity, host, route, or privilege.

---

## 0 · Start here & exam

- **[Repository guide + exam rules](README.md)** — format, scoring, tool restrictions, exam-day start
  - [Fast triage (observation → next test)](README.md#fast-triage)
  - [Choose the next branch from an observation](README.md#choose-the-next-branch)
  - [Tool & conduct restrictions](README.md#tool-and-conduct-restrictions)
- **[Study plan & pacing](OSCP/OSCP-Study-Methodology.md)**
- **[Engagement planning & methodology](OSCP/Reference/Engagement-Methodology.md)** — assessment types, attacker models, scope/RoE, reporting, test infra
- **[Exam-day cheat sheet](OSCP/Reference/Exam-Cheatsheet.md)** — compact copy-paste for a timed box
- [Study topics by phase](OSCP/Reference/00-Study-Topics.md)
- **[Technique index](OSCP/00-TECHNIQUE-INDEX.md)** — reusable attack patterns ↔ HTB evidence
- **[Command reference index](OSCP/Reference/00-Reference-Index.md)** — all syntax pages
- **[Tools index](OSCP/Reference/Tools-Catalog.md)** — pick a tool, find a worked example

---

## 1 · Planning and scope

- [Pen Test Planning, Recon, and Scanning](OSCP/01-Pen%20Test%20Planning,%20Recon,%20and%20Scanning/README.md) — environment, evidence folders, note structure
  - [Terminology](OSCP/01-Pen%20Test%20Planning,%20Recon,%20and%20Scanning/Defining-Terms.md) · [Pre-engagement](OSCP/01-Pen%20Test%20Planning,%20Recon,%20and%20Scanning/Pre-engagement.md) · [Reconnaissance overview](OSCP/01-Pen%20Test%20Planning,%20Recon,%20and%20Scanning/Reconnaissance-Overview.md)

---

## 2 · Enumeration

- [Enumeration phase overview](OSCP/02-Enumeration/README.md)
- [Scanning and tool notes](OSCP/02-Enumeration/README.md#scanning-and-tool-notes)
- **Recon & service enumeration**
  - [Recon & service enumeration (technique)](OSCP/02-Enumeration/Recon-and-Service-Enumeration.md)
  - [First-pass enumeration checklist](OSCP/02-Enumeration/Enum-Checklist.md)
  - [Network enumeration (reference: nmap, masscan, port states, SMB, SNMP, DNS)](OSCP/Reference/Network-Enumeration.md)
- **External / passive recon (OSINT)**
  - [External recon](OSCP/02-Enumeration/External-Recon.md) — ASN, DNS, breach data, dorks
- **Web enumeration**
  - [Web enumeration (ffuf, feroxbuster, vhosts)](OSCP/02-Enumeration/Web-Enumeration.md)
- **Active Directory enumeration**
  - [AD enumeration (technique)](OSCP/06-Active-Directory/01-AD-Enumeration.md) — LDAP, Kerberos, trusts, SPNs, DACLs
  - → full AD command bible under [6 · Active Directory](#6--active-directory)

---

## 3 · Initial Access

- [Initial access, payloads and situational awareness](OSCP/03-Initial-Access/README.md) · [14 study topics](OSCP/03-Initial-Access/README.md#topics) · [Session record](OSCP/03-Initial-Access/README.md#session-record)
- **Web exploitation**
  - [Web discovery & access control](OSCP/03-Initial-Access/Web/02-Web-Discovery-and-Access-Control.md)
  - [SQL injection attack path](OSCP/03-Initial-Access/Web/01-SQL-Injection-Path.md)
  - [File upload & execution](OSCP/03-Initial-Access/Web/03-File-Upload-and-Execution.md)
  - [Web reference (LFI/RFI, SSTI, XSS, Burp)](OSCP/Reference/Web.md)
  - [Databases (MySQL, MSSQL, PostgreSQL, Redis)](OSCP/Reference/Databases.md)
- **Payloads & shells**
  - [Shells reference (reverse/bind, upgrades, one-liners)](OSCP/Reference/Shells.md)
  - [Access & file transfers](OSCP/03-Initial-Access/Access-and-Transfers.md)
  - [Metasploit (command reference)](OSCP/Reference/Metasploit.md)
  - [Metasploit (full course walkthrough)](OSCP/Reference/Metasploit-Course-Notes.md)
  - [Sliver C2 (callbacks, shells, transfers, forwarding)](OSCP/Reference/Sliver.md)
- **Web foundations**
  - [Web fundamentals (HTTP and web applications)](OSCP/03-Initial-Access/Web-Fundamentals.md)

---

## 4 · Privilege Escalation — Linux

- [Linux escalation phase overview](OSCP/04-Linux-Escalation/README.md)
- [Linux privilege escalation (canonical technique)](OSCP/04-Linux-Escalation/Linux-Privilege-Escalation.md)
- [Linux privesc checklist (quick commands)](OSCP/04-Linux-Escalation/Linux-Privesc-Checklist.md)
- **Reference — by escalation vector** ([overview](OSCP/04-Linux-Escalation/Linux-Privilege-Escalation.md))
  - [Enumeration (id, sudo -l, SUID sweep, LinPEAS)](OSCP/04-Linux-Escalation/Linux-Enumeration.md)
  - [Sudo abuse / LD_PRELOAD](OSCP/04-Linux-Escalation/Sudo-Abuse.md)
  - [SUID / SGID binaries (GTFOBins)](OSCP/04-Linux-Escalation/SUID-SGID.md)
  - [Capabilities](OSCP/04-Linux-Escalation/Capabilities.md)
  - [Cron, timers & wildcard/tar abuse](OSCP/04-Linux-Escalation/Cron-and-Timers.md)
  - [Writable paths, /etc/passwd, LD_LIBRARY_PATH, rbash](OSCP/04-Linux-Escalation/Writable-Paths-and-PATH.md)
  - [Kernel & root-service exploits](OSCP/04-Linux-Escalation/Kernel-and-Service-Exploits.md)
  - [Credential hunting](OSCP/04-Linux-Escalation/Credential-Hunting.md)
  - [Docker / container escape](OSCP/04-Linux-Escalation/Container-Escape.md)

---

## 5 · Privilege Escalation — Windows

- [Windows escalation phase overview](OSCP/05-Windows-Escalation/README.md)
- [Windows privilege escalation (canonical technique)](OSCP/05-Windows-Escalation/Windows-Privilege-Escalation.md)
- **Enumeration & credential hunting** ([full page](OSCP/Reference/Windows.md))
  - [Windows enumeration (whoami /all, services, tasks)](OSCP/Reference/Windows.md#windows-enumeration)
  - [Credential harvesting (cmdkey, registry, SAM/SYSTEM)](OSCP/Reference/Windows.md#windows-credential-harvesting)
  - [Kiosk / restricted shell escape](OSCP/Reference/Windows.md#kiosk--restricted-shell-escape)
- **Privileges & groups**
  - [SeImpersonate → SYSTEM (PrintSpoofer, GodPotato, JuicyPotatoNG)](OSCP/Reference/Windows.md#seimpersonate--seassignprimarytoken)
  - [SeBackupPrivilege (SAM/SYSTEM, ntds.dit)](OSCP/Reference/Windows.md#sebackupprivilege)
  - [SeTakeOwnershipPrivilege](OSCP/Reference/Windows.md#setakeownershipprivilege)
  - [SeLoadDriverPrivilege](OSCP/Reference/Windows.md#seloaddriverprivilege)
  - [SeManageVolumePrivilege](OSCP/Reference/Windows.md#semanagevolumeprivilege)
- **Service & registry attacks**
  - [Unquoted service paths](OSCP/Reference/Windows.md#unquoted-service-paths)
  - [DLL hijacking](OSCP/Reference/Windows.md#dll-hijacking)
  - [AlwaysInstallElevated (registry → MSI)](OSCP/Reference/Windows.md#alwaysinstallelevated)
  - [writeDACL](OSCP/Reference/Windows.md#writedacl)
- **Automated checks**
  - [PowerUp enumeration](OSCP/Reference/Windows.md#powerup-enumeration)
  - [PowerShell tricks (bypass, encoded, remoting)](OSCP/Reference/Windows.md#powershell-tricks)

---

## 6 · Active Directory

- [Active Directory phase overview](OSCP/06-Active-Directory/README.md)
- [Kerberos and certificates](OSCP/06-Active-Directory/07-Kerberos-Study-Notes.md) · [Domain privileges](OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication.md) · [Azure and Entra ID](OSCP/06-Active-Directory/06-Azure-and-Entra-ID.md)
- [AD command bible (reference)](OSCP/Reference/Active-Directory.md) · [AD tools reference](OSCP/Reference/AD-Tools.md)
- **Enumeration**
  - [AD enumeration (technique)](OSCP/06-Active-Directory/01-AD-Enumeration.md)
  - [rpcclient / null & guest sessions](OSCP/Reference/Active-Directory.md#rpcclient)
  - [NetExec (nxc) — enumerate, spray, exec, dump](OSCP/Reference/Active-Directory.md#netexec)
  - [BloodHound / SharpHound](OSCP/Reference/Active-Directory.md#bloodhound)
  - [Password policy enumeration](OSCP/Reference/Active-Directory.md#password-policy-enumeration)
- **Identity & ACL abuse**
  - [AD identity & ACL abuse (technique)](OSCP/06-Active-Directory/02-AD-Identity-and-ACL-Abuse.md)
  - [GenericAll / GenericWrite / WriteDACL (object permissions)](OSCP/Reference/Active-Directory.md#active-directory)
  - [bloodyAD (read/modify objects, reset passwords)](OSCP/Reference/Active-Directory.md#bloodyad)
  - [Account Operators → DCSync path](OSCP/Reference/Active-Directory.md#account-operators-group--dcsync-path)
- **Kerberos, certificates & delegation**
  - [Kerberos, certs & delegation (technique)](OSCP/06-Active-Directory/03-Kerberos-Certificates-and-Delegation.md)
  - [AS-REP roasting](OSCP/Reference/Active-Directory.md#as-rep-roasting)
  - [Kerberoasting (incl. targeted / write-SPN)](OSCP/Reference/Active-Directory.md#kerberoasting)
  - [Silver tickets](OSCP/Reference/Active-Directory.md#silver-tickets) · [Golden tickets](OSCP/Reference/Active-Directory.md#golden-tickets)
  - [AD CS abuse (ESC1–ESC10, Certipy)](OSCP/Reference/Active-Directory.md#ad-cs-active-directory-certificate-services)
  - [Shadow credentials (pywhisker, PKINIT)](OSCP/Reference/Active-Directory.md#shadow-credentials)
  - [Rubeus](OSCP/Reference/Active-Directory.md#rubeus)
- **Poisoning, coercion & relay**
  - [LLMNR & NBT-NS poisoning (technique)](OSCP/06-Active-Directory/04-Name-Resolution-Poisoning.md)
  - [Coercion & NTLM relay (PetitPotam, coerce_plus, ntlmrelayx)](OSCP/Reference/Active-Directory.md#coercion-and-ntlm-relay)
- **Credential access & lateral movement**
  - [DCSync](OSCP/Reference/Active-Directory.md#dcsync)
  - [Pass the Hash](OSCP/Reference/Active-Directory.md#pass-the-hash)
  - [Lateral movement (WMI, WinRS, PsExec)](OSCP/Reference/Active-Directory.md#lateral-movement)
  - [ntds.dit via Volume Shadow Copy](OSCP/Reference/Active-Directory.md#volume-shadow-copy-ntds-dit)
  - [Impacket reference](OSCP/Reference/Active-Directory.md#impacket-reference) · [Evil-WinRM](OSCP/Reference/Active-Directory.md#evil-winrm)
  - [Password spraying](OSCP/Reference/Active-Directory.md#password-spraying)

---

## 7 · Lateral Movement & Pivoting

- [ngrok](OSCP/07-Pivoting/ngrok.md)

- [Pivoting phase overview](OSCP/07-Pivoting/README.md)
- [Pivoting & lateral movement (technique)](OSCP/07-Pivoting/Pivoting-and-Lateral-Movement.md)
- [Pivoting reference (Ligolo-ng, Chisel, sshuttle, proxychains)](OSCP/Reference/Pivoting.md)
- [Persistence (registry, startup, scheduled tasks, services, WMI)](OSCP/03-Initial-Access/Persistence.md) — real engagements / red team, not exam hosts
- [Sliver C2 (sessions, transfers, pivots)](OSCP/Reference/Sliver.md)

---

## 8 · Credentials & Cracking

- [Credentials reference (hashcat, John, Hydra, mimikatz, LaZagne)](OSCP/Reference/Credentials.md)
- [Password spraying playbook](OSCP/Reference/Active-Directory.md#password-spraying)
- [CVE reference (exploit prerequisites)](OSCP/Reference/CVE-Reference.md)

---

## 9 · Evidence & Reporting

- [Evidence & reporting phase overview](OSCP/08-Evidence-and-Reporting/README.md)
- [Machine writeup template](OSCP/08-Evidence-and-Reporting/Writeup-Templates/Writeup-Template.md)
- [Findings template](OSCP/08-Evidence-and-Reporting/Writeup-Templates/Findings-Template.md)
- [Practice review / lessons learned](OSCP/08-Evidence-and-Reporting/Writeup-Templates/Lessons-Learned.md)
- [Image inventory & recovery status](OSCP/Image-Audit.md)

---

## Writeups (worked machines)

- [HTB solutions index](Writeups/00-HTB-Solutions-Index.md) — all machine writeups and Academy notes

---

## Reference library (A–Z)

Every syntax page in one list — use the sections above to reach them in context, or jump straight here:

- [Access & transfers](OSCP/03-Initial-Access/Access-and-Transfers.md)
- [Active Directory](OSCP/Reference/Active-Directory.md) · [AD tools](OSCP/Reference/AD-Tools.md)
- [Additional lab topics](OSCP/Reference/Additional-Lab-Topics.md)
- [Credentials](OSCP/Reference/Credentials.md)
- [Engagement planning & methodology](OSCP/Reference/Engagement-Methodology.md)
- [CVE reference](OSCP/Reference/CVE-Reference.md)
- [Databases](OSCP/Reference/Databases.md)
- [Exam cheat sheet](OSCP/Reference/Exam-Cheatsheet.md)
- [Linux privilege escalation](OSCP/04-Linux-Escalation/Linux-Privilege-Escalation.md)
- [Metasploit (reference)](OSCP/Reference/Metasploit.md) · [Metasploit (walkthrough)](OSCP/Reference/Metasploit-Course-Notes.md)
- [Network enumeration](OSCP/Reference/Network-Enumeration.md)
- [Persistence](OSCP/03-Initial-Access/Persistence.md)
- [Pivoting](OSCP/Reference/Pivoting.md)
- [Shells](OSCP/Reference/Shells.md)
- [Sliver](OSCP/Reference/Sliver.md)
- [Tools catalog (project/download URLs)](OSCP/Reference/Tools-Catalog.md)
- [Web](OSCP/Reference/Web.md)
- [Windows](OSCP/Reference/Windows.md)

---

*This map is a navigator (a map of content). It links the notes; it does not duplicate them. When you add a note, add one line here so the tree stays complete.*
