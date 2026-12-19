---
title: 'OSCP notes: main guide'
description: A practical, methodology-first guide to enumeration, exploitation, privilege
  escalation, Active Directory, pivoting, and evidence
tags:
  - oscp
  - guide
  - methodology
  - techniques
  - htb
---

# OSCP notes: main guide

This is the teaching entry point for the repository. It is written so that someone who did not create these notes can understand the assessment process, choose the next useful test, and use the HTB writeups as evidence rather than as disconnected solutions.

The notes are for authorized labs, practice targets, and exam preparation. Always confirm scope before testing, and treat credentials, IP addresses, and commands in machine writeups as lab-specific evidence—not reusable secrets.

[[00-METHODOLOGY-MAP|Methodology map]] · [[OSCP/Reference/00-Study-Topics|Study topics by phase]] · [[OSCP/Reference/00-Reference-Index|Command reference]]

## The core method

Do not begin with a favorite tool or exploit. Begin with an observation and turn it into a testable hypothesis:

```text
observation → hypothesis → prerequisite → smallest test → result → next identity or route
```

For every meaningful lead, record:

```text
Observation:
Hypothesis:
Prerequisite to prove:
Tool or command:
Result:
Identity/reachability change:
Next action:
Evidence:
```

A banner, scanner result, credential, BloodHound edge, or CVE match is not success by itself. Success is a reproducible chain that proves what changed and why the next step became possible.

## How to use this repository

1. Start with [[README#Fast triage|fast triage]] when working under time pressure.
2. Use the phase table below to choose the next phase and checkpoint.
3. Use the [[OSCP/00-TECHNIQUE-INDEX|technique index]] after an observation identifies an attack pattern.
4. Use the [[OSCP/Reference/00-Reference-Index|reference index]] for command syntax after choosing the technique.
5. Open the relevant [[Writeups/00-HTB-Solutions-Index|HTB writeup]] to compare a worked chain.
6. Add the reusable lesson to the technique note; leave machine-specific output in the write-up.

## Assessment flow

| Phase              | Main question                                                               | Start here                                                                                              |
|--------------------|-----------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------|
| Planning           | What is in scope, and how will evidence be saved?                           | [[OSCP/01-Pen Test Planning, Recon, and Scanning/README|Pen Test Planning, Recon, and Scanning]] |
| Enumeration        | What services, names, applications, and data are reachable?                 | [[OSCP/02-Enumeration/README|Enumeration phase]]                                                           |
| Initial access     | Which observed weakness can produce a usable session?                       | [[OSCP/03-Initial-Access/README|Initial access phase]]                                                     |
| Linux escalation   | Which permission or trust boundary can cross into root?                     | [[OSCP/04-Linux-Escalation/README|Linux escalation phase]]                                                 |
| Windows escalation | Which service, task, token, installer, or credential can cross into SYSTEM? | [[OSCP/05-Windows-Escalation/README|Windows escalation phase]]                                             |
| Active Directory   | Which identity or object permission creates the next transition?            | [[OSCP/06-Active-Directory/README|Active Directory phase]]                                                 |
| Pivoting           | What route reaches the next in-scope host or service?                       | [[OSCP/07-Pivoting/README|Pivoting phase]]                                                                 |
| Evidence           | Can another person reproduce the complete chain?                            | [[OSCP/08-Evidence-and-Reporting/README|Evidence and reporting phase]]                                     |

The phases are iterative. Re-run enumeration after every new credential, identity, host, route, or privilege boundary.

## Choose a technique from what you found

| Observation                                                                | Technique note                                                                                           | HTB example to study                                                                                                                                         |
|----------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------|
| New port, hostname, banner, or unusual service                             | [[OSCP/02-Enumeration/01-Recon-and-Service-Enumeration|Recon and service enumeration]]                      | [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]], [[Writeups/HTB-Machines/Logging-Writeup|Logging]]                                     |
| HTTP/HTTPS, login, API, hidden path, or authorization difference           | [[OSCP/03-Initial-Access/Web/02-Web-Discovery-and-Access-Control|Web discovery and access control]]         | [[Writeups/HTB-Machines/Facts-Writeup|Facts]], [[Writeups/HTB-Machines/CCTV-Writeup|CCTV]], [[Writeups/HTB-Machines/Reactor-Writeup|Reactor]] |
| Upload, archive, preview, parser, or admin review                          | [[OSCP/03-Initial-Access/Web/03-File-Upload-and-Execution|File upload and execution]]                       | [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]], [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]]                                       |
| Linux shell, container, SUID, sudo, cron, or writable service              | [[OSCP/04-Linux-Escalation/04-Linux-Privilege-Escalation|Linux privilege escalation]]                       | [[Writeups/HTB-Machines/Facts-Writeup|Facts]], [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]]                                         |
| Windows shell, service, task, DLL, installer, or token privilege           | [[OSCP/05-Windows-Escalation/05-Windows-Privilege-Escalation|Windows privilege escalation]]                 | [[Writeups/HTB-Machines/Logging-Writeup|Logging]], [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]]                                             |
| Domain account, group, ACL edge, or machine-account permission             | [[OSCP/06-Active-Directory/02-AD-Identity-and-ACL-Abuse|AD identity and ACL abuse]]                         | [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]], [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]]                                       |
| SPN, TGT, certificate template, delegation, or clock-skew error            | [[OSCP/06-Active-Directory/03-Kerberos-Certificates-and-Delegation|Kerberos, certificates, and delegation]] | [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]], [[Writeups/HTB-Machines/theFrizz-TGT|theFrizz TGT]]                                               |
| Internal subnet, second interface, or service reachable only from foothold | [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement|Pivoting and lateral movement]]                         | [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]]                                                                                                         |

## How to learn from an HTB writeup

Use a writeup after attempting the path or reaching a timebox. Read only the relevant section and answer:

- What observation made the technique relevant?
- Which prerequisite was confirmed before the exploit or transition?
- What was the smallest successful test?
- Which identity, privilege, or network boundary changed?
- What evidence proved the result?
- What failed assumption would have saved time?

Then close the writeup and reproduce the reasoning in your own practice notes. The [[Writeups/00-HTB-Solutions-Index|HTB index]] groups the boxes by technique, platform, and preserved-note status.

## Tool discipline

Tools support a hypothesis; they do not replace one. Use the [[OSCP/Reference/Tools-Catalog|tools index]] to see which tools have worked examples, and the [[OSCP/Reference/Tools-Catalog|tool catalog]] for project links.

| Need                          | Useful starting tools            | Worked notes                                                                                                             |
|-------------------------------|----------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| Map services and names        | Nmap, NetExec, SMB/LDAP tools    | [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]], [[Writeups/HTB-Machines/Logging-Writeup|Logging]] |
| Map web behavior              | Burp, ffuf, feroxbuster, WhatWeb | [[Writeups/HTB-Machines/Facts-Writeup|Facts]], [[Writeups/HTB-Machines/CCTV-Writeup|CCTV]]                     |
| Test directory permissions    | BloodHound, bloodyAD, NetExec    | [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]], [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]]   |
| Test tickets and certificates | Impacket, Rubeus, Certipy-AD     | [[Writeups/HTB-Machines/Logging-Writeup|Logging]], [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]]             |
| Reach internal services       | Ligolo-ng, Chisel, Proxychains   | [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]]                                                                     |

## Note organization

- **The eight numbered phase folders** are the primary path: setup, enumeration, initial access, Linux escalation, Windows escalation, Active Directory, pivoting, and evidence/reporting.
- **Phase-local `Techniques` folders** contain reusable attack patterns, prerequisites, validation, evidence, and HTB references, grouped into `Linux`, `Windows`, `Active-Directory`, `Web`, and `Cross-Platform`.
- **Reference** contains command syntax and tool documentation.
- **Exploitation** and **Payloads** contain focused supporting material inside `OSCP/`.
- **Writeups** contains machine-specific observations, credentials, outputs, screenshots, and attack chains.
- **Templates** provides a repeatable format for new practice notes.

Avoid creating another general checklist when a canonical technique or reference note already owns the material. Improve the canonical note and link the machine evidence instead.

## Formatting conventions

Keep a consistent visual hierarchy across phase, technique, and reference notes:

- Include YAML frontmatter with `title`, `description`, and `tags`; make the single H1 match `title`.
- Use H2 for main sections, H3 for subsections, and H4 only for a further level.
- Leave one blank line around headings, tables, and fenced code blocks. Label every code fence with its language, such as `bash`, `powershell`, `cmd`, `sql`, or `text`.
- Use tables for compact comparisons and lists for procedures. Keep explanations in paragraphs.
- Use Obsidian callouts sparingly for color: `[!note]` for context or scope, `[!tip]` for shortcuts, `[!warning]` for risk or stop conditions, and `[!important]` for critical prerequisites or impact. Use `[!example]` for worked examples and `[!quote]` for quoted text.
- Keep ordinary explanations as prose; do not add decorative HTML or CSS colors.

## Add a useful note

When documenting a new box or technique, include:

1. Scope and starting conditions.
2. Observation and hypothesis.
3. Prerequisite and validation test.
4. Exact tool/command and meaningful result.
5. Identity or reachability change.
6. Failed assumption or dead end.
7. Evidence and cleanup.
8. A link between the reusable technique and the machine writeup.

Use the [[OSCP/08-Evidence-and-Reporting/Writeup-Templates/Writeup-Template|writeup template]], then update the relevant technique page during review.

## Supporting entry points

- [[README#Exam rules|Repository exam rules]]
- [[README#Practice exam workflow|Repository practice exam workflow]]
- [[OSCP/Image-Audit|Image audit]]

Use the [[OSCP/Reference/00-Reference-Index|reference index]] for command syntax after choosing a technique; the phase and technique notes above are the primary study path.
