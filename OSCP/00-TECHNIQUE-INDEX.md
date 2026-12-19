---
title: OSCP technique index
description: Reusable attack patterns connected to methodology, references, and HTB
  evidence
tags:
  - oscp
  - techniques
  - index
  - htb
---

# OSCP technique index

Use this folder after [[OSCP/02-Enumeration/README|enumeration]] gives you an observation. Each page explains the prerequisite chain and points to a worked HTB example. Use the [[OSCP/Reference/00-Reference-Index|reference index]] only after choosing the technique.

## OS-oriented layout

| Folder                                                                  | Use it for                                                                            | Start here                                                                                       |
|-------------------------------------------------------------------------|---------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------|
| [[OSCP/04-Linux-Escalation/04-Linux-Privilege-Escalation|Linux]]           | Linux shells, containers, sudo, SUID, services, and root escalation                   | [[OSCP/04-Linux-Escalation/04-Linux-Privilege-Escalation|Linux privilege escalation]]               |
| [[OSCP/05-Windows-Escalation/05-Windows-Privilege-Escalation|Windows]]     | Windows shells, services, tasks, DLLs, installers, tokens, and SYSTEM escalation      | [[OSCP/05-Windows-Escalation/05-Windows-Privilege-Escalation|Windows privilege escalation]]         |
| [[OSCP/06-Active-Directory/02-AD-Identity-and-ACL-Abuse|Active-Directory]] | Domain identity, ACLs, Kerberos, certificates, and delegation                         | [[OSCP/06-Active-Directory/02-AD-Identity-and-ACL-Abuse|AD identity and ACL abuse]]                 |
| [[OSCP/03-Initial-Access/Web/02-Web-Discovery-and-Access-Control|Web]]     | HTTP discovery, authorization, uploads, command injection, and SQL injection          | [[OSCP/03-Initial-Access/Web/02-Web-Discovery-and-Access-Control|Web discovery and access control]] |
| [[OSCP/02-Enumeration/01-Recon-and-Service-Enumeration|Cross-Platform]]    | Reconnaissance, service mapping, pivoting, and techniques that span operating systems | [[OSCP/02-Enumeration/01-Recon-and-Service-Enumeration|Recon and service enumeration]]              |

## Core technique notes

| Technique family                       | Start here                                                                                               | HTB evidence                                                                                                                                                                                                                   |
|----------------------------------------|----------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Recon and service enumeration          | [[OSCP/02-Enumeration/01-Recon-and-Service-Enumeration|Recon and service enumeration]]                      | [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]], [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]], [[Writeups/HTB-Machines/Logging-Writeup|Logging]]                                             |
| Web discovery and access control       | [[OSCP/03-Initial-Access/Web/02-Web-Discovery-and-Access-Control|Web discovery and access control]]         | [[Writeups/HTB-Machines/Facts-Writeup|Facts]], [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]], [[Writeups/HTB-Machines/CCTV-Writeup|CCTV]], [[Writeups/HTB-Machines/Reactor-Writeup|Reactor]] |
| File upload and execution              | [[OSCP/03-Initial-Access/Web/03-File-Upload-and-Execution|File upload and execution]]                       | [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]], [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]], [[Writeups/HTB-Machines/Logging-Writeup|Logging]]                                                 |
| Linux privilege escalation             | [[OSCP/04-Linux-Escalation/04-Linux-Privilege-Escalation|Linux privilege escalation]]                       | [[Writeups/HTB-Machines/Facts-Writeup|Facts]], [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]]                                                                                                           |
| Windows privilege escalation           | [[OSCP/05-Windows-Escalation/05-Windows-Privilege-Escalation|Windows privilege escalation]]                 | [[Writeups/HTB-Machines/Logging-Writeup|Logging]], [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]]                                                                                                               |
| AD identity and ACL abuse              | [[OSCP/06-Active-Directory/02-AD-Identity-and-ACL-Abuse|AD identity and ACL abuse]]                         | [[Writeups/HTB-Machines/Logging-Writeup|Logging]], [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]], [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]]                                                 |
| Kerberos, certificates, and delegation | [[OSCP/06-Active-Directory/03-Kerberos-Certificates-and-Delegation|Kerberos, certificates, and delegation]] | [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]], [[Writeups/HTB-Machines/Logging-Writeup|Logging]], [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]]                                                     |
| Pivoting and lateral movement          | [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement|Pivoting and lateral movement]]                         | [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]], [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]]                                                                                                                 |

## Specialist notes and checklists

- [[OSCP/03-Initial-Access/Web/01-SQL-Injection-Path|SQL injection attack path]] — focused web/database path.
- [[OSCP/03-Initial-Access/Web/04-Command-Injection|Command injection]] — input that reaches a shell.
- [[OSCP/03-Initial-Access/Web/05-LFI-RFI-to-RCE|LFI and RFI to RCE]] — file inclusion and path traversal to execution.
- [[OSCP/03-Initial-Access/Web/06-SSTI|SSTI]] — server-side template injection, engine by engine.
- [[OSCP/03-Initial-Access/Service-Exploitation|Service and version exploitation]] — searchsploit/CVE workflow and exploit vetting.
- [[OSCP/03-Initial-Access/Credential-Attacks|Credential attacks]] — default creds, brute force, and spraying for initial access.
- [[OSCP/02-Enumeration/Enum-Checklist|Enumeration checklist]] — compact first-pass checklist; use the [[OSCP/02-Enumeration/01-Recon-and-Service-Enumeration|recon technique]] for reasoning.
- [[OSCP/04-Linux-Escalation/Linux-Privesc-Checklist|Linux privilege escalation checklist]] — legacy command-heavy checklist; use [[OSCP/04-Linux-Escalation/04-Linux-Privilege-Escalation|Linux privilege escalation]] as the canonical technique note.

## Decision path

```text
New service or host
  → Recon and service enumeration
  → Web discovery/access control, file execution, or AD enumeration
  → Validate the smallest prerequisite
  → Initial access
  → Linux/Windows privilege escalation or AD identity transition
  → Pivot if reachability changed
  → Capture evidence and update the technique note
```

## Technique note standard

Use the same quick-scan order for every technical note:

1. **When to use:** describe the observation that makes the technique relevant.
2. **Workflow:** cover prerequisites, validation, execution, and proof in that order.
3. **Commands:** use copyable examples with angle-bracket placeholders for target-specific values.
4. **Common pitfalls:** record likely failure points, alternatives, and stop conditions where relevant.
5. **Related notes:** link to command references, local resources, and a worked machine write-up when one exists.

Every note has YAML frontmatter with a title, description, and tags. Make the title match the page's single top-level heading in sentence case. Use second- and third-level headings, language-labeled code fences, hyphen bullets, wikilinks for vault notes, and Markdown links for external sites.
