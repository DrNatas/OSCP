---
title: 4. Linux privilege escalation
description: 1. First pass — establish the starting account and host. 2. Linux privilege
  boundaries — distinguish account identity, file permissions and process privileges.
  3. Scheduled jobs and persistence — identify the….
tags:
  - oscp
  - linux
  - privilege-escalation
  - phase-guide
---

# 4. Linux privilege escalation

[[OSCP/README|Main guide]] · [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation#Tools|Tools]] · [[#First pass|First-pass CLI]] · [[#Tool manuals|Tool manuals]] · [[OSCP/04-Linux-Escalation/Linux-Enumeration|Linux command reference]] · [[OSCP/04-Linux-Escalation/Linux-Privesc-Checklist|Checklist]]

Technique companion: [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation|Linux privilege escalation techniques]]. Worked examples: [[Writeups/HTB-Machines/Facts-Writeup|Facts]] and [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]].

## Topics

1. [[#First pass|First pass]] — establish the starting account and host.
2. [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation#Linux privilege boundaries|Linux privilege boundaries]] — distinguish account identity, file permissions and process privileges.
3. [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation#Scheduled jobs and persistence|Scheduled jobs and persistence]] — identify the execution account and trigger.
4. [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation#Local password records|Local password records]] — interpret the evidence without exposing secrets.
5. [[OSCP/04-Linux-Escalation/Linux-Privesc-Checklist#Evidence and cleanup|Evidence and cleanup]] — document the outcome and verify restoration.

## Technique notes

Self-contained notes, one per escalation path — enumerate first, then work configuration abuse before the kernel, credential, and container paths. Full index and decision tables: [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation|Linux privilege escalation techniques]].

- [[OSCP/04-Linux-Escalation/Linux-Enumeration|Linux enumeration]] — first-contact enumeration, LinPEAS/LinEnum, what to triage.
- [[OSCP/04-Linux-Escalation/Sudo-Abuse|Sudo abuse]] — `sudo -l`, GTFOBins, LD_PRELOAD / LD_LIBRARY_PATH, `env_keep`.
- [[OSCP/04-Linux-Escalation/SUID-SGID|SUID / SGID]] — find and abuse SUID/SGID binaries.
- [[OSCP/04-Linux-Escalation/Capabilities|Capabilities]] — `getcap` / `capsh`, `cap_setuid` and friends.
- [[OSCP/04-Linux-Escalation/Cron-and-Timers|Cron and timers]] — cron, systemd timers, pspy, wildcard/tar abuse.
- [[OSCP/04-Linux-Escalation/Writable-Paths-and-PATH|Writable paths and PATH]] — writable `/etc/passwd`, PATH hijack, shared-library misconfig, rbash breakouts.
- [[OSCP/04-Linux-Escalation/Kernel-and-Service-Exploits|Kernel and root-service exploits]] — kernel CVEs, root services (MySQL UDF), logrotten.
- [[OSCP/04-Linux-Escalation/Credential-Hunting|Credential hunting]] — passwords and keys in files, history, SSH, backups.
- [[OSCP/04-Linux-Escalation/Container-Escape|Container escape]] — Docker socket / API escape to the host.

## Tool manuals

| Task                    | CLI examples                                                                       | Manuals                                                                                                                                   |
|-------------------------|------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------|
| Identity and file modes | [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation#Linux privilege boundaries|UID and permissions]] | [id](https://man7.org/linux/man-pages/man1/id.1.html) · [stat](https://man7.org/linux/man-pages/man1/stat.1.html)                         |
| Host and kernel         | [[#Host and OS|Host details]]                                                       | [hostname](https://man7.org/linux/man-pages/man1/hostname.1.html) · [uname](https://man7.org/linux/man-pages/man1/uname.1.html)           |
| Distribution            | [[#Host and OS|OS release]]                                                         | [cat](https://man7.org/linux/man-pages/man1/cat.1.html) · [os-release](https://man7.org/linux/man-pages/man5/os-release.5.html)           |
| Account policy          | [[#Account policy|Local policy]]                                                    | [sudo](https://manpages.debian.org/bookworm/sudo/sudo.8.en.html)                                                                          |
| Networking              | [[#Network state|Addresses and routes]]                                             | [ip address](https://man7.org/linux/man-pages/man8/ip-address.8.html) · [ip route](https://man7.org/linux/man-pages/man8/ip-route.8.html) |
| Sockets and processes   | [[#Sockets and processes|Listeners and processes]]                                  | [ss](https://man7.org/linux/man-pages/man8/ss.8.html) · [ps](https://man7.org/linux/man-pages/man1/ps.1.html)                             |

## First pass

### Host and OS

```bash
id                   # Current user and group IDs
hostname             # Host name
uname -a             # Kernel and machine details
cat /etc/os-release  # Distribution and release
```

### Account policy

```bash
sudo -l              # Permissions listed by the local sudo policy
```

### Network state

```bash
ip addr              # Interface addresses
ip route             # Routing table
```

### Sockets and processes

```bash
ss -lntup            # Listening TCP and UDP sockets with visible process details
ps auxww             # Process list with full command lines
```

Read configuration and application files your account can access. Record owners, file permissions, service identities, credentials, keys, and internal endpoints.

## Follow permissions before guessing exploits

| Finding                    | What must be true                                                                             | Next action                                                                                                 |
|----------------------------|-----------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------|
| Sudo entry                 | Exact permitted executable, arguments, environment, and authentication requirements are known | Inspect its supported behavior and matching [[OSCP/04-Linux-Escalation/Sudo-Abuse|sudo notes]]                 |
| SUID/SGID or capabilities  | Binary behavior can cross the current privilege boundary                                      | Check ownership/version and [[OSCP/04-Linux-Escalation/SUID-SGID|SUID/capability notes]]                                  |
| Cron, timer, or service    | A privileged process actually consumes something you can modify                               | Record schedule, execution user, writable component, and trigger                                            |
| Local-only listener        | Service is reachable through the foothold and has a useful access path                        | Inspect locally or [[OSCP/07-Pivoting/README|forward the port]]                                             |
| Credentials or keys        | They belong to a relevant account/service                                                     | Validate narrowly and re-enumerate as that identity                                                         |
| Container or Docker socket | Container/host boundary and actual permissions are understood                                 | Inspect mounts, groups, socket access, and [[OSCP/04-Linux-Escalation/Container-Escape|container notes]] |
| Kernel/package issue       | Exact build and prerequisites match                                                           | Review [[OSCP/Reference/CVE-Reference|CVE notes]] after configuration paths                                 |

Use the [[OSCP/04-Linux-Escalation/Linux-Privesc-Checklist|Linux checklist]] for the detailed review. Verify each automated result against the actual configuration and record anything you could not inspect.

**Checkpoint:** demonstrate the privileged identity, capture evidence, and record the complete chain. New access may expose an internal network or another account; return to enumeration.
