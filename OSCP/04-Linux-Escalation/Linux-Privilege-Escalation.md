---
title: Linux privilege escalation techniques
description: Prioritize Linux privilege escalation by permissions, configuration,
  and trust boundaries
tags:
  - oscp
  - techniques
  - linux
  - privilege-escalation
---

# Linux privilege escalation techniques

[[OSCP/04-Linux-Escalation/README|Phase guide]] · [[OSCP/04-Linux-Escalation/Linux-Privesc-Checklist|Linux checklist]] · [[OSCP/08-Evidence-and-Reporting/README|Reporting]]

## Order of operations

1. Identify the user, host, kernel, groups, routes, local listeners, processes, containers, and installed applications.
2. Check `sudo -l`, SUID/SGID, capabilities, writable files/directories, cron/timers, services, and credentials in application configuration.
3. Prefer an application-specific permission mistake over a kernel exploit. A version match is only a lead until build and prerequisites agree.
4. For every candidate, prove the complete chain: current user → writable/allowed component → privileged trigger → resulting identity.
5. Capture the privileged proof and return to enumeration; root access may reveal another host, credential, or route.

## Technique decision table

| Finding                        | Prove before exploitation                                                                        |
|--------------------------------|--------------------------------------------------------------------------------------------------|
| `sudo` entry                   | Exact command, arguments, environment, and whether user-controlled input reaches a shell or file |
| SUID/SGID or capability        | Binary owner, behavior, version, and a supported abuse path                                      |
| Cron, timer, or service        | Execution user, trigger, writable dependency, and timing                                         |
| Readable application data      | Credential belongs to a useful identity and the service accepts it                               |
| Docker/container API or socket | Socket/API is reachable, unauthenticated or authorized, and the host boundary is exposed         |
| Kernel/package issue           | Exact kernel/package build and exploit prerequisites                                             |

## Technique notes

Each topic below is a self-contained note with the enumeration and exploitation commands for that path. Work the list roughly top to bottom: enumerate first, then the configuration-abuse paths, then the kernel, credential, and container paths.

| Note | Covers |
|------|--------|
| [[OSCP/04-Linux-Escalation/Linux-Enumeration\|Linux enumeration]] | First-contact enumeration, LinPEAS/LinEnum, what to triage |
| [[OSCP/04-Linux-Escalation/Sudo-Abuse\|Sudo abuse]] | `sudo -l`, GTFOBins, LD_PRELOAD / LD_LIBRARY_PATH, `env_keep` |
| [[OSCP/04-Linux-Escalation/SUID-SGID\|SUID/SGID]] | Finding and abusing SUID/SGID binaries |
| [[OSCP/04-Linux-Escalation/Capabilities\|Capabilities]] | `getcap` / `capsh`, `cap_setuid` and friends |
| [[OSCP/04-Linux-Escalation/Cron-and-Timers\|Cron and timers]] | Cron, systemd timers, pspy, wildcard/tar abuse |
| [[OSCP/04-Linux-Escalation/Writable-Paths-and-PATH\|Writable paths and PATH]] | Writable `/etc/passwd`, PATH hijack, shared-library misconfig, rbash breakouts |
| [[OSCP/04-Linux-Escalation/Kernel-and-Service-Exploits\|Kernel and root-service exploits]] | Kernel CVEs, root services (MySQL UDF), logrotten |
| [[OSCP/04-Linux-Escalation/Credential-Hunting\|Credential hunting]] | Passwords and keys in files, history, SSH, backups |
| [[OSCP/04-Linux-Escalation/Container-Escape\|Container escape]] | Docker socket / API escape to the host |

Automated enumeration is a lead generator; verify every hit by hand before exploiting.

## Tools

Each tag links to the note that holds the commands for that tool. See the [[OSCP/Reference/Tools-Catalog|tool catalog]] for the cross-phase index.

### Enumeration

| Tool                    | Use                                                                      | Note                                                                                                                           |
|-------------------------|--------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------|
| LinPEAS                 | Broad automated privesc enumeration; triages most of the findings below  | [[OSCP/04-Linux-Escalation/Linux-Enumeration\|Linux enumeration]] · [PEASS-ng](https://github.com/peass-ng/PEASS-ng)          |
| linux-exploit-suggester | Match kernel/package build to public local exploits                      | [[OSCP/04-Linux-Escalation/Kernel-and-Service-Exploits\|Kernel exploits]] · [repo](https://github.com/The-Z-Labs/linux-exploit-suggester) |
| LinEnum                 | Alternative enumeration script                                           | [[OSCP/04-Linux-Escalation/Linux-Enumeration\|Linux enumeration]] · [repo](https://github.com/rebootuser/LinEnum)            |
| pspy                    | Watch cron/timers and processes without root to spot privileged triggers | [[OSCP/04-Linux-Escalation/Cron-and-Timers\|Cron and timers]] · [repo](https://github.com/DominicBreuker/pspy)               |
| searchsploit            | Find public exploits for a matched version                               | [[OSCP/04-Linux-Escalation/Kernel-and-Service-Exploits\|Kernel exploits]]                                                     |
| Full checklist          | Longer manual command walkthrough                                        | [[OSCP/04-Linux-Escalation/Linux-Privesc-Checklist\|Linux privesc checklist]]                                                 |

### Technique-specific

| Tool                      | Use                                                      | Note                                                                                                                                               |
|---------------------------|----------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------|
| GTFOBins                  | Abuse sudo entries, SUID/SGID binaries, and capabilities | [[OSCP/04-Linux-Escalation/SUID-SGID\|SUID/SGID]] · [[OSCP/04-Linux-Escalation/Capabilities\|capabilities]] · [gtfobins.github.io](https://gtfobins.github.io/) |
| getcap / capsh            | Enumerate and read Linux capabilities                    | [[OSCP/04-Linux-Escalation/Capabilities\|Capabilities]]                                                                                           |
| find (SUID/SGID)          | Locate SUID/SGID binaries to abuse                       | [[OSCP/04-Linux-Escalation/SUID-SGID\|SUID/SGID]]                                                                                                 |
| LD_PRELOAD / sudo         | Abuse preserved-env sudo entries                         | [[OSCP/04-Linux-Escalation/Sudo-Abuse\|Sudo abuse]]                                                                                               |
| Docker / container escape | Break the container boundary via socket/API              | [[OSCP/04-Linux-Escalation/Container-Escape\|Container escape]]                                                                                   |

## Linux privilege boundaries

The **real UID** identifies the process’s real user. The **effective UID** is the identity used for many permission checks. A privileged program can run with a different effective UID while the parent shell keeps its original privileges.

```bash
id -ru                           # Real user ID
id -u                            # Effective user ID
stat -c '%A %a %U:%G %n' .       # Current directory mode, owner and group
```

The two `id` commands describe the current execution context. They cannot establish which account ran a different process earlier.

| Observation     | What it means                                                  | What remains unproven                                        |
|-----------------|----------------------------------------------------------------|--------------------------------------------------------------|
| SUID (4000)     | An eligible executable can set the effective UID to its owner. | The owner is root or the program grants unrestricted access. |
| SGID (2000)     | An eligible executable can set the effective GID to its group. | The process has the file owner’s user privileges.            |
| SGID directory  | New entries normally inherit the directory’s group.            | Users can write there or gain that group’s privileges.       |
| File capability | A program may receive a specific kernel privilege.             | The process received every privilege of root.                |
| Sudo rule       | The policy delegates an action under stated conditions.        | The rule permits every command or every target account.      |

**Reading mode bits.** In a four-digit octal mode, the leading digit combines special bits. A leading `6` means both SUID and SGID are set. In symbolic output, lowercase `s` includes the corresponding execute bit and uppercase `S` means that execute bit is absent.

**Example.** A shared directory with mode `2775` and owner `root:project` gives the owning group write access through its mode bits. The leading `2` controls group inheritance. Creating a file there does not make its creator root.

## Scheduled jobs and persistence

Privilege escalation changes the authority available to a process. Persistence concerns whether access survives a session ending or another lifecycle event. Document these as separate findings when the evidence supports both.

- **Cron** — distinguish a user’s own schedule from a system job with an explicit run-as account.
- **systemd** — the timer determines when a unit is activated. The associated service defines the execution context. Record the configured account and the last observed run separately.
- **Login configuration** — shell startup files and SSH authorization settings have different triggers. A change on disk alone does not show that a new login occurred.

**Example.** A timer owned by root activates a service configured with `User=backup`. The timer’s owner does not establish that the job runs as root. Record the service account and any execution evidence separately.

## Local password records

For local Linux accounts, `/etc/passwd` contains account metadata. An `x` in the password field normally points to a protected record in `/etc/shadow`. A locked password does not rule out other authentication methods.

A stored password verifier can include a scheme identifier, parameters, a salt and a digest. Different salts can produce different records for the same password. Comparing those records alone cannot rule out password reuse.

Record the affected account, file permissions and the scope of any exposure. Keep password fields, recovered values and tool caches out of screenshots and shared notes. A readable account list alone does not demonstrate credential exposure.

## HTB examples

- [[Writeups/HTB-Machines/Facts-Writeup|Facts]]: `sudo /usr/bin/facter --custom-dir /tmp/` loaded attacker-controlled Ruby as root. The reusable lesson is a privileged interpreter with a user-controlled module path.
- [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]]: a web shell was inside a container; an unauthenticated Docker API and WSL2 host mount crossed the container boundary.

## Common misses

- Running linpeas without reading the application and service configuration it points to.
- Treating a writable directory as an exploit without identifying a privileged consumer.
- Checking only `/etc/passwd` and missing environment variables, backups, local services, or container metadata.
- Forgetting to re-enumerate after switching users.
