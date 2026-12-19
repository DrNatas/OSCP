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

Use [[OSCP/Reference/Linux|Linux reference]] for commands and GTFOBins links. Automated enumeration is a lead generator; verify manually.

## Tools

Each tag links to the commands for that tool or to the technique section that drives it. See the [[OSCP/Reference/Tools-Catalog|tool catalog]] for the cross-phase index. Automated enumeration is a lead generator; confirm every hit by hand before exploiting.

### Enumeration

| Tool                    | Use                                                                      | Tag                                                                                                                           |
|-------------------------|--------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------|
| LinPEAS                 | Broad automated privesc enumeration; triages most of the findings below  | [[OSCP/Reference/Linux#Linux Enumeration|#linux-enumeration]] · [PEASS-ng](https://github.com/peass-ng/PEASS-ng)              |
| linux-exploit-suggester | Match kernel/package build to public local exploits                      | [[OSCP/Reference/Linux#Linux Enumeration|#linux-enumeration]] · [repo](https://github.com/The-Z-Labs/linux-exploit-suggester) |
| LinEnum                 | Alternative enumeration script                                           | [[OSCP/Reference/Linux#Linux Enumeration|#linux-enumeration]] · [repo](https://github.com/rebootuser/LinEnum)                 |
| pspy                    | Watch cron/timers and processes without root to spot privileged triggers | [[OSCP/Reference/Linux#Services running as root|#services-running-as-root]] · [repo](https://github.com/DominicBreuker/pspy)  |
| searchsploit            | Find public exploits for a matched version                               | [[OSCP/Reference/Linux#Linux Enumeration|#linux-enumeration]]                                                                 |
| Full checklist          | Longer manual command walkthrough                                        | [[OSCP/04-Linux-Escalation/Linux-Privesc-Checklist|Linux privesc checklist]]                                                                         |

### Technique-specific

| Tool                      | Use                                                      | Tag                                                                                                                                               |
|---------------------------|----------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------|
| GTFOBins                  | Abuse sudo entries, SUID/SGID binaries, and capabilities | [[OSCP/Reference/Linux#SUID Abuse|SUID]] · [[OSCP/Reference/Linux#Capabilities|capabilities]] · [gtfobins.github.io](https://gtfobins.github.io/) |
| getcap / capsh            | Enumerate and read Linux capabilities                    | [[OSCP/Reference/Linux#Capabilities|#capabilities]]                                                                                               |
| find (SUID/SGID)          | Locate SUID/SGID binaries to abuse                       | [[OSCP/Reference/Linux#SUID Abuse|#suid-abuse]]                                                                                                   |
| LD_PRELOAD / sudo         | Abuse preserved-env sudo entries                         | [[OSCP/Reference/Linux#Sudo Bypass|#sudo-bypass]]                                                                                                 |
| Docker / container escape | Break the container boundary via socket/API              | [[OSCP/Reference/Linux#Docker / Container Escape|#docker--container-escape]]                                                                       |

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
