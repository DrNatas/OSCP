---
title: Linux enumeration (local privesc)
description: Orient a Linux shell after a foothold — user, system, kernel, services,
  SUID/SGID, writable paths, and automated tools — to generate privilege-escalation leads.
tags:
  - oscp
  - techniques
  - linux
  - privilege-escalation
  - enumeration
---

# Linux enumeration (local privesc)

[[OSCP/04-Linux-Escalation/README|Phase guide]] · [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation|Privesc overview]] · [[OSCP/04-Linux-Escalation/Linux-Privesc-Checklist|Full checklist]]

Orient first, then route the strongest signal to its technique. Manual checks come first; automated tools are lead generators, not proof.

## Identity and context

```bash
id && sudo -l && env                       # user, groups, sudo rights, environment
cat ~/.bashrc; cat ~/.bash_history         # shell startup and history
cat /etc/passwd /etc/hosts /etc/fstab /etc/crontab   # users, hosts, mounts, cron
uname -a; cat /etc/os-release              # kernel + distro (exploit matching)
```

## System, services, processes

```bash
ps -auxf                                   # process tree (look for root-owned processes)
ps -aux | grep root                        # services running as root
ss -tulpn; lsof -Pni                       # listeners and sockets (-P/-n numeric)
lsblk                                       # disks and mounts
ls -lahv /opt /home                        # common app and user directories
```

## Permission sweeps

```bash
find / -perm -4000 2>/dev/null | xargs ls -la    # SUID binaries
find / -type f -user root -perm -4000 2>/dev/null   # root-owned SUID
find / -perm -2000 2>/dev/null                   # SGID binaries
/usr/sbin/getcap -r / 2>/dev/null                # file capabilities
find / -writable -type d 2>/dev/null             # writable directories
find /etc -perm -2 -type f 2>/dev/null           # world-writable config files
find / -cmin -60 2>/dev/null                     # files changed in the last 60 min
getfacl <path>                                   # POSIX ACLs on a target
```

## Kernel and software

```bash
uname -r                                   # kernel release
searchsploit linux kernel <version>        # public kernel exploits for the build
linux-exploit-suggester.sh                 # suggest kernel/local exploits (e.g. DirtyCow)
dpkg -l 2>/dev/null; rpm -qa 2>/dev/null   # installed packages and versions
```

## Automated enumeration (lead generation)

```bash
/usr/share/peass/linpeas.sh                # broad privesc triage (PEASS-ng)
./LinEnum.sh                               # alternative enumeration script
./pspy64                                   # watch cron/timers/processes without root
```

Treat every automated hit as a hypothesis — read the config/service it points to before exploiting.

## Where each lead goes

| Signal | Technique note |
|--------|----------------|
| `sudo -l` entry, `LD_PRELOAD` | [[OSCP/04-Linux-Escalation/Sudo-Abuse\|Sudo abuse]] |
| SUID/SGID binary | [[OSCP/04-Linux-Escalation/SUID-SGID\|SUID/SGID abuse]] |
| File capability | [[OSCP/04-Linux-Escalation/Capabilities\|Capabilities]] |
| Cron job, systemd timer, writable script | [[OSCP/04-Linux-Escalation/Cron-and-Timers\|Cron and timers]] |
| Writable `/etc/passwd`, PATH, library path, rbash | [[OSCP/04-Linux-Escalation/Writable-Paths-and-PATH\|Writable paths and PATH]] |
| Vulnerable kernel or root service | [[OSCP/04-Linux-Escalation/Kernel-and-Service-Exploits\|Kernel and service exploits]] |
| Passwords in files/config/history | [[OSCP/04-Linux-Escalation/Credential-Hunting\|Credential hunting]] |
| Inside a container / Docker socket | [[OSCP/04-Linux-Escalation/Container-Escape\|Container escape]] |
