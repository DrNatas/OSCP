---
title: 2. Enumeration
description: A repeatable workflow for host discovery, port scanning, service enumeration,
  and follow-up validation.
tags:
  - oscp
  - enumeration
  - phase-guide
---

# 2. Enumeration

[[OSCP/README|Main guide]] · [[OSCP/03-Initial-Access/README|Next: initial access]]

Technique companion: [[OSCP/02-Enumeration/01-Recon-and-Service-Enumeration|Reconnaissance and service enumeration]]. For web-specific decisions, continue to [[OSCP/03-Initial-Access/Web/02-Web-Discovery-and-Access-Control|web discovery and access control]].

## Scanning and tool notes

- [[OSCP/02-Enumeration/Port-Scanning|Port Scanning]] covers port states, [[OSCP/02-Enumeration/Port-Scanning#Masscan|Masscan results]] and [[OSCP/02-Enumeration/Port-Scanning#Netcat|Netcat connections]].
- [[OSCP/02-Enumeration/Nmap|Nmap]] covers report formats, [[OSCP/02-Enumeration/Nmap#Nmap OS and Version Scanning|OS and version evidence]] and [[OSCP/02-Enumeration/Nmap#NSE|NSE]].
- [[OSCP/02-Enumeration/EyeWitness|EyeWitness]] covers screenshots and redirects.
- [[OSCP/02-Enumeration/Vulnerability-Scanning|Vulnerability Scanning]] covers finding validation and patch evidence.

## Discover, then inspect

Run on Kali with `TARGET` set and the target's `scans/` directory ready:

```bash
nmap -Pn -sT --top-ports 1000 -oA scans/tcp-top "$TARGET"
nmap -Pn -sT -p- -oA scans/tcp-all "$TARGET"
# Replace the example list with the ports found above.
nmap -Pn -sV -sC -p 22,80,445 -oA scans/tcp-services "$TARGET"
sudo nmap -Pn -sU --top-ports 20 -oA scans/udp-top "$TARGET"
```

Review default scripts for the service and exercise before running them. A failed ping does not prove the host is down. Recheck ambiguous ports with a targeted scan; high scan rates can miss services. Treat `open|filtered` UDP results as uncertain until the protocol responds.

## Follow the service

| Observation   | Next actions                                                                                                                                | Reference                                                                                              |
|---------------|---------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------|
| HTTP/HTTPS    | Read pages and source; inspect redirects, certificates, cookies, parameters, and JavaScript; record hostnames; enumerate content and vhosts | [[OSCP/02-Enumeration/Web-Enumeration|Web]]                                                                              |
| SMB/RPC       | Inspect anonymous/guest access where applicable; list readable shares; review configuration and scripts; repeat with discovered credentials | [[OSCP/Reference/Network-Enumeration|Network]], [[OSCP/Reference/Access-and-Transfers#SMB|SMB access]] |
| DNS           | Query records and discovered names; identify domain controllers when relevant                                                               | [[OSCP/Reference/Network-Enumeration#DNS Enumeration|Network]]                                         |
| FTP/NFS/SNMP  | Check anonymous or exposed access and permissions; inspect returned paths, names, and service configuration                                 | [[OSCP/Reference/Network-Enumeration|Network]]                                                         |
| Database      | Identify engine, authenticate if possible, enumerate rights and data; inspect linked servers or file access only when privileges permit     | [[OSCP/Reference/Databases|Databases]]                                                                 |
| Kerberos/LDAP | Confirm domain, DNS, clock, users, groups, and current account access                                                                       | [[OSCP/06-Active-Directory/README|AD workflow]]                                                        |
| SSH/WinRM/RDP | Validate discovered credentials and whether that identity has remote access                                                                 | [[OSCP/Reference/Access-and-Transfers|Access]]                                                         |

## Web pass

1. Browse every web port. Keep hostname and port together in the target table.
2. Establish a baseline for a nonexistent path and vhost before filtering fuzz results.
3. Check robots, source, scripts, downloads, backups, and exposed repository/configuration files.
4. Map each input and role: query, form, JSON, header, cookie, upload, and authenticated function.
5. Match file extensions and wordlists to the observed stack. Follow interesting responses manually.

**Checkpoint:** each service has recorded evidence, a hypothesis, and an explicit next action or reason to defer. A product banner alone is not proof of a vulnerability.
