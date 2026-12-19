---
title: Reconnaissance and service enumeration
description: Turn ports, names, and banners into tested attack hypotheses
tags:
  - oscp
  - techniques
  - reconnaissance
  - enumeration
---

# Reconnaissance and service enumeration

## Goal

Build an attack-surface map that records what is reachable, what it reveals, and what should be tested next. Enumeration is complete for a service only when the result has evidence and a next action (or a reason to defer it).

## TCP and UDP port ranges

| Port numbers | IANA category       | Common use                                                              |
|--------------|---------------------|-------------------------------------------------------------------------|
| 0–1023       | System (well-known) | Standard services such as SSH (22) and HTTPS (443). Port 0 is reserved. |
| 1024–49151   | User (registered)   | Application services such as PostgreSQL (5432).                         |
| 49152–65535  | Dynamic or private  | Often used for temporary client connections (ephemeral ports).          |

**Privileged ports** traditionally means ports below 1024 on Unix-like systems. Binding to these ports generally requires elevated privileges, though the threshold is configurable on Linux. The actual ephemeral port range also varies by OS and configuration.

## Workflow

1. Scan all TCP ports, then identify versions and run safe default scripts on the discovered ports.
2. Run a focused UDP pass when the target or exercise makes it relevant; verify `open|filtered` results with a protocol query.
3. Record the target IP, hostname, virtual hosts, TLS names, domain, and clock difference together. Names affect HTTP routing and Kerberos.
4. For each service, test anonymous access, read/write permissions, exposed files, authentication, and service-specific metadata.
5. Re-run the relevant checks after obtaining credentials or a new identity. Access changes the attack surface.

Use [[OSCP/Reference/Network-Enumeration|network reference]], [[OSCP/02-Enumeration/Web-Enumeration|web enumeration]], and [[OSCP/06-Active-Directory/README|Active Directory enumeration]] for commands.

## How to run it (end-to-end)

The core idea is two stages: **discover everything, then enumerate only what's open.** A full `-sCV`/`-A` scan of all 65535 ports is slow, so find the open ports fast first, then scan deeply just those. Keep every scan under a `scans/` directory.

```bash
mkdir -p scans

# 1. (multi-host scope only) find live hosts first
nmap -sn <RANGE> -oA scans/sweep

# 2. full TCP sweep of every port, fast
nmap -Pn -p- --min-rate 2000 --open -oN scans/all.nmap <RHOST>

# 3. pull the open ports into a comma-separated list
ports=$(grep -oE '^[0-9]+/tcp' scans/all.nmap | cut -d/ -f1 | paste -sd,)
echo "Open: $ports"

# 4. deep scan ONLY those ports: version, default scripts, OS
sudo nmap -Pn -sCV -O -p "$ports" -oA scans/deep <RHOST>

# 5. top UDP ports (run this while step 4 works)
sudo nmap -Pn -sU --top-ports 50 -oA scans/udp <RHOST>
```

Then take each open port to the [[#Open port → next action|table below]] and follow its service-specific move. Record names (hostname, vhosts, TLS SANs, domain) as you go, and **re-run service enumeration after you gain any credential** — authenticated access usually exposes more.

## Open port → next action

An open port is a hypothesis, not a finding. Map each discovered port to its service and the first thing to test. Full port/protocol list: [[OSCP/Reference/Network-Enumeration#Common Ports & Protocols|Common ports & protocols]].

| Port(s)            | Service                  | First enumeration move                                                                                                                              |
|--------------------|--------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------|
| 21                 | FTP                      | Try `anonymous`/`anonymous`; list and download; check writable dir → [[OSCP/Reference/Access-and-Transfers#FTP|Access & transfers]]                 |
| 22                 | SSH                      | Grab banner/version for CVEs; note for later credential reuse and tunneling                                                                         |
| 23                 | Telnet                   | Banner; try default/known creds                                                                                                                     |
| 25 / 110 / 143     | SMTP / POP3 / IMAP       | `VRFY`/`EXPN`/`RCPT` user enum; try captured creds (`hydra ... imap`)                                                                               |
| 53                 | DNS                      | Zone transfer + record/subdomain enum → [[OSCP/Reference/Network-Enumeration#DNS Enumeration|DNS enumeration]], [[OSCP/02-Enumeration/External-Recon|External recon]] |
| 80 / 443 / 8080    | HTTP(S)                  | whatweb, dir/vhost fuzz, check TLS SAN names → [[OSCP/02-Enumeration/Web-Enumeration|Web enumeration]]                                                                |
| 88                 | Kerberos                 | AD DC present → user enum, AS-REP roast → [[OSCP/06-Active-Directory/01-AD-Enumeration|AD enumeration]]                                  |
| 111 / 2049         | RPCbind / NFS            | `showmount -e`; mount exports; check `no_root_squash`                                                                                               |
| 135 / 139 / 445    | MSRPC / NetBIOS / SMB    | Null/guest session, shares, RID brute → [[OSCP/Reference/Active-Directory#rpcclient|AD command bible]]                                              |
| 161 (UDP)          | SNMP                     | `snmpwalk` with `public`; harvest users/processes/routes                                                                                            |
| 389 / 636 / 3268   | LDAP(S) / GC             | Anonymous bind, naming contexts, users/groups → [[OSCP/06-Active-Directory/01-AD-Enumeration|AD enumeration]]                            |
| 1433 / 3306 / 5432 | MSSQL / MySQL / Postgres | Default creds, version, `xp_cmdshell`/UDF → [[OSCP/Reference/Databases|Databases]]                                                                  |
| 2049               | NFS                      | See 111 above                                                                                                                                       |
| 3389               | RDP                      | Version (BlueKeep era), NLA check, cred reuse                                                                                                       |
| 5985 / 5986        | WinRM                    | Try creds with `evil-winrm` once you have any                                                                                                       |
| 5900               | VNC                      | Auth check; known-weak-auth CVEs                                                                                                                    |
| 10000              | Webmin                   | Version → RCE CVEs                                                                                                                                  |

> [!tip] A service on a nonstandard port still reveals itself under `-sV` — enumerate by the service, not the port number.

### Manual service interaction (Netcat)

See [[OSCP/02-Enumeration/Port-Scanning#Netcat|Netcat]] for interpretation.

`-n` skips DNS, `-v` is verbose, `-w2` sets a 2-second timeout.

```bash
nc -nv <RHOST> 22                   # SSH banner -> map version to CVEs
nc -nv <RHOST> 25                   # SMTP: then VRFY/EXPN/RCPT TO to enumerate users
nc -nv <RHOST> 80                   # HTTP by hand: type "GET / HTTP/1.0" then press Enter twice
echo "" | nc -nvw2 <RHOST> 20-81    # quick netcat port sweep: "refused" = closed, a banner/connect = open
```

## Nmap commands

All placeholders in `<ANGLE-BRACKETS>` need replacing. Always save output with `-oA <base>` (writes `.nmap`, `.gnmap`, and `.xml` at once). Press any key mid-scan for live progress and ETA.

### Host discovery

```bash
nmap -sn <RANGE>                                                         # ping sweep, no port scan (replaces -sP)
nmap -PR -sn <RANGE>                                                     # ARP discovery on the local subnet (default as root)
nmap -PS22,80,443,445 -sn <RANGE>                                        # TCP SYN ping to specific ports (no space after -PS)
nmap -Pn ...                                                            # skip host discovery; treat all targets as up
```

How Nmap confirms a host is up depends on privilege and whether the target is on your subnet. This matters because the wrong assumption makes you miss live hosts:

| Context                                         | Same subnet                                  | Different subnet                                                                      |
|-------------------------------------------------|----------------------------------------------|---------------------------------------------------------------------------------------|
| **Root (Linux) / Windows** — crafts raw packets | ARP request only                             | ICMP echo + TCP SYN to 443 + TCP ACK to 80 + ICMP timestamp (type 13); any reply = up |
| **Non-root (Linux)** — uses OS `connect()`      | TCP SYN to 80 and 443 only (no ICMP, no ARP) | TCP SYN to 80 and 443 only                                                            |

> [!warning] What `-Pn` actually skips
> `-Pn` disables **all** of the host-discovery probes above and treats every target as up, scanning it directly. As root that means no ARP/ICMP/SYN/ACK discovery; as non-root it means no SYN-to-80/443 discovery. Use it when a host blocks ping but you know it's there — just remember every "up" is now assumed, not confirmed.

Fast internal discovery via reverse DNS (far cheaper than pinging all of `10.0.0.0/8`):

```bash
# rfc1918.txt contains: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
nmap -iL rfc1918.txt -sL --dns-servers <DNS_IP> -oG - | grep -v '()' | awk '/Host/ {split($2, ip, "."); print ip[1]"."ip[2]"."ip[3]".0/24"}' | sort -uV > nets.txt
```

### Full TCP port scan

```bash
nmap -p- --min-rate 2000 -oA nmap/all <RHOST>                            # fast full TCP sweep (all 65535 ports)
sudo nmap -A -T4 -sC -sV -p- <RHOST>                                     # full TCP scan with OS, version, and default scripts
nmap -Pn -sT -p- -oA scans/tcp-all <RHOST>                              # TCP connect full scan (no root; safer on fragile hosts)
nmap -Pn -sT --top-ports 1000 -oA scans/tcp-top <RHOST>                 # quick top-1000 TCP connect scan
sudo nmap -sC -sV -p- --scan-delay 5s <RHOST>                           # slower full scan for fragile services
```

### Service and version detection on open ports

```bash
nmap -p <PORTS> -sCV -oA nmap/svc <RHOST>                                # service/version + default scripts on known-open ports
sudo nmap -Pn -sV -sC -p 22,80,445 -oA scans/tcp-services <RHOST>        # version + scripts on a specific port set
```

### UDP scan

```bash
sudo nmap -sU --top-ports 50 -oA nmap/udp <RHOST>                        # quick UDP top-50
sudo nmap -Pn -sU --top-ports 20 -oA scans/udp-top <RHOST>              # quick UDP top-20
sudo nmap -sV -sU <RHOST>                                                # UDP with service detection
sudo nmap -sU --defeat-icmp-ratelimit <RHOST>                           # reduce slowdown from ICMP rate limiting
```

UDP is slow: Linux rate-limits ICMP port-unreachable replies to one per second. Verify any `open|filtered` result with a protocol-specific query before trusting it.

### Scan types and stealth

```bash
sudo nmap -sS <RHOST>          # SYN / half-open: fast, default as root, no full handshake
nmap -sT <RHOST>               # TCP connect: full handshake, no root needed, noisier and logged
sudo nmap -sU <RHOST>          # UDP
sudo nmap -sN <RHOST>          # Null scan (no flags set)
sudo nmap -sF <RHOST>          # FIN scan
sudo nmap -sX <RHOST>          # Xmas scan (FIN + PSH + URG)
sudo nmap -sA <RHOST>          # ACK scan: maps firewall rules (filtered vs unfiltered), not open/closed
```

`-sN`/`-sF`/`-sX` rely on RFC-793 behaviour: open ports stay silent, closed ports reply `RST`. Modern hosts often return `open|filtered`, so confirm anything interesting with `-sS`/`-sT`.

### Timing and firewall evasion

```bash
nmap -T4 <RHOST>                               # timing template: -T0 (paranoid) .. -T5 (insane); -T4 is the usual default
nmap --min-rate 2000 --max-retries 2 <RHOST>   # push speed / cap retransmits
nmap --scan-delay 5s <RHOST>                   # slow down for fragile or lockout-sensitive services
sudo nmap -f <RHOST>                           # fragment packets to slip past simple filters
sudo nmap -D RND:5 <RHOST>                     # mix in 5 random decoy source IPs to hide the real one
sudo nmap -g 53 <RHOST>                        # source port 53 (DNS) to bypass weak egress rules
sudo nmap -S <SPOOF_IP> -e <IFACE> <RHOST>     # spoof source IP (you must be able to see the replies)
sudo nmap --spoof-mac 0 <RHOST>                # random MAC address
```

> [!note] On the OSCP exam there is no heavy IDS/IPS to evade — reach for `-Pn`, `-T4`, `--min-rate`, and `-sT` far more than these stealth flags. Fragmentation, decoys, and spoofing matter on real engagements.

### Output formats

See [[OSCP/02-Enumeration/Nmap|Nmap]].

### NSE scripts

Scripts live in `/usr/share/nmap/scripts/` and are catalogued in `script.db` with their categories. `-sC` (and `-A`) runs the **default** category; name a category or script with `--script`.

```bash
grep safe /usr/share/nmap/scripts/script.db              # list all safe scripts
grep intrusive /usr/share/nmap/scripts/script.db         # list all intrusive scripts (avoid blindly on exam targets)
ls /usr/share/nmap/scripts/ | grep <SERVICE>             # find scripts for a service, e.g. smb, http, ftp

sudo nmap -A -T4 -sC -sV --script vuln <RHOST>                                                     # run the vuln NSE category
sudo nmap <RHOST> -p 88 --script krb5-enum-users --script-args krb5-enum-users.realm='<REALM>'     # enumerate Kerberos users
nmap -p 3389 --script rdp-enum <RHOST>                                                             # enumerate RDP
nmap -p 5985,5986 --script winrm-enum <RHOST>                                                      # enumerate WinRM
sudo nmap <RHOST> -p 11211 -sU -sS --script memcached-info                                         # enumerate memcached
```

See [[OSCP/02-Enumeration/Nmap#NSE|NSE]].

See [[OSCP/02-Enumeration/Nmap|Nmap]].

### Key flags

| Category          | Flag                                                    | Description                                                                                 |
|-------------------|---------------------------------------------------------|---------------------------------------------------------------------------------------------|
| Input/Output      | `-iL file` / `-oA base`                                 | Target list in / save all three formats                                                     |
|                   | `-oN` / `-oG` / `-oX`                                   | Normal / grepable / XML output (XML imports into Metasploit)                                |
| Host discovery    | `-sn` / `-Pn`                                           | Discovery only, no port scan / skip discovery, assume up                                    |
|                   | `-PE` / `-PP` / `-PM`                                   | ICMP echo / timestamp / address-mask requests                                               |
|                   | `-PR` / `-PS<ports>`                                    | ARP discovery / TCP SYN ping to ports                                                       |
| Port selection    | `-F` / `--top-ports N` / `-p-`                          | Top 100 / top N / all 65535 ports                                                           |
|                   | `--open`                                                | Only show open ports                                                                        |
| Scan types        | `-sS` / `-sT` / `-sU`                                   | SYN (root default) / TCP connect / UDP                                                      |
|                   | `-sN` / `-sF` / `-sX` / `-sA`                           | Null / FIN / Xmas / ACK (firewall mapping)                                                  |
| OS/version        | `-O` / `--osscan-guess`                                 | OS fingerprint / guess aggressively when uncertain                                          |
|                   | `-sV` / `--version-intensity 0-9` / `-A`                | Service version / tune probing depth / aggressive (`-O -sV` + default scripts + traceroute) |
| Timing            | `-T0`–`-T5` / `-T4`                                     | Timing templates, paranoid → insane; `-T4` is the usual default                             |
|                   | `--min-rate N` / `--max-retries N` / `--scan-delay <t>` | Min packets/sec / cap retransmits / delay between probes                                    |
| Evasion           | `-f` / `-D RND:5` / `-g <port>` / `--spoof-mac 0`       | Fragment / decoys / source port / random MAC                                                |
| Verbosity & debug | `-v` / `-vv` / `--reason`                               | More output / show *why* a port is in its state                                             |
|                   | `--packet-trace` / `--resume <file>`                    | Show every packet sent/received / resume an interrupted scan                                |
| Targets           | `--exclude <hosts>` / `--excludefile <file>`            | Skip hosts or ranges from the scan                                                          |

## Masscan (large-scale / async scanning)

See [[OSCP/02-Enumeration/Port-Scanning#Masscan|Masscan]] for interpretation.

Requires root. Always rate-limit; find live hosts and ports with Masscan, then feed only the responsive hosts/ports into Nmap `-sV`.

```bash
masscan -p 22,445,3389 --rate 15000 <RANGE>                 # fast common-port sweep (rate-limited)
masscan -p 0-65535 --rate 15000 -oB masscan.bin <RANGE>     # full port scan to compact binary output
masscan --readscan masscan.bin -oX masscan.xml              # convert saved binary to XML
masscan --open --readscan masscan.bin -oG full.gnmap        # convert to grepable (open ports only)
```

Output flags: `-oX` (XML), `-oG` (grepable), `-oJ` (JSON), `-oL` (list), `-oB` (binary — best for large scans, convert later with `--readscan`). Parse grepable output into target lists:

```bash
grep /open/ full.gnmap | cut -d' ' -f2 | sort -uV > hosts.txt           # live hosts
grep /open/ full.gnmap | cut -d' ' -f4 | cut -d/ -f1 | sort -nu > ports.txt   # open ports
```

## Staged internal scan workflow

Each step narrows the next, so you never version-scan the whole range:

1. **Find active ranges** — reverse-DNS sweep (`nmap -sL`), plus the `/24` of every domain-joined host and any client-supplied ranges.
2. **Find active hosts and ports** — Nmap for under ~10,000 hosts; Masscan above that.
3. **Find running services** — Nmap `-sV` against *only* the responsive hosts/ports from step 2.
4. **Application-specific scanning** — feed results into the right tool per service (for example, web servers into [[OSCP/02-Enumeration/EyeWitness|EyeWitness]]).

## Evidence to record

See [[OSCP/02-Enumeration/Nmap#Nmap OS and Version Scanning|Nmap OS and Version Scanning]].

## HTB examples

- [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]]: a small HTTP surface became useful only after adding both the main hostname and `cacti` vhost, then checking `/.env` and a low-size `/user` response.
- [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]]: the nonstandard CheckMK port exposed service identity and execution context before the web upload became meaningful.
- [[Writeups/HTB-Machines/Logging-Writeup|Logging]]: SMB log contents revealed a host, an account, and a password-rotation clue; BloodHound then converted directory data into testable edges.
- [[Writeups/HTB-Machines/Reactor-Writeup|Reactor]]: Nuclei identified a version-specific Next.js issue, but the note correctly keeps vulnerability identification separate from exploitation proof.

## Common mistakes

- Stopping after the top-1000 scan.
- Treating a product/version match as a confirmed vulnerability.
- Fuzzing without establishing a normal response and a nonexistent-path baseline.
- Ignoring alternate ports, vhosts, downloaded files, and service output.
- Reusing anonymous results after credentials change without rechecking authenticated access.
