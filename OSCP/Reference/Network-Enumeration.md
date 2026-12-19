---
title: Network and service enumeration
description: Commands preserved from the original reference. Replace angle-bracket
  placeholders before running; check your installed tool’s help for version-specific
  options.
tags:
  - oscp
  - reference
---

# Network and service enumeration

[[README#Practice exam workflow|Practice methodology]] · [[OSCP/Reference/00-Reference-Index|Reference index]]

Commands preserved from the original reference. Replace angle-bracket placeholders before running; check your installed tool’s help for version-specific options.

## Scanning strategy (internal / at scale)

Recommended workflow when a scope is larger than a single box:

1. **Find active ranges.** Reverse-DNS sweep (`nmap -sL`) across RFC1918 plus client-supplied ranges.
2. **Find active hosts and ports.** Nmap for fewer than ~10,000 hosts; Masscan for larger ranges.
3. **Find running services.** Unauthenticated `nmap -sV` *only* against the responsive hosts/ports from step 2.
4. **App-specific scanning.** Feed results into specialized tools (for example EyeWitness for web servers).

Handling large scans: target a subset of hosts, target a subset of ports, distribute across more scanners, use an async scanner (Masscan), or separate host discovery from port scanning.

### TCP vs. UDP port-state responses

See [[OSCP/02-Enumeration/Port-Scanning|Port Scanning]].

> [!tip] Why UDP scanning is slow
> Linux rate-limits ICMP port-unreachable replies to 1 per second (~18 hours for all 65,536 UDP ports on one host). Nmap sends protocol-specific payloads to ~74 common ports to elicit faster replies. Pair `-sU` with `--defeat-icmp-ratelimit` to reduce the slowdown.

## Nmap

```bash
sudo nmap -A -T4 -sC -sV -p- <RHOST>                                                                   # full TCP scan with scripts and service detection
sudo nmap -sV -sU <RHOST>                                                                              # UDP scan with service detection
sudo nmap -A -T4 -sC -sV --script vuln <RHOST>                                                         # run vulnerability NSE scripts
sudo nmap -sC -sV -p- --scan-delay 5s <RHOST>                                                          # slower full TCP scan for fragile services
sudo nmap $TARGET -p 88 --script krb5-enum-users --script-args krb5-enum-users.realm='test' <RHOST>    # enumerate Kerberos users
```

### Service enumeration NSE scripts

Targeted scripts pull service detail without a full version scan. Run NSE categories or named scripts against the specific ports you already found open.

```bash
sudo nmap -n -p 445 --open -Pn --script=smb-os-discovery <RHOST>                   # OS, computer/domain name, and SMB signing over SMB
sudo nmap -n -PS445 -p 445 --open --script=smb-protocols <RHOST>                   # list supported SMB dialects (SMBv1 present?)
sudo nmap -n -PS445 -p 445 --open --script=smb2-security-mode <RHOST>              # whether SMB signing is required (relay viability)
sudo nmap -n --open -F --script=ssh-auth-methods <RHOST>                           # SSH auth methods offered (password vs key vs none)
sudo nmap -n -sn <RHOST>/24 --packet-trace                                         # show every probe/response packet (debug discovery)
```

Script categories (`--script=<category>`): `safe`, `default`, `discovery`, `version`, `vuln`, `auth`, `brute`, `intrusive`, `dos`, `exploit`. Browse the local catalog with `less /usr/share/nmap/scripts/script.db` and read a script's help with `nmap --script-help <name>`.

> [!tip] Always use `-oA basename`
> Saves `.nmap` (normal), `.gnmap` (grepable), and `.xml` (for Metasploit/imports) at once. Press any key during a scan for live progress and ETA.

### Fast internal discovery via reverse DNS (`-sL`)

Instead of millions of ping probes across `10.0.0.0/8`, run a reverse-DNS list scan (faster still with `--dns-servers`):

```bash
# rfc1918.txt contains: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
nmap -iL rfc1918.txt -sL --dns-servers <DNS_IP> -oG - | grep -v '()' | awk '/Host/ {split($2, ip, "."); print ip[1]"."ip[2]"."ip[3]".0/24"}' | sort -uV > nets.txt
```

### Key flags reference

| Category       | Flag                                      | Description                                                                              |
|----------------|-------------------------------------------|------------------------------------------------------------------------------------------|
| Input/Output   | `-iL file` / `-oA base`                   | Target list in / save all three formats.                                                 |
| Host discovery | `-sn`                                     | Host discovery only, no port scan (replaces `-sP`).                                      |
|                | `-Pn`                                     | Skip host discovery; treat all targets as up.                                            |
|                | `-PE` / `-PP` / `-PM`                     | ICMP echo / timestamp / address-mask requests.                                           |
|                | `-PR`                                     | ARP discovery (same subnet; default as root).                                            |
|                | `-PS22,80,443,445`                        | TCP SYN ping to specific ports (no space after `-PS`).                                   |
| Port selection | *(default)* / `-F`                        | Top 1,000 TCP/UDP / top 100 ("fast").                                                    |
|                | `--top-ports N`                           | Scan the N most popular ports from `nmap-services`.                                      |
|                | `-p-` / `-p 0-`                           | All ports 1-65535 / all including 0.                                                     |
|                | `--open`                                  | Only show open ports.                                                                    |
| Scan types     | `-sS`                                     | SYN (half-open); default as root, stealthier.                                            |
|                | `-sT`                                     | TCP connect; full handshake, no root, safer on fragile hosts.                            |
|                | `-sU`                                     | UDP; pair with `--defeat-icmp-ratelimit`.                                                |
| OS/version     | `-O` / `-sV` / `-A`                       | OS fingerprint / service-version / aggressive (`-O -sV` + default scripts + traceroute). |
| Timing         | `-T4`                                     | Faster timing template.                                                                  |
|                | `--min-hostgroup N` / `--max-hostgroup N` | Control parallel host batch size (one slow host stalls its group).                       |

## Masscan

Stateless/async scanning with a custom TCP/IP stack (requires root). Scales massively; **always rate-limit** (`--rate 15000` is a typical safe baseline). Save as binary (`-oB`) for large scans, then convert via `--readscan`.

```bash
masscan -p 22,445,3389 --rate 15000 10.0.0.0/8                               # fast common-port sweep (rate-limited)
masscan -p 0-65535 --rate 15000 -oB masscan.bin 10.0.0.0/8                   # full port scan to binary
masscan --readscan masscan.bin -oX masscan.xml                              # convert binary to XML
masscan --open --readscan masscan.bin -oG full.gnmap                        # convert to grepable
```

```bash
# Parse grepable output into hosts / ports / targeted lists
grep /open/ full.gnmap | cut -d' ' -f2 | sort -uV > hosts.txt
grep /open/ full.gnmap | cut -d' ' -f4 | cut -d/ -f1 | sort -nk1 | uniq > ports.txt
grep ' 80/open/' full.gnmap | cut -d' ' -f2 | sort -uV > hosts-80.txt
grep /open/ full.gnmap | cut -d/ -f1 | cut -d' ' -f2,4 | sed -e 's/ /:/g' | sort -uV > host-port.txt
```

> [!tip] Fixed source port + drop your own RST packets
> Masscan has its own TCP/IP stack, so the OS sees the SYN-ACK replies as unsolicited and sends RSTs that tear down the scan. Pin a source port and block the kernel from resetting it:
> ```bash
> sudo iptables -A INPUT -p tcp --dport 55555 -j DROP                                         # stop the OS answering on the scan's source port
> sudo masscan --ports 0-65535 --rate 15000 --src-port=55555 -oB /tmp/full.masscan <RANGE>   # scan from that fixed source port
> ```
> Output formats mirror Nmap plus more: `-oX` (XML), `-oG` (grepable), `-oJ` (JSON), `-oL` (list), `-oB` (binary). Re-emit a saved binary into any format with `masscan --readscan /tmp/full.masscan -oJ /tmp/full.json`.

## Port scanning (no Nmap)

```bash
for p in {1..65535}; do nc -vn <RHOST> $p -w 1 -z & done 2> <FILE>.txt                                                                           # quick full TCP scan with netcat
export ip=<RHOST>; for port in $(seq 1 65535); do timeout 0.01 bash -c "</dev/tcp/$ip/$port && echo The port $port is open" 2>/dev/null; done    # bash TCP port sweep
```

## Common ports & protocols

| Category                    | Service             | Ports / Protocol                |
|-----------------------------|---------------------|---------------------------------|
| ICMP                        | ICMP                | None (protocol only)            |
| File Transfer               | FTP                 | TCP/20 (data), TCP/21 (control) |
| File Transfer               | SCP                 | TCP/22                          |
| File Transfer               | TFTP                | UDP/69                          |
| Remote Access               | SSH                 | TCP/22                          |
| Remote Access               | Telnet              | TCP/23                          |
| Remote Access               | RDP                 | TCP/3389                        |
| Remote Access               | VNC                 | TCP/5900                        |
| Email                       | SMTP                | TCP/25                          |
| Email                       | POP3                | TCP/110                         |
| Email                       | IMAP                | TCP/143                         |
| Email                       | IMAPS (Secure IMAP) | TCP/993                         |
| Email                       | POP3S (Secure POP3) | TCP/995                         |
| Web Services                | HTTP                | TCP/80                          |
| Web Services                | HTTPS               | TCP/443                         |
| Web Services                | HTTP-Proxy          | TCP/8080                        |
| Name and Directory Services | DNS                 | UDP/53, TCP/53                  |
| Name and Directory Services | LDAP                | TCP/389                         |
| Name and Directory Services | mDNS                | UDP/5353                        |
| RPC and SMB                 | RPCbind (NFS)       | TCP/111, UDP/111                |
| RPC and SMB                 | Microsoft RPC       | TCP/135, UDP/135                |
| RPC and SMB                 | NetBIOS             | TCP/137-139, UDP/137-139        |
| RPC and SMB                 | SMB                 | TCP/445                         |
| Database Services           | MSSQL               | TCP/1433, UDP/1434              |
| Database Services           | Oracle Database     | TCP/1521, TCP/1630              |
| Database Services           | MySQL & MariaDB     | TCP/3306                        |
| Database Services           | Postgres            | TCP/5432                        |
| Database Services           | Informix            | TCP/9088, TCP/9089              |
| Database Services           | SAP                 | TCP/3200, TCP/3300              |
| Database Services           | IBM DB2             | TCP/50000, TCP/50001            |
| VPN                         | PPTP                | TCP/1723                        |
| Monitoring and Management   | Webmin              | TCP/10000                       |
| Monitoring and Management   | SNMP                | UDP/161                         |
| ICS Protocols               | Modbus              | TCP/502, UDP/502                |
| ICS Protocols               | DNP3                | TCP/20000, UDP/20000            |
| ICS Protocols               | Ethernet/IP         | TCP/44818                       |

## DNS enumeration

```bash
# AD Domain Controller SRV Record Lookup
dig @<DNS_SERVER_IP> _ldap._tcp.dc._msdcs.<AD_DOMAIN> SRV +short    # query AD domain controller SRV records
# Example: dig @10.10.11.60 _ldap._tcp.dc._msdcs.frizz.htb SRV +short
# Output: 0 100 389 frizzdc.frizz.htb.  (priority weight port hostname)
```

## NetBIOS / SMB enumeration

```bash
nbtscan <RHOST>                                                                                         # enumerate NetBIOS names
nmblookup -A <RHOST>                                                                                    # query NetBIOS adapter status
enum4linux-ng -A <RHOST>                                                                                # enumerate SMB/NetBIOS/LDAP info
smbmap -u <USERNAME> -p '<PASSWORD>' -d <DOMAIN> -H <RHOST>                                             # enumerate SMB shares and permissions
smbmap -u '<USERNAME>' -p '<PASSWORD>' -d <DOMAIN> -H <RHOST> -x 'net group "Domain Admins" /domain'    # execute command over SMB
```

## SNMP

```bash
snmpwalk -c public -v1 <RHOST>                          # walk SNMP v1 with public community
snmpwalk -v2c -c public <RHOST> .1                      # walk full SNMP tree with v2c
snmpwalk -c public -v1 <RHOST> 1.3.6.1.4.1.77.1.2.25    # enumerate Windows users over SNMP
```

## Memcached

```bash
echo -en "\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n" | nc -q1 -u 127.0.0.1 11211    # request memcached stats manually
sudo nmap <RHOST> -p 11211 -sU -sS --script memcached-info                          # enumerate memcached service
```

## Ldapsearch

```bash
ldapsearch -x -h <RHOST> -s base namingcontexts                                                            # discover LDAP naming contexts
ldapsearch -H ldap://<RHOST> -x -s base -b '' "(objectClass=*)" "*" +                                      # query LDAP rootDSE attributes
ldapsearch -x -H ldap://<RHOST> -D '' -w '' -b "DC=<RHOST>,DC=local"                                       # anonymous LDAP domain query
ldapsearch -x -h <RHOST> -D "<USERNAME>" -b "DC=<DOMAIN>,DC=<DOMAIN>" "(ms-MCS-AdmPwd=*)" ms-MCS-AdmPwd    # search for LAPS passwords
```
