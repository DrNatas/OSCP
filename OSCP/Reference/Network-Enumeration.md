---
title: "AD Domain Controller SRV Record Lookup"
tags: [oscp, reference]
---

 # Network and service enumeration

[Practice methodology](../../README.md#practice-exam-workflow) · [Reference index](00-Reference-Index.md)

Commands preserved from the original reference. Replace angle-bracket placeholders before running; check your installed tool’s help for version-specific options.


## Nmap

```bash
sudo nmap -A -T4 -sC -sV -p- <RHOST>                                                                   # full TCP scan with scripts and service detection
sudo nmap -sV -sU <RHOST>                                                                              # UDP scan with service detection
sudo nmap -A -T4 -sC -sV --script vuln <RHOST>                                                         # run vulnerability NSE scripts
sudo nmap -sC -sV -p- --scan-delay 5s <RHOST>                                                          # slower full TCP scan for fragile services
sudo nmap $TARGET -p 88 --script krb5-enum-users --script-args krb5-enum-users.realm='test' <RHOST>    # enumerate Kerberos users
```

## Port Scanning (No Nmap)

```bash
for p in {1..65535}; do nc -vn <RHOST> $p -w 1 -z & done 2> <FILE>.txt                                                                           # quick full TCP scan with netcat
export ip=<RHOST>; for port in $(seq 1 65535); do timeout 0.01 bash -c "</dev/tcp/$ip/$port && echo The port $port is open" 2>/dev/null; done    # bash TCP port sweep
```

## Common Ports & Protocols

| Category                    | Service             | Ports / Protocol                 |
| --------------------------- | ------------------- | -------------------------------- |
| ICMP                        | ICMP                | None (protocol only)             |
| File Transfer               | FTP                 | TCP/20 (data), TCP/21 (control)  |
| File Transfer               | SCP                 | TCP/22                           |
| File Transfer               | TFTP                | UDP/69                           |
| Remote Access               | SSH                 | TCP/22                           |
| Remote Access               | Telnet              | TCP/23                           |
| Remote Access               | RDP                 | TCP/3389                         |
| Remote Access               | VNC                 | TCP/5900                         |
| Remote Management           | WinRM               | TCP/5985 (HTTP), TCP/5986 (HTTPS) |
| Email                       | SMTP                | TCP/25                           |
| Email                       | POP3                | TCP/110                          |
| Email                       | IMAP                | TCP/143                          |
| Email                       | IMAPS (Secure IMAP) | TCP/993                          |
| Email                       | POP3S (Secure POP3) | TCP/995                          |
| Web Services                | HTTP                | TCP/80                           |
| Web Services                | HTTPS               | TCP/443                          |
| Web Services                | HTTP-Proxy          | TCP/8080                         |
| Name and Directory Services | DNS                 | UDP/53, TCP/53                   |
| Name and Directory Services | LDAP                | TCP/389                          |
| Name and Directory Services | mDNS                | UDP/5353                         |
| RPC and SMB                 | RPCbind (NFS)       | TCP/111, UDP/111                 |
| RPC and SMB                 | Microsoft RPC       | TCP/135, UDP/135                 |
| RPC and SMB                 | NetBIOS             | TCP/137-139, UDP/137-139         |
| RPC and SMB                 | SMB                 | TCP/445                          |
| Database Services           | MSSQL               | TCP/1433, UDP/1434               |
| Database Services           | Oracle Database     | TCP/1521, TCP/1630               |
| Database Services           | MySQL & MariaDB     | TCP/3306                         |
| Database Services           | Postgres            | TCP/5432                         |
| Database Services           | Informix            | TCP/9088, TCP/9089               |
| Database Services           | SAP                 | TCP/3200, TCP/3300               |
| Database Services           | IBM DB2             | TCP/50000, TCP/50001             |
| VPN                         | PPTP                | TCP/1723                         |
| Monitoring and Management   | Webmin              | TCP/10000                        |
| Monitoring and Management   | SNMP                | UDP/161                          |
| ICS Protocols               | Modbus              | TCP/502, UDP/502                 |
| ICS Protocols               | DNP3                | TCP/20000, UDP/20000             |
| ICS Protocols               | Ethernet/IP         | TCP/44818                        |

IANA divides port numbers into well-known (0–1023), registered (1024–49151), and dynamic/private (49152–65535) ranges. These ranges are conventions for assignment; a service can be configured on a different port, so confirm with service detection. `172.19.0.0/16` is within the RFC 1918 private range `172.16.0.0/12`.

## Scan Scope and Triage

- For a very large authorized range, agree on the scope and rate first. A representative sample of hosts can reduce initial effort; sample across network segments, host roles, and operating-system groups, and record that sampling does not establish full-range coverage.
- A common-port pass is faster but can miss nonstandard services (for example, Webmin on TCP/10000). Use the engagement scope and objective to decide whether to follow it with a full port scan.
- A practical sequence is host discovery, focused service/version scans on responsive systems, then application-specific checks based on the results. General-purpose scanning helps choose the specialized scanner; it does not replace validation.
- Fast or distributed scanners can shorten elapsed time, but they also change traffic volume and alert patterns. Coordinate scanner source addresses and rate limits under the rules of engagement.

For web-service triage, an Nmap XML result can feed a screenshot tool such as EyeWitness:

```bash
nmap -sV -p 80,443,8080 --open -oX <WEB_SCAN>.xml <AUTHORIZED_RANGE>    # identify likely web services and save XML
eyewitness --web -x <WEB_SCAN>.xml --results <OUTPUT_DIRECTORY>         # capture web pages for review
```

Nmap script categories differ in impact. Review the selected scripts before running them; scripts that brute-force, exploit, fuzz, or may cause denial of service need explicit scope approval.

For very large authorized ranges, Masscan's stateless probing can identify likely open ports quickly; rate and source coordination matter. Use it for broad discovery, then verify responsive hosts and services with a focused Nmap scan.

```bash
sudo masscan <AUTHORIZED_RANGE> -p1-65535 --rate <PACKETS_PER_SECOND> -oB <SCAN>.bin    # broad port discovery in compact binary format
masscan --readscan <SCAN>.bin -oX <SCAN>.xml                                            # convert saved results without rescanning
```

## Interpreting Connection Checks

```bash
nc -nvw2 <RHOST> <PORT>                         # make a short TCP connection check or read an available banner
timeout 3 nc -nv <RHOST> <PORT> < /dev/null     # bound the wait when the service sends no immediate data
openssl s_client -connect <RHOST>:443 -brief   # speak TLS to an HTTPS service
```

A TCP connection can succeed while Netcat appears to wait: the application may be waiting for a protocol request before sending data. A stalled client does not by itself mean the port is filtered. Use the relevant protocol client or send a minimal valid request, and keep a timeout on manual probes. UDP scans need protocol-appropriate probes where possible; silence alone cannot distinguish a closed port from filtering or an application that ignored an empty datagram.

In a TCP SYN scan, a SYN/ACK commonly indicates a listening port, an RST/RST-ACK commonly indicates a closed port, and silence or certain ICMP errors are inconclusive/filtered outcomes. UDP has no handshake: an ICMP port-unreachable response commonly indicates closed, a valid application response indicates open, and silence remains ambiguous.

`arp -a` displays the local machine's neighbor cache. To inspect a remote Windows host, run it in a shell on that host; the command does not query a remote ARP table by itself. On Linux, `ip neigh` displays the neighbor cache.

## DNS Enumeration

```bash
# AD Domain Controller SRV Record Lookup
dig @<DNS_SERVER_IP> _ldap._tcp.dc._msdcs.<AD_DOMAIN> SRV +short    # query AD domain controller SRV records
# Example: dig @10.10.11.60 _ldap._tcp.dc._msdcs.frizz.htb SRV +short
# Output: 0 100 389 frizzdc.frizz.htb.  (priority weight port hostname)

# DNSRecon
dnsrecon -d <DOMAIN>                                  # query common DNS record types
dnsrecon -d <DOMAIN> -t axfr                          # test an authorized DNS zone-transfer check
dnsrecon -d <DOMAIN> -t brt -D <SUBDOMAIN_WORDLIST>   # test subdomain candidates
dnsrecon -d <DOMAIN> -n <DNS_SERVER>                  # use a specific DNS server
```

## Passive Ownership Research

```bash
whois <DOMAIN>    # review domain registration data
whois <IP>        # review IP allocation/organization data
```

WHOIS, Regional Internet Registry (RIR) records, and ASN data can help identify the organization associated with an IP range or domain. RIRs include ARIN, RIPE NCC, APNIC, LACNIC, and AFRINIC; IANA maintains the official port registry. DNS research tools (including DNSDumpster) and public contact-search services can surface hostnames, mail providers, or likely contact formats. Treat results as leads: ownership data alone does not establish that a host or person is in scope, so confirm the tested range and roles with the engagement owner.

## NetBIOS / SMB Enumeration

```bash
nbtscan <RHOST>                                                                                         # enumerate NetBIOS names
nmblookup -A <RHOST>                                                                                    # query NetBIOS adapter status
enum4linux-ng -A <RHOST>                                                                                # enumerate SMB/NetBIOS/LDAP info
smbmap -u <USERNAME> -p '<PASSWORD>' -d <DOMAIN> -H <RHOST>                                             # enumerate SMB shares and permissions
smbmap -u '<USERNAME>' -p '<PASSWORD>' -d <DOMAIN> -H <RHOST> -x 'net group "Domain Admins" /domain'    # execute command over SMB
```

Metasploit also includes an SMB version scanner. Use it as a focused check on authorized hosts and keep the results in a project workspace; see the [Metasploit workflow](Metasploit.md#console-and-module-workflow) for module selection and database commands.

```text
msf6 > use auxiliary/scanner/smb/smb_version
msf6 auxiliary(scanner/smb/smb_version) > show options
msf6 auxiliary(scanner/smb/smb_version) > set RHOSTS <IN_SCOPE_HOSTS>
msf6 auxiliary(scanner/smb/smb_version) > run
```

## SNMP

```bash
snmpwalk -c public -v1 <RHOST>                          # walk SNMP v1 with public community
snmpwalk -v2c -c public <RHOST> .1                      # walk full SNMP tree with v2c
snmpwalk -c public -v1 <RHOST> 1.3.6.1.4.1.77.1.2.25    # enumerate Windows users over SNMP
```

## memcached

```bash
echo -en "\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n" | nc -q1 -u 127.0.0.1 11211    # request memcached stats manually
sudo nmap <RHOST> -p 11211 -sU -sS --script memcached-info                          # enumerate memcached service
```

## ldapsearch

```bash
ldapsearch -x -h <RHOST> -s base namingcontexts                                                            # discover LDAP naming contexts
ldapsearch -H ldap://<RHOST> -x -s base -b '' "(objectClass=*)" "*" +                                      # query LDAP rootDSE attributes
ldapsearch -x -H ldap://<RHOST> -D '' -w '' -b "DC=<RHOST>,DC=local"                                       # anonymous LDAP domain query
ldapsearch -x -h <RHOST> -D "<USERNAME>" -b "DC=<DOMAIN>,DC=<DOMAIN>" "(ms-MCS-AdmPwd=*)" ms-MCS-AdmPwd    # search for LAPS passwords
```
