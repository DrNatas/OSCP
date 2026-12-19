---
title: HTB Academy - Active Directory Enumeration & Attacks
type: htb-academy-lab
source: Hack The Box Academy
platform: Windows / Active Directory
tags: [htb-academy, active-directory, enumeration, kerberos, ad-attacks]
---

# HTB Academy: Active Directory Enumeration & Attacks

## Lab scope

| Domain / Network                  | Description                                                                               |
| --------------------------------- | ----------------------------------------------------------------------------------------- |
| `INLANEFREIGHT.LOCAL`             | Customer domain to include AD and web services.                                           |
| `LOGISTICS.INLANEFREIGHT.LOCAL`   | Customer subdomain                                                                        |
| `FREIGHTLOGISTICS.LOCAL`          | Subsidiary company owned by Inlanefreight. External forest trust with INLANEFREIGHT.LOCAL |
| `172.16.5.0/23`                   | In-scope internal subnet.                                                                 |
| `172.16.5.5` - `ACADEMY-EA-DC01`  | Domain Controller (DNS 53, Kerberos 88, LDAP 389/636, GC 3268/3269, kpasswd 464). SMB signing **required** - not a relay target. |
| `172.16.5.130` - `ACADEMY-EA-FILE`| File / MSSQL server (MSSQL 2019 on 1433, HTTP 80, WCF 808/16001). SMB signing enabled but **not required** - valid relay target. |
| `172.16.5.225`                    | Linux host (SSH 22, xrdp 3389). Likely jump/attack box.                                   |


---

## DNS Reconnaissance

### dnsrecon - External domain enumeration

```bash
$ dnsrecon -d inlanefreight.com
[*] std: Performing General Enumeration against: inlanefreight.com...
[-] DNSSEC is not configured for inlanefreight.com
[*]      SOA ns-161.awsdns-20.com 205.251.192.161
[*]      SOA ns-161.awsdns-20.com 2600:9000:5300:a100::1
[*]      NS ns1.inlanefreight.com 178.128.39.165
[*]      NS ns2.inlanefreight.com 206.189.119.186
[*]      A inlanefreight.com 134.209.24.248
[*]      AAAA inlanefreight.com 2a03:b0c0:1:e0::32c:b001
[*]      SPF v=spf1 include:_spf.google.com include:mail1.inlanefreight.com include:google.com ~all
[*]      TXT inlanefreight.com HTB{5Fz6UPNUFFzqjdg0AzXyxCjMZ}
[*]      TXT _dmarc.inlanefreight.com v=DMARC1; p=reject; rua=mailto:master@inlanefreight.com; ruf=mailto:master@inlanefreight.com; fo=1;
[*] Enumerating SRV Records
[-] No SRV Records Found for inlanefreight.com
```

**Key findings:**
- Hosted on AWS Route 53 (SOA: awsdns-20.com)
- Mail relay: mail1.inlanefreight.com
- DMARC audit email: master@inlanefreight.com (potential lead for phishing/OSINT)
- Email domain format inferred: firstname.lastname@inlanefreight.com
- No external AD SRV records (expected for public domain)

---

## Nmap

```bash
sudo nmap -Pn -T5 -sV -sC 172.16.5.0/23
```

Three hosts up in the `/23`.

### 172.16.5.5 - ACADEMY-EA-DC01 (Domain Controller)

| Port | Service | Version / notes |
| --- | --- | --- |
| 53/tcp | domain | Simple DNS Plus |
| 88/tcp | kerberos-sec | Microsoft Windows Kerberos |
| 135/tcp | msrpc | Microsoft Windows RPC |
| 139/tcp | netbios-ssn | NetBIOS session |
| 389/tcp | ldap | AD LDAP - `INLANEFREIGHT.LOCAL` |
| 445/tcp | microsoft-ds | SMB |
| 464/tcp | kpasswd5 | Kerberos password change |
| 593/tcp | ncacn_http | RPC over HTTP |
| 636/tcp | ssl/ldap | LDAPS |
| 3268/tcp | ldap | Global Catalog |
| 3269/tcp | ssl/ldap | Global Catalog (SSL) |
| 3389/tcp | ms-wbt-server | RDP |

SMB signing **enabled and required** - not an SMB relay target.

### 172.16.5.130 - ACADEMY-EA-FILE (File / MSSQL)

| Port | Service | Version / notes |
| --- | --- | --- |
| 80/tcp | http | Microsoft HTTPAPI 2.0 (SSDP/UPnP) |
| 135/tcp | msrpc | Microsoft Windows RPC |
| 139/tcp | netbios-ssn | NetBIOS session |
| 445/tcp | microsoft-ds | SMB |
| 808/tcp | ccproxy-http | (WCF) |
| 1433/tcp | ms-sql-s | Microsoft SQL Server 2019 (RTM) |
| 3389/tcp | ms-wbt-server | RDP |
| 16001/tcp | mc-nmf | .NET Message Framing |

SMB signing enabled but **not required** - valid SMB relay target.

### 172.16.5.225 - Linux host

| Port | Service | Version / notes |
| --- | --- | --- |
| 22/tcp | ssh | OpenSSH 8.4p1 Debian |
| 3389/tcp | ms-wbt-server | xrdp |

---

## Attack Chain

> Notes to be filled in as lab progresses
