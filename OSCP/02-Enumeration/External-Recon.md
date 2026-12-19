---
title: External recon (OSINT)
description: Passive discovery of hosts, subdomains, breach data, and exposed files
  before touching the target.
tags:
  - oscp
  - enumeration
  - osint
  - recon
  - passive
---

# External recon (OSINT)

> [!note] For the OSCP exam the scope is fixed IPs, so most OSINT is light — use this on real engagements and on boxes that hand you a domain. Verify any external-service step is in scope first.

## Trigger / when to use

You have a domain name or company and want passive intel (subdomains, emails, leaked creds, exposed files) **before** active scanning, or you need more attack surface after a flat port scan.

## Touch level and targets

- **Zero-touch (OSINT):** no packets sent to the target; third-party data only.
- **Light-touch:** normal-looking traffic (web browsing, DNS lookups). Separate recon IPs from attack infrastructure if stealth matters.
- **Three target buckets:** *organization* (goals, M&A, press releases for pretexts), *infrastructure* (IPs, hostnames, tech stack), *employees* (names, roles, emails, breached creds).

See [[OSCP/01-Pen Test Planning, Recon, and Scanning/Reconnaissance-Overview|Reconnaissance Overview]].

## DNS and subdomains

```bash
dig +short any <DOMAIN>                              # quick record sweep
dig +short <DOMAIN> MX; dig +short <DOMAIN> TXT      # mail + SPF/verification records
dnsrecon -d <DOMAIN>                                 # records, zone transfer, brute
dnsenum <DOMAIN>                                     # records + subdomain brute
subfinder -d <DOMAIN> -silent                        # passive subdomain discovery
amass enum -passive -d <DOMAIN>                      # broader passive enumeration
# https://crt.sh                      — certificate transparency: current + old TLS cert hostnames (good for vhost Host headers)
# https://dnsdumpster.com             — A/MX/TXT records (reveals mail filters, SaaS, SPF) and owned ASNs
```

`dnsrecon` subcommands worth knowing: standard records, reverse lookups (`rvl`), zone transfers (`axfr`), DNSSEC walk (`zonewalk`), cache snoop (`snoop`), subdomain brute (`brt`). Save with `--xml` or `--db`.

Resolve what you find, then hand live hosts to [[OSCP/02-Enumeration/Web-Enumeration|web enumeration]]:

```bash
echo <DOMAIN> | httpx -silent -title -tech-detect -status-code   # probe for live web services
```

## Zone transfer (often forgotten, sometimes wins)

```bash
dig axfr <DOMAIN> @<NS_IP>                           # attempt AXFR against each nameserver
```

## ASN / IP ranges

```bash
whois <TARGET_IP>                                    # owning org + netblock
# https://bgp.he.net  — map an org to its ASN and announced prefixes
```

## People, emails, and breach data

```bash
theHarvester -d <DOMAIN> -b all                      # emails, names, hosts from public sources
# https://haveibeenpwned.com        — which accounts appear in breaches (API search by domain)
# https://dehashed.com               — breach creds (paid);  https://intelx.io — leaked docs/creds
# https://hunter.io                  — email address format discovery, e.g. {f}{last}, {first}.{last}
```

Turn names into username candidates for [[OSCP/03-Initial-Access/Credential-Attacks|password spraying]].

### High-value hostnames (spray/login targets)

- VPN / remote access: `vpn`, `access`, `remote`
- Citrix StoreFront: `ctx`, `citrix`, `storefront`
- Email: `mail`, `autodiscover`, `owa`
- Identity / SSO: `login`, `portal`, `sso`, `adfs`

### Credential stuffing from breach dumps

Why it works: users reuse a few password patterns, third-party breaches leak `email:pass` dumps, and orgs leave single-factor services exposed (M365, RDP, VPN, OWA/Exchange, ADFS).

```bash
rg -iN '^[^@]+@<DOMAIN>:' COMB.txt > creds.txt       # extract target creds from a breach compilation
head -n 3 creds.txt                                  # sanity-check formatting
hydra -C creds.txt <TARGET> imap                     # stuff email:pass pairs against a service (e.g. IMAP)
```

## Exposed files, repos, and dorks

```bash
# Google dorks
site:<DOMAIN> ext:pdf | ext:xls | ext:conf | ext:bak
intitle:"index of" site:<DOMAIN>
site:<DOMAIN> careers | jobs | openings        # job reqs expose tech stack (firewalls, servers, frameworks)
site:linkedin.com/in "<Company Name>"          # employee names/roles (GatherContacts Burp ext scrapes this)
# Exposed git
curl -s http://<TARGET>/.git/HEAD                    # if 200, dump with git-dumper / GitTools
# https://search.censys.io  and  https://www.shodan.io  — exposed services by IP/org
```

## Common pitfalls

See [[OSCP/01-Pen Test Planning, Recon, and Scanning/Reconnaissance-Overview|Reconnaissance Overview]].

## See also

- [[OSCP/02-Enumeration/Web-Enumeration|Web enumeration]] · [[OSCP/Reference/Network-Enumeration|Network & service enumeration]] · [[OSCP/06-Active-Directory/01-AD-Enumeration|AD enumeration]]
- [[OSCP/Reference/Engagement-Methodology|Engagement planning and methodology]] — touch levels, scope, and OSINT targets in context
