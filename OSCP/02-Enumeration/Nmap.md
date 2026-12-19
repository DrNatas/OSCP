---
title: Nmap
description: The first command identifies your local Nmap build.
tags:
  - oscp
  - enumeration
---

# Nmap

[[OSCP/01-Pen Test Planning, Recon, and Scanning/README|Planning guide]] · [[OSCP/02-Enumeration/README|Enumeration]]

## CLI practice — check the installed version and saved formats

```bash
nmap --version | sed -n '1p'
nmap --help | grep -E -- '-oN|-oA'
```

The first command identifies your local Nmap build. The help lines explain the output options used in saved lab reports.

## Read a host report

Read the host summary, coverage statement and port table together. The summary may group many ports into one line.

```text
PORT      STATE     SERVICE
22/tcp    open      ssh
443/tcp   filtered  https
```

The first row records an open TCP port. The second leaves reachability unresolved. The service column can reflect a conventional port mapping. Look for separate identification evidence before naming a product.

Keep the original report alongside your notes. Plain text is convenient for quoting, while XML preserves structured fields for comparison.

[[OSCP/02-Enumeration/Port-Scanning|Port states]] · [[#Nmap OS and Version Scanning|OS and version evidence]] · [[#NSE|NSE]]

## Output formats

Always keep machine-readable output; `-oA` is the default choice because it writes all three at once.

| Option | Saved format      |
|--------|-------------------|
| `-oN`  | Normal text       |
| `-oG`  | Grepable text     |
| `-oX`  | XML               |
| `-oA`  | All three formats |

## Local data files

> [!tip] Nmap data files worth knowing: `/usr/share/nmap/nmap-services` (port↔service map), `nmap-service-probes` (version-detection probes), `nmap-payloads` (UDP payloads), `scripts/script.db` (script↔category index).

## Nmap OS and version scanning

### CLI practice — compare two XML evidence sources

```bash
python3 - <<'PYXML'
import xml.etree.ElementTree as ET
host = ET.fromstring('''<host>
  <ports><port protocol="tcp" portid="80">
    <service name="http" product="Example Server" version="2.1"/>
  </port></ports>
  <os><osmatch name="Linux" accuracy="92"/></os>
</host>''')
for match in host.findall('os/osmatch'):
    print('OS estimate', match.get('name'), match.get('accuracy') + '%')
for service in host.findall('ports/port/service'):
    print('Service', service.get('product'), service.get('version'))
PYXML
```

In this synthetic Nmap XML fragment, 92% belongs to the OS match. Version 2.1 belongs to the web service.

### Separate host and service fingerprints

**OS detection** estimates a network stack from response patterns. **Version detection** interprets application responses to identify a protocol, product or release. These describe different layers.

For example, a Linux OS estimate and an HTTP server banner may describe a reverse proxy. Neither establishes the operating system of a backend database.

Record the exact product string, the source of the identification and any uncertainty. Preserve alternate OS matches when the report gives several. A release string alone cannot establish patch status because vendors can backport fixes.

### Evidence to record

| Field                                | Why it matters                                  |
|--------------------------------------|-------------------------------------------------|
| Port, protocol, product, version     | Narrows the technique and exploit prerequisites |
| Hostname/vhost and redirect behavior | Prevents testing the wrong application          |
| Authentication result and account    | Separates reachable from usable access          |
| Readable or writable resource        | Often more useful than the banner               |
| Raw response, file, or screenshot    | Makes the hypothesis reproducible               |
| Next test and reason                 | Prevents repeated dead ends                     |

## NSE

### CLI practice — read a local script description

```bash
nmap --script-help http-title | sed -n '1,15p'
```

Read the category and description. The help command documents the script without running it against a host.

### Interpret Nmap script output

The **Nmap Scripting Engine** extends Nmap with Lua scripts. Results may apply to a host, an individual service or the scan as a whole. Keep each result attached to the correct level.

- Record the script name and the exact output that supports your conclusion.
- Distinguish a completed check from an error, timeout or skipped check.
- Review the script’s behavior and scope restrictions. Scripts can change state or contact external services.

**Example** — A script reports a certificate name. That identifies a name in the certificate. Ownership, authorization and the application behind the endpoint remain separate questions.

[[#Read a host report|Nmap report structure]] · [[OSCP/02-Enumeration/Vulnerability-Scanning|Finding review]]

### Script categories

Review each script individually. Category labels do not guarantee safety or authorization.

| Category                 | What it does                                               |
|--------------------------|------------------------------------------------------------|
| `default`                | Default script selection                                   |
| `safe`                   | Intended for low-impact checks                             |
| `auth`                   | Authentication checks, default/guessable creds, bypasses   |
| `discovery`              | Pulls host/network info (whois, DNS, SMB shares)           |
| `version`                | Deeper service-version detection                           |
| `vuln`                   | Checks for known vulnerabilities / misconfigurations       |
| `brute`                  | Brute-forces credentials for many protocols                |
| `intrusive`              | May log, guess passwords, crash, or hog bandwidth          |
| `dos`                    | Can crash a service (denial of service)                    |
| `exploit`                | Actively exploits a vuln, may get a shell                  |
| `malware`                | Detects backdoors / malware behaviour                      |
| `fuzzer`                 | Sends malformed input to find crashes                      |
| `broadcast` / `external` | Broadcasts to find new hosts / sends data to third parties |
