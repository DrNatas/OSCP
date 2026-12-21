---
title: Web application enumeration
description: Service discovery, fingerprinting, and endpoint mapping
tags:
  - enumeration
  - web
  - oscp
difficulty: Beginner
tools:
  - ffuf
  - Burp
  - httpx
  - Nuclei
  - nikto
  - WhatWeb
---

# Web application enumeration

> [!warning] Unverified examples
> These are study templates. Angle brackets mark placeholders and can be interpreted as shell redirection. Bash highlighting does not indicate that the syntax or tool options have been verified.

## 1. Service discovery & fingerprinting

### httpx - fast HTTP service probing

```bash
# Probe list of hosts and extract titles/technologies
httpx -l hosts.txt -sc -title -td -server -o probed.txt

# Options explained:
# -sc   = status code
# -title = page title
# -td    = technology detection
# -server = server header
# -fr    = follow redirects
```

### WhatWeb - web framework detection

```bash
whatweb -a 3 <RHOST>                      # aggressive fingerprinting
whatweb -i <FILE> --colour=never          # scan list from file
```

### Wappalyzer (manual or CLI via Node)

Detects CMS, frameworks, analytics, CDN, hosting.

### EyeWitness - screenshot recon

See [[OSCP/02-Enumeration/EyeWitness|EyeWitness]] for report interpretation.

```bash
nmap -n --open -PS80,443,8080 -p 80,443,8080 <RANGE> -oA /tmp/webservers    # find web servers, save XML
eyewitness --web -x /tmp/webservers.xml -d /tmp/eyewitness                  # screenshot every host from the XML
eyewitness --web -f urls.txt -d /tmp/eyewitness                             # screenshot a URL list instead
```

---

## 2. Directory & file discovery

### ffuf - fast web fuzzer

#### Basic directory scan

```bash
# Standard directory brute force
ffuf -w /usr/share/wordlists/dirb/common.txt -u http://<RHOST>/FUZZ --fs <SIZE>                 # filter by response size
```

**Incomplete example.** The following options were separated from the command during formatting.

- `-mc 200,204,301,302,307,401` — match status codes
- `-c` — colorize output

#### Recursive directory discovery

```bash
ffuf -w /usr/share/wordlists/dirb/common.txt -u http://<RHOST>/FUZZ -recursion -recursion-depth 2
```

#### File extension enumeration

```bash
ffuf -w /usr/share/wordlists/dirb/common.txt -u http://<RHOST>/FUZZ -e .php,.txt,.html,.bak,.aspx
```

#### Virtual host/subdomain fuzzing

```bash
ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-110000.txt -u http://<RHOST>/ -H "Host: FUZZ.<RHOST>" -fs 185 -ac               # auto calibrate baseline noise
```

#### Parameter fuzzing

```bash
ffuf -u "http://<RHOST>/<PATH>?FUZZ=<VALUE>" -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -ac
```

### feroxbuster - recursive brute force

```bash
# Recursive scanning with auto-scan of discovered directories
feroxbuster -u http://<RHOST> -w /usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -t 100 -r                # follow redirects
```

**Incomplete example.** The following options were separated from the command during formatting.

- `--filter-status 403` — filter by response status

### Gobuster - directory & DNS enumeration

```bash
# Directory brute force
gobuster dir -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -u http://<RHOST>/ -x php,txt,html,js

# DNS subdomain enumeration
gobuster dns -d <DOMAIN> -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt
```

### Common wordlists

| Wordlist                                                                            | Use Case            | Size   |
|-------------------------------------------------------------------------------------|---------------------|--------|
| `/usr/share/wordlists/dirb/common.txt`                                              | General directories | Small  |
| `/usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt` | Comprehensive dirs  | Medium |
| `/usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-big.txt`    | Exhaustive          | Large  |
| `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`             | Raft list           | Medium |

---

## 3. API & parameter discovery

### Arjun - parameter discovery

```bash
# Discover GET parameters
arjun -u http://<RHOST>/<PATH> -m GET

# Discover POST parameters  
arjun -u http://<RHOST>/<PATH> -m POST

# With authentication cookie
arjun -u http://<RHOST>/<PATH> --headers "Cookie: <COOKIE>"

# Scan list of URLs
arjun -i <URLS_FILE> -oT output.txt
```

### API endpoint fuzzing

```bash
# Common API paths
ffuf -u https://<RHOST>/api/v2/FUZZ -w api_endpoints.txt -c -ac -t 250 -fc 400,404,412
```

---

## 4. Hidden files & configuration

### Common hidden files to check

```bash
# Manual checks for common files
curl -s http://<RHOST>/robots.txt
curl -s http://<RHOST>/sitemap.xml
curl -s http://<RHOST>/.env
curl -s http://<RHOST>/.git/config
curl -s http://<RHOST>/web.config
curl -s http://<RHOST>/wp-config.php

# Exposed Git repository
curl -s http://<RHOST>/.git/HEAD
# If found, use GitTools to dump
```

### Backup file discovery

```bash
ffuf -w /usr/share/wordlists/seclists/Discovery/Web-Content/common-backups.txt -u http://<RHOST>/FUZZ -mc 200
```

---

## 5. Vulnerability scanning

### Nuclei — general lab reference

See [[OSCP/02-Enumeration/Vulnerability-Scanning|Vulnerability Scanning]].

```bash
# Auto-detect technologies and scan
nuclei -target http://<RHOST> -as

# Scan by severity
nuclei -target http://<RHOST> -s medium,high,critical -o nuclei-findings.txt

# Scan list of URLs with tags
nuclei -l urls.txt -tags exposure,misconfig,cve -rl 25 -c 10

# Output as JSON for analysis
nuclei -target http://<RHOST> -as -jsonl -o findings.jsonl

# Update templates
nuclei -ut
```

### Nikto - legacy web scanner

```bash
nikto -h <RHOST> -C all       # Run all checks
nikto -h <RHOST> -T 9,10,11   # Specific tests (admin, skip slow)
nikto -h <RHOST> -output nikto.html  # HTML report
```

---

## 6. Technology stack enumeration

### Via HTTP headers

```bash
# Extract server, powered-by, x-* headers
curl -v http://<RHOST> 2>&1 | grep -i '^<'

# Common informative headers:
# Server: Apache/2.4.41 (Ubuntu)
# X-Powered-By: PHP/7.4.3
# X-AspNet-Version: 4.0.30319
# X-Frame-Options, X-Content-Type-Options, etc.
```

### SSL/TLS certificate analysis

```bash
# Extract certificate details
openssl s_client -connect <RHOST>:443 </dev/null | openssl x509 -text

# Certificate Subject Alt Names often reveal subdomains
# CN=example.com, Subject Alternative Name: DNS:www.example.com, DNS:api.example.com
```

### JavaScript source code review

Many modern apps load API endpoints, config, or internal paths in JS:

```bash
# Extract URLs from JS files
# 1. Fuzz for common paths: /js, /api, /static, /assets
# 2. Download and grep for API calls:
grep -ro 'https\?://[^"\ ]*' *.js | sort -u
grep -ro '/api/[^"\ ]*' *.js | sort -u
```

---

## 7. WordPress-specific enumeration

### WPScan

```bash
# Enumerate users, themes, plugins
wpscan --url https://<RHOST> --enumerate u,t,p --plugins-detection aggressive

# Check for known vulnerabilities
wpscan --url https://<RHOST> --api-token <TOKEN> --detection passive
```

### Manual WordPress checks

```text
# Default WordPress paths
/wp-admin/ /wp-content/ /wp-includes/
/wp-json/ (REST API)
```

```bash
# User enumeration
curl -s http://<RHOST>/wp-json/wp/v2/users | jq '.[] | .name, .slug'
```

---

## 8. Application-specific notes

### PHP applications

- Look for `.php`, `.php3`, `.php4`, `.php5` extensions
- `.phar`, `.phtml`, `.pht` also executable
- Check for debug info in errors (database, file paths)
- `phpinfo()` sometimes exposed

### ASP.NET applications

- Look for `.aspx`, `.asmx`, `.ashx` files
- `web.config` often contains connection strings
- Check for version in headers: `X-AspNet-Version`
- `ViewState` encoded data in forms (can be decoded)

### Java applications

- `.jar`, `.war`, `.jsp` files
- Look for exposed `.git` or source in `/src/`
- Serialized Java objects in requests
- Spring Boot actuator endpoints (`/actuator/`, `/admin/`)

---

## Enumeration checklist

- [ ] All HTTP/HTTPS ports identified and probed
- [ ] Technology stack determined (framework, version, DB)
- [ ] All directories/files fuzzed (at least 2-3 wordlists)
- [ ] Virtual hosts/subdomains enumerated
- [ ] API endpoints discovered
- [ ] Hidden files checked (.git, .env, web.config)
- [ ] SSL certificate examined for info leaks
- [ ] JavaScript analyzed for URLs/endpoints
- [ ] Common misconfigurations tested (XXE, CORS, etc.)
- [ ] Default credentials attempted (if applicable)

---

## Related notes

- [[OSCP/Reference/Databases#SQL Injection|SQL Injection]]
- [[OSCP/Reference/Web#Local File Inclusion (LFI)|LFI/RFI]]
- [[OSCP/Reference/Web#Cross-Site Scripting (XSS)|XSS]]
- [[OSCP/03-Initial-Access/Web/03-File-Upload-and-Execution|File upload bypasses]]

---

**Reference note:** examples require target-specific prerequisites and tool-version checks.
