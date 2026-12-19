---
title: Web discovery and access-control testing
description: Find the application surface, then test how it handles identity and input
tags:
  - oscp
  - techniques
  - web
  - access-control
  - enumeration
  - initial-access
---

# Web discovery and access-control testing

## When to use it

Start here when HTTP or HTTPS is open, when a service redirects to a hostname, or when an application exposes a login, upload, API, or administrative function.

## Method

1. Establish the baseline: status, size, redirects, headers, cookies, technologies, and the response for a random path.
2. Enumerate paths, extensions, virtual hosts, JavaScript, source comments, backups, robots, sitemaps, and configuration files.
3. Map every input: query string, form, JSON, cookie, header, path identifier, upload name, and hidden field.
4. Compare the same request as anonymous, as a normal account, and as an administrator where authorized.
5. Test whether the server enforces ownership and role checks server-side. Client-side controls and hidden fields are not authorization.
6. Preserve the smallest request that proves the behavior before moving to code execution.

## Commands

```bash
# Baseline + tech fingerprint
whatweb -a 3 http://<RHOST>/
curl -sI http://<RHOST>/                      # headers, server, redirects
curl -s http://<RHOST>/robots.txt http://<RHOST>/sitemap.xml

# Content and directory discovery (filter the baseline noise with -ac / --fs)
feroxbuster -u http://<RHOST>/ -x php,txt,html,bak -t 50
ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -u http://<RHOST>/FUZZ -ac

# Virtual hosts (add discovered names to /etc/hosts)
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt -u http://<RHOST>/ -H "Host: FUZZ.<RHOST>" -ac

# Hidden parameters
arjun -u http://<RHOST>/<PATH>

# Exposed source control
./gitdumper.sh http://<RHOST>/.git/ loot/ && ./extractor.sh loot/ src/
```

Proxy everything through Burp (`http-proxy 127.0.0.1:8080`) so every request is repeatable. Full command variants live in the [[OSCP/Reference/Web|web reference]].

## Technique signals

| Signal                                          | Testable hypothesis                                                                     |
|-------------------------------------------------|-----------------------------------------------------------------------------------------|
| Numeric or predictable object identifier        | IDOR: another user's object is returned without an ownership check                      |
| Writable role or nested parameter               | Mass assignment: a model field outside the intended form is accepted                    |
| Hash/token comparison and `0e...` values        | Type confusion or loose comparison changes authentication behavior                      |
| Protected route controlled by middleware/header | Authorization is enforced in one layer and bypassed in another                          |
| Default-looking application login               | Default credentials or deployment documentation may still be active                     |
| CSRF token with state/time/session fields       | Understand validation and expiry before attempting to automate a state-changing request |
| Version and reachable feature                   | A CVE applies only if the version, endpoint, configuration, and auth state match        |

Once an input looks exploitable, move to the matching technique note: [[OSCP/03-Initial-Access/Web/01-SQL-Injection-Path|SQL injection]], [[OSCP/03-Initial-Access/Web/03-File-Upload-and-Execution|file upload]], [[OSCP/03-Initial-Access/Web/04-Command-Injection|command injection]], [[OSCP/03-Initial-Access/Web/05-LFI-RFI-to-RCE|LFI/RFI to RCE]], or [[OSCP/03-Initial-Access/Web/06-SSTI|SSTI]]. A versioned app goes to [[OSCP/03-Initial-Access/Service-Exploitation|service exploitation]]; a login goes to [[OSCP/03-Initial-Access/Credential-Attacks|credential attacks]]. Syntax and payloads: [[OSCP/Reference/Web|web reference]], [[OSCP/Reference/Databases|database reference]].

## HTB examples

- [[Writeups/HTB-Machines/MonitorsFour-Writeup|MonitorsFour]]: exposed `.env` → hidden `token` parameter → IDOR → PHP type juggling → Cacti command injection.
- [[Writeups/HTB-Machines/Facts-Writeup|Facts]]: an authenticated profile update accepted `password[role]=admin`, demonstrating mass assignment and broken access control.
- [[Writeups/HTB-Machines/CCTV-Writeup|CCTV]]: default credentials and Burp analysis of a session-bound CSRF token preceded the ZoneMinder CVE entry point.
- [[Writeups/HTB-Machines/Reactor-Writeup|Reactor]]: a framework version and middleware behavior led to a specific authorization-bypass hypothesis.

## Stop conditions

Do not escalate a web lead until you can state: the endpoint, the input, the identity, the expected control, the observed violation, and the exact request that reproduces it.
