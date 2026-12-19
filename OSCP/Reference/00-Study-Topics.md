---
title: Study topics by phase
description: 1. Start with Fundamentals — Begin with Web Applications and Web Requests
  2. Practice Techniques — Implement methods in HTB machines 3. Reference During Writeups
  — Link techniques to actual machine compromises.
tags:
  - oscp
  - reference
---

# Study topics by phase

[[00-METHODOLOGY-MAP|Methodology map]] · [[OSCP/OSCP-Study-Methodology|Study plan]] · [[OSCP/Reference/00-Reference-Index|Command reference]]

## 03 · Web foundations

- [[OSCP/03-Initial-Access/Web/Web-Applications|Web Applications]] — Core concepts and techniques for web application security testing
- [[OSCP/03-Initial-Access/Web/Web-Requests|Web Requests]] — Understanding HTTP/HTTPS requests and responses for exploitation
- [[OSCP/03-Initial-Access/Web/File-Upload-Attacks|File Upload Attacks]] — Techniques for exploiting file upload vulnerabilities in web applications

## 06 · Active Directory

- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos protocol|Kerberos]] — Kerberos authentication fundamentals: tickets, TGT/TGS, and the KDC
- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberoasting|Kerberoasting]] — Requesting SPN service tickets and cracking them offline for credentials
- [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#Domain privilege escalation|Domain Privilege Escalation]] — Escalating from a low-privileged domain account toward Domain Admin
- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Certificate services|AD Certificate Services (ADCS) and Attacks]] — Abusing certificate templates (ESC1-ESC8) for escalation and persistence
- [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#Domain control|Domain Dominance]] — Maintaining control and forest-wide reach after Domain Admin / DC access
- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Golden Ticket|Golden Ticket]] — Forging TGTs with the krbtgt hash to impersonate any domain principal
- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Silver Ticket|Silver Ticket]] — Forging service tickets with a service account hash to reach a specific service

## 06 · Azure and Entra ID

- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Azure and Entra ID|Azure Intro]] — Cloud shared-responsibility model, core services, and tenant/subscription structure
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Directory roles|Entra ID]] — Microsoft Entra ID (formerly Azure AD): identities, roles, and differences from on-prem AD
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#OpenID Connect and OAuth 2.0|OpenID]] — OpenID Connect / OAuth token flows underpinning Entra ID authentication
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Anonymous exposure|Azure Recon]] — Enumerating tenants, users, apps, and exposed resources in Azure/Entra
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Azure password attacks|Azure Password Attacks]] — Password spraying, MFA considerations, and token theft against Entra ID accounts
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Infrastructure and VM administration|Azure Infrastructure]] — Azure resource model: subscriptions, resource groups, VMs, storage, and key services
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#VM Run Command|Running Commands on Azure]] — Executing commands on Azure resources via Run Command, automation, and managed identities
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Azure permissions|Permissions on Azure]] — Azure RBAC and Entra roles: enumerating assignments and abusing them for escalation

## Cross-topic review

- [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness|Initial Access, Payloads & Situational Awareness]] — Gaining access, password spraying, Metasploit/Meterpreter, C2 (Sliver/Empire), payload delivery, and post-exploitation situational awareness
- [[OSCP/Reference/Privesc-Persistence-and-Password-Attacks|Privilege Escalation, Persistence & Password Attacks]] — Linux/Windows privilege escalation, BloodHound, persistence, hash formats, hash dumping, Hashcat, and Responder/credential sniffing

## 07 · Pivoting

- [[OSCP/07-Pivoting/ngrok|ngrok]] — Exposing local services through tunnels for callbacks, webhooks, and reachability

## How to study

1. **Start with Fundamentals** — Begin with Web Applications and Web Requests
2. **Practice Techniques** — Implement methods in HTB machines
3. **Reference During Writeups** — Link techniques to actual machine compromises

---

## Related resources

- [[OSCP/03-Initial-Access/README|Initial access phase]]
- [[Writeups/00-HTB-Solutions-Index|HTB Writeups]]

---

**Last Updated:** 2026-12-19
