---
title: 3. Initial access, payloads and situational awareness
description: Start with the evidence from enumeration. By the end of this phase, you
  should be able to explain how access began, which identity the session used and
  what the evidence actually proves.
tags:
  - oscp
  - initial-access
  - phase-guide
---

# 3. Initial access, payloads and situational awareness

[[OSCP/README|Main guide]] · [[OSCP/02-Enumeration/README|Previous phase]] · [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness|Detailed study notes]] · [[#Choose a supported path|Practical checklist]]

Start with the evidence from enumeration. By the end of this phase, you should be able to explain how access began, which identity the session used and what the evidence actually proves.

## Topics

### Access paths and impact

1. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#1. Gaining access — the big picture|Gaining access]] — Which observations show that someone gained access?
2. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#2. Password guessing & spraying|Password guessing and spraying (Hydra)]] — How do repeated failures differ across accounts, and what is the lockout risk?
3. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#3. Exploitation concepts|Exploitation concepts]] — What evidence separates a suspected vulnerability from confirmed impact?
4. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#4. Exploit categories|Exploit categories]] — Does the issue affect a service, a client application or an existing local session?

### Frameworks, engagement models and payloads

5. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#5. Metasploit & Meterpreter|Metasploit and Meterpreter]] — Which part is the framework, which is the payload, and what does the session prove?
6. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#6. Assumed Breach model|Assumed breach]] — What access did the lab provide at the start?
7. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#7. Command & Control (C2) concepts|Command and control (C2)]] — What evidence distinguishes communication from persistence?
8. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#8. Sliver (Go C2)|Sliver]] — How do the server, operator client and endpoint agent differ?
9. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#9. Empire|Empire]] — What do the terms listener, agent and module mean in a session record?
10. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#10. Payloads (delivery types)|Payload delivery]] — Which artifact was delivered, and is there evidence that it ran?

### Session context and evidence

11. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#11. Post-exploitation & situational awareness|Post-exploitation and situational awareness]] — Which host and account does the evidence belong to?
12. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#12. Linux situational awareness|Linux situational awareness]] — What do the effective user and group memberships establish?
13. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#13. Windows situational awareness|Windows situational awareness]] — Is the identity local or domain-based, and what does the current token show?
14. [[OSCP/03-Initial-Access/Initial-Access-Payloads-Situational-Awareness#14. Seatbelt|Seatbelt]] — Which observations describe the host, and which depend on the user running the check?

## Choose a supported path

For web fundamentals, review [[OSCP/03-Initial-Access/Web/Web-Requests|HTTP requests]] and [[OSCP/03-Initial-Access/Web/Web-Applications|web applications]]. Use the table to find the note that matches your observation.

| Evidence                                                   | Technique note                                                                 | Reference                                                                                            |
|------------------------------------------------------------|--------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------|
| Login form, exposed accounts, or a reused password         | [[OSCP/03-Initial-Access/Credential-Attacks|Credential attacks]]                                    | [[OSCP/Reference/Credentials|Credentials]], [[OSCP/Reference/Access-and-Transfers|access]]           |
| Named product with a known version                         | [[OSCP/03-Initial-Access/Service-Exploitation|Service and version exploitation]]                    | [[OSCP/Reference/CVE-Reference|CVE reference]]                                                       |
| Input reaches a SQL query                                  | [[OSCP/03-Initial-Access/Web/01-SQL-Injection-Path|SQL injection path]]                             | [[OSCP/Reference/Databases#SQL Injection|databases]]                                                 |
| Input reaches a system command                             | [[OSCP/03-Initial-Access/Web/04-Command-Injection|Command injection]]                               | [[OSCP/Reference/Web|web]]                                                                           |
| Input is rendered in a server-side template                | [[OSCP/03-Initial-Access/Web/06-SSTI|SSTI]]                                                         | [[OSCP/Reference/Web#Server-Side Template Injection (SSTI)|web]]                                       |
| Parameter names a file or path                             | [[OSCP/03-Initial-Access/Web/05-LFI-RFI-to-RCE|LFI and RFI to RCE]]                                 | [[OSCP/Reference/Web#Local File Inclusion (LFI)|web]]                                                  |
| An upload or file is processed server-side                 | [[OSCP/03-Initial-Access/Web/03-File-Upload-and-Execution|File upload and execution]]               | [[OSCP/Reference/Web#PHP Upload Filter Bypasses|uploads]], [[OSCP/03-Initial-Access/Web/File-Upload-Attacks|study notes]] |
| Broken access control (IDOR, mass assignment, auth bypass) | [[OSCP/03-Initial-Access/Web/02-Web-Discovery-and-Access-Control|Web discovery and access control]] | [[OSCP/Reference/Web|web]]                                                                           |

1. Record the endpoint, parameter, identity, and minimum reproducible request.
2. Confirm the prerequisite with a small observable test before attempting a shell.
3. Read any exploit source. Record its origin, dependencies, target options, and edits.
4. Start the listener, then check callback address, port, route, and payload architecture.
5. Execute once, inspect the response and listener, and record the outcome.

## Stabilize and record

Confirm `id` or `whoami`, hostname, network interfaces, and working directory. Determine whether the session is on the host or inside a container. Upgrade the terminal if needed, and save the exact method used to reconnect.

If the shell fails, separate **request reached the application**, **code execution occurred**, and **callback reached the listener**. Diagnose each boundary before changing payloads.

**Checkpoint:** a usable session with a documented access chain. Capture evidence now, then begin local enumeration.

Related notes include [[OSCP/Reference/Shells|shells]], [[OSCP/Reference/Access-and-Transfers|transfer and terminal handling]], and [[OSCP/08-Evidence-and-Reporting/README|evidence]].

## Session record

- **Starting point** — Record what the lab supplied and what you established independently.
- **Session** — Capture the time, hostname, operating system, account and effective privileges.
- **Evidence** — Link the relevant screenshot or transcript. Redact secrets and identify any unverified claims.

For example, an application login confirms access to that application. It does not establish a Windows session under the same username.

Continue to [[OSCP/04-Linux-Escalation/README|Linux]], [[OSCP/05-Windows-Escalation/README|Windows]] or [[OSCP/06-Active-Directory/README|Active Directory]] based on the confirmed environment.
