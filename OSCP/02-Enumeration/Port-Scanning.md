---
title: Port scanning
description: Expect two open entries, one filtered entry and one ambiguous UDP result.
tags:
  - oscp
  - enumeration
---

# Port scanning

[[OSCP/01-Pen Test Planning, Recon, and Scanning/README|Planning guide]] · [[OSCP/02-Enumeration/README|Enumeration]]

[[#Masscan|Masscan]] · [[#Netcat|Netcat]] · [[OSCP/02-Enumeration/Nmap|Nmap]]

## CLI practice — summarize recorded port states

```bash
awk '{print $2}' <<'EOF' | sort | uniq -c
22/tcp open
443/tcp filtered
53/udp open|filtered
8080/tcp open
EOF
```

Expect two open entries, one filtered entry and one ambiguous UDP result. The second column preserves the complete state.

## Read port states and coverage

A port state describes what the scanner observed from one network location at a particular time. TCP and UDP have separate port spaces.

| State            | Interpretation                                                |
|------------------|---------------------------------------------------------------|
| Open             | A service accepted or responded to traffic on this transport. |
| Closed           | The endpoint responded in a way that indicates no listener.   |
| Filtered         | Filtering prevented a reliable open or closed determination.  |
| Open or filtered | The observed response, often silence, fits either state.      |

**Coverage example** — A TCP-only report says nothing about UDP 53. Mark that endpoint “untested” instead of “closed.” Preserve the transport, tested range, timestamp and source network with the result.

## TCP vs. UDP port-state responses

Every TCP connection starts with the three-way handshake — **SYN → SYN-ACK → ACK**. A scanner sends the `SYN`; the target's TCP/IP stack answers `SYN-ACK` for an open port or `RST` for a closed one, which is what a SYN scan keys on. The handshake completes regardless of the application behind the port (an SSH client to `:443` still completes the TCP handshake even though 443 is not SSH) — so an open port proves the port is listening, not what protocol it speaks. That is why you still need `-sV` / banner grabbing.

| Protocol | Probe         | Response                                        | Nmap state       | Host    |
|----------|---------------|-------------------------------------------------|------------------|---------|
| TCP      | SYN           | SYN-ACK                                         | `open`           | Up      |
| TCP      | SYN           | RST-ACK                                         | `closed`         | Up      |
| TCP      | SYN           | ICMP unreachable (type 3, code 0/1/2/3/9/10/13) | `filtered`       | Up      |
| TCP      | SYN           | No response                                     | `filtered`       | Unknown |
| UDP      | Empty/payload | UDP reply                                       | `open`           | Up      |
| UDP      | Empty/payload | ICMP port unreachable (type 3, code 3)          | `closed`         | Up      |
| UDP      | Empty/payload | No response                                     | `open\|filtered` | Unknown |

## Masscan

### CLI practice — read list-format evidence

```bash
command -v masscan
awk '$1=="open" {print $4, $3 "/" $2, $5}' <<'EOF'
#masscan
open tcp 443 192.0.2.10 1700000000
open udp 53 192.0.2.11 1700000010
# end
EOF
```

The sample uses Masscan list format. The columns printed are address, port/transport and Unix timestamp. The comment lines are skipped.

### Understand discovery results

Masscan is a high-speed asynchronous port scanner. Its results are best read as a list of observed responses. Packet loss, rate limits and incomplete coverage can all affect which endpoints appear.

**Reading a report** — A row for TCP 8443 establishes a port observation. The number alone does not identify HTTPS, a product or a version. Leave those fields unknown until the evidence supports them.

When combining reports, retain the original source and timestamp. A missing row in one file does not invalidate an observation in another.

### Scan context

Masscan uses a stateless, asynchronous design. Record any rate limits and scope constraints with the results.

## Netcat

### CLI practice — exchange a message over loopback

```bash
python3 - <<'PYNC'
import socket, subprocess
with socket.socket() as server:
    server.bind(('127.0.0.1', 0))
    server.listen(1)
    server.settimeout(3)
    port = str(server.getsockname()[1])
    with subprocess.Popen(['nc', '-w', '2', '127.0.0.1', port],
                          stdin=subprocess.PIPE) as client:
        conn, _ = server.accept()
        with conn:
            client.stdin.write(b'hello from nc\n')
            client.stdin.flush()
            print(conn.recv(128).decode().strip())
PYNC
```

Python allocates a temporary port on this machine. Netcat connects to it and sends a message. Expect `hello from nc` before both sockets close.

### Interpret connection outcomes

Netcat is a general-purpose tool for exchanging bytes over TCP or UDP. It helps illustrate the boundary between connectivity and application behavior.

| Outcome                        | What it tells me                                                            |
|--------------------------------|-----------------------------------------------------------------------------|
| TCP connection succeeded       | The connection was accepted. Application authentication remains unknown.    |
| Connection refused             | The connection was actively rejected.                                       |
| Timeout                        | No timely response arrived. The cause remains uncertain.                    |
| Connected with no visible text | Some applications wait for a client message or expect a different protocol. |

UDP has no TCP-style handshake. Silence alone cannot establish whether a UDP service is listening.

### Service banners

A banner is text supplied by the remote service. Record the exact response and any timeout separately.
