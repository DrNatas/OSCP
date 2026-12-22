---
tags: [oscp, pivoting, ssh, port-forwarding, lateral-movement]
---

# SSH Local Port Forwarding

Brings **one service that the SSH server (pivot) can reach** back to a port on the **SSH client (attacker)**. Traffic is encrypted inside the SSH tunnel.

![[Pasted image 20261222101314.png|883]]

```
attacker:8888  ==[SSH tunnel :22]==>  jumpbox  ----->  dev-web:80
```

## Syntax

```bash
ssh -L [bind_addr:]LOCAL_PORT:TARGET_HOST:TARGET_PORT user@PIVOT
```

- `LOCAL_PORT` - listener opened on the attacker box
- `TARGET_HOST:TARGET_PORT` - resolved and connected to **from the pivot**, not from the attacker

## Examples

```bash
# Loopback only (default) - attacker 127.0.0.1:8888 -> dev-web:80
ssh -L 127.0.0.1:8888:dev-web:80 user2@JumpBox
ssh -L 8888:webserver:80 user2@pivot

# Bind to a specific interface (eth0 = 10.0.1.1)
ssh -L 10.0.1.1:8888:webserver:80 user2@pivot

# Bind to ALL interfaces (note the leading colon)
ssh -L :8888:webserver:80 user2@pivot

# Reach a service bound to the PIVOT's own loopback (e.g. MySQL)
ssh -L 3306:localhost:3306 user2@pivot
```

Then use the tunnel as if the service were local:

```bash
curl http://127.0.0.1:8888
# Welcome to the internal webserver on dev-web
# You appear to be coming from the JumpBox system
mysql -h 127.0.0.1 -P 3306 -u root -p
```

## Key Points

- The client app thinks the service is running on the attacker machine.
- The remote service sees the connection as coming **from the pivot**, not from the attacker (useful for IP-based allowlists).
- `localhost` in the target field means the **pivot's** loopback - great for internal-only services (MySQL, Redis, admin panels on 127.0.0.1).
- One `-L` = one port. Add more `-L` flags for more services, or use dynamic forwarding (`-D`) + proxychains for many.
- Useful extra flags: `-N` (no shell, tunnel only), `-f` (background).

```bash
ssh -N -f -L 8888:dev-web:80 user2@JumpBox
```

## Defense / Why It Might Fail

Port forwarding is enabled by default in OpenSSH. Admins disable it in `/etc/ssh/sshd_config`:

```
AllowTcpForwarding no
```

If set, you get `channel 2: open failed: administratively prohibited`.

## Related

- **Remote (reverse) port forwarding** (`-R`): opposite direction - listener runs on the remote system and connects back to a service reachable from the attacker. Used in more complex situations (e.g. pivot can reach you but you cannot reach it).
- [[Pivoting]]
