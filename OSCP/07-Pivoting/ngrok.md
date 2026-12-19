---
title: ngrok
description: An outbound agent connection can make a local HTTP or TCP service behind NAT reachable through a public endpoint.
tags:
  - oscp
  - academy
  - tools
  - tunneling
  - pivoting
type: academy-note
references:
  - '[[OSCP/07-Pivoting/README]]'
---
 
# ngrok
 
## ngrok pivoting
 
An outbound agent connection can make a local HTTP or TCP service behind NAT reachable through a public endpoint. Document the owner, exposed service and access controls. Close the tunnel and verify removal after the lab.
 
### CLI — create a tunnel (expose a local service)
 
Run on the host whose local service you want to publish. The authtoken step is one-time per machine.
 
```bash
ngrok config add-authtoken <YOUR_TOKEN>   # one-time registration
ngrok tcp 9001                            # expose local TCP 9001 (e.g., a listener/callback)
ngrok http 80                             # expose a local web service
```
 
The console prints the public endpoint (e.g., `tcp://0.tcp.ngrok.io:17890 -> localhost:9001`). Use that host:port as the callback/target address. Scope note: a public endpoint is reachable by **anyone** who learns it — restrict and tear down promptly.
 
## Reviewing ngrok, Sliver and Azure VM activity
 
Record each tunnel separately. Two tunnels on one agent can expose different services and have different lifetimes.
 
| Evidence           | What to record                                                              |
|--------------------|-----------------------------------------------------------------------------|
| ngrok agent        | Tunnel name, public endpoint, local port, owner and start/stop times        |
| Azure Activity Log | VM, Run Command caller, timestamp, result and correlation ID                |
| VM logs            | Process owner, parent process and outbound connections around the same time |
| Managed identity   | Identity assigned to the VM and any recorded sign-ins or resource access    |
 
Keep the Azure caller, guest OS account and managed identity separate in the timeline. A successful Run Command event alone does not establish that a Sliver session opened or that anyone used the VM's identity.
 
### CLI — check the agent and list active tunnels
 
Run on the agent host with the local inspection API enabled. Adjust the address if the agent uses a different port.
 
```bash
ngrok version
ngrok config check
curl -fsS http://127.0.0.1:4040/api/tunnels |
  jq -r '.tunnels[] | [.name, .public_url, .config.addr] | @tsv'
```
 
Each row shows the tunnel name, public URL and local destination. An unreachable API means the check failed. It does not confirm teardown.
 
### CLI — review the VM identity and activity
 
Use an authorized Azure CLI session. Replace the two example names and verify the active subscription first.
 
```bash
az account show --query '{subscription:name, tenant:tenantId}' -o table
RG='example-rg'
VM='example-vm'
az vm show -g "$RG" -n "$VM" --query identity -o json
```
 
To review a saved Azure Activity Log JSON export, use the following filter. It accepts an array or a response with a `value` array.
 
```bash
jq -r '
  (if type == "array" then . else .value end)[] |
  select((.operationName.value // "") | test("/runcommands?/"; "i")) |
  [.eventTimestamp, .resourceId, .caller, .status.value, .correlationId] | @tsv
' activity.json
```
 
Check the resource ID against the VM and group above. Match events by correlation ID to distinguish a started operation from its final result.
 
### Local checks on Linux
 
```bash
date -u '+%Y-%m-%dT%H:%M:%SZ'       # UTC timestamp for the timeline
pgrep -x ngrok || echo 'No local ngrok process found'
ss -ltnp '( sport = :9000 or sport = :9001 )'
```
 
Run these checks on the agent host before and after cleanup. A listener can remain after its tunnel closes. Confirm both endpoints are offline in ngrok and check for any remaining lab processes. Keep passwords, tokens and session secrets out of screenshots and logs.
 
## Related
 
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#VM Run Command|Azure VM Run Command]]
- [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Azure permissions|Azure permissions]]
- [[OSCP/07-Pivoting/README]]
- [[OSCP/Reference/00-Study-Topics|Study topics]]
 
