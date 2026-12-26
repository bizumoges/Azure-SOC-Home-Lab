# Lab Network Configuration

The lab runs in Microsoft Azure and models a headquarters and branch office: two peered networks in two regions.

## Topology

```mermaid
flowchart LR
  subgraph DE["Germany West Central - 172.16.0.0/24"]
    SPLUNK["splunk-srv<br/>172.16.0.4"]
    DC01["dc01<br/>172.16.0.5"]
  end
  subgraph FR["France Central - 172.17.0.0/24"]
    WKS["Workstation<br/>172.17.0.4"]
    KALI["kali<br/>172.17.0.5"]
  end
  DE <-- VNet Peering --> FR
  WKS -- DNS --> DC01
  WKS -- logs --> SPLUNK
  DC01 -- logs --> SPLUNK
  KALI -- RDP attack --> WKS
```

## Hosts

| Host | OS | Private IP | Role |
|---|---|---|---|
| splunk-srv | Ubuntu 24.04 | 172.16.0.4 | SIEM (Splunk Enterprise) |
| dc01 | Windows Server | 172.16.0.5 | Domain Controller and DNS |
| Workstation | Windows | 172.17.0.4 | Domain-joined target |
| kali | Kali Linux | 172.17.0.5 | Attack simulation |

## Virtual Networks and Peering

| VNet | Region | Address range | Subnet |
|---|---|---|---|
| [name] | Germany West Central | [VNet range] | 172.16.0.0/24 |
| [name] | France Central | [VNet range] | 172.17.0.0/24 |

Peering connects the two VNets so that hosts can communicate over private IPs.

## Network Security Groups

Each VM has its own NSG with scoped inbound access.

| NSG (VM) | Rule | Source | Port / Protocol | Action | Priority |
|---|---|---|---|---|---|
| [name] | [management access] | [my IP - do not publish] | [port] | Allow | [number] |
| [name] | [rule] | [source] | [port] | Allow | [number] |

**Containment rule added during Case #001** (Workstation NSG, inbound):

| Source | Port / Protocol | Action | Priority |
|---|---|---|---|
| 172.17.0.5/32 | Any / Any | Deny | [number, lower than the Allow rules] |

## DNS

- The domain-joined workstation uses `dc01` (172.16.0.5) as its DNS server.
- Domain: `soclab.local`.
- **Issue:** tool downloads failed on the workstation because `dc01` had no DNS forwarders.
- **Fix:** added public DNS forwarders on `dc01`.

## Traffic Flows

| From | To | Port | Purpose |
|---|---|---|---|
| Workstation | splunk-srv | TCP 9997 | Log forwarding (Universal Forwarder) |
| dc01 | splunk-srv | [port] | Security log forwarding |
| Workstation | dc01 | 53 | DNS |
| kali | Workstation | TCP 3389 | RDP brute force (Part 1) |
