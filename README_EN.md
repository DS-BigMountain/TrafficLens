<p align="center">
  <img src="Assets/logo.png" alt="TrafficLens Logo" width="72" />
</p>

<h1 align="center">TrafficLens</h1>

<p align="center">
  Local Network Traffic Auditing and IP/Port Watchlist Monitor for Windows
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <b>English</b>
</p>

---

## Overview

TrafficLens is a native Windows desktop utility for real-time network traffic observation, multi-dimensional auditing, and local historical analysis across processes, hosts, IP addresses, ports, routing rules, and outbound nodes.

## Features

- **Dual-Mode Telemetry**: Supports a Proxy API probe (automatic Clash Verge / Mihomo named-pipe discovery or manual TCP endpoint with Bearer Secret) and a driverless Windows ETW kernel network probe, selectable individually or in parallel.
- **Multi-Scope Overview & Traffic Ranking**: Switch between All, Proxy, Direct, and System ETW scopes across Today, 7D, 30D, All, and custom date ranges, with scope-aware live throughput sparklines and filterable live download/upload rankings. The details view aggregates usage per process in descending order, expands multi-host processes to show per-host and per-port details, resolves local executable icons, and supports filtering by process, host, IP, port, rule, or outbound.
- **Multi-Dimensional Audit & Live Connections**: Inspect usage shares and outbound distributions by process, host, destination IP, port, matched rule, or outbound node, alongside a filterable and sortable active connections table.
- **IP / Port Watchlist**: Includes built-in preset port rules (HTTPS, QUIC/HTTP3, HTTP, DNS, SSH, RDP, SMB, Mail, and Database) with inline enable/disable toggles, plus custom rules combining IPv4/IPv6 CIDRs, port ranges, protocols, process filters, and host filters with live rates and matched flow details.
- **Routing Rule Builder & Context Actions**: Right-click any entry to copy Clash rules, generate multi-kernel routing rules (Clash/Mihomo, sing-box, Surge/Loon, V2Ray/Xray), add a watchlist rule, or open the process executable folder.
- **Local Persistence & Tray Residency**: Stores hourly aggregates in local SQLite, supporting full-field raw traffic details CSV export by scope and date range, scheduled auto-pruning, manual date-based cleanup, system tray residency, and minimized logon autostart.

## Interface

### Overview

![Overview](Assets/screenshots/en/overview.png)

### Audit

![Audit](Assets/screenshots/en/audit.png)

### Watchlist

![Watchlist](Assets/screenshots/en/watchlist.png)

### Routing Rule Builder

![Routing Rule Builder](Assets/screenshots/en/rule-builder.png)
