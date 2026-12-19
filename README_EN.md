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

TrafficLens is a local network traffic monitoring and auditing desktop utility for Windows, providing real-time throughput observation, multi-dimensional attribution, and persistent local statistics across processes, domains, IP addresses, ports, matched rules, and outbound policies.

## Features

- **Dual-Probe Telemetry & Deduplication**: Supports a Proxy API probe (automatic Clash Verge / Mihomo named-pipe discovery or manual TCP endpoint with Secret and WebSocket live streaming) alongside a driverless private Windows ETW kernel session, running individually or in parallel with automatic proxy-core and TUN deduplication.
- **Overview Dashboard**: Provides Total, Proxy, Direct, and System/Reject scope switching across Today, 7D, 30D, All, and custom date ranges, interactive hourly/daily stacked timeline charts with click-to-drill, an integrated 60-second live bandwidth sparkline, Top 100 application rankings, and a live active connections feed.
- **Live Traffic Workbench**: Filter active flows by transfer state, traffic type, or LAN/Hotspot remote clients, inspect client source IP and inbound protocol/port, search across all fields, pause or resume live snapshots, and close individual or per-process proxy connections directly from the context menu.
- **Multi-Dimensional Traffic Audit**: Switch traffic scopes (All, Proxy, Direct, System, Reject) directly in the audit header, aggregate and drill down across Process (Tree/Flat), Clients, Host, Dest IP, Port, Rule, and Outbound dimensions with breadcrumb filters. The main table displays inline route badges and stacked Direct/Proxy bars alongside a scrollable Forensic Inspector (with click-to-filter outbound breakdown linked to target domains/IPs) and quick actions to generate multi-kernel routing rules (including `SRC-IP-CIDR` and `IN-PORT`), add watch rules, or open executable directories.
- **IP / Port Watchlist**: Includes built-in protocol port presets and custom rules combining IPv4/IPv6 CIDRs, port ranges, protocols, process/host/outbound filters, exclusion filters, daily quota alerts, and live rate alerts, linked with historical and real-time matched flow details.
- **Local Persistence, Security & Residency**: Stores hourly records in local SQLite, supporting background streaming CSV / JSONL export (with optional host/IP anonymization), database hot backup and restore, configuration import/export, scheduled or date-based pruning, local DPAPI credential encryption, Light/Dark/System themes, system tray residency, and elevated Task Scheduler logon autostart.

## Requirements & Usage

- **Environment**: Windows 10 / Windows 11 (64-bit). Distributed as a standalone executable with no external runtime dependencies.
- **Privileges**: Proxy API monitoring works under a standard user account; Windows ETW capture and elevated logon autostart require Administrator privileges.
- **Basic Usage**:
  1. Launch `TrafficLens.exe` to auto-detect local proxy controllers and begin recording. Configure custom TCP endpoints, probe modes, or deduplication under **Settings → Probes & Dedup**.
  2. Right-click any row to drill down, generate routing rules, add a watchlist rule, open the process directory, or terminate live proxy connections.
  3. Keyboard shortcuts: `Ctrl+1`–`Ctrl+5` switch views, `Ctrl+F` focuses search, `F5` refreshes data, `Space` pauses/resumes live connections, and `Esc` clears search or drill filters.

## Interface

### Overview

![Overview](Assets/screenshots/en/overview.png)

### Audit

![Audit](Assets/screenshots/en/audit.png)

### Watchlist

![Watchlist](Assets/screenshots/en/watchlist.png)

### Routing Rule Builder

![Routing Rule Builder](Assets/screenshots/en/rule-builder.png)
