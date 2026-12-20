<p align="center">
  <img src="Assets/logo.png" alt="TrafficLens Logo" width="72" />
</p>

<h1 align="center">TrafficLens</h1>

<p align="center">
  Local network traffic auditing and monitoring utility for Windows
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <b>English</b>
</p>

---

With a proxy enabled, Windows' built-in data usage counter attributes most traffic to the proxy core process, obscuring actual per-application consumption.

TrafficLens breaks that traffic back down by process, destination address, proxy versus direct routing, and external devices connected via hotspot or shared proxy. All records stay local for on-demand inspection.

![Overview](Assets/screenshots/en/overview.png)

## Features

- Supports both proxy controller API and Windows system-level (ETW) capture. Running both simultaneously triggers automatic deduplication so proxy-core and TUN traffic are not counted twice.
- Tracks external devices independently when sharing a proxy over a mobile hotspot or LAN, without merging them into local host usage.
- Supports terminating active connections directly; historical traffic can be filtered by process, domain, device, port, and outbound, with inline proxy-to-direct ratios.
- Allows watch rules on specific ports, subnets, or applications with daily quota or live rate thresholds that trigger system notifications when exceeded.
- Generates copy-ready routing rules for Clash / Mihomo, sing-box, Surge / Loon, or V2Ray / Xray directly from audit records when misrouted domains are spotted.
- Keeps all data local with anonymized export, backup, and scheduled cleanup, along with light/dark themes and system tray residency; closing to the tray releases UI resources to keep background memory usage minimal.

## Requirements & Usage

- **OS**: Windows 10 / 11 (64-bit). Standalone executable with no external runtime dependencies.
- **Privileges**: Standard user privileges suffice for proxy traffic capture; Windows ETW capture and elevated logon autostart require Administrator privileges.
- **Usage**:
  - Launch `TrafficLens.exe` to automatically connect to the local proxy controller and begin recording. Manual endpoints and capture modes can be configured in **Settings**.
  - Common actions (filtering, adding watch rules, generating routing rules, locating executable directories, and closing connections) are available from the list **context menu**.
  - Shortcuts: `Ctrl+1`–`5` switch views, `Ctrl+F` focuses search, `F5` refreshes, `Space` pauses/resumes live flows, and `Esc` clears filters.

## More Screenshots

<p align="center">
  <img src="Assets/screenshots/en/audit.png" alt="Traffic Audit" />
  <br />
  <sub>Traffic Audit: filter hierarchically by process, device, domain, and outbound while inspecting route breakdowns side by side</sub>
</p>

<p align="center">
  <img src="Assets/screenshots/en/watchlist.png" alt="Watchlist" />
  <br />
  <sub>Watchlist: configure quota and rate alerts for target subnets, ports, or applications, with matched flow details below</sub>
</p>

<p align="center">
  <img src="Assets/screenshots/en/rule-builder.png" alt="Routing Rule Builder" width="460" />
  <br />
  <sub>Rule Builder: generate and copy routing rules for the selected proxy core from any misrouted target</sub>
</p>
