<p align="center">
  <img src="Assets/logo.png" alt="TrafficLens Logo" width="72" />
</p>

<h1 align="center">TrafficLens</h1>

<p align="center">
  Local network traffic auditing, monitoring, and per-process transparent proxy utility for Windows
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <b>English</b>
</p>

---

With a proxy enabled, Windows' built-in data usage counter attributes most traffic to the proxy core process, obscuring actual per-application consumption. At the same time, many desktop and CLI tools ignore the system proxy; turning on global TUN mode just for them forces every program—even games or local tools properly matched to DIRECT—through the virtual NIC and proxy core, adding avoidable network overhead and latency.

TrafficLens breaks traffic back down by process, destination address, proxy versus direct routing, and external devices connected via hotspot or shared proxy—and lets you transparently route only selected processes or folders into a local proxy without enabling TUN. All records stay local for on-demand inspection.

![Overview](Assets/screenshots/en/overview.png)

## Traffic Monitoring & Auditing

- Supports both proxy controller API and Windows system-level (ETW) capture. Running both simultaneously triggers automatic deduplication so proxy-core and TUN traffic are not counted twice.
- Tracks external devices independently when sharing a proxy over a mobile hotspot or LAN, without merging them into local host usage.
- Supports terminating active connections directly; historical traffic can be filtered by process, domain, device, port, and outbound, with inline proxy-to-direct ratios.
- Allows watch rules on specific ports, subnets, or applications with daily quota or live rate thresholds that trigger system notifications when exceeded.
- Generates copy-ready routing rules for Clash / Mihomo, sing-box, Surge / Loon, or V2Ray / Xray directly from audit records when misrouted domains are spotted.
- Keeps all data local with anonymized export, backup, and scheduled cleanup, along with light/dark themes and system tray residency; closing to the tray releases UI resources to keep background memory usage minimal.

## Process Proxy

With TUN mode disabled in your proxy client, transparently route applications or folders that ignore the system proxy into a local SOCKS5 gateway while leaving everything else on native direct connections.

![Process Proxy](Assets/screenshots/en/process-proxy.png)

- Matches by process name, full executable path, or directory (recursively) to forward public TCP, UDP, and direct DNS traffic, with child-process inheritance enabled by default—well suited for IDEs, terminals, and CLI toolchains.
- Automatically detects the local Clash mixed port or connects to any manually specified SOCKS5 endpoint; LAN subnets and the proxy core's own upstream connections are bypassed at the driver level so local access and throughput stay unaffected.
- Organizes rules into policy groups with independent toggles and JSON import/export; when a group needs a dedicated route in Clash, assign it a custom SOCKS5 port and copy the generated `listeners` snippet directly, or leave the port blank to share the default gateway.
- Restores original process attribution for transparently relayed flows without double-counting; right-click any process in Live Traffic or Traffic Audit to add it straight into a policy group.

**Notes**

- **Prerequisites**: Requires the [Windows Packet Filter](https://github.com/wiresock/ndisapi/releases/latest) driver, Administrator privileges, and having TUN mode turned off in the proxy client. The driver is not needed if you only use traffic monitoring and auditing.
- **Coexistence with System Proxy**: With the Windows system proxy enabled, requests that honor it still go straight to the proxy port while Process Proxy catches the remaining public traffic that bypasses it; with the system proxy disabled, all public traffic from whitelisted processes goes through Process Proxy and every other program stays direct.
- **Routing Rule Matching**: Relayed connections arrive at Clash from `TrafficLens.exe`, so domain, ruleset, and IP rules work normally (domain sniffing recommended in the proxy core), whereas original process-name/path rules will not match. To bind a policy group to a specific Clash outbound, assign it a dedicated port and add a matching `listeners` entry in Clash.

## Requirements & Usage

- **OS**: Windows 10 / 11 (64-bit). Standalone executable with no external runtime dependencies.
- **Privileges**: Standard user privileges suffice for proxy traffic capture; Windows ETW capture, Process Proxy, and elevated logon autostart require Administrator privileges.
- **Usage**:
  - Launch `TrafficLens.exe` to automatically connect to the local proxy controller and begin recording. Manual endpoints and capture modes can be configured in **Settings**.
  - Common actions (filtering, adding to Process Proxy, adding watch rules, generating routing rules, locating executable directories, and closing connections) are available from the list **context menu**.
  - Shortcuts: `Ctrl+1`–`6` switch views, `Ctrl+F` focuses search, `F5` refreshes, `Space` pauses/resumes live flows, and `Esc` clears filters.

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
