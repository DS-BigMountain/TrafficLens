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

TrafficLens breaks traffic back down by process, destination address, proxy versus direct routing, and external devices connected via hotspot or shared proxy—and lets you transparently route only selected processes or directories into any standard SOCKS5 proxy gateway without enabling TUN. All records stay local for on-demand inspection.

![Overview](Assets/screenshots/en/overview.png)

## Traffic Monitoring & Auditing

- Natively supports Windows system-level (ETW) capture (core-agnostic and compatible with all proxy clients) alongside standard external proxy controller APIs (compatible with Clash / Mihomo, sing-box, and other cores exposing an external controller API). Running both simultaneously triggers automatic deduplication so proxy-core and TUN traffic are not counted twice.
- Tracks external devices independently when sharing a proxy over a mobile hotspot or LAN, without merging them into local host usage.
- Live Traffic combines a unified Logs view (aggregating live core logs and historical connection traces with log-level filtering) and active connections (with manual termination); Traffic Audit provides multi-dimensional statistics across normal connections, sub-second ephemeral flows, rule rejections, and dial or relay failures, supporting stacked multi-keyword search with highlighting, proportional proxy-to-direct bars, and a second-level Connection Timeline in the detail pane.
- Allows watch rules on specific ports, subnets, or applications with daily quota or live rate thresholds that trigger system notifications when exceeded.
- Generates copy-ready routing rules for Clash / Mihomo, sing-box, Surge / Loon, or V2Ray / Xray directly from audit records when misrouted targets are spotted.
- Keeps all data local with anonymized export, backup, and scheduled cleanup, along with light/dark themes, UI scaling, and system tray residency; closing to the tray releases UI resources to reduce background memory usage.

## Process Proxy

With TUN mode disabled in your proxy client, transparently route selected applications or directories into any standard SOCKS5 proxy gateway (such as Mihomo / Clash, sing-box, Xray / V2Ray, Hysteria, or Shadowsocks local or LAN SOCKS5 inbounds) while leaving unselected programs on native direct connections.

![Process Proxy](Assets/screenshots/en/process-proxy.png)

- Matches by process name, full executable path, or directory (recursively) with both proxy and direct-exclusion rules, forwarding public TCP, UDP, and direct DNS traffic with child-process inheritance enabled by default—well suited for IDEs, terminals, and CLI toolchains.
- Works with any standard SOCKS5 gateway: automatically detects the inbound port when connected to a proxy controller API, or accepts any manually configured local or LAN SOCKS5 host, port, and authentication credentials. LAN subnets and the proxy core's own upstream connections remain direct so local access and throughput stay unaffected.
- Organizes rules into policy groups with independent toggles and JSON import/export; assign a dedicated SOCKS5 port per group to bind against multi-inbound routing in your proxy core (includes one-click copy of a common YAML listener snippet and remains compatible with custom inbound definitions in any core), or leave the port blank to share the default gateway.
- Restores original process attribution for transparently relayed flows without double-counting; right-click any process in Live Traffic or Traffic Audit to add it straight into a policy group.

**Notes**

- **Prerequisites**: Requires the [Windows Packet Filter](https://github.com/wiresock/ndisapi/releases/latest) driver, Administrator privileges, and having TUN mode turned off in the proxy client. The driver is not needed if you only use traffic monitoring and auditing.
- **Coexistence with System Proxy**: With the Windows system proxy enabled, requests that honor it still go straight to the system proxy while Process Proxy catches the remaining public traffic that bypasses it; with the system proxy disabled, all public traffic from whitelisted processes goes through Process Proxy and every other program stays direct.
- **Routing Rule Matching**: Relayed connections arrive at the proxy gateway from `TrafficLens.exe`, so domain, ruleset, and IP rules work normally (local SNI / Host sniffing is built in, and domain sniffing in the proxy core is also recommended), whereas original process-name/path rules will not match. To bind a policy group to a specific outbound policy, assign it a dedicated SOCKS5 port and configure the corresponding inbound listener and routing rule in the proxy core.

## Requirements & Usage

- **OS**: Windows 10 / 11 (64-bit). Standalone executable with no external runtime dependencies.
- **Privileges**: Standard user privileges suffice for proxy controller API capture; Windows ETW capture, Process Proxy, and elevated logon autostart require Administrator privileges.
- **Usage**:
  - Launch `TrafficLens.exe` to automatically connect to a local proxy controller API and begin recording. Manual controller endpoints or standalone Windows ETW capture mode can be configured in **Settings**.
  - Common actions (filtering, adding to Process Proxy, adding watch rules, generating routing rules, locating executable directories, and closing connections) are available from the list **context menu**.
  - Shortcuts: `Ctrl+1`–`6` switch views, `Ctrl+F` focuses search, `F5` refreshes, `Space` pauses/resumes live flows, and `Esc` clears filters.

## More Screenshots

<p align="center">
  <img src="Assets/screenshots/en/logs.png" alt="Unified Traffic Logs" />
  <br />
  <sub>Unified Logs: aggregate live proxy core logs and historical connection traces with level and multi-keyword filtering</sub>
</p>

<p align="center">
  <img src="Assets/screenshots/en/audit.png" alt="Traffic Audit" />
  <br />
  <sub>Traffic Audit: filter hierarchically by process, device, domain, outbound, and error scope while inspecting route breakdowns and connection timelines</sub>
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
