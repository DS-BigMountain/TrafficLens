<p align="center">
  <img src="Assets/logo.png" alt="TrafficLens Logo" width="72" />
</p>

<h1 align="center">TrafficLens</h1>

<p align="center">
  Windows 桌面端本地网络流量审计与 IP/端口定向监控工具
</p>

<p align="center">
  <b>简体中文</b> · <a href="README_EN.md">English</a>
</p>

---

## 简介

TrafficLens 是一款面向 Windows 平台的原生桌面网络流量统计与审计工具，用于对本机进程、目标主机、IP、端口、命中规则及出站节点的流量消耗进行实时观测与本地持久化分析。

## 主要功能

- **双模式流量采集**：支持代理控制接口探针（自动发现 Clash Verge / Mihomo 命名管道，或手动指定 TCP 主机、端口与 Secret）以及免驱动 Windows ETW 内核网络探针，支持单模式与双探针并行。
- **多口径概览与流量消耗排行**：支持全部流量、代理流量、直连流量与系统 ETW 口径切换，提供今日 / 7 天 / 30 天 / 全部及自定义日期范围统计、分口径实时吞吐波形，以及带独立筛选框的实时下载/上传排行；综合明细视图按进程汇总并按使用量降序展示，多目标主机进程支持展开查看主机与端口明细，支持本地进程图标识别与多字段搜索筛选（进程、主机、IP、端口、规则、出站）。
- **多维审计与实时连接**：支持按进程、域名、目标 IP、端口、命中规则、出站节点六个维度分析流量占比与出站分布，并提供实时活跃连接检索与排序。
- **IP / 端口定向监控**：内置常用端口预设规则（HTTPS、QUIC/HTTP3、HTTP、DNS、SSH、RDP、SMB、邮件及数据库端口），支持直接勾选启停，并支持自定义 IPv4/IPv6 CIDR、端口范围、协议、进程与域名复合规则，实时展示活跃连接、当前速率、周期累计与命中明细。
- **分流规则生成与快捷操作**：右键数据行支持一键复制 Clash 规则、打开多内核规则生成器（Clash/Mihomo、sing-box、Surge/Loon、V2Ray/Xray）、快速加入定向监控及定位进程所在目录。
- **本地存储与后台常驻**：以小时粒度将统计记录存储于本地 SQLite 数据库，支持按口径与时间范围导出全字段原始数据明细 CSV、按留存天数自动清理、按指定日期手动清理、系统托盘常驻及开机静默启动。

## 界面预览

### 概览

![概览](Assets/screenshots/zh/overview.png)

### 多维审计

![多维审计](Assets/screenshots/zh/audit.png)

### 定向监控

![定向监控](Assets/screenshots/zh/watchlist.png)

### 代理分流规则生成

![分流规则生成](Assets/screenshots/zh/rule-builder.png)
