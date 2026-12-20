<p align="center">
  <img src="Assets/logo.png" alt="TrafficLens Logo" width="72" />
</p>

<h1 align="center">TrafficLens</h1>

<p align="center">
  Windows 本地流量审计与监控工具
</p>

<p align="center">
  <b>简体中文</b> · <a href="README_EN.md">English</a>
</p>

---

启用代理后，Windows 自带的流量统计会将绝大部分流量归并到代理内核进程，无法反映各应用的实际用量。

TrafficLens 将这部分流量重新拆解，记录具体进程、访问地址、代理与直连去向，以及接入本机热点的其他设备流量。所有数据保存在本地，随时可查。

![总览界面](Assets/screenshots/zh/overview.png)

## 主要功能

- 支持代理接口与 Windows 系统级（ETW）采集。两者同时开启时自动去重，避免代理内核和 TUN 流量重复统计。
- 启用热点或局域网共享代理时，外部接入设备各自独立统计，不与本机流量合并。
- 实时连接支持手动中断；历史流量可按进程、域名、设备、端口及节点筛选，同时标明代理与直连的流量占比。
- 可对指定端口、网段或应用程序添加监控规则，设定单日流量上限或速率阈值，超限时触发系统通知。
- 发现分流异常的域名时，可直接依据记录生成 Clash / Mihomo、sing-box、Surge / Loon 或 V2Ray / Xray 规则，复制后写入配置文件。
- 全部记录留存在本地，支持脱敏导出、备份与定时清理，同时提供深浅主题和系统托盘常驻；退至托盘后自动释放界面资源，后台内存占用极低。

## 运行与使用

- **系统**：Windows 10 / 11（64 位），独立可执行文件，不依赖额外运行库。
- **权限**：仅采集代理流量时普通用户权限即可；启用 ETW 系统级采集或高权限开机自启时，需以管理员身份运行。
- **操作**：
  - 启动 `TrafficLens.exe` 后自动连接本地代理控制接口并开始记录；如需手动指定接口地址或切换采集模式，可在「系统设置」中调整。
  - 筛选、添加监控、生成规则、定位目录及断开连接等常用操作，均集中在列表的**右键菜单**中。
  - 快捷键：`Ctrl+1`–`5` 切换页面，`Ctrl+F` 搜索，`F5` 刷新，`Space` 暂停实时列表，`Esc` 清除筛选。

## 更多界面

<p align="center">
  <img src="Assets/screenshots/zh/audit.png" alt="流量审计" />
  <br />
  <sub>流量审计：按进程、设备、域名及节点逐层筛选，对照查看分流去向</sub>
</p>

<p align="center">
  <img src="Assets/screenshots/zh/watchlist.png" alt="监控规则" />
  <br />
  <sub>监控规则：对指定网段、端口或程序设定配额与速率告警，并查看命中明细</sub>
</p>

<p align="center">
  <img src="Assets/screenshots/zh/rule-builder.png" alt="分流规则生成" width="460" />
  <br />
  <sub>规则生成：针对路由异常的目标，按所选代理内核生成并复制分流规则</sub>
</p>
