# SZU SRun KeepAlive — 深圳大学校园网自动登录与断网重连保活工具

[![Tests](https://github.com/laixian805-tech/szu-srun-keepalive/actions/workflows/test.yml/badge.svg)](https://github.com/laixian805-tech/szu-srun-keepalive/actions/workflows/test.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)](#快速上手)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

面向 **深圳大学（SZU）深澜 SRun 校园网（`net.szu.edu.cn` / `SZU_WLAN`）** 的轻量级断网重连与静默保活脚本，也适用于其他采用同款深澜 SRun v2 认证系统的高校校园网。

平时放在后台几乎零感知、零打扰，专治实验室主机远程断连、笔记本休眠掉线、开代理 TUN 模式下普通重连脚本失效，以及校园网“假在线”等日常痛点。

---

## 为什么写这个工具？

在深大教学区、实验室、图书馆和宿舍长期挂机、跑实验、开远程桌面时，经常会遇到几个特别折磨人的问题：

| 常见痛点 | 传统脚本为什么容易翻车 | 本工具的解决方式 |
|---|---|---|
| **开了 Clash / Mihomo / 代理 TUN 模式，重连脚本失效** | 代理劫持了 DNS（返回 `198.18.x.x` Fake-IP）和全局路由，脚本误以为有网，或者连不到认证门户 | 绑定物理网卡源 IPv4 直连探测，自动屏蔽常见虚拟/TUN 网卡，并直接读取物理网卡的校园 DHCP DNS 解析门户 |
| **能打开百度，但 SSH / 代理 / 大部分应用全断（假在线）** | 深大 IPv6 免费畅通，IPv4 断了浏览器仍能秒开百度；或者底层网关清表但门户仍显示“已在线”（`ip_already_online_error`），重复点登录永远没用 | 只测纯 IPv4 连通性（不受 IPv6 迷惑）；连续 5 次遇到“已在线但 IPv4 不通”时，自动调用官方 DM 下线接口清掉僵尸会话再重连 |
| **定时轮询门户，被提示“认证太频繁”限流 10 分钟** | `crontab` 每分钟硬刷登录，或用百度搜索页探测触发验证码风控导致误判断网反复重登 | 平时在线**零门户请求**，仅用公网多节点 DoH TLS 证书校验判活；内置 3 分钟最小登录间隔、退避抖动与完整错误码分级冷却 |
| **从教学楼换到宿舍，或换连 `SZU_WLAN` 后登录失败** | 很多脚本把 `ac_id` 和门户 IP 写死，换区域就报错 | 仅在断网准备登录时动态探测当前区域的 `ac_id`（兼容 Captive Portal 跳转与门户入口页），无需手动抓包改参数 |
| **笔记本合盖休眠醒来，要等很久才恢复网络** | 固定长 `sleep` 醒来还要等完剩余周期 | 分片休眠自动感知系统唤醒时间跳变，开盖后等待网卡稳定即刻复检 |
| **后台黑框碍眼，或者明文日志泄露账号密码** | `python.exe` 弹窗常驻；报错日志把完整请求 URL 落盘 | Windows 下通过 `pythonw.exe` 无黑框静默运行；日志自动脱敏 URL 参数与凭据字段，并可选开启 Windows DPAPI 加密存密码 |

---

## 适用范围

- **适用**：深圳大学接入新版深澜认证（`https://net.szu.edu.cn`）的全部有线与无线环境，包括教学办公区、实验室、图书馆、`SZU_WLAN` 以及已接入深澜认证的宿舍楼；其他高校同版本深澜 SRun v2 校园网也可通过修改 `config.json` 中的 `portal` 地址使用。
- **不适用**：如果你的宿舍楼目前仍走旧版运营商 `ePortal`（如 `172.30.255.42:801`），本项目暂不覆盖该协议。

---

## 快速上手

### 1. 下载代码并安装依赖

需要 **Python 3.10+**，仅依赖 `requests` 和 `psutil` 两个常用库：

```bash
git clone https://github.com/laixian805-tech/szu-srun-keepalive.git
cd szu-srun-keepalive
pip install -r requirements.txt
```

### 2. 填写校园网账号

复制示例文件为 `config.json`（已加入 `.gitignore`，不会误提交）：

```powershell
# Windows PowerShell
Copy-Item config.example.json config.json
```

```bash
# Linux / macOS
cp config.example.json config.json
```

打开 `config.json`，填入自己的校园网账号和密码（深大校园网其他参数保持默认即可，会自动动态发现）：

```json
{
  "username": "你的校园网账号",
  "password": "你的校园网密码"
}
```

> **可选（Windows 安全加固）**：如果不希望密码明文保存在 `config.json`，可以运行一次以下命令，脚本会调用 Windows 原生 DPAPI 将密码加密绑定到当前 Windows 用户（零额外依赖）：
> ```powershell
> python szu_keepalive.py --protect-config
> ```

### 3. 先手动测一下

```bash
# 查看当前物理网卡与外网 IPv4 状态（零门户请求）
python szu_keepalive.py --status

# 顺便查看门户当前在线设备列表（按需查看，不要频繁执行）
python szu_keepalive.py --status --portal

# 手动跑一次检测（如果已断网会自动完成重连）
python szu_keepalive.py --once
```

看到类似输出说明环境已就绪：

```text
[status] 外网=通(dns.alidns.com(223.5.5.5)) 网卡=以太网 本机IP=172.31.x.x 门户TCP=可达
```

---

## 设置后台开机自启

### Windows（推荐，无黑框静默运行）

**方式一：桌面用户级开机自启（无需管理员权限，个人电脑推荐）**

登录 Windows 桌面后自动在后台静默运行，附带 5 分钟看门狗自动拉起，内核级文件锁保证永不多开：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\install_user_task.ps1
```

如果电脑装了多个 Python（如 Anaconda / Miniconda / 官方 Python），也可以手动指定 `pythonw.exe` 路径：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\install_user_task.ps1 -PythonwPath "C:\Path\To\pythonw.exe"
```

**方式二：开机锁屏前自动连网（适合无人值守实验室主机，需管理员权限）**

电脑重启停在锁屏界面也能自动连上校园网，方便向日葵 / ToDesk / SSH 远程接入：

```powershell
# 请以管理员身份运行 PowerShell
pwsh -ExecutionPolicy Bypass -File .\scripts\install_boot_task.ps1
```

> 注意：`SYSTEM` 账户无法解密当前用户 DPAPI 密文。如果你打算用锁屏前 `SYSTEM` 任务，请不要对 `config.json` 执行 `--protect-config`。

**一键停止并卸载计划任务：**

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
```

### Linux / macOS 后台运行

脚本已做跨平台兼容，可以直接后台常驻运行（也可配合 `systemd --user` 或 `launchd` 管理）：

```bash
nohup python3 szu_keepalive.py --daemon --interval 60 >/dev/null 2>&1 &
```

---

## 进阶配置（可选）

所有核心参数都支持在 `config.json` 中自定义，**不填则全部走经过验证的默认值或自动动态发现**：

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `portal` | `https://net.szu.edu.cn` | 深澜门户地址（其他高校改这里即可） |
| `portal_fallback_ip` | `172.31.63.36` | 系统 DNS 与物理网卡直连 DNS 均不可用时的兜底 IP |
| `ac_id` | 自动动态发现（兜底 `12`） | 手动填写则固定使用该 `ac_id`，不填则每次断网自动探测 |
| `external_probes` | 阿里 / 腾讯 3 节点 IPv4 DoH TLS | 自定义公网 TLS 探针，格式 `[["223.5.5.5", 443, "dns.alidns.com"], ...]` |
| `min_login_gap_sec` | `180` | 两次真实认证请求的最小间隔秒数（防频控，最低 `60`） |
| `stale_logout_threshold` | `5` | 连续命中 `ip_already_online_error` 且外网仍不通多少次后自动注销重建（最低 `2`） |
| `stale_logout_cooldown_sec` | `1800` | 两次主动注销重建的最小冷却秒数（默认 30 分钟，最低 `300`） |
| `stale_relogin_wait_sec` | `5.0` | 主动注销后等待网关清表再重新登录的秒数 |

---

## 常见问题（FAQ）

**1. 浏览器能打开百度，为什么脚本日志里还在报外网已断？**
因为深大校园网 IPv6 是免费的，IPv4 断开时浏览器会自动切到 IPv6 打开百度、B 站等国内大站，但很多科研工具、SSH 和纯 IPv4 代理节点都会挂掉。本脚本专门检测 IPv4 真实连通性，并在连续 5 次遇到门户返回 `ip_already_online_error`（假在线）时自动注销重建。

**2. 会不会因为后台保活导致校园网限流或封号？**
不会。正常在线期间脚本**完全不向 `net.szu.edu.cn` 发任何请求**；只有在连续两次 IPv4 TLS 探针均不通时才会触发认证，并且内置了以下保护：
- 两次登录强制间隔 ≥ 180 秒，失败退避带随机抖动；
- 识别 `speed_limit_error` / `E2532` 自动冷却 10 分 15 秒；
- 识别 `E2534`（代理风控）自动冷却 5 分 15 秒；
- 识别 `E2620`（在线设备数超限）自动冷却 15 分钟并提示下线多余设备；
- 识别账密错误 / 欠费 / 锁号（`E2531`/`E2533`/`E2553`/`E2606`/`E2616`/`E2901`）直接熔断 1 小时；
- 变更类请求（登录 / 注销）绝不在服务端断连或超时后盲目重发；状态文件损坏或不可写时自动进入保守冷却。

**3. 怎么看脚本有没有在正常工作？**
- 随时运行 `python szu_keepalive.py --status`；
- 查看同目录下的 `state.json`（当前在线状态与最近探针）和 `szu_keepalive.log`（超过 1 MB 自动轮转，不会撑爆硬盘）。

---

## 开发与测试

项目自带 25 条全离线单元测试（全 mock，运行不会触碰真实校园网门户）：

```bash
pip install pytest
pytest -v
```

---

## 免责声明

本项目仅用于个人单机在校园网环境下的合规断线重连与保活，请遵守学校校园网管理规定，勿用于高频刷认证、违规共享代理或其他不当用途。

如果这个工具帮到了你，欢迎点个 Star 或提 Issue 反馈你在不同楼栋 / 校区遇到的问题。

## License

[MIT](LICENSE)
