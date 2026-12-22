# szu-srun-keepalive

深圳大学（SZU）校园网（深澜 SRun v2，`net.szu.edu.cn`）轻量级静默保活守护脚本。

设计目标是**平时零门户请求、与代理 TUN/Fake-IP 长期和平共处、拒绝硬编码脆弱假设，并在僵死会话（假在线）和休眠唤醒场景下安全自愈**。

## 核心特性

- **零门户轮询，不触发限流**：平时在线检测完全不访问 `net.szu.edu.cn`，仅绑定物理网卡源 IPv4 直连国内高可用公网 DoH TLS 端点（阿里 `223.5.5.5` / `223.6.6.6`、腾讯 `1.12.12.12`）完成 TCP 建连与完整 TLS 证书域名校验，**不用百度搜索页探测**（避免验证码风控误判），也不受 IPv6 免费通道导致的“能开国内站但 IPv4 已断”假在线迷惑。
- **彻底绕开代理 / TUN / Fake-IP**：
  - 网卡名 + 虚拟网段双重过滤（自动屏蔽 `Clash`、`Mihomo`、`YueLink`、`Wintun`、`Sing-box`、`VMware`、`WSL`、`Docker` 等虚拟接口及 `198.18.0.0/15` 等虚拟网段），有线物理网卡优先。
  - 三层动态门户解析：系统 DNS → 读取物理网卡自身 DHCP/静态 DNS 并绑定物理网卡直发 **UDP 53** 查询 → 兜底 IP（全程保留 `Host`、TLS `SNI` 与证书校验，绝不降级 `verify=False`）。
- **去硬编码动态发现**：
  - 仅在确认断网、准备认证时动态发现当前楼栋 / 宿舍 / `SZU_WLAN` 的 `ac_id`（优先 Captive Portal 30x 跳转，其次门户入口页自动跟随，最后回退默认值）。
  - 门户地址、外网 TLS 探针、登录最小间隔、僵死自愈阈值与冷却时间均支持在 `config.json` 中自定义覆盖。
- **僵死会话（假在线）保守自愈**：
  - 当底层网关清表但认证服务器残留旧记录时，重复登录会反复返回 `ip_already_online_error` 且外网仍不通。
  - 脚本仅在**连续 5 次**命中 `ip_already_online_error` 且 IPv4 仍不通时，按深大官方 `Portal.js`（`MacAuth=true`）调用 `/cgi-bin/rad_user_dm`（带 `unbind=1` 与 SHA-1 签名；失败回退 `srun_portal?action=logout`）清掉僵尸会话，等待 5 秒后重新登录，并带 **30 分钟主动注销冷却**。
- **完整深澜错误码分级护栏**：
  - 登录密码哈希采用与深大官方 `Portal.js`（`blueimp-md5 v2.10.0`）字节一致的 **HMAC-MD5**。
  - 严格识别并分级熔断：`speed_limit` / `E2532`（冷却 10 分 15 秒）、`E2534`（冷却 5 分 15 秒）、`E2620` 在线设备超限（冷却 15 分钟）、账密错误 / 欠费 / 锁号（熔断 1 小时）。
  - 登录/注销等有副作用请求默认禁止盲目重试；仅只读接口（`get_challenge`、`rad_user_info`）在明确建连失败（`ConnectTimeout` / `NewConnectionError`）时切兜底 IP 重试一次，遇到 `ProtocolError` / `RemoteDisconnected` / `ReadTimeout` 绝不重复提交。
  - 状态护栏采用 **Fail-Closed** 设计：`state.json` 损坏或写盘失败时自动进入保守冷却并结合进程内存兜底，绝不退回“首次运行”绕过限流。
  - 退避带随机抖动（Jitter）。
- **休眠唤醒即检 & 凭据隐私保护**：
  - 2 秒分片睡眠自动识别系统休眠唤醒墙钟跳变，开盖后立即复检网络。
  - 异常日志自动剥离 URL 查询参数与凭据/签名字段，防止敏感信息写入日志。
  - 支持零外部依赖的 **Windows DPAPI** 密码加密（`--protect-config`），仅当前 Windows 用户可在本机解密。

## 快速开始

### 1. 环境准备

需要 Python 3.10+：

```bash
pip install -r requirements.txt
```

### 2. 配置账号

复制示例配置文件为 `config.json`（已被 `.gitignore` 忽略，切勿提交到仓库）：

```powershell
Copy-Item config.example.json config.json
```

编辑 `config.json` 填入校园网账号与密码：

```json
{
  "username": "你的校园网账号",
  "password": "你的校园网密码"
}
```

（可选，推荐 Windows 用户）将 `config.json` 中的明文密码升级为当前 Windows 用户 DPAPI 密文：

```powershell
python szu_keepalive.py --protect-config
```

### 3. 手动验证

```powershell
# 查看当前物理网卡与外网 IPv4 状态（零门户请求）
python szu_keepalive.py --status

# 额外查看门户在线设备列表（请勿频繁调用）
python szu_keepalive.py --status --portal

# 单次检测（真离线时自动重连）
python szu_keepalive.py --once
```

### 4. 注册 Windows 后台静默保活（推荐）

无需管理员权限，自动探测 `pythonw.exe` 与脚本路径，登录桌面即静默运行（无黑框）+ 5 分钟看门狗：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\install_user_task.ps1
```

如需指定特定 Python 环境：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\install_user_task.ps1 -PythonwPath "C:\Path\To\pythonw.exe"
```

如需开机锁屏前自动连网（无人值守主机，需管理员权限，且此时不能使用当前用户 DPAPI 加密）：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\install_boot_task.ps1
```

一键停止并卸载计划任务：

```powershell
pwsh -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
```

## 高级配置（可选）

`config.json` 中未填写的字段全部自动采用内置安全默认值或动态发现，也可按需显式覆盖：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `portal` | `https://net.szu.edu.cn` | 深澜门户地址 |
| `portal_fallback_ip` | `172.31.63.36` | 系统 DNS 与物理网卡直连 DNS 均失败时的兜底 IP |
| `ac_id` | 自动动态发现（兜底 `12`） | 显式填写则固定使用指定 `ac_id` |
| `external_probes` | 阿里/腾讯 3 节点 DoH TLS | 自定义 IPv4 TLS 探针列表 `[["ip", 443, "sni"], ...]` |
| `min_login_gap_sec` | `180` | 两次真实登录请求的最小间隔秒数（最低 `60`） |
| `stale_logout_threshold` | `5` | 连续命中 `ip_already_online_error` 触发注销自愈的次数（最低 `2`） |
| `stale_logout_cooldown_sec` | `1800` | 两次主动注销重建的最小冷却秒数（最低 `300`） |
| `stale_relogin_wait_sec` | `5.0` | 主动注销后等待网关清表再重新登录的秒数 |

## 运行单元测试

所有单元测试均采用本地 mock，不触碰真实校园网门户：

```bash
pip install pytest
pytest -v
```

## 致谢与免责声明

- 本项目为个人维护的校园网合规保活工具，仅用于本人单机断线自动重连，严禁用于高频刷认证、共享代理绕过或任何违反校园网管理规定的用途。
- 协议与工程设计参考了深大及高校深澜开源社区的实践经验（如动态 `ac_id` 发现、物理网卡直连 DNS、DPAPI 凭据保护与异常日志脱敏等）。

## License

[MIT](LICENSE)
