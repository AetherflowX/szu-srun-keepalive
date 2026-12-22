#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
深圳大学校园网 (深澜 srun v2) 静默保活脚本 v3
=============================================
核心架构（零门户轮询、零硬编码、抗限流、僵死自愈、睡眠唤醒即检）:
  1. 平时在线检测完全不碰 net.szu.edu.cn:
     绑定物理网卡源 IPv4 直连国内高可用公网 DoH TLS 端点（阿里/腾讯多节点）
     并做完整证书域名校验 (dns.alidns.com / doh.pub)。
     - 门户请求数 = 0 次/小时，绝不触发 speed_limit_error；
     - 绝不用百度搜索页探测，彻底免疫验证码风控页误判；
     - 直连公网真实 IPv4，免疫 IPv6 假在线、Mihomo/YueLink TUN 与 Fake-IP (198.18.x.x)；
     - 完整 TLS 证书校验，校园网断网劫持/302 重定向绝对骗不过它。
  2. 彻底去硬编码（仅在确认真断网、准备认证时动态发现）:
     - 门户 IP 解析：系统 DNS -> 物理网卡真实 DHCP DNS 直连 UDP 53（绕开代理 Fake-IP）-> 兜底 IP；
     - ac_id 发现：优先从 Captive Portal 30x 跳转或门户入口页动态提取，适配教学楼/宿舍/SZU_WLAN；
     - 所有阈值、探针、门户地址均支持在 config.json 中按需覆盖。
  3. 仅当公网 IPv4 TLS 多端点均不可达且门户可达时，才请求门户认证：
     - 密码哈希对齐深大官方 Portal.js 的真 HMAC-MD5 (key=challenge, msg=password)；
     - 登录参数对齐官方 Portal.js (os="Windows 10", name="Windows")；
     - 平时绝不主动 logout；仅当连续 5 次命中 ip_already_online_error 且 IPv4 仍不通（僵死会话）时，
       按官方 MacAuth=true 调用 /cgi-bin/rad_user_dm（失败回退 action=logout）清理后重连（带 30 分钟冷却）；
     - 完整错误码分级熔断：speed_limit/E2532 (10m15s)、E2534 代理封禁 (5m15s)、
       E2620 设备数超限 (15m)、密码错误/欠费/锁号 (1h)；
     - 仅在建连失败时切兜底 IP 重试，读超时/解析异常绝不重发变更请求；
     - 异常日志自动脱敏 URL query 参数，杜绝凭据/签名落盘。
  4. 严格物理网卡筛选（网卡名 + 虚拟 IP 段双重隔离）+ 内核单实例锁 + 睡眠唤醒即时复检
     + 可选 Windows DPAPI 密码加密 (--protect-config)。

用法:
  python szu_keepalive.py --status           # 查看物理网卡与外网连通状态（默认零门户请求）
  python szu_keepalive.py --status --portal  # 同时查询一次门户设备明细（注意勿频繁运行）
  python szu_keepalive.py --once             # 执行一次外网检测，真离线才登录
  python szu_keepalive.py --daemon           # 后台常驻，每 60 秒外网轻检，掉线自动抢回
  python szu_keepalive.py --boot-wait        # 开机等待网卡就绪后检测登录并常驻
  python szu_keepalive.py --protect-config   # 将 config.json 明文密码转为当前 Windows 用户 DPAPI 加密存储
"""

import argparse
import base64
import ctypes
import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import random
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import psutil
import requests
import urllib3
from requests.adapters import HTTPAdapter

if os.name == "nt":
    import ctypes.wintypes
    import msvcrt
    import winreg

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
LOG_PATH = os.path.join(BASE_DIR, "szu_keepalive.log")
STATE_PATH = os.path.join(BASE_DIR, "state.json")
LOCK_PATH = os.path.join(BASE_DIR, ".keepalive.lock")

DEFAULT_PORTAL = "https://net.szu.edu.cn"
DEFAULT_PORTAL_FALLBACK_IP = "172.31.63.36"
DEFAULT_AC_ID = 12
CALLBACK = "cb"
ENC_VER = "srun_bx1"
SRUN_N = 200
SRUN_TYPE = 1
TIMEOUT = 6
LOG_MAX_BYTES = 1 * 1024 * 1024

# 门户防限流/防锁号护栏默认值（均可在 config.json 中覆盖）
RATE_LIMIT_COOLDOWN_SEC = 615       # speed_limit_error / E2532 严格冷却 10 分 15 秒
PROXY_BAN_COOLDOWN_SEC = 315        # E2534 (代理行为临时禁用) 冷却 5 分 15 秒
DEVICE_LIMIT_COOLDOWN_SEC = 900     # E2620 (在线设备数已达上限) 冷却 15 分钟
AUTH_FATAL_COOLDOWN_SEC = 3600      # 密码错误/欠费/账号锁定时熔断 1 小时
MIN_LOGIN_GAP_SEC = 180             # 两次真实登录请求至少间隔 3 分钟
STALE_ONLINE_LOGOUT_THRESHOLD = 5   # 连续 5 次命中 ip_already_online_error 且 IPv4 仍不通，触发一次注销重建
STALE_LOGOUT_COOLDOWN_SEC = 1800    # 主动注销重建至少间隔 30 分钟
STALE_RELOGIN_WAIT_SEC = 5.0        # 主动注销后等待门户/网关清表再重新登录的间隔秒数
STATE_CORRUPT_COOLDOWN_SEC = 180    # state.json 损坏或无法写入时的保守冷却秒数（防绕过限流）
WAKE_JUMP_THRESHOLD_SEC = 15.0      # 2s 分片睡眠期间墙钟跳变超过 15s 判定为休眠唤醒
STATE_SCHEMA_VERSION = 3

# 默认零门户消耗的外网 IPv4 TLS 探针（绑定物理网卡源 IP 直连，绕开 Fake-IP、TUN 与 IPv6）
DEFAULT_EXTERNAL_TLS_PROBES: Tuple[Tuple[str, int, str], ...] = (
    ("223.5.5.5", 443, "dns.alidns.com"),   # 阿里公共 DNS DoH 主节点
    ("1.12.12.12", 443, "doh.pub"),         # 腾讯 DNSPod DoH 主节点
    ("223.6.6.6", 443, "dns.alidns.com"),   # 阿里公共 DNS DoH 备节点
)
# 兼容外部引用旧常量名
EXTERNAL_TLS_PROBES = DEFAULT_EXTERNAL_TLS_PROBES

# 仅在断网后用于动态发现当前楼栋/无线 Captive Portal ac_id 的无验证码 HTTP 端点
CAPTIVE_PROBE_URL = "http://www.msftconnecttest.com/connecttest.txt"

# 官方门户自定义 base64 字母表
SRUN_ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
MASK32 = 0xFFFFFFFF

_VIRTUAL_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "198.18.0.0/15",   # Mihomo/Clash/YueLink Fake-IP & TUN
        "100.64.0.0/10",   # CGNAT / Tailscale
        "169.254.0.0/16",  # Link-local
        "127.0.0.0/8",     # Loopback
    )
)

_CAMPUS_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "172.16.0.0/12",
        "10.0.0.0/8",
    )
)

_PRIVATE_DNS_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )
)

_VIRTUAL_IF_KEYWORDS = (
    "mihomo", "clash", "meta", "yuelink", "wintun", "sing-box", "oray",
    "tun", "tap", "vmware", "vethernet",
    "hyper-v", "docker", "wsl", "npcap", "loopback", "securelink",
    "bluetooth", "蓝牙", "tailscale", "zerotier", "wireguard",
    "vpn", "proxy", "virtualbox", "vbox", "miniport", "lingjing",
    "本地连接*",
)

_WIRELESS_IF_KEYWORDS = ("wlan", "wi-fi", "wifi", "无线")

_stop_requested = False

# 进程内存级护栏兜底：即使 state.json 临时损坏或写盘失败，守护进程内仍强制遵守冷却与登录间隔
_MEM_GUARD: Dict[str, float] = {
    "cooldown_until": 0.0,
    "last_login_ts": 0.0,
    "last_logout_ts": 0.0,
}


def _handle_signal(signum, frame) -> None:
    global _stop_requested
    _stop_requested = True


# ---------------- 日志、脱敏与状态 ----------------
def _sanitize_error(msg: object) -> str:
    """脱敏异常文本与调试响应中的 URL 查询参数及凭据/签名字段，防止敏感信息写入日志。"""
    text = str(msg or "")
    # 1. 剥离 http(s)://... 或 /cgi-bin/... 后面的 ?query 参数
    text = re.sub(r"((?:https?://[^\s'\"<>]+|/cgi-bin/[^\s'\"<>]+))\?[^\s'\"<>)]*", r"\1?<redacted>", text)
    # 2. 剥离 URL/文本中的 key=value 敏感键值对
    text = re.sub(
        r"(?i)\b(password|user_password|pwd|username|user_account|info|chksum|sign|challenge|token)=([^&\s'\"<>),}]+)",
        r"\1=<redacted>",
        text,
    )
    # 3. 剥离 JSON 响应（如 --debug 日志）中的敏感字符串字段
    text = re.sub(
        r'(?i)("(?:password|user_password|pwd|username|user_account|user_name|real_name|info|chksum|sign|challenge|token)"\s*:\s*)"[^"]*"',
        r'\1"<redacted>"',
        text,
    )
    return text


def _rotate_log_if_needed() -> None:
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > LOG_MAX_BYTES:
            os.replace(LOG_PATH, LOG_PATH + ".1")
    except OSError:
        pass


def log(msg: str) -> None:
    safe_msg = _sanitize_error(msg)
    line = f"[{datetime.datetime.now():%Y-%m-%d %H:%M:%S}] {safe_msg}"
    try:
        print(line, flush=True)
    except Exception:
        pass
    try:
        _rotate_log_if_needed()
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def _safe_int(val, default: int = 0) -> int:
    try:
        return int(val) if val not in (None, "") else default
    except (TypeError, ValueError):
        return default


def _safe_float(val, default: float = 0.0) -> float:
    try:
        return float(val) if val not in (None, "") else default
    except (TypeError, ValueError):
        return default


def load_state_checked() -> Tuple[dict, Optional[str]]:
    """区分“文件不存在（首次运行）”与“文件损坏/不可读（需进入保守冷却，防绕过护栏）”。"""
    if not os.path.exists(STATE_PATH):
        return {}, None
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}, "state.json 根节点不是有效 JSON 对象"
        return data, None
    except Exception as e:
        return {}, f"读取 state.json 失败: {_sanitize_error(e)}"


def load_state() -> dict:
    data, _ = load_state_checked()
    return data


def write_state(data: dict) -> bool:
    """原子写入 state.json，返回是否成功；同时刷新内存级护栏兜底。"""
    payload = dict(data)
    payload["version"] = STATE_SCHEMA_VERSION
    _MEM_GUARD["cooldown_until"] = max(_MEM_GUARD["cooldown_until"], _safe_float(payload.get("cooldown_until"), 0.0))
    _MEM_GUARD["last_login_ts"] = max(_MEM_GUARD["last_login_ts"], _safe_float(payload.get("last_login_ts"), 0.0))
    _MEM_GUARD["last_logout_ts"] = max(_MEM_GUARD["last_logout_ts"], _safe_float(payload.get("last_logout_ts"), 0.0))

    tmp = f"{STATE_PATH}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        os.replace(tmp, STATE_PATH)
        return True
    except OSError as e:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        log(f"[error] 写入 state.json 失败: {e}")
        return False


# ---------------- Windows DPAPI 凭据保护（可选，零外部依赖） ----------------
if os.name == "nt":
    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]


def dpapi_protect(plaintext: str) -> str:
    """使用当前 Windows 用户 DPAPI 加密字符串，返回 base64 文本。"""
    if os.name != "nt":
        raise RuntimeError("DPAPI 仅支持 Windows")
    raw = plaintext.encode("utf-8")
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)
    ):
        raise OSError("CryptProtectData 失败")
    try:
        protected = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return base64.b64encode(protected).decode("ascii")
    finally:
        kernel32.LocalFree(blob_out.pbData)


def dpapi_unprotect(b64_text: str) -> str:
    """使用当前 Windows 用户 DPAPI 解密 base64 文本。"""
    if os.name != "nt":
        raise RuntimeError("DPAPI 仅支持 Windows")
    raw = base64.b64decode(b64_text.encode("ascii"))
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)
    ):
        raise OSError("CryptUnprotectData 失败（请确认由加密时的同一 Windows 用户运行）")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(blob_out.pbData)


def protect_config_file() -> int:
    """将 config.json 中的明文 password 升级为当前 Windows 用户 DPAPI 加密字段 password_dpapi。"""
    if os.name != "nt":
        print("[error] --protect-config 仅支持 Windows 系统")
        return 1
    if not os.path.exists(CONFIG_PATH):
        print(f"[error] 未找到配置文件: {CONFIG_PATH}")
        return 1
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        print("[error] config.json 格式异常")
        return 1
    if data.get("password_dpapi") and not data.get("password"):
        print("[ok] config.json 已经使用 Windows DPAPI 加密，无需重复操作")
        return 0
    pwd = data.get("password")
    if not pwd:
        print("[error] config.json 中未找到可加密的 password 字段")
        return 1
    data["password_dpapi"] = dpapi_protect(str(pwd))
    data.pop("password", None)
    tmp = f"{CONFIG_PATH}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)
    print("[ok] 已使用当前 Windows 用户 DPAPI 加密 config.json 中的密码（明文 password 已移除）")
    print("[note] 当前用户 DPAPI 仅适用于以同一 Windows 用户运行的任务（如 SZU_Campus_KeepAlive），不兼容 SYSTEM 开机任务。")
    try:
        chk = subprocess.run(
            ["schtasks", "/Query", "/TN", "SZU_Campus_Boot"],
            capture_output=True,
            timeout=5,
        )
        if chk.returncode == 0:
            print("[warn] 检测到已注册 SYSTEM 级开机任务 SZU_Campus_Boot，SYSTEM 无法解密当前用户 DPAPI 密文，请卸载该任务或改用用户级任务！")
    except Exception:
        pass
    return 0


# ---------------- 内核级单实例锁 ----------------
class InstanceLock:
    """Windows 内核级文件锁（进程退出/崩溃由 OS 自动释放，不会留下死锁）。"""

    def __init__(self, path: str):
        self.path = path
        self._fp = None

    def acquire(self) -> bool:
        try:
            self._fp = open(self.path, "a+", encoding="utf-8")
            self._fp.seek(0)
            if os.name == "nt":
                msvcrt.locking(self._fp.fileno(), msvcrt.LK_NBLCK, 1)
            self._fp.seek(0)
            self._fp.truncate()
            self._fp.write(f"{os.getpid()}\n")
            self._fp.flush()
            return True
        except OSError:
            if self._fp is not None:
                try:
                    self._fp.close()
                except OSError:
                    pass
                self._fp = None
            return False

    def release(self) -> None:
        if self._fp is None:
            return
        try:
            if os.name == "nt":
                self._fp.seek(0)
                msvcrt.locking(self._fp.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        try:
            self._fp.close()
        except OSError:
            pass
        self._fp = None


# ---------------- 配置加载（零硬编码，向后兼容） ----------------
def _parse_external_probes(raw) -> Tuple[Tuple[str, int, str], ...]:
    if not isinstance(raw, list) or not raw:
        return DEFAULT_EXTERNAL_TLS_PROBES
    out: List[Tuple[str, int, str]] = []
    for item in raw:
        if isinstance(item, (list, tuple)) and len(item) == 3:
            ip, port, sni = str(item[0]).strip(), _safe_int(item[1], 443), str(item[2]).strip()
            if ip and sni and 1 <= port <= 65535:
                out.append((ip, port, sni))
        elif isinstance(item, dict):
            ip = str(item.get("ip") or "").strip()
            port = _safe_int(item.get("port"), 443)
            sni = str(item.get("sni") or "").strip()
            if ip and sni and 1 <= port <= 65535:
                out.append((ip, port, sni))
    return tuple(out) if out else DEFAULT_EXTERNAL_TLS_PROBES


def load_config() -> dict:
    env_ac_id = os.environ.get("SZU_AC_ID", "").strip()
    cfg: dict = {
        "username": os.environ.get("SZU_USERNAME", ""),
        "password": os.environ.get("SZU_PASSWORD", ""),
        "portal": os.environ.get("SZU_PORTAL", DEFAULT_PORTAL).rstrip("/"),
        "portal_fallback_ip": os.environ.get("SZU_PORTAL_IP", DEFAULT_PORTAL_FALLBACK_IP),
        "ac_id": _safe_int(env_ac_id, DEFAULT_AC_ID) if env_ac_id else DEFAULT_AC_ID,
        "ac_id_pinned": bool(env_ac_id),
        "external_probes": DEFAULT_EXTERNAL_TLS_PROBES,
        "min_login_gap_sec": MIN_LOGIN_GAP_SEC,
        "stale_logout_threshold": STALE_ONLINE_LOGOUT_THRESHOLD,
        "stale_logout_cooldown_sec": STALE_LOGOUT_COOLDOWN_SEC,
        "stale_relogin_wait_sec": STALE_RELOGIN_WAIT_SEC,
    }
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            file_cfg = json.load(f)
        if isinstance(file_cfg, dict):
            for key in ("username", "password", "portal", "portal_fallback_ip"):
                if file_cfg.get(key) not in (None, ""):
                    cfg[key] = file_cfg[key]
            if not cfg["password"] and file_cfg.get("password_dpapi"):
                cfg["password"] = dpapi_unprotect(str(file_cfg["password_dpapi"]))
            if file_cfg.get("ac_id") not in (None, ""):
                cfg["ac_id"] = _safe_int(file_cfg["ac_id"], DEFAULT_AC_ID)
                cfg["ac_id_pinned"] = True
            if "external_probes" in file_cfg:
                cfg["external_probes"] = _parse_external_probes(file_cfg["external_probes"])
            if file_cfg.get("min_login_gap_sec") not in (None, ""):
                cfg["min_login_gap_sec"] = max(60, _safe_int(file_cfg["min_login_gap_sec"], MIN_LOGIN_GAP_SEC))
            if file_cfg.get("stale_logout_threshold") not in (None, ""):
                cfg["stale_logout_threshold"] = max(2, _safe_int(file_cfg["stale_logout_threshold"], STALE_ONLINE_LOGOUT_THRESHOLD))
            if file_cfg.get("stale_logout_cooldown_sec") not in (None, ""):
                cfg["stale_logout_cooldown_sec"] = max(300, _safe_int(file_cfg["stale_logout_cooldown_sec"], STALE_LOGOUT_COOLDOWN_SEC))
            if file_cfg.get("stale_relogin_wait_sec") not in (None, ""):
                cfg["stale_relogin_wait_sec"] = max(1.0, _safe_float(file_cfg["stale_relogin_wait_sec"], STALE_RELOGIN_WAIT_SEC))
    cfg["portal"] = str(cfg["portal"]).rstrip("/")
    cfg["ac_id"] = _safe_int(cfg["ac_id"], DEFAULT_AC_ID)
    return cfg


# ---------------- 网络探测与物理网卡直连 DNS ----------------
def _is_virtual_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(addr in net for net in _VIRTUAL_NETS)


def _is_campus_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CAMPUS_NETS)


def _is_private_dns_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_DNS_NETS)


def get_interface_dns_servers(src_ip: str) -> List[str]:
    """从 Windows 注册表读取绑定指定 IPv4 的物理网卡真实 DHCP/静态 DNS 列表（私网校园 DNS 优先）。"""
    if os.name != "nt" or not src_ip:
        return []
    servers: List[str] = []
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, sub) as k:
                        def _read_reg(name: str):
                            try:
                                return winreg.QueryValueEx(k, name)[0]
                            except OSError:
                                return None

                        ips: List[str] = []
                        dhcp_ip = _read_reg("DhcpIPAddress")
                        if isinstance(dhcp_ip, str) and dhcp_ip:
                            ips.append(dhcp_ip.strip())
                        static_ips = _read_reg("IPAddress")
                        if isinstance(static_ips, list):
                            ips.extend(str(x).strip() for x in static_ips if x)
                        elif isinstance(static_ips, str) and static_ips:
                            ips.append(static_ips.strip())
                        if src_ip not in ips:
                            continue

                        for key_name in ("NameServer", "DhcpNameServer"):
                            raw_dns = _read_reg(key_name)
                            if isinstance(raw_dns, str) and raw_dns.strip():
                                for part in re.split(r"[\s,;]+", raw_dns.strip()):
                                    if part and not _is_virtual_ip(part) and part not in servers:
                                        servers.append(part)
                except OSError:
                    continue
    except OSError:
        return []
    # 校园私网 DNS（如 192.168.247.6）排前面，未认证前也能直连解析校内门户域名
    servers.sort(key=lambda ip: (0 if _is_private_dns_ip(ip) else 1))
    return servers


def _dns_query_a_direct(src_ip: str, dns_ip: str, domain: str, timeout: float = 2.0) -> Optional[str]:
    """绑定物理网卡源 IPv4 直接向指定 DNS 服务器发 UDP 53 A 记录查询（完全绕开代理 Fake-IP）。"""
    try:
        labels = [p.encode("ascii") for p in domain.strip(".").split(".") if p]
        if not labels:
            return None
        txid = random.randint(0, 0xFFFF)
        header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        qname = b"".join(bytes([len(p)]) + p for p in labels) + b"\x00"
        packet = header + qname + struct.pack("!HH", 1, 1)
    except Exception:
        return None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.bind((src_ip, 0))
        sock.sendto(packet, (dns_ip, 53))
        data, _ = sock.recvfrom(512)
        if len(data) < 12 or struct.unpack("!H", data[:2])[0] != txid:
            return None
        ancount = struct.unpack("!H", data[6:8])[0]
        off = 12
        while off < len(data) and data[off] != 0:
            if (data[off] & 0xC0) == 0xC0:
                off += 2
                break
            off += 1 + data[off]
        else:
            off += 1
        off += 4  # QTYPE + QCLASS

        for _ in range(ancount):
            if off >= len(data):
                break
            if (data[off] & 0xC0) == 0xC0:
                off += 2
            else:
                while off < len(data) and data[off] != 0:
                    off += 1 + data[off]
                off += 1
            if off + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if rtype == 1 and rdlen == 4 and off + 4 <= len(data):
                ip = socket.inet_ntoa(data[off:off + 4])
                if not _is_virtual_ip(ip):
                    return ip
            off += rdlen
    except OSError:
        return None
    finally:
        sock.close()
    return None


def resolve_portal_ip(
    portal_url: str, fallback_ip: str, src_ip: Optional[str] = None
) -> Tuple[str, str, bool]:
    """三层解析门户 IP:
    1) 系统 DNS（过滤 198.18.x.x Fake-IP）
    2) 物理网卡真实 DHCP DNS 直连 UDP 53（即使门户换 IP + 开 TUN Fake-IP 也能动态拿到真 IP）
    3) 兜底 fallback_ip
    返回 (host, target_ip, need_ip_connect_with_sni)。
    """
    host = urlparse(portal_url).hostname or "net.szu.edu.cn"
    try:
        ip = socket.gethostbyname(host)
        if ip and not _is_virtual_ip(ip):
            return host, ip, False
    except OSError:
        pass

    if src_ip:
        for dns_ip in get_interface_dns_servers(src_ip):
            ip = _dns_query_a_direct(src_ip, dns_ip, host)
            if ip:
                # 系统 DNS 被代理劫持了，因此必须按直连解析出的 IP + SNI/Host 访问
                return host, ip, True

    return host, fallback_ip, True


def list_physical_candidates() -> List[Tuple[str, str, bool]]:
    """列出当前活跃(isup=True)的真实物理网卡 IPv4，按“有线优先 + 校园网段优先”排序。"""
    stats = psutil.net_if_stats()
    addrs_map = psutil.net_if_addrs()
    buckets: Dict[int, List[Tuple[str, str, bool]]] = {0: [], 1: [], 2: [], 3: []}

    for name, addrs in addrs_map.items():
        st = stats.get(name)
        if not st or not st.isup:
            continue
        lname = name.lower()
        if any(k in lname for k in _VIRTUAL_IF_KEYWORDS):
            continue
        is_wireless = any(k in lname for k in _WIRELESS_IF_KEYWORDS)
        for a in addrs:
            if a.family != socket.AF_INET:
                continue
            ip = a.address
            if _is_virtual_ip(ip):
                continue
            campus = _is_campus_ip(ip)
            pri = (2 if is_wireless else 0) + (0 if campus else 1)
            buckets[pri].append((name, ip, is_wireless))

    return buckets[0] + buckets[1] + buckets[2] + buckets[3]


def _tcp_can_reach(src_ip: str, target_ip: str, port: int = 443, timeout: float = 2.5) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.bind((src_ip, 0))
        s.connect((target_ip, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _tls_probe_one(src_ip: str, target_ip: str, port: int, sni_host: str, timeout: float = 2.5) -> bool:
    """绑定源 IPv4 直连公网 IP 并完成 TCP + 完整 TLS 证书域名校验（绕开 TUN/Fake-IP/IPv6，防校园网劫持）。"""
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    ssock = None
    try:
        raw.bind((src_ip, 0))
        raw.connect((target_ip, port))
        ctx = ssl.create_default_context()
        ssock = ctx.wrap_socket(raw, server_hostname=sni_host)
        return True
    except Exception:
        return False
    finally:
        if ssock is not None:
            try:
                ssock.close()
            except OSError:
                pass
        else:
            try:
                raw.close()
            except OSError:
                pass


def has_external_internet(
    src_ip: str,
    debug: bool = False,
    probes: Optional[Tuple[Tuple[str, int, str], ...]] = None,
) -> Tuple[bool, str]:
    """用国内多节点公网 DoH TLS 端点检测真实 IPv4 外网连通性，零门户请求且无验证码风控。"""
    probe_list = probes or EXTERNAL_TLS_PROBES
    for target_ip, port, sni in probe_list:
        if _tls_probe_one(src_ip, target_ip, port, sni):
            if debug:
                log(f"[debug] 外网 TLS 探针通过: {src_ip} -> {target_ip}:{port} ({sni})")
            return True, f"{sni}({target_ip})"
        if debug:
            log(f"[debug] 外网 TLS 探针未通: {src_ip} -> {target_ip}:{port} ({sni})")
    return False, ""


def select_primary_interface(
    portal_url: str,
    fallback_ip: str,
    debug: bool = False,
    probes: Optional[Tuple[Tuple[str, int, str], ...]] = None,
) -> Optional[Tuple[str, str, bool]]:
    """选择唯一主用物理网卡（有线绝对优先），返回 (if_name, ip, portal_reachable)。
    全程零 HTTP 请求，绝不消耗门户频次额度。
    """
    port = urlparse(portal_url).port or (443 if portal_url.startswith("https") else 80)
    cands = list_physical_candidates()
    if debug:
        log(f"[debug] 活跃物理候选={cands}")

    # 优先返回第一个能 TCP 连上校园网门户的物理网卡（支持按该网卡直连 DHCP DNS 动态解析门户 IP）
    for if_name, ip, _ in cands:
        _, portal_ip, used_ip_mode = resolve_portal_ip(portal_url, fallback_ip, src_ip=ip)
        if debug:
            log(f"[debug] 网卡 {if_name}({ip}) 解析门户 IP={portal_ip} (direct_ip_mode={used_ip_mode})")
        if _tcp_can_reach(ip, portal_ip, port):
            return if_name, ip, True

    # 若门户不可达，但有物理网卡能直接通外网（例如不在校园网环境），仍返回之避免报错
    for if_name, ip, _ in cands:
        ok, _ = has_external_internet(ip, debug=debug, probes=probes)
        if ok:
            return if_name, ip, False

    return None


# ---------------- 门户 HTTP 客户端（仅真掉线时调用） ----------------
class _SourceBoundAdapter(HTTPAdapter):
    def __init__(self, source_ip: str, sni_host: Optional[str] = None, **kwargs):
        self.source_ip = source_ip
        self.sni_host = sni_host
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["source_address"] = (self.source_ip, 0)
        if self.sni_host:
            kwargs["server_hostname"] = self.sni_host
            kwargs["assert_hostname"] = self.sni_host
        super().init_poolmanager(*args, **kwargs)


def _is_pre_send_connect_error(exc: BaseException) -> bool:
    """仅当异常明确发生在请求送达服务器之前的建连阶段时返回 True。
    若出现 ProtocolError / RemoteDisconnected / ReadTimeout（服务端可能已收到请求），
    一律返回 False，杜绝重复提交有副作用的登录/注销请求。
    """
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return True
    if isinstance(exc, requests.exceptions.ReadTimeout):
        return False

    seen = set()
    stack: List[BaseException] = [exc]
    found_connect = False
    while stack:
        cur = stack.pop()
        if id(cur) in seen:
            continue
        seen.add(id(cur))

        if isinstance(cur, (urllib3.exceptions.ProtocolError, http.client.RemoteDisconnected, requests.exceptions.ReadTimeout)):
            return False
        if isinstance(
            cur,
            (
                urllib3.exceptions.NewConnectionError,
                urllib3.exceptions.ConnectTimeoutError,
                ConnectionRefusedError,
                socket.gaierror,
            ),
        ):
            found_connect = True
        name_res_err = getattr(urllib3.exceptions, "NameResolutionError", None)
        if name_res_err is not None and isinstance(cur, name_res_err):
            found_connect = True

        reason = getattr(cur, "reason", None)
        if isinstance(reason, BaseException):
            stack.append(reason)
        if isinstance(cur.__cause__, BaseException):
            stack.append(cur.__cause__)
        if isinstance(cur.__context__, BaseException):
            stack.append(cur.__context__)
        for arg in getattr(cur, "args", ()):
            if isinstance(arg, BaseException):
                stack.append(arg)
    return found_connect


class PortalClient:
    def __init__(self, src_ip: str, portal_url: str, fallback_ip: str):
        self.src_ip = src_ip
        self.portal_url = portal_url.rstrip("/")
        self.fallback_ip = fallback_ip
        parsed = urlparse(self.portal_url)
        self.scheme = (parsed.scheme or "https").lower()
        self.host, self.target_ip, self.used_fallback = resolve_portal_ip(
            self.portal_url, self.fallback_ip, src_ip=src_ip
        )

    def _build_session(self, force_fallback: bool = False) -> Tuple[requests.Session, str, Dict[str, str]]:
        use_ip = force_fallback or self.used_fallback
        target_ip = self.fallback_ip if force_fallback else self.target_ip
        s = requests.Session()
        s.trust_env = False
        headers = {
            "Connection": "close",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        }
        if use_ip:
            # 仅 HTTPS 连接池才注入 SNI/assert_hostname，避免 HTTP 门户抛 TypeError
            sni_host = self.host if self.scheme == "https" else None
            ad = _SourceBoundAdapter(self.src_ip, sni_host=sni_host)
            base = f"{self.scheme}://{target_ip}"
            headers["Host"] = self.host
        else:
            ad = _SourceBoundAdapter(self.src_ip)
            base = self.portal_url
        s.mount("http://", ad)
        s.mount("https://", ad)
        return s, base, headers

    def get_jsonp(
        self,
        path: str,
        params: dict,
        timeout: int = TIMEOUT,
        retry_on_connect_error: bool = False,
    ) -> dict:
        """请求门户 JSONP 接口。
        默认 retry_on_connect_error=False（登录/注销等有副作用请求绝不盲目重试）；
        仅只读接口（如 get_challenge / rad_user_info）允许在明确的建连阶段失败时切兜底 IP 重试一次。
        """
        max_attempts = 2 if (retry_on_connect_error and not self.used_fallback) else 1
        last_err: Optional[Exception] = None
        for attempt in range(max_attempts):
            use_fb = (attempt == 1)
            s, base, headers = self._build_session(force_fallback=use_fb)
            try:
                r = s.get(f"{base}{path}", params=params, headers=headers, timeout=timeout)
                r.raise_for_status()
                parsed = parse_jsonp(r.text)
                if use_fb:
                    # 兜底 IP 建连成功，后续变更请求直接复用该可用路径，无需重试
                    self.used_fallback = True
                    self.target_ip = self.fallback_ip
                return parsed
            except (requests.exceptions.ConnectionError, requests.exceptions.ConnectTimeout) as e:
                if not retry_on_connect_error or not _is_pre_send_connect_error(e) or attempt + 1 >= max_attempts:
                    raise
                last_err = e
                time.sleep(0.3)
            finally:
                s.close()
        raise last_err  # type: ignore[misc]

    def get_text(self, path: str = "/", timeout: float = 4.0) -> Tuple[str, str]:
        """受控同域 GET（最多跟随 3 次同门户跳转），遇到外部域名跳转立即放弃并返回空串。"""
        current_path = path if path.startswith("/") else "/" + path
        allowed_hosts = {self.host.lower(), self.target_ip.lower(), self.fallback_ip.lower()}
        s, base, headers = self._build_session(force_fallback=False)
        try:
            final_url = f"{base}{current_path}"
            body = ""
            for _ in range(4):
                r = s.get(
                    f"{base}{current_path}",
                    headers=headers,
                    timeout=timeout,
                    allow_redirects=False,
                )
                final_url = r.url
                loc = r.headers.get("Location", "").strip()
                if r.status_code in (301, 302, 303, 307, 308) and loc:
                    resolved = urljoin(f"{self.portal_url}{current_path}", loc)
                    p = urlparse(resolved)
                    loc_host = (p.hostname or "").lower()
                    if loc_host not in allowed_hosts:
                        # 拒绝采信外部域名重定向，防止从非门户来源误提取 ac_id
                        return "", ""
                    current_path = p.path + (f"?{p.query}" if p.query else "")
                    final_url = resolved
                    continue
                body = r.text
                break
            return final_url, body
        finally:
            s.close()


def _extract_ac_id(text: str) -> Optional[int]:
    """从跳转 Location 或页面 HTML 中提取合法正整数 ac_id。"""
    if not text:
        return None
    m = re.search(r"ac_?id\s*[:=]\s*[\"']?(\d{1,5})\b", text, re.I)
    if not m:
        return None
    val = _safe_int(m.group(1), 0)
    return val if val > 0 else None


def discover_ac_id(client: PortalClient, cfg: dict, debug: bool = False) -> Tuple[int, str]:
    """动态发现当前区域/SSID 的真实 ac_id（吸收 szu-network-monitor + szu-network-guardian 优势）。
    若 config.json 或 SZU_AC_ID 显式指定了 ac_id 则尊重之；否则依次通过：
      1) 物理网卡 HTTP Captive Portal 30x 劫持响应头探测
      2) 校园网门户根路径同域跟随解析（如 index_1.html -> meta refresh ac_id=12）
      3) 兜底 DEFAULT_AC_ID
    """
    if cfg.get("ac_id_pinned"):
        return _safe_int(cfg.get("ac_id"), DEFAULT_AC_ID), "config"

    # 1. 尝试 Captive Portal 30x 探测（仅采信指向门户主机/IP 或校内私网地址的重定向）
    allowed_captive_hosts = {client.host.lower(), client.target_ip.lower(), client.fallback_ip.lower()}
    s = requests.Session()
    s.trust_env = False
    ad = _SourceBoundAdapter(client.src_ip)
    s.mount("http://", ad)
    try:
        r = s.get(
            CAPTIVE_PROBE_URL,
            headers={"Connection": "close", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
            timeout=2.0,
            allow_redirects=False,
        )
        loc = r.headers.get("Location", "")
        if loc:
            loc_host = (urlparse(loc).hostname or "").lower()
            if loc_host in allowed_captive_hosts or _is_private_dns_ip(loc_host):
                acid = _extract_ac_id(loc)
                if acid:
                    if debug:
                        log(f"[debug] 通过 Captive 30x 动态发现 ac_id={acid}")
                    return acid, "captive"
    except Exception:
        pass
    finally:
        s.close()

    # 2. 尝试门户根路径解析（例如 net.szu.edu.cn/ -> index_1.html -> meta refresh ac_id=12）
    try:
        final_url, body = client.get_text("/", timeout=4.0)
        acid = _extract_ac_id(final_url) or _extract_ac_id(body[:4096])
        if acid:
            if debug:
                log(f"[debug] 通过门户入口页动态发现 ac_id={acid}")
            return acid, "portal"
    except Exception as e:
        if debug:
            log(f"[debug] 门户入口页发现 ac_id 失败，回退默认: {_sanitize_error(e)}")

    return _safe_int(cfg.get("ac_id"), DEFAULT_AC_ID), "default"


def parse_jsonp(txt: str) -> dict:
    txt = txt.strip()
    m = re.search(r"\(\s*(\{.*\})\s*\)", txt, re.S)
    if not m:
        m = re.search(r"(\{.*\})", txt, re.S)
    if m:
        return json.loads(m.group(1))
    # 兼容部分深澜注销接口返回的纯字符串 JSONP，如 cb("logout_ok") 或纯文本 logout_ok
    m_str = re.search(r'\(\s*["\']([^"\']+)["\']\s*\)', txt)
    if m_str:
        return {"res": m_str.group(1)}
    if re.fullmatch(r"[A-Za-z0-9_.\-]{2,64}", txt):
        return {"res": txt}
    raise ValueError(f"无法解析门户响应: {txt[:160]}")


def classify_portal_error(resp: dict) -> Optional[str]:
    """识别需要特殊冷却/熔断策略的深澜门户错误码，返回 None 表示普通错误。"""
    blob = " ".join(
        str(resp.get(k) or "") for k in ("error", "res", "ecode", "error_msg", "suc_msg")
    ).lower()
    if any(k in blob for k in ("speed_limit", "e2532", "太频繁", "频繁", "间隔太短")):
        return "rate_limited"
    if any(k in blob for k in ("e2534", "代理行为")):
        return "proxy_banned"
    if any(k in blob for k in ("e2620", "already_online_limit", "在线设备", "设备数", "device_limit")):
        return "device_limit"
    if any(
        k in blob
        for k in (
            "e2531", "e2533", "e2553", "e2606", "e2616", "e2901", "e6508",
            "ldapbind", "ldapfirst", "accountlocked",
            "密码错误", "欠费", "账号已被锁定", "用户不存在", "用户被禁用",
        )
    ):
        return "auth_fatal"
    return None


def is_rate_limited(resp: dict) -> bool:
    return classify_portal_error(resp) == "rate_limited"


def _is_already_online(resp: dict) -> bool:
    """判断门户响应是否表示当前 IP 已在认证表在线（可能为底层网关清表导致的僵死会话）。"""
    blob = " ".join(
        str(resp.get(k) or "") for k in ("error", "res", "error_msg", "suc_msg")
    ).lower()
    return "ip_already_online_error" in blob


def _is_logout_ok(resp: dict) -> bool:
    """判断门户注销（rad_user_dm 或 srun_portal logout）是否成功或目标已离线。"""
    if resp.get("error") == "ok" or resp.get("code") == 0:
        return True
    blob = " ".join(
        str(resp.get(k) or "") for k in ("error", "res", "error_msg", "suc_msg")
    ).lower()
    return any(k in blob for k in ("logout_ok", "not_online", "not online", "不在线"))


# ---------------- srun v2 加密算法 ----------------
def _custom_b64(data: List[int]) -> str:
    out: List[str] = []
    val = 0
    bits = 0
    for b in data:
        val = (val << 8) | b
        bits += 8
        while bits >= 6:
            bits -= 6
            out.append(SRUN_ALPHA[(val >> bits) & 0x3F])
    if bits:
        out.append(SRUN_ALPHA[(val << (6 - bits)) & 0x3F])
    while len(out) % 4:
        out.append("=")
    return "".join(out)


def _pack(data: str, include_len: bool) -> List[int]:
    n = len(data)
    v: List[int] = []
    for i in range(0, n, 4):
        w = 0
        for j in range(4):
            ch = data[i + j] if i + j < n else chr(0)
            w |= (ord(ch) & 0xFF) << (8 * j)
        v.append(w & MASK32)
    if include_len:
        v.append(n)
    return v


def _unpack(words: List[int]) -> str:
    parts: List[str] = []
    for w in words:
        for sh in (0, 8, 16, 24):
            parts.append(chr((w >> sh) & 0xFF))
    return "".join(parts)


def _xxtea_encrypt(data: str, key: str) -> str:
    v = _pack(data, True)
    k = _pack(key, False)
    if len(k) < 4:
        k = k + [0] * (4 - len(k))
    n = len(v) - 1
    z = v[n]
    delta = 0x9E3779B9 & MASK32
    q = 6 + 52 // (n + 1)
    d = 0
    while q > 0:
        d = (d + delta) & MASK32
        e = (d >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            m = (z >> 5) ^ ((y << 2) & MASK32)
            m = (m + ((y >> 3) ^ ((z << 4) & MASK32) ^ (d ^ y))) & MASK32
            m = (m + (k[(p & 3) ^ e] ^ z)) & MASK32
            z = v[p] = (v[p] + m) & MASK32
        p = n
        y = v[0]
        m = (z >> 5) ^ ((y << 2) & MASK32)
        m = (m + ((y >> 3) ^ ((z << 4) & MASK32) ^ (d ^ y))) & MASK32
        m = (m + (k[(p & 3) ^ e] ^ z)) & MASK32
        z = v[n] = (v[n] + m) & MASK32
        q -= 1
    return _unpack(v)


def encode_user_info(info_obj: dict, token: str) -> str:
    s = json.dumps(info_obj, separators=(",", ":"), ensure_ascii=False)
    e = _xxtea_encrypt(s, token)
    return "{SRBX1}" + _custom_b64([ord(c) for c in e])


def compute_hmd5(password: str, token: str) -> str:
    """对齐深大官方 Portal.js (blueimp-md5 v2.10.0 `md5(password, token)`): HMAC-MD5(key=token, msg=password)。"""
    return hmac.new(token.encode("utf-8"), password.encode("utf-8"), hashlib.md5).hexdigest()


def parse_online_devices(st: dict) -> List[dict]:
    detail = st.get("online_device_detail")
    if not detail:
        return []
    try:
        raw = json.loads(detail) if isinstance(detail, str) else detail
    except (json.JSONDecodeError, TypeError):
        return []
    if not isinstance(raw, dict):
        return []
    devices = []
    for oid, item in raw.items():
        if isinstance(item, dict):
            devices.append({
                "id": str(oid),
                "ip": item.get("ip", ""),
                "class_name": item.get("class_name", ""),
                "os_name": item.get("os_name", ""),
            })
    devices.sort(key=lambda d: int(d["id"]) if d["id"].isdigit() else 0)
    return devices


# ---------------- 僵死会话注销（仅连续多次 ip_already_online_error 且外网不通时调用） ----------------
def do_logout(
    client: PortalClient,
    cfg: dict,
    debug: bool = False,
    ac_id_override: Optional[int] = None,
) -> Tuple[str, str]:
    """按深大官方 Portal.js 注销本机 IP 会话：
    深大门户开启 MacAuth=true，优先调用 /cgi-bin/rad_user_dm（DM 下线），
    若返回非限流错误则回退一次 /cgi-bin/srun_portal?action=logout。
    返回 (result_code, detail)，result_code in {"ok", "rate_limited", "proxy_banned", "device_limit", "auth_fatal", "failed"}。
    """
    username = cfg["username"]
    ac_id = ac_id_override if ac_id_override else _safe_int(cfg.get("ac_id"), DEFAULT_AC_ID)
    ip = client.src_ip

    if not username:
        return "failed", "缺少账号配置 (config.json)"

    # 1. 优先对齐官方 Portal.js _logoutDm (MacAuth=true)
    t_sec = int(time.time())
    unbind = 1
    sign_raw = f"{t_sec}{username}{ip}{unbind}{t_sec}"
    sign = hashlib.sha1(sign_raw.encode("utf-8")).hexdigest()
    dm_params = {
        "callback": CALLBACK,
        "ip": ip,
        "username": username,
        "time": t_sec,
        "unbind": unbind,
        "sign": sign,
        "_": int(time.time() * 1000),
    }
    dm_err_msg = ""
    try:
        dm_resp = client.get_jsonp("/cgi-bin/rad_user_dm", dm_params, timeout=TIMEOUT + 2)
        if debug:
            log(f"[debug] rad_user_dm 响应: {json.dumps(dm_resp, ensure_ascii=False)}")
        dm_err = classify_portal_error(dm_resp)
        if dm_err:
            return dm_err, f"rad_user_dm 门户限制({dm_err}): {dm_resp.get('ecode') or ''} {dm_resp.get('error') or dm_resp.get('error_msg')}"
        if _is_logout_ok(dm_resp):
            msg = dm_resp.get("suc_msg") or dm_resp.get("res") or dm_resp.get("error") or "ok"
            return "ok", f"rad_user_dm 注销成功 ({msg})"
        dm_err_msg = f"error={dm_resp.get('error')} msg={dm_resp.get('error_msg') or dm_resp.get('res') or dm_resp.get('ecode')}"
    except Exception as e:
        dm_err_msg = _sanitize_error(e)

    # 2. 若 DM 下线未成功，回退一次普通 srun_portal logout
    normal_params = {
        "callback": CALLBACK,
        "action": "logout",
        "username": username,
        "ip": ip,
        "ac_id": ac_id,
        "_": int(time.time() * 1000),
    }
    try:
        resp = client.get_jsonp("/cgi-bin/srun_portal", normal_params, timeout=TIMEOUT + 2)
        if debug:
            log(f"[debug] srun_portal logout 响应: {json.dumps(resp, ensure_ascii=False)}")
        resp_err = classify_portal_error(resp)
        if resp_err:
            return resp_err, f"srun_portal logout 门户限制({resp_err}): {resp.get('ecode') or ''} {resp.get('error') or resp.get('error_msg')}"
        if _is_logout_ok(resp):
            msg = resp.get("suc_msg") or resp.get("res") or resp.get("error") or "ok"
            return "ok", f"srun_portal logout 注销成功 ({msg})"
        return "failed", f"rad_user_dm({dm_err_msg}); srun_portal(error={resp.get('error')} msg={resp.get('error_msg') or resp.get('suc_msg')})"
    except Exception as e:
        return "failed", f"rad_user_dm({dm_err_msg}); srun_portal({_sanitize_error(e)})"


# ---------------- 登录（动态 ac_id + 真 HMAC-MD5 + 限流识别 + 外网实证验收） ----------------
def do_login(
    client: PortalClient,
    cfg: dict,
    debug: bool = False,
    ac_id_override: Optional[int] = None,
    ac_src_override: Optional[str] = None,
) -> Tuple[str, str]:
    """返回 (result_code, detail):
    result_code in {"ok", "stale_online", "rate_limited", "proxy_banned", "device_limit", "auth_fatal", "failed"}
    """
    username = cfg["username"]
    password = cfg["password"]
    probes = cfg.get("external_probes") or EXTERNAL_TLS_PROBES
    ip = client.src_ip

    if not username or not password:
        return "failed", "缺少账号或密码配置 (config.json)"

    if ac_id_override:
        ac_id = ac_id_override
        ac_src = ac_src_override or "reuse"
    else:
        ac_id, ac_src = discover_ac_id(client, cfg, debug=debug)

    t = int(time.time() * 1000)
    ch = client.get_jsonp(
        "/cgi-bin/get_challenge",
        {"callback": CALLBACK, "username": username, "ip": ip, "_": t},
        retry_on_connect_error=True,
    )
    ch_err = classify_portal_error(ch)
    if ch_err:
        return ch_err, f"get_challenge 门户限制({ch_err}): {ch.get('ecode') or ''} {ch.get('error') or ch.get('error_msg')}"

    # 若门户看到的源 IP 与本机所选物理网卡 IP 不一致，说明被劫持，放弃登录避免报错
    seen_ip = ch.get("client_ip", "")
    if seen_ip and seen_ip != ip:
        return "failed", f"门户识别源 IP={seen_ip} 与本机网卡 IP={ip} 不一致，已放弃提交"

    token = ch.get("challenge", "")
    if not token:
        return "failed", f"获取 challenge 失败: {_sanitize_error(ch)}"

    hmd5 = compute_hmd5(password, token)
    info = encode_user_info(
        {
            "username": username,
            "password": password,
            "ip": ip,
            "acid": str(ac_id),
            "enc_ver": ENC_VER,
        },
        token,
    )
    chksum_raw = (
        token + username
        + token + hmd5
        + token + str(ac_id)
        + token + ip
        + token + str(SRUN_N)
        + token + str(SRUN_TYPE)
        + token + info
    )
    chksum = hashlib.sha1(chksum_raw.encode("utf-8")).hexdigest()

    # 对齐官方 Portal.js: os="Windows 10", name="Windows" (绝不传 Chrome)
    params = {
        "callback": CALLBACK,
        "action": "login",
        "username": username,
        "password": "{MD5}" + hmd5,
        "os": "Windows 10",
        "name": "Windows",
        "nas_ip": "",
        "double_stack": 0,
        "chksum": chksum,
        "info": info,
        "ac_id": ac_id,
        "ip": ip,
        "n": SRUN_N,
        "type": SRUN_TYPE,
        "_": t,
    }
    resp = client.get_jsonp("/cgi-bin/srun_portal", params, timeout=TIMEOUT + 2)
    if debug:
        log(f"[debug] login 响应 (ac_id={ac_id}/{ac_src}): {json.dumps(resp, ensure_ascii=False)}")

    resp_err = classify_portal_error(resp)
    if resp_err:
        return resp_err, f"srun_portal 门户限制({resp_err}): {resp.get('ecode') or ''} {resp.get('error') or resp.get('error_msg')}"

    if resp.get("error") != "ok":
        msg = f"error={resp.get('error')} msg={resp.get('error_msg') or resp.get('suc_msg')} (ac_id={ac_id})"
        if _is_already_online(resp):
            return "stale_online", msg
        return "failed", msg

    # 直接用公网 IPv4 TLS 探针验收是否真的恢复上网（不额外消耗 rad_user_info 额度）
    for delay in (1.0, 2.0, 3.0):
        time.sleep(delay)
        net_ok, via = has_external_internet(ip, debug=debug, probes=probes)
        if net_ok:
            return "ok", f"重连成功且外网已通 (验证节点={via}, ac_id={ac_id}/{ac_src}, suc_msg={resp.get('suc_msg') or 'ok'})"

    fail_detail = f"门户回 ok ({resp.get('suc_msg')}, ac_id={ac_id}) 但外网仍未通"
    if _is_already_online(resp):
        return "stale_online", fail_detail
    return "failed", fail_detail


# ---------------- 核心单次检测 ----------------
def check_once(cfg: dict, debug: bool = False, quiet_when_online: bool = False) -> Tuple[str, dict]:
    """返回 (status_code, info):
    status_code in {"online", "reconnected", "cooldown", "rate_limited", "proxy_banned", "device_limit", "auth_fatal", "no_network", "failed"}
    """
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    probes = cfg.get("external_probes") or EXTERNAL_TLS_PROBES
    min_login_gap = _safe_int(cfg.get("min_login_gap_sec"), MIN_LOGIN_GAP_SEC)
    stale_threshold = _safe_int(cfg.get("stale_logout_threshold"), STALE_ONLINE_LOGOUT_THRESHOLD)
    stale_cooldown = _safe_int(cfg.get("stale_logout_cooldown_sec"), STALE_LOGOUT_COOLDOWN_SEC)
    stale_wait = _safe_float(cfg.get("stale_relogin_wait_sec"), STALE_RELOGIN_WAIT_SEC)

    prev, state_err = load_state_checked()
    prev_ip = str(prev.get("ip") or "")
    prev_stale_hits = _safe_int(prev.get("stale_online_hits"), 0)
    last_logout_ts = max(_safe_float(prev.get("last_logout_ts"), 0.0), _MEM_GUARD["last_logout_ts"])
    prev_cooldown = max(_safe_float(prev.get("cooldown_until"), 0.0), _MEM_GUARD["cooldown_until"])
    prev_last_login = max(_safe_float(prev.get("last_login_ts"), 0.0), _MEM_GUARD["last_login_ts"])

    found = select_primary_interface(cfg["portal"], cfg["portal_fallback_ip"], debug=debug, probes=probes)
    if not found:
        info = {
            "time": now_str,
            "state": "no_network",
            "interface": "",
            "ip": "",
            "cooldown_until": prev_cooldown,
            "last_login_ts": prev_last_login,
            "stale_online_hits": 0,
            "last_logout_ts": last_logout_ts,
        }
        write_state(info)
        if not quiet_when_online:
            log("[check] 未发现活跃物理网卡（可能未插网线/未连 WiFi）")
        return "no_network", info

    if_name, ip, portal_reachable = found
    stale_hits_for_ip = prev_stale_hits if prev_ip == ip else 0

    # 第 1 关（零门户请求）: 物理网卡直连公网 IPv4 TLS 探针
    net_ok, via = has_external_internet(ip, debug=debug, probes=probes)
    if net_ok:
        info = {
            "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "state": "online",
            "interface": if_name,
            "ip": ip,
            "probe": via,
            "cooldown_until": prev_cooldown,
            "last_login_ts": prev_last_login,
            "stale_online_hits": 0,
            "last_logout_ts": last_logout_ts,
        }
        write_state(info)
        if not quiet_when_online:
            log(f"[ok] 外网畅通 ({if_name} {ip}, TLS验证={via}, 零门户请求)")
        return "online", info

    # 二次复核（等 3 秒再测一次外网，防止瞬时丢包误触发登录）
    time.sleep(3.0)
    net_ok2, via2 = has_external_internet(ip, debug=debug, probes=probes)
    if net_ok2:
        info = {
            "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "state": "online",
            "interface": if_name,
            "ip": ip,
            "probe": via2,
            "cooldown_until": prev_cooldown,
            "last_login_ts": prev_last_login,
            "stale_online_hits": 0,
            "last_logout_ts": last_logout_ts,
        }
        write_state(info)
        if not quiet_when_online:
            log(f"[ok] 二次复核外网畅通 ({if_name} {ip}, TLS验证={via2})")
        return "online", info

    # 经过前面的阻塞 TLS 探测后重新采样当前时间，避免冷却/护栏计时漂移
    now_ts = time.time()
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if not portal_reachable:
        info = {
            "time": now_str,
            "state": "portal_unreachable",
            "interface": if_name,
            "ip": ip,
            "cooldown_until": prev_cooldown,
            "last_login_ts": prev_last_login,
            "stale_online_hits": 0,
            "last_logout_ts": last_logout_ts,
        }
        write_state(info)
        log(f"[check] 外网和校园网门户均不可达 ({if_name} {ip})，等待链路恢复")
        return "no_network", info

    # 若 state.json 存在但损坏/不可读，绝不当作首次运行放行登录，强制进入保守冷却防绕过限流护栏
    if state_err:
        corrupt_cd = max(prev_cooldown, now_ts + STATE_CORRUPT_COOLDOWN_SEC)
        _MEM_GUARD["cooldown_until"] = max(_MEM_GUARD["cooldown_until"], corrupt_cd)
        info = {
            "time": now_str,
            "state": "state_error",
            "interface": if_name,
            "ip": ip,
            "cooldown_until": corrupt_cd,
            "last_login_ts": prev_last_login,
            "stale_online_hits": 0,
            "last_logout_ts": last_logout_ts,
            "detail": f"状态文件异常，进入保守冷却: {state_err}",
        }
        write_state(info)
        log(f"[error] {state_err} -> 进入保守冷却 {STATE_CORRUPT_COOLDOWN_SEC}s，暂停本次认证")
        return "cooldown", info

    # 防限流护栏检查: 若处于门户限流冷却期或距上次登录不足最小间隔，绝不硬打门户
    cooldown_until = prev_cooldown
    if now_ts < cooldown_until:
        remain = int(cooldown_until - now_ts)
        info = {
            "time": now_str,
            "state": "cooldown",
            "interface": if_name,
            "ip": ip,
            "cooldown_until": cooldown_until,
            "last_login_ts": prev_last_login,
            "stale_online_hits": stale_hits_for_ip,
            "last_logout_ts": last_logout_ts,
            "detail": f"限流冷却中，剩余 {remain} 秒",
        }
        write_state(info)
        if not quiet_when_online:
            log(f"[cooldown] 门户限流冷却中，剩余 {remain} 秒，跳过本次登录")
        return "cooldown", info

    last_login_ts = prev_last_login
    if now_ts - last_login_ts < min_login_gap:
        remain = int(min_login_gap - (now_ts - last_login_ts))
        info = {
            "time": now_str,
            "state": "cooldown",
            "interface": if_name,
            "ip": ip,
            "cooldown_until": cooldown_until,
            "last_login_ts": last_login_ts,
            "stale_online_hits": stale_hits_for_ip,
            "last_logout_ts": last_logout_ts,
            "detail": f"防频繁登录保护，距上次登录不足 {min_login_gap}s (剩 {remain}s)",
        }
        write_state(info)
        log(f"[guard] 距上次登录不足 {min_login_gap}s，暂缓重登 (剩 {remain}s)")
        return "cooldown", info

    # 认证前先落盘登录时间戳；若 state.json 不可写，则放弃变更门户状态，防止冷却无法持久化
    preflight_info = {
        "time": now_str,
        "state": "authenticating",
        "interface": if_name,
        "ip": ip,
        "cooldown_until": cooldown_until,
        "last_login_ts": now_ts,
        "stale_online_hits": stale_hits_for_ip,
        "last_logout_ts": last_logout_ts,
        "detail": "发起校园网认证重连",
    }
    if not write_state(preflight_info):
        fail_cd = now_ts + STATE_CORRUPT_COOLDOWN_SEC
        _MEM_GUARD["cooldown_until"] = max(_MEM_GUARD["cooldown_until"], fail_cd)
        preflight_info["state"] = "state_error"
        preflight_info["cooldown_until"] = fail_cd
        preflight_info["detail"] = "无法持久化 state.json，已中止本次认证以防限流护栏失效"
        log(f"[error] 无法持久化 state.json，放弃本次登录并冷却 {STATE_CORRUPT_COOLDOWN_SEC}s")
        return "cooldown", preflight_info

    # 确认真断网、未在冷却期且护栏已落盘 -> 动态发现 ac_id 并贯穿本次登录/注销流程
    log(f"[offline] 检测到外网已断 ({if_name} {ip}) -> 发起校园网认证重连")
    client = PortalClient(ip, cfg["portal"], cfg["portal_fallback_ip"])
    ac_id, ac_src = discover_ac_id(client, cfg, debug=debug)
    try:
        code, detail = do_login(client, cfg, debug=debug, ac_id_override=ac_id, ac_src_override=ac_src)
    except Exception as e:
        code, detail = "failed", _sanitize_error(e)

    # 僵死会话保守自愈：仅当连续 N 次命中 ip_already_online_error 且 IPv4 仍不通，
    # 且距上次主动注销已过冷却期，才发一次 logout 清掉僵尸会话并重新 login。
    if code == "stale_online":
        new_stale_hits = stale_hits_for_ip + 1
        if new_stale_hits >= stale_threshold:
            logout_remain = stale_cooldown - (time.time() - last_logout_ts)
            if logout_remain <= 0:
                log(
                    f"[stale] 连续 {new_stale_hits} 次命中 ip_already_online_error 且外网仍未通 "
                    f"({if_name} {ip}, ac_id={ac_id}) -> 主动注销僵尸会话并重连"
                )
                try:
                    lo_code, lo_detail = do_logout(client, cfg, debug=debug, ac_id_override=ac_id)
                except Exception as e:
                    lo_code, lo_detail = "failed", _sanitize_error(e)
                last_logout_ts = time.time()
                new_stale_hits = 0

                if lo_code in ("rate_limited", "proxy_banned", "device_limit", "auth_fatal"):
                    code, detail = lo_code, lo_detail
                elif lo_code == "ok":
                    log(
                        f"[logout] 成功 ({if_name} {ip}): {lo_detail} -> "
                        f"等待 {stale_wait:.0f}s 后重新登录"
                    )
                    time.sleep(stale_wait)
                    try:
                        code, detail = do_login(client, cfg, debug=debug, ac_id_override=ac_id, ac_src_override=ac_src)
                    except Exception as e:
                        code, detail = "failed", f"注销后重登异常: {_sanitize_error(e)}"
                    if code == "ok":
                        detail = f"[僵死自愈] {detail}"
                    elif code == "stale_online":
                        code = "failed"
                        detail = f"[僵死自愈后仍未通] {detail}"
                else:
                    log(f"[logout] 失败 ({if_name} {ip}): {lo_detail}")
                    code = "failed"
                    detail = f"连续 {stale_threshold} 次僵死在线，主动注销失败: {lo_detail}"
            else:
                log(
                    f"[stale] 已连续 {new_stale_hits} 次命中 ip_already_online_error，"
                    f"但主动注销仍在冷却中 (剩 {int(logout_remain)}s)，跳过本次注销"
                )
                code = "failed"
                detail = f"{detail} (连续 {new_stale_hits} 次，注销冷却中)"
        else:
            code = "failed"
            detail = f"{detail} (连续 {new_stale_hits}/{stale_threshold} 次)"
    elif code == "ok":
        new_stale_hits = 0
    elif code in ("rate_limited", "proxy_banned"):
        new_stale_hits = stale_hits_for_ip
    else:
        new_stale_hits = 0

    cooldown_map = {
        "rate_limited": RATE_LIMIT_COOLDOWN_SEC,
        "proxy_banned": PROXY_BAN_COOLDOWN_SEC,
        "device_limit": DEVICE_LIMIT_COOLDOWN_SEC,
        "auth_fatal": AUTH_FATAL_COOLDOWN_SEC,
    }
    cd_sec = cooldown_map.get(code, 0)
    new_cooldown = (time.time() + cd_sec) if cd_sec else 0.0
    state_name = {
        "ok": "reconnected",
        "rate_limited": "rate_limited",
        "proxy_banned": "proxy_banned",
        "device_limit": "device_limit",
        "auth_fatal": "auth_fatal",
        "failed": "login_failed",
    }.get(code, "login_failed")
    safe_detail = _sanitize_error(detail)
    info = {
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "state": state_name,
        "interface": if_name,
        "ip": ip,
        "ac_id": ac_id,
        "cooldown_until": new_cooldown,
        "last_login_ts": time.time(),
        "stale_online_hits": new_stale_hits,
        "last_logout_ts": last_logout_ts,
        "detail": safe_detail,
    }
    write_state(info)

    if code == "ok":
        log(f"[login] 成功 ({if_name} {ip}): {safe_detail}")
        return "reconnected", info
    if code == "auth_fatal":
        log(f"[auth_fatal] 账号/密码/欠费异常 ({if_name} {ip}): {safe_detail} -> 熔断 {cd_sec} 秒，请检查 config.json")
        return "auth_fatal", info
    if code == "device_limit":
        log(f"[device_limit] 在线设备数已达上限 ({if_name} {ip}): {safe_detail} -> 冷却 {cd_sec} 秒，请下线多余设备")
        return "device_limit", info
    if cd_sec:
        log(f"[{code}] 门户限制 ({if_name} {ip}): {safe_detail} -> 冷却 {cd_sec} 秒")
        return code, info

    log(f"[login] 失败 ({if_name} {ip}): {safe_detail}")
    return "failed", info


def print_status(cfg: dict, query_portal: bool = False, debug: bool = False) -> int:
    probes = cfg.get("external_probes") or EXTERNAL_TLS_PROBES
    found = select_primary_interface(cfg["portal"], cfg["portal_fallback_ip"], debug=debug, probes=probes)
    if not found:
        print("[status] 未找到活跃物理网卡")
        return 1
    if_name, ip, portal_ok = found
    net_ok, via = has_external_internet(ip, debug=debug, probes=probes)
    st_file = load_state()
    cd = max(0, int(_safe_float(st_file.get("cooldown_until"), 0.0) - time.time()))
    stale_hits = _safe_int(st_file.get("stale_online_hits"), 0)
    stale_threshold = _safe_int(cfg.get("stale_logout_threshold"), STALE_ONLINE_LOGOUT_THRESHOLD)
    print(
        f"[status] 外网={'通' if net_ok else '断'}"
        f"{f'({via})' if net_ok else ''} "
        f"网卡={if_name} 本机IP={ip} 门户TCP={'可达' if portal_ok else '不可达'}"
        f"{f' 限流冷却剩={cd}s' if cd > 0 else ''}"
        f"{f' 僵死计数={stale_hits}/{stale_threshold}' if stale_hits > 0 else ''}"
    )
    if query_portal and portal_ok:
        client = PortalClient(ip, cfg["portal"], cfg["portal_fallback_ip"])
        try:
            st = client.get_jsonp("/cgi-bin/rad_user_info", {"callback": CALLBACK}, retry_on_connect_error=True)
            if is_rate_limited(st):
                print(f"[portal] 门户正处于限流冷却中 (error={st.get('error')})")
            else:
                devices = parse_online_devices(st)
                print(f"[portal] 用户={st.get('user_name') or '<离线>'} 设备数={len(devices)}")
                for d in devices:
                    tag = "[本机]" if d["ip"] == ip else "[其他]"
                    print(f"         {tag} id={d['id']}  {d['class_name']:<10} ip={d['ip']:<16} os={d['os_name']}")
        except Exception as e:
            print(f"[portal] 查询失败: {_sanitize_error(e)}")
    return 0 if net_ok else 1


def run_daemon(cfg: dict, interval: int, boot_wait: bool = False, debug: bool = False) -> int:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    lock = InstanceLock(LOCK_PATH)
    if not lock.acquire():
        if debug:
            print("[daemon] 已有保活实例在运行，本次静默退出")
        return 0

    try:
        log(f"[daemon] 启动成功 (PID={os.getpid()}, 周期={interval}s, 模式=v3零门户TLS探针+动态发现, boot_wait={boot_wait})")
        probes = cfg.get("external_probes") or EXTERNAL_TLS_PROBES

        if boot_wait:
            deadline = time.time() + 180
            while not _stop_requested and time.time() < deadline:
                try:
                    if select_primary_interface(cfg["portal"], cfg["portal_fallback_ip"], debug=debug, probes=probes):
                        break
                except Exception as e:
                    log(f"[error] 开机等待网卡检测异常: {_sanitize_error(e)}")
                time.sleep(10)

        last_sig = ""
        fail_streak = 0

        while not _stop_requested:
            try:
                code, info = check_once(cfg, debug=debug, quiet_when_online=True)
                sig = f"{info.get('state')}|{info.get('interface')}|{info.get('ip')}"
                if sig != last_sig:
                    if code in ("online", "reconnected"):
                        log(
                            f"[state] 外网在线稳定: 网卡={info.get('interface')} IP={info.get('ip')} "
                            f"探针={info.get('probe', 'ok')} (零门户请求)"
                        )
                    elif code == "no_network":
                        log("[state] 当前无可用物理网络，等待恢复...")
                    last_sig = sig

                if code in ("online", "reconnected"):
                    fail_streak = 0
                    sleep_sec = float(interval)
                elif code in ("rate_limited", "proxy_banned", "device_limit", "auth_fatal", "cooldown"):
                    # 冷却期间仍按正常周期做零门户 TLS 探针：若手动连回外网立刻恢复，且绝不触碰门户
                    fail_streak = 0
                    sleep_sec = float(interval) + random.uniform(0.0, 5.0)
                else:
                    fail_streak += 1
                    base_sleep = min(300, max(interval, 60 * (2 ** min(fail_streak - 1, 2))))
                    sleep_sec = float(base_sleep) + random.uniform(0.0, 8.0)
            except Exception as e:
                fail_streak += 1
                base_sleep = min(300, max(interval, 60 * (2 ** min(fail_streak - 1, 2))))
                sleep_sec = float(base_sleep) + random.uniform(0.0, 8.0)
                log(f"[error] 检测周期异常，{sleep_sec:.0f}s 后重试: {_sanitize_error(e)}")

            # 分片睡眠 + 系统休眠唤醒墙钟跳变检测
            end_at = time.time() + sleep_sec
            while not _stop_requested and time.time() < end_at:
                tick_start = time.time()
                step = min(2.0, max(0.2, end_at - tick_start))
                time.sleep(step)
                elapsed = time.time() - tick_start
                if elapsed > step + WAKE_JUMP_THRESHOLD_SEC:
                    log(f"[wake] 检测到系统休眠唤醒（跳过 {int(elapsed)}s），等待 3s 网卡稳定后立即复检")
                    time.sleep(3.0)
                    break

        log("[daemon] 收到退出信号，已正常停止")
        return 0
    finally:
        lock.release()


def main() -> int:
    parser = argparse.ArgumentParser(description="深圳大学校园网静默保活工具 v3（零门户轮询 + 动态发现 + 僵死自愈）")
    parser.add_argument("--status", action="store_true", help="查看当前网卡与外网连通状态（默认零门户请求）")
    parser.add_argument("--portal", action="store_true", help="配合 --status 使用，额外查询一次门户设备明细")
    parser.add_argument("--once", action="store_true", help="执行一次外网检测，真离线才登录")
    parser.add_argument("--daemon", action="store_true", help="后台常驻循环检测（默认每 60 秒）")
    parser.add_argument("--boot-wait", action="store_true", help="开机等待网卡就绪后检测登录并常驻")
    parser.add_argument("--interval", type=int, default=60, help="常驻检测间隔秒数（默认 60）")
    parser.add_argument("--protect-config", action="store_true", help="使用 Windows DPAPI 加密 config.json 中的密码")
    parser.add_argument("--debug", action="store_true", help="打印详细诊断信息")
    args = parser.parse_args()

    if args.protect_config:
        return protect_config_file()

    cfg = load_config()
    if args.status:
        return print_status(cfg, query_portal=args.portal, debug=args.debug)
    if args.daemon or args.boot_wait:
        return run_daemon(cfg, interval=max(15, args.interval), boot_wait=args.boot_wait, debug=args.debug)

    code, _ = check_once(cfg, debug=args.debug, quiet_when_online=False)
    return 0 if code in ("online", "reconnected") else 1


if __name__ == "__main__":
    sys.exit(main())
