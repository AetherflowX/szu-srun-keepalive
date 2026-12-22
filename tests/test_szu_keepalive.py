import hashlib
import hmac
import http.client
import importlib.util
import os
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests
import urllib3


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "szu_keepalive.py"


def load_module():
    spec = importlib.util.spec_from_file_location("szu_keepalive_under_test", SCRIPT_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def mod(tmp_path, monkeypatch):
    m = load_module()
    monkeypatch.setattr(m, "STATE_PATH", str(tmp_path / "state.json"))
    monkeypatch.setattr(m, "LOG_PATH", str(tmp_path / "szu_keepalive.log"))
    monkeypatch.setattr(m.time, "sleep", lambda _s: None)
    m._MEM_GUARD["cooldown_until"] = 0.0
    m._MEM_GUARD["last_login_ts"] = 0.0
    m._MEM_GUARD["last_logout_ts"] = 0.0
    return m


def make_cfg(pinned=True):
    return {
        "username": "testuser",
        "password": "testpassword",
        "portal": "https://net.szu.edu.cn",
        "portal_fallback_ip": "172.31.63.36",
        "ac_id": 12,
        "ac_id_pinned": pinned,
        "external_probes": (("223.5.5.5", 443, "dns.alidns.com"),),
        "min_login_gap_sec": 180,
        "stale_logout_threshold": 5,
        "stale_logout_cooldown_sec": 1800,
        "stale_relogin_wait_sec": 5.0,
    }


def test_five_consecutive_stale_hits_trigger_dm_logout_and_relogin(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])

    calls = []
    online_after_logout = [False]

    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))
    monkeypatch.setattr(
        mod,
        "has_external_internet",
        lambda ip, debug=False, probes=None: (True, "dns.alidns.com") if online_after_logout[0] else (False, ""),
    )

    class FakePortalClient:
        def __init__(self, src_ip, portal_url, fallback_ip):
            self.src_ip = src_ip

        def get_jsonp(self, path, params, timeout=6, retry_on_connect_error=False):
            calls.append((path, dict(params)))
            if path == "/cgi-bin/get_challenge":
                return {"challenge": "tok123", "client_ip": self.src_ip}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "login":
                expected_hmd5 = hmac.new(b"tok123", b"testpassword", hashlib.md5).hexdigest()
                assert params["password"] == "{MD5}" + expected_hmd5
                if online_after_logout[0]:
                    return {"error": "ok", "suc_msg": "login_ok"}
                return {"error": "ok", "suc_msg": "ip_already_online_error"}
            if path == "/cgi-bin/rad_user_dm":
                t = params["time"]
                expected_sign = hashlib.sha1(
                    f"{t}{params['username']}{params['ip']}{params['unbind']}{t}".encode("utf-8")
                ).hexdigest()
                assert params["sign"] == expected_sign
                assert params["unbind"] == 1
                online_after_logout[0] = True
                return {"error": "ok", "res": "ok", "suc_msg": "logout_ok"}
            raise AssertionError(f"Unexpected portal call: {path} {params}")

    monkeypatch.setattr(mod, "PortalClient", FakePortalClient)
    cfg = make_cfg()

    for expected_hit in range(1, 5):
        code, info = mod.check_once(cfg)
        assert code == "failed"
        assert info["stale_online_hits"] == expected_hit
        assert not any(p == "/cgi-bin/rad_user_dm" for p, _ in calls)

        now[0] += 60.0
        g_code, g_info = mod.check_once(cfg)
        assert g_code == "cooldown"
        assert g_info["stale_online_hits"] == expected_hit

        now[0] += 130.0

    code5, info5 = mod.check_once(cfg)
    assert code5 == "reconnected"
    assert info5["state"] == "reconnected"
    assert info5["stale_online_hits"] == 0
    assert info5["last_logout_ts"] > 0
    assert "[僵死自愈]" in info5["detail"]

    dm_calls = [c for c in calls if c[0] == "/cgi-bin/rad_user_dm"]
    assert len(dm_calls) == 1


def test_logout_cooldown_prevents_repeated_logout_during_upstream_outage(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))
    monkeypatch.setattr(mod, "has_external_internet", lambda ip, debug=False, probes=None: (False, ""))

    dm_count = [0]

    class FakePortalClient:
        def __init__(self, src_ip, portal_url, fallback_ip):
            self.src_ip = src_ip

        def get_jsonp(self, path, params, timeout=6, retry_on_connect_error=False):
            if path == "/cgi-bin/get_challenge":
                return {"challenge": "tok123", "client_ip": self.src_ip}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "login":
                return {"error": "ok", "suc_msg": "ip_already_online_error"}
            if path == "/cgi-bin/rad_user_dm":
                dm_count[0] += 1
                return {"error": "ok"}
            raise AssertionError(path)

    monkeypatch.setattr(mod, "PortalClient", FakePortalClient)
    cfg = make_cfg()

    mod.write_state({
        "ip": "172.31.0.10",
        "last_login_ts": now[0] - 200,
        "stale_online_hits": 4,
        "last_logout_ts": now[0] - 300,
    })

    code, info = mod.check_once(cfg)
    assert code == "failed"
    assert dm_count[0] == 0
    assert info["stale_online_hits"] == 5
    assert "注销冷却中" in info["detail"]

    now[0] += 1600.0
    code2, info2 = mod.check_once(cfg)
    assert code2 == "failed"
    assert dm_count[0] == 1
    assert info2["stale_online_hits"] == 0


def test_dm_failure_falls_back_to_normal_srun_portal_logout(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))

    healed = [False]
    monkeypatch.setattr(
        mod,
        "has_external_internet",
        lambda ip, debug=False, probes=None: (True, "doh.pub") if healed[0] else (False, ""),
    )

    seen_paths = []

    class FakePortalClient:
        def __init__(self, src_ip, portal_url, fallback_ip):
            self.src_ip = src_ip

        def get_jsonp(self, path, params, timeout=6, retry_on_connect_error=False):
            seen_paths.append((path, params.get("action")))
            if path == "/cgi-bin/get_challenge":
                return {"challenge": "tok123", "client_ip": self.src_ip}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "login":
                return {"error": "ok", "suc_msg": "login_ok" if healed[0] else "ip_already_online_error"}
            if path == "/cgi-bin/rad_user_dm":
                return {"error": "dm_disabled", "error_msg": "not supported"}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "logout":
                healed[0] = True
                return {"error": "ok", "suc_msg": "logout_ok"}
            raise AssertionError((path, params))

    monkeypatch.setattr(mod, "PortalClient", FakePortalClient)
    mod.write_state({
        "ip": "172.31.0.10",
        "last_login_ts": now[0] - 200,
        "stale_online_hits": 4,
        "last_logout_ts": 0,
    })

    code, info = mod.check_once(make_cfg())
    assert code == "reconnected"
    assert ("/cgi-bin/rad_user_dm", None) in seen_paths
    assert ("/cgi-bin/srun_portal", "logout") in seen_paths


def test_rate_limit_during_logout_aborts_relogin_immediately(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))
    monkeypatch.setattr(mod, "has_external_internet", lambda ip, debug=False, probes=None: (False, ""))

    login_calls = [0]
    normal_logout_calls = [0]

    class FakePortalClient:
        def __init__(self, src_ip, portal_url, fallback_ip):
            self.src_ip = src_ip

        def get_jsonp(self, path, params, timeout=6, retry_on_connect_error=False):
            if path == "/cgi-bin/get_challenge":
                return {"challenge": "tok123", "client_ip": self.src_ip}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "login":
                login_calls[0] += 1
                return {"error": "ok", "suc_msg": "ip_already_online_error"}
            if path == "/cgi-bin/rad_user_dm":
                return {"error": "speed_limit_error", "error_msg": "操作太频繁"}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "logout":
                normal_logout_calls[0] += 1
                return {"error": "ok"}
            raise AssertionError(path)

    monkeypatch.setattr(mod, "PortalClient", FakePortalClient)
    mod.write_state({
        "ip": "172.31.0.10",
        "last_login_ts": now[0] - 200,
        "stale_online_hits": 4,
        "last_logout_ts": 0,
    })

    code, info = mod.check_once(make_cfg())
    assert code == "rate_limited"
    assert login_calls[0] == 1
    assert normal_logout_calls[0] == 0
    assert info["cooldown_until"] >= now[0] + mod.RATE_LIMIT_COOLDOWN_SEC - 1


def test_ip_change_and_online_reset_stale_counter(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])

    mod.write_state({
        "ip": "172.30.0.20",
        "last_login_ts": now[0] - 200,
        "stale_online_hits": 4,
        "last_logout_ts": 0,
    })

    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))
    monkeypatch.setattr(mod, "has_external_internet", lambda ip, debug=False, probes=None: (False, ""))

    class FakePortalClient:
        def __init__(self, src_ip, portal_url, fallback_ip):
            self.src_ip = src_ip

        def get_jsonp(self, path, params, timeout=6, retry_on_connect_error=False):
            if path == "/cgi-bin/get_challenge":
                return {"challenge": "tok123", "client_ip": self.src_ip}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "login":
                return {"error": "ok", "suc_msg": "ip_already_online_error"}
            raise AssertionError(f"Should NOT logout on IP switch: {path}")

    monkeypatch.setattr(mod, "PortalClient", FakePortalClient)
    code, info = mod.check_once(make_cfg())
    assert code == "failed"
    assert info["stale_online_hits"] == 1

    monkeypatch.setattr(mod, "has_external_internet", lambda ip, debug=False, probes=None: (True, "dns.alidns.com"))
    code2, info2 = mod.check_once(make_cfg())
    assert code2 == "online"
    assert info2["stale_online_hits"] == 0


def test_parse_jsonp_handles_string_and_plain_logout_ok(mod):
    assert mod._is_logout_ok(mod.parse_jsonp('cb("logout_ok")')) is True
    assert mod._is_logout_ok(mod.parse_jsonp("cb('not_online_error')")) is True
    assert mod._is_logout_ok(mod.parse_jsonp("logout_ok")) is True
    with pytest.raises(ValueError):
        mod.parse_jsonp("<html><body>502 Bad Gateway</body></html>")


def test_get_jsonp_retries_only_on_pre_send_connect_error_and_readonly_only(mod, monkeypatch):
    monkeypatch.setattr(mod, "resolve_portal_ip", lambda u, fb, src_ip=None: ("net.szu.edu.cn", "172.31.63.36", False))
    client = mod.PortalClient("172.31.0.10", "https://net.szu.edu.cn", "172.31.63.36")

    attempts = []

    # 1) Mutating login/logout (default retry_on_connect_error=False) MUST NOT retry even on ConnectTimeout/NewConnectionError
    class ConnectTimeoutSession:
        def get(self, url, **kw):
            attempts.append(url)
            raise requests.exceptions.ConnectTimeout("connect timeout")
        def close(self):
            pass

    monkeypatch.setattr(client, "_build_session", lambda force_fallback=False: (ConnectTimeoutSession(), "https://net.szu.edu.cn", {}))
    with pytest.raises(requests.exceptions.ConnectTimeout):
        client.get_jsonp("/cgi-bin/srun_portal", {"action": "login"})
    assert len(attempts) == 1

    # 2) Even for read-only calls (retry_on_connect_error=True), ProtocolError / RemoteDisconnected MUST NOT retry
    attempts.clear()

    class RemoteDiscSession:
        def get(self, url, **kw):
            attempts.append(url)
            proto = urllib3.exceptions.ProtocolError("Connection aborted.", http.client.RemoteDisconnected("closed"))
            raise requests.exceptions.ConnectionError(proto)
        def close(self):
            pass

    monkeypatch.setattr(client, "_build_session", lambda force_fallback=False: (RemoteDiscSession(), "https://net.szu.edu.cn", {}))
    with pytest.raises(requests.exceptions.ConnectionError):
        client.get_jsonp("/cgi-bin/get_challenge", {}, retry_on_connect_error=True)
    assert len(attempts) == 1

    # 3) ReadTimeout MUST NOT retry
    attempts.clear()

    class ReadTimeoutSession:
        def get(self, url, **kw):
            attempts.append(url)
            raise requests.exceptions.ReadTimeout("slow portal")
        def close(self):
            pass

    monkeypatch.setattr(client, "_build_session", lambda force_fallback=False: (ReadTimeoutSession(), "https://net.szu.edu.cn", {}))
    with pytest.raises(requests.exceptions.ReadTimeout):
        client.get_jsonp("/cgi-bin/get_challenge", {}, retry_on_connect_error=True)
    assert len(attempts) == 1

    # 4) Non-JSON HTML (ValueError) MUST NOT retry
    attempts.clear()

    class HtmlResp:
        text = "<html>error</html>"
        def raise_for_status(self):
            pass

    class HtmlSession:
        def get(self, url, **kw):
            attempts.append(url)
            return HtmlResp()
        def close(self):
            pass

    monkeypatch.setattr(client, "_build_session", lambda force_fallback=False: (HtmlSession(), "https://net.szu.edu.cn", {}))
    with pytest.raises(ValueError):
        client.get_jsonp("/cgi-bin/rad_user_dm", {"ip": "172.31.0.10"})
    assert len(attempts) == 1

    # 5) Read-only call WITH explicit pre-send NewConnectionError SHOULD retry once via fallback & promote used_fallback
    attempts.clear()
    fallbacks = []

    class OkResp:
        text = 'cb({"error":"ok"})'
        def raise_for_status(self):
            pass

    class PreSendFailThenOkSession:
        def __init__(self, fb):
            self.fb = fb
        def get(self, url, **kw):
            attempts.append(url)
            if not self.fb:
                nc = urllib3.exceptions.NewConnectionError(None, "Failed to establish a new connection")
                mr = urllib3.exceptions.MaxRetryError(None, url, reason=nc)
                raise requests.exceptions.ConnectionError(mr)
            return OkResp()
        def close(self):
            pass

    def fake_build(force_fallback=False):
        fallbacks.append(force_fallback)
        return PreSendFailThenOkSession(force_fallback), ("https://172.31.63.36" if force_fallback else "https://net.szu.edu.cn"), {}

    monkeypatch.setattr(client, "_build_session", fake_build)
    assert client.get_jsonp("/cgi-bin/get_challenge", {}, retry_on_connect_error=True) == {"error": "ok"}
    assert fallbacks == [False, True]
    assert client.used_fallback is True


def test_virtual_if_filters_yuelink_even_on_campus_subnet(mod, monkeypatch):
    fake_stats = {
        "YueLink": SimpleNamespace(isup=True),
        "sing-box": SimpleNamespace(isup=True),
        "Ethernet": SimpleNamespace(isup=True),
    }
    fake_addrs = {
        "YueLink": [SimpleNamespace(family=socket.AF_INET, address="172.19.0.1")],
        "sing-box": [SimpleNamespace(family=socket.AF_INET, address="172.19.0.2")],
        "Ethernet": [SimpleNamespace(family=socket.AF_INET, address="172.31.0.10")],
    }
    monkeypatch.setattr(mod.psutil, "net_if_stats", lambda: fake_stats)
    monkeypatch.setattr(mod.psutil, "net_if_addrs", lambda: fake_addrs)
    assert mod.list_physical_candidates() == [("Ethernet", "172.31.0.10", False)]


def test_corrupted_state_json_and_fresh_now_ts_do_not_crash(mod, monkeypatch):
    mod.write_state({
        "ip": "172.31.0.10",
        "stale_online_hits": "bad_int",
        "last_logout_ts": "not_a_float",
        "cooldown_until": None,
        "last_login_ts": 1_800_000_000.0,
    })

    clock = [1_800_000_170.0]
    monkeypatch.setattr(mod.time, "time", lambda: clock[0])
    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))

    def slow_probe(ip, debug=False, probes=None):
        clock[0] += 7.5
        return False, ""

    monkeypatch.setattr(mod, "has_external_internet", slow_probe)
    login_called = [False]

    def fake_login(client, cfg, debug=False, ac_id_override=None, ac_src_override=None):
        login_called[0] = True
        return "ok", "ok"

    monkeypatch.setattr(mod, "do_login", fake_login)
    code, info = mod.check_once(make_cfg())
    assert login_called[0] is True
    assert code == "reconnected"
    assert info["stale_online_hits"] == 0


def test_daemon_loop_survives_unexpected_exception_in_check_once(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "LOCK_PATH", str(tmp_path / ".lock"))
    monkeypatch.setattr(mod, "_stop_requested", False)
    calls = [0]

    def flaky_check(cfg, debug=False, quiet_when_online=True):
        calls[0] += 1
        if calls[0] == 1:
            raise OSError("transient psutil NIC reset")
        mod._stop_requested = True
        return "online", {"state": "online", "interface": "Ethernet", "ip": "172.31.0.10", "probe": "dns.alidns.com"}

    monkeypatch.setattr(mod, "check_once", flaky_check)
    t = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: t[0])
    monkeypatch.setattr(mod.time, "sleep", lambda s: t.__setitem__(0, t[0] + s + 0.5))

    assert mod.run_daemon(make_cfg(), interval=15) == 0
    assert calls[0] == 2
    assert "[error] 检测周期异常" in Path(mod.LOG_PATH).read_text(encoding="utf-8")


def test_hmd5_matches_portal_js_hmac_md5(mod):
    expected = hmac.new(b"tok456", b"pass123", hashlib.md5).hexdigest()
    plain_md5 = hashlib.md5(b"pass123tok456").hexdigest()
    actual = mod.compute_hmd5("pass123", "tok456")
    assert actual == expected
    assert actual != plain_md5


def test_sanitize_error_strips_url_queries_and_credentials(mod):
    raw = (
        "HTTPSConnectionPool(host='net.szu.edu.cn', port=443): "
        "Max retries exceeded with url: /cgi-bin/srun_portal?username=100001&password={MD5}deadbeef&info={SRBX1}secret "
        "(Caused by ConnectionError: https://net.szu.edu.cn/cgi-bin/rad_user_dm?ip=172.31.0.10&sign=abcdef123)"
    )
    cleaned = mod._sanitize_error(raw)
    assert "100001" not in cleaned
    assert "deadbeef" not in cleaned
    assert "secret" not in cleaned
    assert "abcdef123" not in cleaned
    assert "/cgi-bin/srun_portal?<redacted>" in cleaned
    assert "https://net.szu.edu.cn/cgi-bin/rad_user_dm?<redacted>" in cleaned


def test_classify_portal_error_covers_e2532_e2620_and_auth_fatal(mod):
    assert mod.classify_portal_error({"ecode": "E2532", "error_msg": "两次认证的间隔太短"}) == "rate_limited"
    assert mod.classify_portal_error({"ecode": "E2620", "error_msg": "您已经在线了，超出在线设备数"}) == "device_limit"
    assert mod.classify_portal_error({"ecode": "E2534", "error_msg": "代理行为"}) == "proxy_banned"
    assert mod.classify_portal_error({"ecode": "E2901", "error_msg": "密码错误"}) == "auth_fatal"
    assert mod.classify_portal_error({"error": "ok", "suc_msg": "ip_already_online_error"}) is None


def test_device_limit_e2620_triggers_15min_cooldown(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))
    monkeypatch.setattr(mod, "has_external_internet", lambda ip, debug=False, probes=None: (False, ""))

    class FakeClient:
        def __init__(self, src_ip, portal_url, fallback_ip):
            self.src_ip = src_ip
        def get_jsonp(self, path, params, timeout=6, retry_on_connect_error=False):
            if path == "/cgi-bin/get_challenge":
                return {"challenge": "tok1", "client_ip": self.src_ip}
            return {"error": "login_error", "ecode": "E2620", "error_msg": "already_online_limit"}

    monkeypatch.setattr(mod, "PortalClient", FakeClient)
    code, info = mod.check_once(make_cfg())
    assert code == "device_limit"
    assert info["state"] == "device_limit"
    assert info["cooldown_until"] >= now[0] + mod.DEVICE_LIMIT_COOLDOWN_SEC - 1


def test_resolve_portal_ip_uses_direct_interface_dns_when_system_dns_is_fakeip(mod, monkeypatch):
    monkeypatch.setattr(mod.socket, "gethostbyname", lambda host: "198.18.0.55")
    monkeypatch.setattr(mod, "get_interface_dns_servers", lambda src_ip: ["192.168.247.6"])
    monkeypatch.setattr(mod, "_dns_query_a_direct", lambda src_ip, dns_ip, domain: "172.31.99.88" if dns_ip == "192.168.247.6" else None)

    host, ip, need_ip_mode = mod.resolve_portal_ip("https://net.szu.edu.cn", "172.31.63.36", src_ip="172.31.0.10")
    assert host == "net.szu.edu.cn"
    assert ip == "172.31.99.88"
    assert need_ip_mode is True


def test_discover_ac_id_captive_and_portal_and_pinned(mod, monkeypatch):
    monkeypatch.setattr(mod, "resolve_portal_ip", lambda u, fb, src_ip=None: ("net.szu.edu.cn", "172.31.63.36", False))
    client = mod.PortalClient("172.31.0.10", "https://net.szu.edu.cn", "172.31.63.36")

    assert mod.discover_ac_id(client, make_cfg(pinned=True)) == (12, "config")

    class FakeCaptiveResp:
        status_code = 302
        headers = {"Location": "https://net.szu.edu.cn/srun_portal_pc?ac_id=7&theme=pro"}
        text = ""

    class FakeCaptiveSession:
        trust_env = True
        def mount(self, *a, **kw): pass
        def get(self, *a, **kw): return FakeCaptiveResp()
        def close(self): pass

    monkeypatch.setattr(mod.requests, "Session", FakeCaptiveSession)
    assert mod.discover_ac_id(client, make_cfg(pinned=False)) == (7, "captive")

    class FakeNoRedirectResp:
        status_code = 200
        headers = {}
        text = "Microsoft Connect Test"

    class FakeNoRedirectSession(FakeCaptiveSession):
        def get(self, *a, **kw): return FakeNoRedirectResp()

    monkeypatch.setattr(mod.requests, "Session", FakeNoRedirectSession)
    monkeypatch.setattr(
        client,
        "get_text",
        lambda path="/", timeout=4.0: (
            "https://net.szu.edu.cn/index_1.html",
            '<meta http-equiv="refresh" content="0;url=/srun_portal_pc?ac_id=19&amp;theme=proyx">',
        ),
    )
    assert mod.discover_ac_id(client, make_cfg(pinned=False)) == (19, "portal")

    monkeypatch.setattr(client, "get_text", lambda path="/", timeout=4.0: ("https://net.szu.edu.cn/", "<html></html>"))
    assert mod.discover_ac_id(client, make_cfg(pinned=False)) == (12, "default")


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI only")
def test_dpapi_roundtrip_on_windows(mod):
    secret = "Szu!Pass#2026_中文测试"
    enc = mod.dpapi_protect(secret)
    assert secret not in enc
    assert mod.dpapi_unprotect(enc) == secret


def test_daemon_wake_jump_triggers_immediate_recheck(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "LOCK_PATH", str(tmp_path / ".lock"))
    monkeypatch.setattr(mod, "_stop_requested", False)
    calls = [0]

    def fake_check(cfg, debug=False, quiet_when_online=True):
        calls[0] += 1
        if calls[0] >= 2:
            mod._stop_requested = True
        return "online", {"state": "online", "interface": "Ethernet", "ip": "172.31.0.10", "probe": "dns.alidns.com"}

    monkeypatch.setattr(mod, "check_once", fake_check)
    t = [1_800_000_000.0]
    sleep_idx = [0]

    def fake_sleep(s):
        sleep_idx[0] += 1
        if sleep_idx[0] == 1:
            t[0] += 120.0
        else:
            t[0] += s

    monkeypatch.setattr(mod.time, "time", lambda: t[0])
    monkeypatch.setattr(mod.time, "sleep", fake_sleep)

    assert mod.run_daemon(make_cfg(), interval=60) == 0
    assert calls[0] == 2
    assert "[wake] 检测到系统休眠唤醒" in Path(mod.LOG_PATH).read_text(encoding="utf-8")


# ---------------- v3.1 Peer-Review Hardening Tests ----------------

def test_corrupted_state_json_enters_conservative_cooldown_without_login(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))
    monkeypatch.setattr(mod, "has_external_internet", lambda ip, debug=False, probes=None: (False, ""))

    # Truncated / corrupted JSON on disk
    Path(mod.STATE_PATH).write_text('{"cooldown_until": 9999999999', encoding="utf-8")

    login_called = [False]
    monkeypatch.setattr(mod, "do_login", lambda *a, **kw: (login_called.__setitem__(0, True), ("ok", "ok"))[1])

    code, info = mod.check_once(make_cfg())
    assert code == "cooldown"
    assert info["state"] == "state_error"
    assert info["cooldown_until"] >= now[0] + mod.STATE_CORRUPT_COOLDOWN_SEC - 1
    assert login_called[0] is False


def test_write_state_failure_aborts_login_and_sets_memory_guard(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))
    monkeypatch.setattr(mod, "has_external_internet", lambda ip, debug=False, probes=None: (False, ""))
    monkeypatch.setattr(mod, "write_state", lambda data: False)

    login_called = [False]
    monkeypatch.setattr(mod, "do_login", lambda *a, **kw: (login_called.__setitem__(0, True), ("ok", "ok"))[1])

    code, info = mod.check_once(make_cfg())
    assert code == "cooldown"
    assert info["state"] == "state_error"
    assert login_called[0] is False
    assert mod._MEM_GUARD["cooldown_until"] >= now[0] + mod.STATE_CORRUPT_COOLDOWN_SEC - 1


def test_log_universally_sanitizes_logout_error_and_debug_json(mod):
    mod.log('[logout] 失败: https://net.szu.edu.cn/cgi-bin/rad_user_dm?username=100001&sign=SIG_LEAK_999')
    mod.log('[debug] login 响应: {"error":"fail","user_name":"U999","password":"PWD_LEAK_888","sign":"S777","error_msg":"err?user_password=TOPSECRET"}')
    text = Path(mod.LOG_PATH).read_text(encoding="utf-8")
    for leaked in ("100001", "SIG_LEAK_999", "U999", "PWD_LEAK_888", "S777", "TOPSECRET"):
        assert leaked not in text


def test_dynamic_ac_id_propagates_to_fallback_logout_during_stale_heal(mod, monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr(mod.time, "time", lambda: now[0])
    monkeypatch.setattr(mod, "select_primary_interface", lambda *a, **kw: ("Ethernet", "172.31.0.10", True))
    monkeypatch.setattr(mod, "discover_ac_id", lambda client, cfg, debug=False: (19, "portal"))

    healed = [False]
    monkeypatch.setattr(
        mod,
        "has_external_internet",
        lambda ip, debug=False, probes=None: (True, "dns.alidns.com") if healed[0] else (False, ""),
    )

    logout_acids = []
    login_acids = []

    class FakeClient:
        def __init__(self, src_ip, portal_url, fallback_ip):
            self.src_ip = src_ip
        def get_jsonp(self, path, params, timeout=6, retry_on_connect_error=False):
            if path == "/cgi-bin/get_challenge":
                return {"challenge": "tok19", "client_ip": self.src_ip}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "login":
                login_acids.append(params.get("ac_id"))
                return {"error": "ok", "suc_msg": "login_ok" if healed[0] else "ip_already_online_error"}
            if path == "/cgi-bin/rad_user_dm":
                return {"error": "dm_disabled"}
            if path == "/cgi-bin/srun_portal" and params.get("action") == "logout":
                logout_acids.append(params.get("ac_id"))
                healed[0] = True
                return {"error": "ok", "suc_msg": "logout_ok"}
            raise AssertionError((path, params))

    monkeypatch.setattr(mod, "PortalClient", FakeClient)
    mod.write_state({
        "ip": "172.31.0.10",
        "last_login_ts": now[0] - 200,
        "stale_online_hits": 4,
        "last_logout_ts": 0,
    })

    code, info = mod.check_once(make_cfg(pinned=False))
    assert code == "reconnected"
    assert logout_acids == [19]
    assert login_acids == [19, 19]
    assert info["ac_id"] == 19


def test_http_portal_fallback_does_not_raise_assert_hostname_typeerror(mod, monkeypatch):
    monkeypatch.setattr(mod, "resolve_portal_ip", lambda u, fb, src_ip=None: ("portal.example", "127.0.0.1", True))
    client = mod.PortalClient("127.0.0.1", "http://portal.example", "127.0.0.1")
    s, base, headers = client._build_session(force_fallback=True)
    try:
        assert base == "http://127.0.0.1"
        assert headers["Host"] == "portal.example"
        adapter = s.get_adapter("http://127.0.0.1")
        assert adapter.sni_host is None
        # Instantiate actual HTTP connection pool to prove assert_hostname is NOT injected
        pool = adapter.poolmanager.connection_from_url("http://127.0.0.1:80")
        conn = pool._new_conn()
        assert conn is not None
    finally:
        s.close()


def test_legacy_local_area_connection_kept_while_wifi_direct_star_filtered(mod, monkeypatch):
    fake_stats = {
        "本地连接* 1": SimpleNamespace(isup=True),
        "本地连接* 2": SimpleNamespace(isup=True),
        "本地连接": SimpleNamespace(isup=True),
    }
    fake_addrs = {
        "本地连接* 1": [SimpleNamespace(family=socket.AF_INET, address="172.31.0.99")],
        "本地连接* 2": [SimpleNamespace(family=socket.AF_INET, address="172.31.0.98")],
        "本地连接": [SimpleNamespace(family=socket.AF_INET, address="172.31.0.10")],
    }
    monkeypatch.setattr(mod.psutil, "net_if_stats", lambda: fake_stats)
    monkeypatch.setattr(mod.psutil, "net_if_addrs", lambda: fake_addrs)
    assert mod.list_physical_candidates() == [("本地连接", "172.31.0.10", False)]


def test_external_redirect_ac_id_is_rejected(mod, monkeypatch):
    monkeypatch.setattr(mod, "resolve_portal_ip", lambda u, fb, src_ip=None: ("net.szu.edu.cn", "172.31.63.36", False))
    client = mod.PortalClient("172.31.0.10", "https://net.szu.edu.cn", "172.31.63.36")

    # 1) get_text() rejects external redirect
    class ExternalRedirResp:
        status_code = 302
        url = "https://net.szu.edu.cn/"
        headers = {"Location": "https://evil.example/login?ac_id=999"}
        text = "ac_id=999"

    class ExternalRedirSession:
        def get(self, *a, **kw): return ExternalRedirResp()
        def close(self): pass

    monkeypatch.setattr(client, "_build_session", lambda force_fallback=False: (ExternalRedirSession(), "https://net.szu.edu.cn", {}))
    assert client.get_text("/") == ("", "")

    # 2) discover_ac_id() rejects external captive redirect too and falls back safely to default 12
    class CaptiveEvilSession:
        trust_env = True
        def mount(self, *a, **kw): pass
        def get(self, *a, **kw): return ExternalRedirResp()
        def close(self): pass

    monkeypatch.setattr(mod.requests, "Session", CaptiveEvilSession)
    assert mod.discover_ac_id(client, make_cfg(pinned=False)) == (12, "default")
