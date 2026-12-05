#!/usr/bin/env python3
"""
Генератор бесплатной VPN-подписки для Happ (VLESS + Reality),
проверенной на работу Google Antigravity и моделей Gemini из РФ и СНГ.

Работает и на Windows (локально), и на Linux (в GitHub Actions для автообновления).
"""
from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import parse_qs, quote, unquote, urlparse

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = pathlib.Path(__file__).resolve().parents[1]
SUB_DIR = ROOT / "sub"
SUB_DIR.mkdir(parents=True, exist_ok=True)

# Источники свежих бесплатных VLESS-конфигов (через api.github.com и jsdelivr — доступны из РФ)
FEEDS = [
    "https://api.github.com/repos/sakazxc1400-creator/free-vpn-sub/contents/output/sub.txt?ref=data",
    "https://api.github.com/repos/sakazxc1400-creator/free-vpn-sub/contents/output/vless.txt?ref=data",
    "https://api.github.com/repos/Au1rxx/free-vpn-subscriptions/contents/output/protocol/vless/v2ray-base64-0001.txt",
    "https://api.github.com/repos/Au1rxx/free-vpn-subscriptions/contents/output/protocol/vless/v2ray-base64-0002.txt",
    "https://api.github.com/repos/Au1rxx/free-vpn-subscriptions/contents/output/protocol/vless/v2ray-base64-0003.txt",
    "https://cdn.jsdelivr.net/gh/sakazxc1400-creator/free-vpn-sub@data/output/sub.txt",
    "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vless.txt",
]

# Страны, где Gemini / Antigravity заблокированы со стороны Google
BLOCKED_GOOGLE_GL = {"RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU", "??"}

COUNTRY_NAMES = {
    "US": "🇺🇸 США",
    "NL": "🇳🇱 Нидерланды",
    "DE": "🇩🇪 Германия",
    "FI": "🇫🇮 Финляндия",
    "FR": "🇫🇷 Франция",
    "GB": "🇬🇧 Британия",
    "SE": "🇸🇪 Швеция",
    "PL": "🇵🇱 Польша",
    "AT": "🇦🇹 Австрия",
    "CH": "🇨🇭 Швейцария",
    "EE": "🇪🇪 Эстония",
    "LV": "🇱🇻 Латвия",
    "LT": "🇱🇹 Литва",
    "CZ": "🇨🇿 Чехия",
    "JP": "🇯🇵 Япония",
    "SG": "🇸🇬 Сингапур",
    "CA": "🇨🇦 Канада",
    "TR": "🇹🇷 Турция",
    "IT": "🇮🇹 Италия",
    "ES": "🇪🇸 Испания",
    "NO": "🇳🇴 Норвегия",
    "AE": "🇦🇪 ОАЭ",
    "HR": "🇭🇷 Хорватия",
    "BG": "🇧🇬 Болгария",
    "RO": "🇷🇴 Румыния",
    "HU": "🇭🇺 Венгрия",
    "BE": "🇧🇪 Бельгия",
    "DK": "🇩🇰 Дания",
    "IE": "🇮🇪 Ирландия",
    "MD": "🇲🇩 Молдова",
    "AM": "🇦🇲 Армения",
    "GE": "🇬🇪 Грузия",
    "KZ": "🇰🇿 Казахстан",
}

NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def find_xray() -> pathlib.Path:
    candidates = [
        ROOT / "desktop" / "bin" / ("xray.exe" if os.name == "nt" else "xray"),
        pathlib.Path(os.environ.get("APPDATA", "")) / "RayVPN" / "bin" / "xray.exe",
    ]
    for p in candidates:
        if p.exists():
            return p
    found = shutil.which("xray")
    if found:
        return pathlib.Path(found)
    raise FileNotFoundError("Не найден xray / xray.exe. Положи его в desktop/bin/ или установи в PATH.")


def fetch_text(url: str, timeout: int = 15) -> str:
    ctx = ssl.create_default_context()
    headers = {"User-Agent": "RayVPN-SubBuilder/2.0"}
    if "api.github.com" in url:
        headers["Accept"] = "application/vnd.github.raw"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def parse_vless(link: str) -> dict | None:
    link = link.strip()
    if not link.lower().startswith("vless://"):
        return None
    try:
        u = urlparse(link)
        if not u.hostname or not u.username:
            return None
        uid = unquote(u.username).strip()
        uuid.UUID(uid)
        port = u.port or 443
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        security = q.get("security", "none").lower()
        network = q.get("type", "tcp").lower()
        sni = q.get("sni", q.get("peer", "")).strip()
        pbk = q.get("pbk", "").strip()
        sid = q.get("sid", "").strip()
        spx = q.get("spx", "/").strip() or "/"
        fp = q.get("fp", "chrome").strip() or "chrome"
        flow = q.get("flow", "").strip()
        service_name = q.get("serviceName", "").strip()
        path = q.get("path", "").strip()
        host = q.get("host", "").strip()

        # Берём только VLESS + Reality (лучший обход ТСПУ РКН)
        if security != "reality":
            return None
        if len(pbk) < 40 or not sni or len(sid) > 16:
            return None
        if network not in ("tcp", "grpc", "xhttp"):
            return None

        return {
            "address": u.hostname,
            "port": port,
            "uuid": uid,
            "security": security,
            "network": network,
            "flow": flow,
            "sni": sni,
            "fp": fp,
            "pbk": pbk,
            "sid": sid,
            "spx": spx,
            "service_name": service_name,
            "path": path,
            "host": host,
        }
    except Exception:
        return None


def build_outbound(s: dict, tag: str) -> dict:
    user = {"id": s["uuid"], "encryption": "none"}
    if s["flow"] and s["network"] == "tcp":
        user["flow"] = s["flow"]
    stream: dict = {
        "network": s["network"],
        "security": "reality",
        "realitySettings": {
            "serverName": s["sni"],
            "fingerprint": s["fp"],
            "publicKey": s["pbk"],
            "shortId": s["sid"],
            "spiderX": s["spx"],
        },
    }
    if s["network"] == "grpc":
        stream["grpcSettings"] = {"serviceName": s["service_name"]}
    elif s["network"] == "xhttp":
        stream["xhttpSettings"] = {"path": s["path"] or "/", "host": s["host"]}
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": s["address"], "port": s["port"], "users": [user]}]},
        "streamSettings": stream,
    }


def to_vless_link(s: dict, name: str) -> str:
    params = {
        "type": s["network"],
        "security": "reality",
        "encryption": "none",
        "flow": s["flow"] if s["network"] == "tcp" else "",
        "sni": s["sni"],
        "fp": s["fp"],
        "pbk": s["pbk"],
        "sid": s["sid"],
        "spx": s["spx"],
        "serviceName": s["service_name"] if s["network"] == "grpc" else "",
        "path": s["path"] if s["network"] == "xhttp" else "",
        "host": s["host"] if s["network"] == "xhttp" else "",
    }
    qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
    addr = f"[{s['address']}]" if ":" in s["address"] else s["address"]
    return f"vless://{s['uuid']}@{addr}:{s['port']}?{qs}#{quote(name)}"


def extract_links(raw: str) -> list[str]:
    raw = raw.strip()
    if raw and "://" not in raw:
        try:
            raw = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return [ln.strip() for ln in raw.splitlines() if ln.strip().lower().startswith("vless://")]


def main() -> None:
    xray = find_xray()
    print(f"[1/4] Использую Xray: {xray}")

    raw_links: list[str] = []
    # Подгружаем прошлую подписку как резервный источник
    prev_sub = SUB_DIR / "happ-gemini.txt"
    if prev_sub.exists():
        raw_links.extend(extract_links(prev_sub.read_text(encoding="utf-8", errors="ignore")))

    for url in FEEDS:
        try:
            txt = fetch_text(url)
            links = extract_links(txt)
            raw_links.extend(links)
            print(f"  + {len(links):4d} ссылок из {url.split('/')[4] if 'github' in url else url[:45]}")
        except Exception as e:
            print(f"  - пропуск {url[:55]}: {e}")

    uniq: dict[tuple[str, int, str], dict] = {}
    for ln in raw_links:
        parsed = parse_vless(ln)
        if parsed:
            uniq[(parsed["address"], parsed["port"], parsed["uuid"])] = parsed

    candidates = list(uniq.values())
    print(f"[2/4] Уникальных VLESS Reality кандидатов: {len(candidates)}. Проверяю TCP...")

    def tcp_check(s: dict):
        try:
            t0 = time.perf_counter()
            with socket.create_connection((s["address"], s["port"]), timeout=1.5):
                return int((time.perf_counter() - t0) * 1000), s
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=70) as ex:
        alive = [r for r in ex.map(tcp_check, candidates) if r is not None]

    alive.sort(key=lambda x: x[0])
    # Убираем дубликаты по IP до запуска Xray, чтобы проверять разные серверы
    seen_ip: set[str] = set()
    top: list[dict] = []
    for _, s in alive:
        if s["address"] in seen_ip:
            continue
        seen_ip.add(s["address"])
        top.append(s)
        if len(top) >= 220:
            break
    print(f"[3/4] TCP доступно: {len(alive)} (уникальных IP: {len(top)}). Проверяю на Gemini AI + Antigravity через Xray...")

    if not top:
        print("Нет доступных TCP-узлов, выхожу.")
        sys.exit(1)

    verified: list[tuple[int, str, dict]] = []
    batch_size = 110
    for b_start in range(0, len(top), batch_size):
        batch = top[b_start : b_start + batch_size]
        inbounds, outbounds, rules = [], [], []
        base_port = 26100
        for idx, s in enumerate(batch):
            inbounds.append({"tag": f"in_{idx}", "listen": "127.0.0.1", "port": base_port + idx, "protocol": "http"})
            outbounds.append(build_outbound(s, f"out_{idx}"))
            rules.append({"type": "field", "inboundTag": [f"in_{idx}"], "outboundTag": f"out_{idx}"})

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = pathlib.Path(tmpdir) / "check.json"
            cfg_path.write_text(
                json.dumps({"log": {"loglevel": "none"}, "inbounds": inbounds, "outbounds": outbounds,
                            "routing": {"domainStrategy": "AsIs", "rules": rules}}),
                encoding="utf-8",
            )
            proc = subprocess.Popen(
                [str(xray), "run", "-c", str(cfg_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=NO_WINDOW,
                cwd=xray.parent,
            )
            time.sleep(1.2)

            def check_antigravity_gemini(idx_srv: tuple[int, dict]):
                idx, s = idx_srv
                port = base_port + idx
                op = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"})
                )
                ua = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"}
                try:
                    # 1. Проверяем реальный регион Google (GL), чтобы Gemini и модели не банили по гео
                    req_yt = urllib.request.Request("https://www.youtube.com/?hl=en", headers=ua)
                    with op.open(req_yt, timeout=8) as r:
                        html = r.read(140000).decode("utf-8", errors="ignore")
                    m = re.search(r'"GL"\s*:\s*"([A-Z]{2})"', html) or re.search(r'"countryCode"\s*:\s*"([A-Z]{2})"', html)
                    gl = m.group(1) if m else "??"
                    if gl in BLOCKED_GOOGLE_GL:
                        return None

                    # 2. Проверяем доступность Gemini web
                    req_gm = urllib.request.Request("https://gemini.google.com/app", headers=ua)
                    with op.open(req_gm, timeout=8) as r:
                        g_url = r.geturl()
                        g_body = r.read(50000).decode("utf-8", errors="ignore")
                    if "/faq" in g_url or "unsupported" in g_url or "isn't currently supported" in g_body:
                        return None

                    # 3. Проверяем эндпоинт Antigravity (daily-cloudcode-pa.googleapis.com)
                    t1 = time.perf_counter()
                    try:
                        op.open(urllib.request.Request("https://daily-cloudcode-pa.googleapis.com", headers=ua), timeout=7)
                    except urllib.error.HTTPError as e:
                        if e.code >= 500:
                            return None

                    # 4. Проверяем доступность Discord (gateway)
                    req_dc = urllib.request.Request("https://discord.com/api/v10/gateway", headers=ua)
                    with op.open(req_dc, timeout=8) as r_dc:
                        dc_body = r_dc.read(512).decode("utf-8", errors="ignore")
                    if "gateway.discord.gg" not in dc_body:
                        return None

                    ms = int((time.perf_counter() - t1) * 1000)
                    return (ms, gl, s)
                except Exception:
                    return None

            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=28) as ex:
                    batch_ok = [r for r in ex.map(check_antigravity_gemini, enumerate(batch)) if r is not None]
                    verified.extend(batch_ok)
            finally:
                proc.terminate()
                try:
                    proc.wait(3)
                except Exception:
                    proc.kill()
        if len(verified) >= 12:
            break

    verified.sort(key=lambda x: x[0])
    by_host: dict[str, tuple[int, str, dict]] = {}
    for ms, gl, s in verified:
        if s["address"] not in by_host:
            by_host[s["address"]] = (ms, gl, s)
        if len(by_host) >= 15:
            break

    final = list(by_host.values())
    print(f"[4/4] Проверено и отобрано серверов для Antigravity + Gemini: {len(final)}")
    if not final:
        print("Не найдено ни одного подходящего сервера — оставляю старую подписку без изменений.")
        sys.exit(0)

    vless_lines: list[str] = []
    for idx, (ms, gl, s) in enumerate(final, 1):
        country = COUNTRY_NAMES.get(gl, f"🌍 {gl}")
        name = f"✨ Gemini+AG+DS • {country} #{idx} ({ms}мс)"
        link = to_vless_link(s, name)
        vless_lines.append(link)
        print(f"  #{idx:2d} | {ms:4d}ms | Google={gl} | {s['address']}:{s['port']} | SNI={s['sni']}")

    title_b64 = base64.b64encode("⚡ Antigravity + Gemini + DS (∞)".encode("utf-8")).decode("ascii")
    announce_b64 = base64.b64encode(
        "Бесплатная безлимитная подписка (∞) для Discord, Antigravity и Gemini AI в РФ/СНГ. На ПК включи TUN-режим в Happ!".encode("utf-8")
    ).decode("ascii")

    # total=0 и expire=0 в Happ отображаются как ∞ (безлимит по ГБ и бессрочно)
    header_lines = [
        f"#profile-title: base64:{title_b64}",
        "#profile-update-interval: 3",
        "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
        f"#announce: base64:{announce_b64}",
    ]

    plain_content = "\n".join(header_lines + vless_lines) + "\n"
    b64_content = base64.b64encode("\n".join(vless_lines).encode("utf-8")).decode("ascii")

    (SUB_DIR / "happ-gemini.txt").write_text(plain_content, encoding="utf-8")
    (SUB_DIR / "happ-gemini-base64.txt").write_text(b64_content, encoding="utf-8")

    # Сохраняем JSON-статус для красивой страницы приглашения друзей (docs/index.html)
    status_data = {
        "updated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "count": len(final),
        "nodes": [
            {
                "country": COUNTRY_NAMES.get(gl, f"🌍 {gl}"),
                "gl": gl,
                "ping_ms": ms,
                "network": s["network"].upper(),
                "sni": s["sni"],
            }
            for ms, gl, s in final
        ],
    }
    (SUB_DIR / "status.json").write_text(json.dumps(status_data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nГотово! Сохранено:\n  - {SUB_DIR / 'happ-gemini.txt'}\n  - {SUB_DIR / 'happ-gemini-base64.txt'}\n  - {SUB_DIR / 'status.json'}")


if __name__ == "__main__":
    main()
