#!/usr/bin/env python3
"""
Генератор подписки AmneziaWG для WARP.
Два API работают как равноправные очереди, каждый со своей целью.
"""

import base64
import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

# ==================== КОНФИГУРАЦИЯ ====================
API_AWG = "https://awgconfig.com/api/warp"
API_YOTA = "https://yota-warp-self.vercel.app/api/generate"

# TARGET_TOTAL = 50
TARGET_AWG = 40
TARGET_YOTA = 1

REQUEST_DELAY = 5
RETRY_DELAY = 15
RATE_LIMIT_BASE_DELAY = 20
MAX_BACKOFF = 300
MAX_CONSECUTIVE_FAILURES = 5
MAX_RATE_LIMIT_HITS = 8
MAX_ATTEMPTS_PER_API = 80

LINKS_FILE = "warp-awg-links.txt"
ZIP_FILE = "warp-awg-configs.zip"
CONTAINER_FILE = "warp-awg-container.json"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

# ==================== РАЗНООБРАЗИЕ ====================
# AWG_MODES = ["legacy", "awg2", "awg3", "awg31"]
AWG_MODES = ["awg31"]

# WARP_PORTS = [
#     2408, 500, 1701, 4500,
#     880, 8854, 2506, 2371, 4233,
#     854, 859, 864, 878, 890, 891,
#     903, 908, 928, 934, 939, 942,
#     1002, 1010, 1070, 1180, 1387,
#     1843, 3138, 3476, 8319, 8886,
# ]

WARP_PORTS = [2408, 500, 1701, 4500, 880, 8854]

CPS_MODES = ["auto", "static", "sip", "stun", "quic", "dns", "dtls"]
ENDPOINT_MODES = ["hostname", "lab", "lab", "lab", "lab", "lab"]

KEEPALIVE_RANGES = ["25", "25-35", "15-25", "30-40"]
PADDING_RANGES = ["10-100", "20-80", "30-90", "off"]
REKEY_AFTER = ["100-120", "90-110", "110-130"]
REKEY_TIMEOUT = ["3-7", "4-8", "2-6"]
REJECT_AFTER = ["150-180", "160-190", "140-170"]
KEEPALIVE_TIMEOUT = ["5-15", "6-16", "4-14"]
MAX_HANDSHAKE = ["15-20", "10-15", "12-18"]

YOTA_DNS = ["1.1.1.1", "8.8.8.8", "1.1.1.1,1.0.0.1", "9.9.9.9"]
YOTA_MTU = [1280, 1360, 1420]
YOTA_ALLOWED_IPS = ["0.0.0.0/0", "0.0.0.0/0,::/0"]
YOTA_KEEPALIVE = [25, 30, 35, 40]

# Параметры, которые переносятся в query-строку awg://
CPS_QUERY_KEYS = [
    "i1", "i2", "i3", "i4", "i5", "jc", "jmin", "jmax",
    "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
    "contentpaddingaddition", "rekeyaftertime", "rekeytimeout",
    "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts",
    "randomtrailers", "disablecookies", "mtu", "dns",
]


# ==================== ПАРСИНГ И СБОРКА ====================
def parse_conf(conf_text: str) -> tuple[dict, dict]:
    iface, peer = {}, {}
    section = None
    for line in conf_text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            section = line.strip("[]").lower()
            continue
        if "=" in line and section:
            key, value = line.split("=", 1)
            key, value = key.strip().lower(), value.strip()
            (iface if section in ("interface", "device") else peer)[key] = value
    return iface, peer


def conf_to_awg_link(conf_text: str) -> str | None:
    iface, peer = parse_conf(conf_text)
    priv = iface.get("privatekey", "").strip()
    endpoint = peer.get("endpoint")
    if not priv or not endpoint:
        return None

    if endpoint.startswith("["):
        host, _, port = endpoint.partition("]:")
        host = host.lstrip("[")
    else:
        host, _, port = endpoint.partition(":")

    query = {}
    if peer.get("publickey"):
        query["public_key"] = peer["publickey"]
    if iface.get("address"):
        query["address"] = iface["address"].replace(" ", "")

    for k in CPS_QUERY_KEYS:
        if k in iface:
            query[k] = iface[k]
    if "persistentkeepalive" in peer:
        query["persistent_keepalive_interval"] = peer["persistentkeepalive"]

    # quote_via=quote гарантирует, что пробелы станут %20, а не +
    qs = urllib.parse.urlencode(query, doseq=True, quote_via=urllib.parse.quote)
    return f"awg://{priv}@{host}:{port}?{qs}"


# ==================== ГЕНЕРАЦИЯ ПАРАМЕТРОВ ====================
def params_awgconfig() -> dict:
    mode = random.choice(AWG_MODES)
    params = {
        "mode": mode,
        "count": "3",
        "endpointMode": random.choice(ENDPOINT_MODES),
        "cps": random.choice(CPS_MODES),
        "persistentKeepalive": random.choice(KEEPALIVE_RANGES),
        "warpPort": str(random.choice(WARP_PORTS)),
    }
    profile = random.choice([None, "mobile", "router"])
    if profile:
        params[profile] = "1"
    if mode in ("awg3", "awg31"):
        params["contentPaddingAddition"] = random.choice(PADDING_RANGES)
        params["rekeyAfterTime"] = random.choice(REKEY_AFTER)
        params["rekeyTimeout"] = random.choice(REKEY_TIMEOUT)
        params["rejectAfterTime"] = random.choice(REJECT_AFTER)
        params["keepaliveTimeout"] = random.choice(KEEPALIVE_TIMEOUT)
        params["maxHandshakeAttempts"] = random.choice(MAX_HANDSHAKE)
    return params


def params_yota() -> dict:
    return {
        "dns": random.choice(YOTA_DNS),
        "mtu": str(random.choice(YOTA_MTU)),
        "allowed_ips": random.choice(YOTA_ALLOWED_IPS),
        "keepalive": str(random.choice(YOTA_KEEPALIVE)),
        "amnezia": "true",
    }


# ==================== ЗАПРОСЫ К API ====================
def extract_configs(resp: dict) -> list[str]:
    texts = []
    if isinstance(resp.get("configs"), list):
        for c in resp["configs"]:
            if "content" in c:
                try:
                    text = base64.b64decode(c["content"]).decode("utf-8")
                    # Отсеиваем всё, что не похоже на .conf
                    if "[Interface]" in text and "[Peer]" in text:
                        texts.append(text)
                except Exception:
                    pass
    if "content" in resp:
        try:
            text = base64.b64decode(resp["content"]).decode("utf-8")
            if "[Interface]" in text and "[Peer]" in text:
                texts.append(text)
        except Exception:
            pass
    if isinstance(resp.get("config"), str) and "[Interface]" in resp["config"]:
        texts.append(resp["config"])
    return texts


def request_api(url: str, params: dict, rate_limit_hits: int = 0) -> tuple[list[str] | None, str | None]:
    full_url = f"{url}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(full_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        if e.code == 429:
            ra = e.headers.get("Retry-After")
            if ra and ra.isdigit():
                wait = min(int(ra), MAX_BACKOFF)
            else:
                wait = min(RATE_LIMIT_BASE_DELAY * (2 ** rate_limit_hits), MAX_BACKOFF)
            print(f"  [!] 429. Ждём {wait}с")
            time.sleep(wait)
            return None, "rate_limit"
        if e.code >= 500:
            print(f"  [!] Серверная ошибка {e.code}")
            return None, "server"
        print(f"  [!] HTTP {e.code}")
        return None, "network"
    except json.JSONDecodeError:
        print("  [!] Битый JSON")
        return None, "empty"
    except Exception as e:
        print(f"  [!] Сетевая ошибка: {e}")
        return None, "network"

    if not data.get("success", True):
        print("  [!] success=false")
        return None, "empty"
    texts = extract_configs(data)
    if not texts:
        print("  [!] Нет валидных .conf")
        return None, "empty"
    return texts, None


def fetch_from_api(url: str, param_fn, target: int) -> list[str]:
    collected = []
    consecutive_failures = 0
    rate_limit_hits = 0
    attempts = 0

    while len(collected) < target and attempts < MAX_ATTEMPTS_PER_API:
        attempts += 1
        params = param_fn()
        print(f"  [>] {url.split('/')[2]}: port={params.get('warpPort', '-')}, mode={params.get('mode', 'yota')}")
        texts, err = request_api(url, params, rate_limit_hits)

        if texts is None:
            if err == "rate_limit":
                rate_limit_hits += 1
                print(f"  [~] Rate limit {rate_limit_hits}/{MAX_RATE_LIMIT_HITS}")
                if rate_limit_hits >= MAX_RATE_LIMIT_HITS:
                    print(f"  [x] Лимит 429 исчерпан — прекращаем опрос")
                    return collected
                continue
            consecutive_failures += 1
            print(f"  [~] Неудача {consecutive_failures}/{MAX_CONSECUTIVE_FAILURES}")
            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                print(f"  [x] Слишком много неудач — прекращаем опрос")
                return collected
            time.sleep(RETRY_DELAY)
            continue

        consecutive_failures = 0
        rate_limit_hits = 0
        collected.extend(texts)
        print(f"  [+] +{len(texts)} (всего {len(collected)}/{target})")
        if len(collected) < target:
            time.sleep(REQUEST_DELAY)

    return collected


def fetch_all() -> list[str]:
    """Опрашивает оба сервиса независимо, каждый со своей целью."""
    services = [
        (API_AWG, params_awgconfig, TARGET_AWG, "awgconfig.com"),
        (API_YOTA, params_yota, TARGET_YOTA, "yota-warp"),
    ]
    all_texts = []
    for url, param_fn, target, label in services:
        print(f"[*] === {label}: цель {target} ===")
        texts = fetch_from_api(url, param_fn, target)
        print(f"[+] {label}: получено {len(texts)}/{target}")
        all_texts.extend(texts)

    if not all_texts:
        raise SystemExit("Ни один API не дал конфигов.")
    return all_texts


# ==================== ЗАПИСЬ ФАЙЛОВ ====================
def build_json_container(texts: list[str]) -> dict | None:
    servers = []
    for t in texts:
        _, peer = parse_conf(t)
        ep = peer.get("endpoint", "unknown")
        name = ep.replace(":", "-").replace(".", "-")
        b64 = base64.urlsafe_b64encode(t.encode()).decode().rstrip("=")
        servers.append({"name": name, "config": b64})
    return {"type": "amneziawg", "servers": servers} if servers else None


def write_outputs(texts: list[str]) -> None:
    # Минимальная защита от совсем пустых конфигов
    texts = [t for t in texts if "[Interface]" in t and "[Peer]" in t]
    print(f"[*] Конфигов к записи: {len(texts)}")

    links = [link for link in (conf_to_awg_link(t) for t in texts) if link]
    with open(LINKS_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(links))
    print(f"[✓] {len(links)} ссылок в {LINKS_FILE}")

    with zipfile.ZipFile(ZIP_FILE, "w", zipfile.ZIP_DEFLATED) as z:
        for i, t in enumerate(texts, 1):
            z.writestr(f"warp-awg-{i}.conf", t)
    print(f"[✓] {len(texts)} .conf в {ZIP_FILE}")

    container = build_json_container(texts)
    if container:
        with open(CONTAINER_FILE, "w", encoding="utf-8") as f:
            json.dump(container, f, ensure_ascii=False, indent=2)
        print(f"[✓] JSON-контейнер: {len(container['servers'])} серверов")


# ==================== MAIN ====================
def main():
    texts = fetch_all()
    print(f"[*] Итого .conf: {len(texts)}")
    write_outputs(texts)


if __name__ == "__main__":
    main()
