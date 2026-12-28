import base64
import concurrent.futures
import socket
import time
import urllib.parse
import urllib.request

SOURCES = [
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/reality.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/hysteria2.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/tuic.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
]

BLOCKED_KEYWORDS = (
    "cloudflare",
    "workers.dev",
    "pages.dev",
    "trycloudflare",
    "cdn.",
    ".cdn",
    "cf.",
)

ALLOWED_SCHEMES = ("vless://", "hysteria2://", "hy2://", "tuic://")


def fetch_lines(url: str) -> list[str]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="ignore").strip()
    except Exception:
        return []

    if "://" not in raw[:300]:
        padded = raw + "=" * (-len(raw) % 4)
        try:
            raw = base64.b64decode(padded).decode("utf-8", errors="ignore")
        except Exception:
            return []

    return [line.strip() for line in raw.splitlines() if line.strip()]


def parse_host_port(uri: str) -> tuple[str | None, int | None]:
    try:
        p = urllib.parse.urlparse(uri)
        host = p.hostname
        port = p.port or 443
        return host, port
    except Exception:
        return None, None


def is_clean_dpi_node(uri: str) -> bool:
    low = uri.lower()
    if not low.startswith(ALLOWED_SCHEMES):
        return False
    if any(k in low for k in BLOCKED_KEYWORDS):
        return False
    if low.startswith("vless://") and "security=reality" not in low:
        return False
    host, port = parse_host_port(uri)
    if not host or not port or port <= 0 or port > 65535:
        return False
    return True


def tcp_check(uri: str) -> tuple[float, str] | None:
    if uri.lower().startswith(("hysteria2://", "hy2://", "tuic://")):
        return (999.0, uri)
    host, port = parse_host_port(uri)
    if not host or not port:
        return None
    try:
        start = time.monotonic()
        with socket.create_connection((host, port), timeout=3):
            rtt = (time.monotonic() - start) * 1000
        return (rtt, uri)
    except Exception:
        return None


def main() -> None:
    seen: set[str] = set()
    candidates: list[str] = []

    for src in SOURCES:
        for line in fetch_lines(src):
            if not is_clean_dpi_node(line):
                continue
            key = line.split("#", 1)[0]
            if key in seen:
                continue
            seen.add(key)
            candidates.append(line)

    tcp_nodes = [u for u in candidates if u.lower().startswith("vless://")][:300]
    udp_nodes = [u for u in candidates if not u.lower().startswith("vless://")][:60]

    alive_tcp: list[tuple[float, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
        for res in pool.map(tcp_check, tcp_nodes):
            if res is not None:
                alive_tcp.append(res)

    alive_tcp.sort(key=lambda x: x[0])
    final_nodes = [u for _, u in alive_tcp[:100]] + udp_nodes[:40]

    text_out = "\n".join(final_nodes) + ("\n" if final_nodes else "")
    b64_out = base64.b64encode(text_out.encode("utf-8")).decode("ascii")

    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(text_out)
    with open("sub_b64.txt", "w", encoding="utf-8") as f:
        f.write(b64_out)

    print(f"Candidates: {len(candidates)} | Alive VLESS Reality: {len(alive_tcp)} | Final saved: {len(final_nodes)}")


if __name__ == "__main__":
    main()
