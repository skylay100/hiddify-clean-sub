import base64
from collections import Counter, defaultdict
import concurrent.futures
import re
import socket
import time
import urllib.parse
import urllib.request

# (url, default_region)
SOURCES: list[tuple[str, str | None]] = [
    ("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64-SG.txt", "SG"),
    ("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64-JP.txt", "JP"),
    ("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64-TH.txt", "TH"),
    ("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64-HK.txt", "HK"),
    ("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64-KR.txt", "KR"),
    ("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64-TW.txt", "TW"),
    ("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64-US.txt", "US"),
    ("https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/reality.txt", None),
    ("https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt", None),
]

ASIA_PRIORITY = ("SG", "JP", "TH", "HK", "KR", "TW")
SECONDARY_REGIONS = ("DE", "NL", "GB", "FR", "CH", "SE", "FI", "CA", "US")

BLOCKED_KEYWORDS = (
    "cloudflare",
    "workers.dev",
    "pages.dev",
    "trycloudflare",
    "cdn.",
    ".cdn",
    "cf.",
    "insecure=1",
    "allowinsecure=1",
)

FLAG_MAP = {
    "\U0001f1f8\U0001f1ec": "SG",
    "\U0001f1ef\U0001f1f5": "JP",
    "\U0001f1f9\U0001f1ed": "TH",
    "\U0001f1ed\U0001f1f0": "HK",
    "\U0001f1f0\U0001f1f7": "KR",
    "\U0001f1f9\U0001f1fc": "TW",
    "\U0001f1fa\U0001f1f8": "US",
    "\U0001f1e9\U0001f1ea": "DE",
    "\U0001f1f3\U0001f1f1": "NL",
    "\U0001f1ec\U0001f1e7": "GB",
    "\U0001f1eb\U0001f1f7": "FR",
    "\U0001f1e8\U0001f1e6": "CA",
    "\U0001f1e8\U0001f1ed": "CH",
    "\U0001f1f8\U0001f1ea": "SE",
    "\U0001f1eb\U0001f1ee": "FI",
}

NAME_PATTERNS: list[tuple[str, str]] = [
    ("SG", r"\b(sg|singapore)\b"),
    ("JP", r"\b(jp|japan|tokyo|osaka)\b"),
    ("TH", r"\b(th|thailand|bangkok)\b"),
    ("HK", r"\b(hk|hong\s*kong)\b"),
    ("KR", r"\b(kr|korea|seoul)\b"),
    ("TW", r"\b(tw|taiwan|taipei)\b"),
    ("US", r"\b(us|usa|united\s*states|america|los\s*angeles|san\s*jose|new\s*york|dallas|miami|seattle|chicago|ashburn)\b"),
    ("DE", r"\b(de|germany|frankfurt|munich|berlin)\b"),
    ("NL", r"\b(nl|netherlands|amsterdam)\b"),
    ("GB", r"\b(gb|uk|united\s*kingdom|london)\b"),
    ("FR", r"\b(fr|france|paris)\b"),
    ("CA", r"\b(ca|canada|toronto|montreal|vancouver)\b"),
    ("CH", r"\b(ch|switzerland|zurich)\b"),
    ("SE", r"\b(se|sweden|stockholm)\b"),
    ("FI", r"\b(fi|finland|helsinki)\b"),
]

MAX_TOTAL = 150
ASIA_PER_COUNTRY_CAP = 20
SECONDARY_PER_COUNTRY_CAP = 12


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


def parse_node(uri: str) -> tuple[str | None, int | None, str]:
    try:
        p = urllib.parse.urlparse(uri)
        host = p.hostname
        port = p.port or 443
        user = p.username or ""
        return host, port, user
    except Exception:
        return None, None, ""


def is_clean_vless_reality(uri: str) -> bool:
    low = uri.lower()
    if not low.startswith("vless://"):
        return False
    if "security=reality" not in low:
        return False
    if any(k in low for k in BLOCKED_KEYWORDS):
        return False
    host, port, user = parse_node(uri)
    if not host or not port or port <= 0 or port > 65535 or not user:
        return False
    return True


def detect_region(uri: str, default_region: str | None) -> str:
    if default_region:
        return default_region
    if "#" in uri:
        raw_frag = uri.split("#", 1)[1]
        frag = urllib.parse.unquote(raw_frag)
        for flag, code in FLAG_MAP.items():
            if flag in frag:
                return code
        frag_low = frag.lower()
        for code, pat in NAME_PATTERNS:
            if re.search(pat, frag_low):
                return code
    return "OTHER"


def tag_remark(uri: str, region: str) -> str:
    if "#" in uri:
        base, frag = uri.split("#", 1)
        decoded = urllib.parse.unquote(frag).strip()
        if decoded.upper().startswith(f"[{region}]"):
            return uri
        new_remark = f"[{region}] {decoded}" if decoded else f"[{region}]"
    else:
        base = uri
        new_remark = f"[{region}]"
    return f"{base}#{urllib.parse.quote(new_remark, safe='')}"


def tcp_check(item: tuple[str, str]) -> tuple[float, str, str] | None:
    uri, region = item
    host, port, _ = parse_node(uri)
    if not host or not port:
        return None
    try:
        start = time.monotonic()
        with socket.create_connection((host, port), timeout=3):
            rtt = (time.monotonic() - start) * 1000
        return (rtt, region, uri)
    except Exception:
        return None


def main() -> None:
    seen: set[tuple[str, int, str]] = set()
    candidates: list[tuple[str, str]] = []

    for src, default_region in SOURCES:
        for line in fetch_lines(src):
            if not is_clean_vless_reality(line):
                continue
            host, port, user = parse_node(line)
            if not host or not port:
                continue
            key = (host.lower(), port, user)
            if key in seen:
                continue
            seen.add(key)
            region = detect_region(line, default_region)
            candidates.append((line, region))

    asia_candidates = [c for c in candidates if c[1] in ASIA_PRIORITY]
    non_asia_candidates = [c for c in candidates if c[1] not in ASIA_PRIORITY]
    to_check = asia_candidates[:450] + non_asia_candidates[:300]

    alive: list[tuple[float, str, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        for res in pool.map(tcp_check, to_check):
            if res is not None:
                alive.append(res)

    by_region: dict[str, list[tuple[float, str]]] = defaultdict(list)
    for rtt, region, uri in alive:
        by_region[region].append((rtt, uri))

    for region in by_region:
        by_region[region].sort(key=lambda x: x[0])

    selected: list[tuple[str, str]] = []
    used_uris: set[str] = set()

    def add_from_region(reg: str, limit: int) -> None:
        count = 0
        for _, uri in by_region.get(reg, []):
            if len(selected) >= MAX_TOTAL or count >= limit:
                break
            if uri in used_uris:
                continue
            used_uris.add(uri)
            selected.append((tag_remark(uri, reg), reg))
            count += 1

    for reg in ASIA_PRIORITY:
        add_from_region(reg, ASIA_PER_COUNTRY_CAP)

    for reg in ASIA_PRIORITY:
        if len(selected) >= MAX_TOTAL:
            break
        add_from_region(reg, 100)

    for reg in SECONDARY_REGIONS:
        if len(selected) >= MAX_TOTAL:
            break
        add_from_region(reg, SECONDARY_PER_COUNTRY_CAP)

    if len(selected) < MAX_TOTAL:
        add_from_region("OTHER", MAX_TOTAL - len(selected))
    for reg in SECONDARY_REGIONS:
        if len(selected) >= MAX_TOTAL:
            break
        add_from_region(reg, MAX_TOTAL - len(selected))

    final_nodes = [u for u, _ in selected]
    text_out = "\n".join(final_nodes) + ("\n" if final_nodes else "")
    b64_out = base64.b64encode(text_out.encode("utf-8")).decode("ascii")

    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(text_out)
    with open("sub_b64.txt", "w", encoding="utf-8") as f:
        f.write(b64_out)

    counts = Counter(r for _, r in selected)
    region_summary = ", ".join(f"{k}={v}" for k, v in counts.most_common())
    print(
        f"Candidates: {len(candidates)} | Checked: {len(to_check)} | "
        f"Alive VLESS Reality: {len(alive)} | Final saved: {len(final_nodes)}"
    )
    print(f"Regions: {region_summary}")


if __name__ == "__main__":
    main()
