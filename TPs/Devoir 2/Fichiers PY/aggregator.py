import base64
import re
from collections import defaultdict
from datetime import datetime, timezone


def parse_ts(value: str) -> datetime:
    """strptime : gère +0000, Z, et timestamps naïfs."""
    value = value.replace("Z", "+0000")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"timestamp non reconnu: {value}")


def group_by_ip_and_period(events: list, window_minutes: int = 60) -> list:
    if window_minutes <= 0:
        raise ValueError("window_minutes doit être > 0")
    groups = defaultdict(list)
    for ev in events:
        if not ev.get("src_ip") or not ev.get("timestamp"):
            continue
        try:
            ts = parse_ts(ev["timestamp"])
        except ValueError:
            continue
        # fenêtre calculée en secondes (epoch) : marche pour toute durée
        window_s = window_minutes * 60
        start = int(ts.timestamp()) // window_s * window_s
        bucket = datetime.fromtimestamp(start, tz=timezone.utc)
        groups[(ev["src_ip"], bucket.isoformat())].append(ev)

    summary = []
    for (ip, period), items in groups.items():
        summary.append({
            "src_ip": ip,
            "period": period,
            "count": len(items),
            "max_severity": max((i.get("severity") or 0) for i in items),
            "hosts": sorted({i["host"] for i in items if i.get("host")}),
            "rules": sorted({str(i["rule_id"]) for i in items if i.get("rule_id")}),
            "users": sorted({i["src_user"] for i in items if i.get("src_user")}),
        })
    return sorted(summary, key=lambda x: (-x["count"], -x["max_severity"]))


def summarize_local_critical(events: list, min_severity: int = 7) -> list:
    """Agrège les alertes critiques sans IP source (rootkit, sudo, syscheck)."""
    groups = defaultdict(list)
    for ev in events:
        if ev.get("src_ip") or ev.get("is_false_positive"):
            continue
        if (ev.get("severity") or 0) < min_severity:
            continue
        groups[(ev.get("host") or "unknown", str(ev.get("rule_id") or "?"))].append(ev)

    results = []
    for (host, rule_id), items in groups.items():
        results.append({
            "host": host,
            "rule_id": rule_id,
            "severity": max((i.get("severity") or 0) for i in items),
            "count": len(items),
            "description": items[0].get("description", ""),
        })
    return sorted(results, key=lambda x: (-x["severity"], -x["count"]))


def correlate_attack_chains(events: list) -> dict:
    """Reconstruit les chaînes d'attaque corrélées via chain_id par ordre chronologique."""
    chains = defaultdict(list)
    for ev in events:
        if ev.get("chain_id"):
            chains[ev["chain_id"]].append(ev)
    for cid in chains:
        chains[cid].sort(key=lambda e: e.get("timestamp") or "")
    return dict(chains)


def extract_ctf_flag(events: list) -> dict:
    """Extrait et décode les fragments Base64 cachés dans les commandes/beacons CTF (ignore les leurres)."""
    fragments = []
    seen = set()
    patterns = (
        r"\.cache_([A-Za-z0-9+/=]{6,})",
        r"--(?:stage|beacon)\s+([A-Za-z0-9+/=]{6,})",
    )
    for ev in sorted(events, key=lambda e: e.get("timestamp") or ""):
        cmd = ev.get("command") or ""
        for pat in patterns:
            for m in re.findall(pat, cmd):
                if m not in seen and m != "ZmFrZV9mbGFn":
                    seen.add(m)
                    fragments.append(m)
        beacon = ev.get("beacon") or ""
        if beacon and beacon not in seen and beacon != "ZmFrZV9mbGFn":
            seen.add(beacon)
            fragments.append(beacon)

    combined = "".join(fragments)
    decoded = ""
    if combined:
        padded = combined + "=" * (-len(combined) % 4)
        try:
            decoded = base64.b64decode(padded).decode("utf-8", errors="replace")
        except Exception:
            decoded = ""
    return {"fragments": fragments, "combined_b64": combined, "decoded": decoded}
