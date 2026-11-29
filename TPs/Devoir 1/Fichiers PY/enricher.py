import ipaddress
import os
import requests

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

_ABUSE_CACHE = {}


def ip_type(ip: str) -> str:
    try:
        return "private" if ipaddress.ip_address(ip).is_private else "public"
    except ValueError:
        return "invalid"


def check_abuseipdb(ip: str) -> dict:
    """Interroge AbuseIPDB (si ABUSEIPDB_KEY est défini) avec cache local."""
    if ip in _ABUSE_CACHE:
        return _ABUSE_CACHE[ip]
    key = os.getenv("ABUSEIPDB_KEY")
    if not key:
        return {"error": "no_key"}
    if ip_type(ip) != "public":
        return {"skipped": "non_public"}
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
            timeout=8,
        )
        if r.status_code == 200:
            d = r.json().get("data", {})
            res = {
                "abuse_score": d.get("abuseConfidenceScore"),
                "country": d.get("countryCode"),
                "total_reports": d.get("totalReports"),
            }
            _ABUSE_CACHE[ip] = res
            return res
        return {"error": r.status_code}
    except requests.RequestException as e:
        return {"error": str(e)}


def enrich_mock(summary: list, use_abuseipdb: bool = False) -> list:
    """Ajoute reputation, score, enriched et ip_type (volume + sévérité max)."""
    for item in summary:
        sev = item.get("max_severity") or 0
        if item["count"] >= 20 or sev >= 12:
            item["reputation"] = "high_risk"
            item["score"] = 90
        elif item["count"] >= 5 or sev >= 8:
            item["reputation"] = "suspicious"
            item["score"] = 60
        else:
            item["reputation"] = "low"
            item["score"] = 20
        item["ip_type"] = ip_type(item["src_ip"])
        if use_abuseipdb:
            item["abuseipdb"] = check_abuseipdb(item["src_ip"])
        item["enriched"] = True
    return summary
