import json
import re
import zlib
from pathlib import Path


def _extract_text_from_pdf(filepath: Path) -> str:
    """Extrait le texte d'un PDF (CMaps ToUnicode + blocs BT/ET) sans dépendance externe."""
    raw = filepath.read_bytes()
    streams = re.findall(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S)
    decompressed = []
    for s in streams:
        try:
            decompressed.append(zlib.decompress(s).decode("latin1", errors="replace"))
        except Exception:
            continue

    cmap = {}
    for dec in decompressed:
        if "beginbfchar" not in dec and "beginbfrange" not in dec:
            continue
        for m in re.finditer(r"beginbfchar\s*(.*?)\s*endbfchar", dec, re.S):
            for line in m.group(1).splitlines():
                for src, dst in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", line):
                    cmap[int(src, 16)] = bytes.fromhex(dst).decode("utf-16-be", errors="replace")
        for m in re.finditer(r"beginbfrange\s*(.*?)\s*endbfrange", dec, re.S):
            for line in m.group(1).splitlines():
                for s1, s2, d1 in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", line):
                    start, end, dst = int(s1, 16), int(s2, 16), int(d1, 16)
                    for c in range(start, end + 1):
                        cmap[c] = chr(dst + (c - start))

    lines_out = []
    for dec in decompressed:
        if "Tj" not in dec and "TJ" not in dec:
            continue
        for bt in re.findall(r"BT(.*?)ET", dec, re.S):
            parts = []
            for hx in re.findall(r"<([0-9A-Fa-f]+)>", bt):
                if len(hx) % 4 == 0:
                    parts.append("".join(cmap.get(int(hx[i:i + 4], 16), "") for i in range(0, len(hx), 4)))
            if not parts:
                for lit in re.findall(r"\(([^()]*)\)", bt):
                    parts.append(lit)
            if parts:
                lines_out.append("".join(parts))

    if not lines_out:
        return ""
    joined = [lines_out[0]]
    for line in lines_out[1:]:
        if joined[-1].endswith("-") and not joined[-1].endswith(" -"):
            joined.append(line)
        else:
            joined.append(" " + line)
    return "".join(joined)


def load_alerts(filepath: str) -> list:
    """Lit un fichier JSON (array), NDJSON, JSON concaténés ou PDF Wazuh."""
    path = Path(filepath)
    if path.suffix.lower() == ".pdf":
        content = _extract_text_from_pdf(path)
    else:
        content = path.read_text(encoding="utf-8")

    try:
        data = json.loads(content)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        pass

    # Support des objets JSON concaténés ({...} {...}) et multi-lignes avec tolérance aux erreurs
    decoder = json.JSONDecoder()
    alerts = []
    idx, n = 0, len(content)
    while idx < n:
        while idx < n and content[idx].isspace():
            idx += 1
        if idx >= n:
            break
        try:
            obj, idx = decoder.raw_decode(content, idx)
            if isinstance(obj, dict):
                alerts.append(obj)
        except json.JSONDecodeError:
            next_obj = content.find("{", idx + 1)
            snippet = content[idx:idx + 40].replace("\n", " ")
            print(f"[WARN] Objet JSON invalide ignoré : {snippet}")
            if next_obj == -1:
                break
            idx = next_obj
    return alerts


def extract_fields(alert: dict) -> dict:
    """Extrait les champs clés avec .get() (tolère champs manquants, Windows, Auditd, Syscheck)."""
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    data = alert.get("data", {})
    win_ev = data.get("win", {}).get("eventdata", {})
    syscheck = alert.get("syscheck", {})
    groups = rule.get("groups") or []
    desc = rule.get("description") or ""
    comment = alert.get("comment") or ""
    is_fp = (
        "false_positive" in groups
        or "false positive" in desc.lower()
        or "(benign)" in desc.lower()
        or "faux positif" in comment.lower()
    )
    return {
        "timestamp": alert.get("timestamp"),
        "rule_id": rule.get("id"),
        "severity": rule.get("level"),
        "description": desc,
        "host": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "src_ip": (
            data.get("srcip")
            or data.get("src_ip")
            or win_ev.get("ipAddress")
            or alert.get("srcip")
            or data.get("dstip")
            or win_ev.get("destinationIp")
        ),
        "src_user": (
            data.get("srcuser")
            or data.get("src_user")
            or win_ev.get("targetUserName")
            or win_ev.get("user")
            or data.get("dstuser")
        ),
        "command": data.get("command") or win_ev.get("commandLine"),
        "file": data.get("file") or syscheck.get("path"),
        "dst_ip": data.get("dstip") or win_ev.get("destinationIp"),
        "beacon": data.get("beacon"),
        "url": data.get("url"),
        "chain_id": alert.get("chain_id"),
        "note": alert.get("note"),
        "is_false_positive": is_fp,
    }
