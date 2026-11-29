#!/usr/bin/env python3
import argparse

from alert_parser import load_alerts, extract_fields
from aggregator import (
    group_by_ip_and_period,
    summarize_local_critical,
    correlate_attack_chains,
    extract_ctf_flag,
)
from enricher import enrich_mock
from reporter import export_report
from notifier import notify_console, notify_webhook


def main():
    ap = argparse.ArgumentParser(description="TP Wazuh – agrégation alertes")
    ap.add_argument("-i", "--input", required=True, help="Fichier alerts JSON, NDJSON ou PDF")
    ap.add_argument("-w", "--window", type=int, default=60, help="Fenêtre (min)")
    ap.add_argument("-t", "--threshold", type=int, default=5, help="Seuil notif")
    ap.add_argument("-o", "--out-dir", default="reports", help="Dossier de sortie des rapports")
    ap.add_argument("--webhook", default=None, help="URL webhook de test")
    ap.add_argument("--dry-run", action="store_true", help="Ne pas envoyer le webhook")
    ap.add_argument("--ignore-fp", action="store_true", help="Ignorer les faux positifs connus")
    ap.add_argument("--abuseipdb", action="store_true", help="Enrichir via AbuseIPDB (ABUSEIPDB_KEY)")
    args = ap.parse_args()

    raw = load_alerts(args.input)
    print(f"[+] {len(raw)} alertes chargées")
    parsed = [extract_fields(a) for a in raw]
    if args.ignore_fp:
        parsed = [p for p in parsed if not p.get("is_false_positive")]
    ip_events = [p for p in parsed if p.get("src_ip")]
    local_critical = summarize_local_critical(parsed, min_severity=7)
    print(f"[+] {len(ip_events)} alertes avec src_ip | {len(local_critical)} groupes critiques locaux (sans IP)")

    summary = group_by_ip_and_period(ip_events, window_minutes=args.window)
    print(f"[+] {len(summary)} groupes IP/période")

    summary = enrich_mock(summary, use_abuseipdb=args.abuseipdb)
    print("[+] Enrichissement appliqué")

    json_path, csv_path = export_report(summary, out_dir=args.out_dir)
    print(f"[+] Rapport JSON : {json_path}")
    print(f"[+] Rapport CSV : {csv_path}")

    notify_console(summary, threshold=args.threshold)
    if local_critical:
        print(f"\n=== {len(local_critical)} groupe(s) critiques locaux (sans IP, sev>=7) ===")
        for item in local_critical[:15]:
            print(f" • {item['host']:20} rule={item['rule_id']:6} sev={item['severity']:2} "
                  f"count={item['count']:3} {item['description']}")

    chains = correlate_attack_chains(parsed)
    if chains:
        print(f"\n=== {len(chains)} chaîne(s) d'attaque corrélée(s) ===")
        for cid, steps in chains.items():
            pivots = [s for s in steps if str(s.get("rule_id")) != "4100"]
            print(f" [{cid}] {len(steps)} alertes ({len(pivots)} étapes clés)")
            for s in pivots:
                extra = f" note={s['note']}" if s.get("note") else ""
                print(f"   • {s['timestamp']} {s['host']:12} rule={s['rule_id']:6} "
                      f"sev={s['severity']:2} ip={s.get('src_ip') or '-'}{extra}")

    ctf = extract_ctf_flag(parsed)
    if ctf["fragments"]:
        print(f"\n=== CTF Flag reconstruit ===")
        print(f" Fragments : {' + '.join(ctf['fragments'])}")
        print(f" Base64    : {ctf['combined_b64']}")
        print(f" Décodé    : {ctf['decoded']}")

    if args.webhook and not args.dry_run:
        notify_webhook(summary, args.webhook, threshold=args.threshold)
    elif args.webhook and args.dry_run:
        print(f"[DRY-RUN] Webhook non envoyé ({args.webhook})")


if __name__ == "__main__":
    main()
