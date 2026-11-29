# TP Wazuh – Automatisation & Enrichissement

Pipeline Python pour parser, agréger, enrichir et notifier des alertes Wazuh.

## Formats supportés
- JSON (tableau `[...]` ou objet unique `{...}`)
- NDJSON (une alerte JSON par ligne)
- JSON concaténés (`{...} {...}`)
- PDF Wazuh (ex. `DEVOIR__wazuh_alerts_1000.pdf`, extraction native sans dépendance externe)

## Installation
```bash
pip install -r requirements.txt
```

## Utilisation
```bash
# Test sur l'échantillon (fenêtre 10 min, seuil 3, sans envoi webhook)
python main.py -i ../zip2_extracted/tp_wazuh_starter/alerts_sample.json -w 10 -t 3 --dry-run

# Analyse complète de DEVOIR__wazuh_alerts_1000.pdf (fenêtre 60 min, seuil 5)
python main.py -i ../DEVOIR__wazuh_alerts_1000.pdf -w 60 -t 5
```
