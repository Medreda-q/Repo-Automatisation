# Devoir 2 – Solveur CTF (wazuh_alerts_advanced_ctf.pdf)

Version adaptée pour `wazuh_alerts_advanced_ctf.pdf` : corrélation de chaînes d'attaque (`chain_id`), détection de mouvements latéraux / C2, filtrage des leurres (`ZmFrZV9mbGFn`) et reconstruction automatique du flag Base64.

## Utilisation
```bash
python main.py -i "../../wazuh_alerts_advanced_ctf.pdf" -w 1440 -t 5 --ignore-fp
```
