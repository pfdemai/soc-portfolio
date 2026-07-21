# SOC Portfolio

> Write-ups d'investigations défensives (SOC / blue team) et d'exercices offensifs, réalisés sur des plateformes de labs (TryHackMe, CyberDefenders, LetsDefend, BTLO).

Ce dépôt rassemble mes investigations, documentées comme elles le seraient dans un vrai SOC : contexte, méthodologie, preuves, conclusion. L'objectif est de montrer une capacité à investiguer **et** à restituer une analyse de façon exploitable par un tiers (analyste, manager, client).

## La carte

Chaque write-up couvre une brique du métier d'analyste SOC :

| Brique | Ce qu'elle démontre | Write-ups |
|--------|---------------------|-----------|
| [Forensics réseau](writeups/network-forensics/) | Analyse de trafic, détection C2, exfiltration | [Carnage](writeups/network-forensics/carnage.md) _(brouillon)_ |
| [Endpoint Windows](writeups/endpoint-windows/) | Event logs, persistance, Sysmon | _à venir_ |
| [Réponse à incident](writeups/incident-response/) | Chaîne d'attaque complète, corrélation multi-sources | [Boogeyman 2](writeups/incident-response/boogeyman-2.md) · [Boogeyman 3](writeups/incident-response/boogeyman-3.md) |
| [Phishing](writeups/phishing/) | Analyse d'e-mail, pièces jointes, en-têtes | _à venir_ |
| [Threat hunting](writeups/threat-hunting/) | Chasse proactive, hypothèses, MITRE ATT&CK | _à venir_ |
| [Analyse de malware](writeups/malware-analysis/) | Analyse statique / dynamique, IOCs | _à venir_ |
| [Penetration testing](writeups/penetration-testing/) | Exploitation web, élévation de privilèges | [Ironhackable](writeups/penetration-testing/Ironhackable.md) |

## Comment lire un write-up

Chaque fichier `.md` commence par un bloc d'en-tête (catégorie, difficulté, outils utilisés, tactiques MITRE ATT&CK couvertes), suivi du déroulé de l'investigation : contexte → objectif → analyse → conclusion. Les captures d'écran et schémas associés sont dans `assets/<nom-du-lab>/`.

## Plateformes utilisées

TryHackMe · CyberDefenders · LetsDefend · BTLO
