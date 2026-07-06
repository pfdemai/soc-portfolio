# SOC Portfolio — &lt;Ton nom&gt;

> Write-ups d'investigations défensives (SOC / blue team), documentés au fil de ma montée en compétences.

<!-- À REMPLIR : 2-3 phrases. Qui tu es, ta cible (analyste SOC, secteur public / défense),
     et ce que ce repo démontre : ma capacité à investiguer ET à restituer comme en SOC réel. -->

## La carte

Chaque write-up couvre une brique du métier d'analyste SOC. La progression se lit ici :

| Brique | Ce qu'elle démontre | Write-ups |
|--------|---------------------|-----------|
| [Forensics réseau](writeups/network-forensics/) | Analyse de trafic, détection C2, exfiltration | _à venir_ |
| [Endpoint Windows](writeups/endpoint-windows/) | Event logs, persistance, Sysmon | _à venir_ |
| [Réponse à incident](writeups/incident-response/) | Chaîne d'attaque complète, corrélation multi-sources | _à venir_ |
| [Phishing](writeups/phishing/) | Analyse d'e-mail, pièces jointes, en-têtes | _à venir_ |
| [Threat hunting](writeups/threat-hunting/) | Chasse proactive, hypothèses, MITRE ATT&CK | _à venir_ |
| [Analyse de malware](writeups/malware-analysis/) | Analyse statique / dynamique, IOCs | _à venir_ |
| [Penetration testing](writeups/penetration-testing/) | Exploitation web, élévation de privilèges | [Ironhackable](writeups/penetration-testing/Ironhackable/Ironhackable.md) |

<!-- Mets à jour la colonne "Write-ups" avec un lien à chaque nouveau fichier. -->

## Comment c'est organisé

- Chaque write-up est un `.md` dans `writeups/<brique>/`.
- Le bloc **frontmatter** en tête de chaque fichier (catégorie, difficulté, outils, tactiques ATT&CK)
  sert à la fois d'index lisible et de source pour le futur site vitrine.
- Pour démarrer un write-up : copie `_TEMPLATE.md`, renomme-le, remplis.
- Les captures et schémas vont dans `assets/<room>/`.

## Site vitrine

Ce repo est la **source de vérité** ; le site n'est qu'une vue générée par-dessus.
Un générateur statique lit ces `.md` et leur frontmatter pour produire le site, sans toucher au contenu :
- **MkDocs Material** — pour démarrer vite (recherche, tags, thème sombre quasi sans config).
- **Astro** — quand tu voudras une vraie page d'accueil (la carte en cartes + un "à propos" recruteurs).

## Plateformes

TryHackMe · CyberDefenders · LetsDefend · BTLO
