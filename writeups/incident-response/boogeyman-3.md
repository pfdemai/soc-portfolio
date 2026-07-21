---
title: "Boogeyman 3 — D'un PDF piégé au ransomware, en passant par le contrôleur de domaine"
date: 2026-07-21
platform: TryHackMe
category: incident-response
difficulty: Medium
tools: [Elastic, Mimikatz]
tactics: [Execution, Defense Evasion, Persistence, Command and Control, Privilege Escalation, Credential Access, Lateral Movement, Discovery, Impact]
summary: "Reconstruction d'une intrusion complète depuis un PDF piégé jusqu'au déploiement d'un ransomware, via deux sauts de mouvement latéral et un DCSync sur le contrôleur de domaine, investiguée dans Elastic."
status: published
---

## Contexte
Un payload de stage 1 dissimulé dans une pièce jointe PDF a été exécuté sur un poste de travail. L'investigation part des logs centralisés dans Elastic pour reconstruire la chaîne d'attaque.

## Objectif
Reconstruire la chaîne d'attaque complète à partir de la pièce jointe PDF malveillante : delivery → exécution → persistance → C2 → élévation de privilèges → mouvement latéral → impact.

## Investigation

### Identification du processus d'exécution du stage 1
Filtrage des logs Elastic sur les fichiers `*.pdf*` pour retrouver la pièce jointe malveillante et le processus qui l'a exécutée.

- **PID du processus d'exécution :** `6392`

### Recherche des processus enfants
Filtrage des logs Elastic sur `process.parent.pid : "6392"` pour identifier les actions déclenchées par le stage 1, puis lecture du champ `process.command_line` du process enfant.

- **Commande exécutée :**
```
C:\Windows\System32\xcopy.exe" /s /i /e /h D:\review.dat C:\Users\EVAN~1.HUT\AppData\Local\Temp\review.dat
```

Le stage 1 copie un fichier (`review.dat`) depuis un lecteur `D:\` vers le dossier temporaire de l'utilisateur `evan.hut`, probablement une étape de dépôt du prochain stage avant exécution.

### Exécution du fichier implanté
Poursuite de la chronologie des événements dans les logs Elastic filtrés pour voir comment `review.dat` est utilisé.

- **Commande exécutée :**
```
C:\Windows\System32\rundll32.exe" D:\review.dat,DllRegisterServer
```

`review.dat` est en réalité une DLL malveillante, chargée via `rundll32.exe` en appelant l'export `DllRegisterServer` — une technique classique pour exécuter du code arbitraire sous couvert d'un binaire Windows légitime (LOLBin).

### Persistance (tâche planifiée)
Analyse de la commande suivante dans les logs pour identifier le mécanisme de persistance mis en place par le script malveillant.

- **Nom de la tâche planifiée :** `Review`

### Connexion C2
Filtrage des logs Elastic sur `event.code : 3` (connexion réseau, Sysmon) pour identifier la connexion sortante initiée par la DLL malveillante, puis lecture des champs IP/port de destination.

- **C2 :** `165.232.170.151:80`

### Bypass UAC
L'attaquant, disposant d'un accès administrateur local, tente d'élever ses privilèges effectifs en contournant l'UAC. Filtrage des logs sur l'usage de `review.dat` et lecture des lignes de commande associées.

- **Processus de bypass UAC :** `fodhelper.exe`

`fodhelper.exe` est un binaire Windows de confiance (auto-élévation sans invite UAC) régulièrement détourné en manipulant les clés de registre qu'il consulte (`HKCU\Software\Classes\ms-settings\Shell\Open\command`) pour exécuter une commande arbitraire avec des privilèges élevés.

### Téléchargement d'un outil de dumping de credentials
Avec un accès élevé, l'attaquant télécharge un outil de dumping de credentials. Recherche d'URLs GitHub dans les logs pour identifier l'outil récupéré.

- **URL GitHub :** `https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0-20220919/mimikatz_trunk.zip`

L'outil récupéré est **Mimikatz**, référence en matière d'extraction de credentials (LSASS, hashes NTLM, tickets Kerberos) sur Windows.

### Identification des credentials dumpés
Filtrage des logs sur l'utilisateur `evan.hutchinson` et les processus PowerShell (commande supposée lancée via PowerShell), puis recherche du motif `*ntlm*` pour retrouver la sortie du dumping.

- **Credentials dumpés :** `itadmin:F84769D250EB95EB2D7D8B4A1C5613F2` — un couple utilisateur/hash NTLM appartenant à un compte à privilèges (`itadmin`), utilisé ensuite pour rebondir vers une autre machine.

### Énumération des partages de fichiers
Avec les nouveaux identifiants `itadmin`, l'attaquant énumère les partages de fichiers accessibles à la recherche de données exploitables.

- **Fichier accédé :** `IT_Automation.ps1` — un script PowerShell trouvé sur un partage réseau, cible probable pour une élévation supplémentaire ou du mouvement latéral (scripts d'automatisation IT contiennent souvent des identifiants en clair).

### Nouveaux identifiants et mouvement latéral
Le contenu du script récupéré révèle un nouveau compte. Analyse des logs d'authentification de `evan.hutchinson` : un nouvel utilisateur, `allan.smith`, apparaît. La recherche de ce nom dans les logs remonte la commande de mouvement latéral, confirmant que le script contenait bien des identifiants en clair.

- **Nouveaux identifiants :** `QUICKLOGISTICS\allan.smith:Tr!ckyP@ssw0rd987`

### Confirmation du mouvement latéral sur la 2ᵉ machine
Suivi de la commande de mouvement latéral sur la seconde machine compromise pour identifier le processus parent de la commande malveillante exécutée.

- **Processus parent :** `wsmprovhost.exe` — hôte du fournisseur WinRM/WS-Management, cohérent avec un mouvement latéral via WinRM (`Invoke-Command` / PowerShell remoting) plutôt que PsExec ou WMI.

### Dumping des hashes sur la 2ᵉ machine
Filtrage des logs sur les processus `mimikatz` pour retrouver le nouveau dumping de credentials effectué sur la seconde machine.

- **Credentials dumpés :** `administrator:00f80f2538dcb54e7adc715c0e7091ec` — compte administrateur local de la 2ᵉ machine, l'attaquant élargit son accès à chaque saut.

### DCSync sur le contrôleur de domaine
Avec un accès au contrôleur de domaine, l'attaquant réalise une attaque DCSync (Mimikatz `lsadump::dcsync`) pour se faire passer pour un contrôleur de domaine et exfiltrer des hashes directement depuis Active Directory. Les logs de la question précédente montrent qu'en plus du compte `administrator`, un second compte est dumpé.

- **Compte dumpé (en plus d'administrator) :** `backupda`

Le nom `backupda` (probablement "backup domain admin") suggère un compte de service à privilèges élevés, cible de choix pour maintenir un accès long terme sur le domaine.

### Téléchargement du ransomware
Recherche dans l'activité du compte `itadmin` compromis d'un exécutable nommé `ransomboogey`, puis recherche de ce nom dans les logs pour retrouver l'URL de téléchargement.

- **URL du ransomware :** `http://ff.sillytechninja.io/ransomboogey.exe`

## Findings / IOCs
<!-- Tableau récap des artefacts concrets. -->

| Type | Valeur | Contexte |
|------|--------|----------|
| PID | `6392` | Processus ayant exécuté le payload de stage 1 dissimulé dans le PDF |
| Commande | `C:\Windows\System32\xcopy.exe" /s /i /e /h D:\review.dat C:\Users\EVAN~1.HUT\AppData\Local\Temp\review.dat` | Copie de `review.dat` vers le dossier temp de l'utilisateur, déclenchée par le stage 1 |
| Commande | `C:\Windows\System32\rundll32.exe" D:\review.dat,DllRegisterServer` | Exécution de la DLL malveillante `review.dat` via `rundll32.exe` (LOLBin) |
| Tâche planifiée | `Review` | Mécanisme de persistance créé par le script malveillant |
| IP:Port | `165.232.170.151:80` | Adresse et port du serveur C2, identifiés via `event.code : 3` (connexion réseau Sysmon) |
| Processus | `fodhelper.exe` | Binaire utilisé pour le bypass UAC (auto-élévation détournée) |
| URL | `https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0-20220919/mimikatz_trunk.zip` | Outil de credential dumping (Mimikatz) téléchargé par l'attaquant |
| Identifiants | `itadmin:F84769D250EB95EB2D7D8B4A1C5613F2` | Couple utilisateur/hash NTLM dumpé, réutilisé pour un mouvement latéral |
| Fichier | `IT_Automation.ps1` | Script trouvé sur un partage réseau distant, accédé par l'attaquant |
| Identifiants | `QUICKLOGISTICS\allan.smith:Tr!ckyP@ssw0rd987` | Nouveau couple utilisateur/mot de passe découvert en clair dans `IT_Automation.ps1` |
| Processus | `wsmprovhost.exe` | Processus parent de la commande malveillante sur la 2ᵉ machine (mouvement latéral via WinRM) |
| Identifiants | `administrator:00f80f2538dcb54e7adc715c0e7091ec` | Compte administrateur local de la 2ᵉ machine, dumpé via Mimikatz |
| Compte | `backupda` | Second compte exfiltré via DCSync sur le contrôleur de domaine |
| URL | `http://ff.sillytechninja.io/ransomboogey.exe` | URL de téléchargement du binaire ransomware |

## Outils & techniques

- **Elastic (KQL)** — filtrage successif sur type de fichier, PID/PPID (`process.parent.pid`), utilisateur, nom de processus (`mimikatz`) et motifs libres (`*ntlm*`, URLs GitHub) pour dérouler la chronologie complète depuis un seul dataset.
- **LOLBins** — `rundll32.exe` (exécution DLL), `fodhelper.exe` (bypass UAC) : l'attaquant s'appuie presque exclusivement sur des binaires Windows natifs plutôt que d'introduire ses propres outils, jusqu'à Mimikatz.
- **Mimikatz** — dumping de credentials répété à chaque saut (poste initial → 2ᵉ machine → DCSync sur le DC), le pivot central de toute la chaîne de compromission.
- **Technique clé retenue :** dans ce genre d'investigation, chaque nouveau jeu d'identifiants devient un nouveau filtre de recherche (`username`, `process.parent.pid`, nom d'outil) — la timeline se reconstruit en remontant de credential en credential plutôt qu'en scannant tout linéairement.

## Ce que j'en retiens

Cette chaîne illustre une progression complète et réaliste : compromission initiale via document piégé, élévation locale (bypass UAC), vol de credentials en cascade (Mimikatz → script en clair sur un partage → DCSync), mouvement latéral via WinRM jusqu'au contrôleur de domaine, puis déploiement d'un ransomware. En SOC réel, deux points de détection auraient cassé la chaîne tôt : une alerte sur `rundll32.exe` chargeant une DLL depuis un lecteur non standard (`D:\`), et une alerte sur l'accès `fodhelper.exe` aux clés de registre `ms-settings` typiques d'un bypass UAC. Ça renforce l'idée que la détection doit cibler les techniques (LOLBins, DCSync) plutôt que des IOCs statiques, qui changent à chaque campagne.
