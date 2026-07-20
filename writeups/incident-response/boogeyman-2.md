---
title: "Boogeyman 2 — Du mail de phishing à la reconstruction de l'intrusion"
date: 2026-07-20
platform: TryHackMe
category: incident-response
difficulty: Medium
tools: [Outlook, olevba, Volatility, strings]
tactics: [Initial Access, Execution, Command and Control, Defense Evasion, Persistence]
summary: "Reconstruction d'une intrusion à partir d'un e-mail de phishing ciblant un employé de Quick Logistics, jusqu'à la chaîne complète de compromission."
status: published
---

## Contexte
Un e-mail de phishing a été envoyé à un employé de Quick Logistics (`maxine.beck@quicklogisticsorg.onmicrosoft.com`) depuis l'adresse `westaylor23@outlook.com`. L'e-mail contient une pièce jointe malveillante se faisant passer pour un CV. La VM fournie contient l'e-mail déjà ouvert sur le bureau, point de départ de l'investigation.

## Objectif
Reconstruire la chaîne d'attaque complète à partir de cet e-mail de phishing : delivery → exécution → post-exploitation.

## Investigation

### Analyse de l'e-mail de phishing
Ouverture de l'e-mail présent sur le bureau de la VM.

- **Expéditeur (attaquant) :** `westaylor23@outlook.com`
- **Destinataire (victime) :** `maxine.beck@quicklogisticsorg.onmicrosoft.com`
- **Pièce jointe malveillante :** `Resume_WesleyTaylor.doc` — se fait passer pour un CV, technique classique de social engineering RH pour inciter la victime à l'ouvrir.

### Identification de la pièce jointe
Téléchargement de la pièce jointe et extraction du hash MD5 depuis les propriétés du fichier.

- **MD5 :** `52c4384a0b9e248b95804352ebec6c5b`

### Localisation de la pièce jointe dans le dump mémoire
Recherche des commandes exécutées sur le poste via `windows.cmdline` pour retrouver le chemin d'enregistrement local de la pièce jointe, dans le cache Outlook de la victime.

```
vol -f WKSTN-2961.raw windows.cmdline
```

- **Chemin complet :** `C:\Users\maxine.beck\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\WQHGZCFI\Resume_WesleyTaylor (002).doc`

### Analyse des macros du document
Scan de la pièce jointe téléchargée avec `olevba` pour extraire et analyser les macros VBA sans les exécuter. Les mots-clés suspects détectés (`AutoOpen`, `WScript.Shell`, `Microsoft.XMLHTTP`, `Shell`, `Exec`) montrent une macro capable de télécharger un fichier depuis Internet à l'ouverture du document, puis de l'exécuter via Windows Script Host.

`olevba` remonte également les IOCs extraits automatiquement de la macro : l'URL de téléchargement du stage 2 (déguisé en `.png`) et le nom du fichier exécutable réellement déposé sur disque, `update.js`.

![Résultat olevba : mots-clés suspects et IOCs extraits de la macro](../../assets/boogeyman-2/olevba.png)

- **URL stage 2 :** `https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.png`
- **Fichier déposé :** `update.js`, écrit dans `C:\ProgramData\update.js` et exécuté par `wscript.exe` — confirme l'IOC `wscript.exe` déjà identifié via l'analyse mémoire.

### Analyse mémoire (Volatility)
Analyse du dump mémoire du poste de la victime (`WKSTN-2961.raw`) avec Volatility, plugin `pstree`, pour reconstruire l'arborescence des processus au moment de l'infection.

```
vol -f WKSTN-2961.raw windows.pstree
```

Le processus `wscript.exe` apparaît dans l'arbre comme responsable de l'exécution du payload de stage 2. `wscript.exe` est l'interpréteur Windows Script Host, capable d'exécuter du JavaScript — cohérent avec un fichier `update.png` qui est en réalité un script déguisé.

- **Processus d'exécution :** `wscript.exe` (PID `4260`)
- **Processus parent :** PID `1124`

### Recherche du binaire final (strings sur le dump mémoire)
Le stage 2 (`update.js`) télécharge un binaire supplémentaire. Recherche de chaînes contenant `update.exe` dans le dump mémoire pour retrouver l'URL de téléchargement.

```
strings WKSTN-2961.raw | grep "update.exe"
```

- **URL du binaire malveillant :** `https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe` — même chemin de dépôt que le stage 2, l'attaquant réutilise l'infrastructure déguisée en `.png`/`.exe`.

### Identification du processus C2
Retour à l'arborescence des processus (`pstree`) pour repérer le processus responsable de la connexion C2. Le binaire téléchargé s'exécute sous le nom `updater.exe`.

![Sortie de windows.pstree montrant OUTLOOK.EXE → WINWORD.EXE → wscript.exe → updater.exe → conhost.exe](../../assets/boogeyman-2/pstree.png)

La chaîne de processus confirme l'ensemble de la kill chain reconstruite jusqu'ici : `OUTLOOK.EXE` (1440) → `WINWORD.EXE` (1124) → `wscript.exe` (4260) → `updater.exe` (6216), avec un `conhost.exe` (4464) rattaché à `updater.exe`.

- **Processus C2 :** `updater.exe` (PID `6216`)

### Chemin complet du binaire C2
Le plugin `windows.netscan` confirme qu'`updater.exe` établit des connexions réseau actives. Recherche ensuite du fichier correspondant sur disque avec `filescan`.

```
vol -f WKSTN-2961.raw filescan | grep updater.exe
```

- **Chemin complet :** `C:\Windows\Tasks\updater.exe` — dépôt dans un dossier système peu surveillé, cohérent avec une tentative de fondre le binaire dans l'environnement (defense evasion).

### IP et port du C2
Détail de la connexion réseau d'`updater.exe` avec `windows.netscan`.

```
vol -f WKSTN-2961.raw windows.netscan
```

- **C2 :** `128.199.95.189:8080`

### Persistance (tâche planifiée)
Recherche de la chaîne `schtasks` dans le dump mémoire pour retrouver la commande de persistance déployée par l'attaquant juste après l'établissement du C2.

```
strings WKSTN-2961.raw | grep schtasks
```

La tâche planifiée `Updater` s'exécute quotidiennement à 9h et lance PowerShell en mode caché pour décoder et exécuter en mémoire (`IEX`) un payload Base64 stocké dans le registre (`HKCU:\Software\Microsoft\Windows\CurrentVersion`, valeur `debug`) — persistance sans dépôt de fichier supplémentaire sur disque, difficile à détecter par une simple inspection du système de fichiers.

- **Commande de persistance :**
```
schtasks /Create /F /SC DAILY /ST 09:00 /TN Updater /TR 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NonI -W hidden -c \"IEX ([Text.Encoding]::UNICODE.GetString([Convert]::FromBase64String((gp HKCU:\Software\Microsoft\Windows\CurrentVersion debug).debug)))\"'
```

## Findings / IOCs

| Type | Valeur | Contexte |
|------|--------|----------|
| E-mail attaquant | `westaylor23@outlook.com` | Expéditeur du phishing |
| E-mail victime | `maxine.beck@quicklogisticsorg.onmicrosoft.com` | Employée ciblée chez Quick Logistics |
| Fichier malveillant | `Resume_WesleyTaylor.doc` | Pièce jointe, vecteur d'infection initial |
| MD5 | `52c4384a0b9e248b95804352ebec6c5b` | Hash de la pièce jointe malveillante |
| Chemin fichier | `C:\Users\maxine.beck\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\WQHGZCFI\Resume_WesleyTaylor (002).doc` | Chemin complet de la pièce jointe dans le cache Outlook, identifié via `windows.cmdline` |
| URL | `https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.png` | URL de téléchargement du payload stage 2, extraite de la macro VBA |
| Fichier déposé | `C:\ProgramData\update.js` | Chemin complet du payload stage 2 sur disque |
| Processus | `wscript.exe` (PID 4260, parent PID 1124) | Exécute le payload stage 2 (JavaScript), identifié via Volatility `pstree` sur `WKSTN-2961.raw` |
| URL | `https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe` | URL du binaire final téléchargé par le stage 2, trouvée via `strings` sur le dump mémoire |
| Processus | `updater.exe` (PID 6216) | Processus établissant la connexion C2, identifié via Volatility `pstree` |
| Chemin fichier | `C:\Windows\Tasks\updater.exe` | Chemin complet du binaire C2, confirmé via `netscan` + `filescan` |
| IP:Port | `128.199.95.189:8080` | Adresse et port du serveur C2, identifiés via `windows.netscan` |
| Tâche planifiée | `Updater` | Mécanisme de persistance : exécution quotidienne à 9h d'un payload PowerShell Base64 stocké dans le registre |

## Outils & techniques

- **Volatility 3** (`pstree`, `netscan`, `filescan`, `cmdline`) — reconstruction de l'arborescence des processus, des connexions réseau et des chemins fichiers depuis un dump mémoire brut.
- **olevba** — extraction et scoring des macros VBA sans exécution, pour identifier le comportement malveillant et les IOCs embarqués sans risque.
- **strings** — recherche de chaînes brutes dans le dump mémoire quand aucun plugin dédié ne couvre le besoin (URL du binaire final, commande `schtasks`).
- **Technique clé retenue :** croiser plusieurs sources sur le même dump mémoire (arbre de processus, connexions réseau, fichiers, lignes de commande, chaînes brutes) pour valider chaque IOC sous plusieurs angles plutôt que de se fier à un seul plugin.

## Ce que j'en retiens

Cette investigation illustre bien qu'une chaîne d'attaque complète peut se reconstruire entièrement depuis un seul dump mémoire, sans accès disque ni logs centralisés : delivery (phishing + macro), exécution (`wscript.exe`), C2 (`updater.exe`), et persistance (tâche planifiée exécutant du PowerShell encodé depuis le registre). En SOC réel, la présence d'`update.js` dans `C:\ProgramData` et d'un binaire exécuté depuis `C:\Windows\Tasks` aurait dû déclencher une alerte EDR sur l'exécution de scripts par `wscript.exe` depuis un document Office — un contrôle de type "Office ne doit pas lancer d'interpréteur de script" aurait cassé la chaîne dès l'étape 2, avant même l'établissement du C2.
