---
title: "Carnage — Reconstruire un C2 Cobalt Strike depuis un PCAP"
date: AAAA-MM-JJ
platform: TryHackMe
category: network-forensics
difficulty: Medium
tools: [Wireshark, Brim, VirusTotal]
tactics: [Initial Access, Command and Control, Exfiltration]
summary: "Du dropper ZIP au beaconing C2 puis à l'exfil, reconstruits depuis une capture réseau."
status: draft
---

## Contexte
<!-- Point de départ public (à reformuler avec tes mots) : un employé ouvre une pièce jointe
     piégée, le SOC est alerté de connexions sortantes suspectes, on te confie le PCAP. -->

## Objectif
<!-- Reconstruire la chaîne : livraison → exécution → C2 → exfiltration. -->

## Investigation
<!-- À toi. Suggestion de fil : premier GET HTTP malveillant → ZIP téléchargé →
     identification des IP/domaines C2 (VirusTotal) → streams TCP → POST d'exfil. -->

## Findings / IOCs

| Type | Valeur | Contexte |
|------|--------|----------|
| Domaine |  |  |
| IP C2 |  |  |
| Fichier |  |  |
| Hash |  |  |

## Outils & techniques
<!-- Wireshark (filtres http / http.request.method == "POST"), Brim (timeline rapide), VirusTotal. -->

## Ce que j'en retiens
<!-- Le pont avec ton expérience : tu as déjà tracé du C2 et de l'exfil DNS en IR — relie-le ici. -->
