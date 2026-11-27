# DFIR Lab — Investigation forensique d'une attaque Atomic Red Team (Windows 10)

Rapport d'investigation numérique (DFIR) sur une simulation d'attaque **purple team** réalisée en laboratoire contrôlé, avec le framework open-source [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) mappé sur **MITRE ATT&CK**.

L'analyse reconstitue la séquence d'attaque à partir de quatre sources indépendantes — image disque (E01), mémoire vive, triage KAPE et super timeline — et applique la règle **« chaque fait repose sur au moins deux sources concordantes »**.

> ⚠️ Exercice pédagogique (EMSI Casablanca). L'« attaque » a été lancée sur une machine virtuelle de test dédiée ; aucun système de production n'est concerné.

## Résumé des techniques

| Technique MITRE ATT&CK | Résultat | Preuves principales |
| --- | --- | --- |
| **T1059.001** — PowerShell | ✅ Démontré | 4688 (parent PID 6244), Prefetch, tasklist, mémoire |
| **T1033** — Découverte utilisateur | ✅ Démontré | 4688 (whoami, quser, qwinsta), Prefetch |
| **T1547.001** — Persistance (clé Run) | ✅ Démontré | `REG ADD …\Run`, Prefetch REG.EXE, NTUSER.DAT |
| **T1053.005** — Tâche planifiée | ✅ Démontré (jamais déclenchée) | 4688 schtasks, TaskCache, fichier `\Tasks\spawn` |
| **T1136.001** — Création de compte | ❌ Non exécuté | Aucun 4720 le 23/10, SAM inchangée |
| **T1070.006** — Timestomp | ❌ Non exécuté | Analyse du `$MFT` (184 170 entrées), aucun `SI < FN` |
| **T1070.001** — Effacement des journaux | ❌ Non exécuté | Security continu (1–3640), aucun 1102 |

## Méthodologie et outils

- **Acquisition :** FTK Imager (image disque E01 vérifiée par hash, capture mémoire), KAPE (triage `!SANS_Triage`).
- **Parsing :** suite EZ Tools d'Eric Zimmerman via le module KAPE `!EZParser` (MFTECmd, PECmd, EvtxECmd, AmcacheParser, SBECmd…).
- **Analyse :** Timeline Explorer, Registry Explorer, ShellBags Explorer, Autopsy, Volatility 3, super timeline plaso (`log2timeline` / `psort`).
- **Intégrité :** image montée en lecture seule, empreintes MD5/SHA-256 vérifiées (« Match »).

## Structure du dépôt

```
.
├── README.md        # ce fichier
├── RAPPORT.md       # rapport d'investigation complet
└── images/          # captures d'écran de preuve (figures 1 à 9)
```

## Preuves brutes

Les fichiers de preuve bruts ne sont **pas** inclus dans ce dépôt : image disque E01, dump mémoire `.mem`, collecte KAPE et CSV de la super timeline. Ils sont trop volumineux pour GitHub et constituent des données d'acquisition brutes. Le rapport documente leur acquisition, leurs empreintes et leur chaîne de custody (dossier `CASE-2026-001`).

## Auteure

**Zineb ALAOUI DRAI** — étudiante ingénieure en cybersécurité et infrastructure réseau, EMSI Casablanca.
