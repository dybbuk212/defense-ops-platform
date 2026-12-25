# Journal des modifications

## 1.0.0 — Plateforme

- API et interface locales, **zéro dépendance** (Node ≥ 18).
- Importateur de sorties MeraglimFSO : refuse toute matrice ≠ 110 pratiques, écrit un
  bloc `honesty` sur ce qui a été exécuté ou non.
- Journal d'audit append-only chaîné par SHA-256, vérification testée (altération
  détectée au bon index).
- Planificateur de déploiement avec garde-fous bloquants : SIEM ≠ bastion, absence
  d'audit préalable, `-Force` jamais implicite, `-WhatIf` et rollback toujours présents.
- Interface FR/ES, graphiques SVG inline, logo intégré, aucune ressource externe.
- 11 tests d'intégration ; CI GitHub Actions (contrôles syntaxiques, tests, parsing du
  script PowerShell).

## Script MeraglimFSO 4.3.0-DEFENSE (inclus)

- Mode FIPS opt-in, proxy machine forcé, vérification de révocation WinINET.
- Isolation sortante vers bastion : sonde de joignabilité bloquante **exécutée dans tous
  les modes**, fichier de secours écrit avant la bascule, rollback vers la valeur capturée.
- Correctifs : namespace `Win32_DeviceGuard` (`root\Microsoft\Windows\DeviceGuard`),
  protection DMA lue au code 3 (et non 7/8 = MBEC/APIC), `DefaultOutboundAction` et
  `NotifyOnListen` capturés puis restaurés, port du proxy écrit une seule fois,
  `ScriptVersion` des preuves alignée sur le rapport et le snapshot.
