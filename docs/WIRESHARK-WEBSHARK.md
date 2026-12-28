# Wireshark dans le navigateur — webShark (intégration Trafic)

**webShark** (https://github.com/hepictel/webshark) est un Wireshark complet
dans le navigateur : les PCAP/PCAPNG sont disséqués **en WASM** (Wiregasm,
Wireshark 4.4.5) — aucun `sharkd`, aucune dissection côté serveur.

## Choix d'intégration (licence)

webShark est sous **GPLv2**. Pour ne pas contaminer le dépôt, il n'est **pas
vendorié** dans le code : il tourne comme **service séparé** et l'UI l'affiche
en **iframe** dans la page *Trafic et isolation* (paramètre `embed=1` prévu
par le projet). Deux_modes de déploiement :

### A. Service Docker (recommandé, captures par poste)

```bash
# depuis infra/docker/ (créer le dossier captures à la racine du dépôt)
mkdir -p ../../captures
docker compose --profile wireshark up -d webshark
# UI embarquée : page Trafic de DefenseCompliance
# UI directe  : http://localhost:8085/webshark/
```

Le service écoute sur `8085` (`WEBSHARK_PORT`), sert les fichiers de
`./captures/` et suit en direct (SSE) les fichiers en cours d'écriture —
idéal avec `tcpdump -w captures/POSTE-01.pcapng` sur le pfSense ou un agent.
Liens partageables :

```
http://localhost:8085/webshark/?capture=POSTE-01.pcapng&frame=12&filter=tls&view=follow&embed=1
```

Clés : `capture`, `frame`, `filter`, `view` (`rtp|voip|flow|follow|iograph|expert`),
`stream`, `follow`, `embed=1`.

### B. Statique 100 % navigateur (aucun serveur, rien ne transite)

```bash
git clone https://github.com/hepictel/webshark /tmp/webshark
npm --prefix /tmp/webshark/ui ci
npm --prefix /tmp/webshark/ui run build:static   # sortie : ui/dist/webshark
# copier le résultat dans frontend/public/webshark, puis :
# VITE_WEBSHARK_URL=/webshark/ npm run build
```

L'utilisateur ouvre un PCAP depuis son disque ; la dissection est locale.

## Réglage dans DefenseCompliance

| Variable (build frontend) | Défaut | Rôle |
|---|---|---|
| `VITE_WEBSHARK_URL` | `http://localhost:8085/webshark/?embed=1` | URL de l'iframe webShark (page Trafic) |

Sur l'URL `*.workers.dev` (UI seule), l'iframe pointe vers `localhost:8085`
de **votre** machine : tant que le conteneur n'y tourne pas, le panneau
affiche son état vide — c'est attendu, le lien « plein écran » reste utile.

## Workflow « trafic par appareil » (phase suivante)

1. Capturer par poste/réseau : `tcpdump -w captures/<hôte>.pcapng` (pfSense,
   span switch, ou agent) — **uniquement sur vos réseaux supervisés**, avec
   une politique de rétention (les PCAP contiennent des données).
2. Ouvrir dans l'onglet Trafic (`?capture=<hôte>.pcapng`) : conversations,
   endpoints, export d'objets HTTP/TFTP/SMB, Follow Stream, I/O graph.
3. Les widgets pays/applications du dashboard SOC se brancheront sur ces
   captures (GeoIP + profils applicatifs) via l'endpoint d'agrégation
   `/api/dashboard/soc` (phase connexion).

## Notes

- L'UI webShark est une app Angular séparée ; son build statique pèse
  plusieurs Mo (WASM) — d'où le service Docker plutôt qu'un vendoring.
- En mode service, l'API webShark ne fait que de l'E/S fichier ; elle
  rejette toute dissection (volontairement). Les uploads sont streamés
  sur disque (`UPLOAD_MAX_BYTES`, défaut 2 Gio).
- Le playback RTP (FFmpeg.wasm) exige une origine HTTPS isolée
  (COOP/COEP) — sans incidence sur la dissection.
