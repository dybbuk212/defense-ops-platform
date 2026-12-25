# Worker `ota-distributor`

Distribution de paquets signés depuis R2, avec re-vérification de la signature
Ed25519 **à chaque téléchargement**.

## Routes

| Méthode | Chemin | Auth | Effet |
|---|---|---|---|
| GET | `/packages/{canal}/latest` | aucune | manifeste (version, sha256, signature) |
| GET | `/packages/{canal}/{fichier}` | aucune | binaire, seulement si signature valide |
| PUT | `/packages/{canal}/{fichier}` | Bearer service token | publication (en-têtes `x-package-signature`, `x-package-version`) |
| GET | `/health` | aucune | bindings R2/KV + présence de la clé publique |

## Refus

`UNSIGNED_PACKAGE`, `BAD_SIGNATURE`, `INTEGRITY` (SHA-256 incohérent),
`TOO_LARGE` (> 100 Mo), `UNAUTHORIZED`, `BAD_PATH`.

La vérification utilise `crypto.subtle.importKey('spki', …)` + `verify`
algorithme `Ed25519` (supporté par le runtime Workers ; en cas d'échec
d'import, la fonction **échoue fermé** et refuse le paquet).

## Déploiement

```bash
wrangler r2 bucket create defense-ota-packages
wrangler kv namespace create MANIFEST
wrangler secret put CF_SERVICE_TOKEN
wrangler secret put OTA_PUBLIC_KEY      # PEM SPKI, contenu de keys/ota-signing.pub
wrangler deploy
```

Génération du couple de clés côté backend :

```bash
node -e "import('./backend/dist/services/crypto.service.js').then(m=>{const kp=m.generateSigningKeyPair();console.log(kp.privateKeyPem);console.error(kp.publicKeyPem)})" \
  > keys/ota-signing.pem 2> keys/ota-signing.pub
```
