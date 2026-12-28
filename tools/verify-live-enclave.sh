#!/usr/bin/env bash
# Vérification live d'une enclave démarrée (tools/bootstrap-enclave.sh).
#
# Adaptations aux contrats réels du dépôt :
#  - la signature webhook est un HMAC-SHA256 sur le JSON CANONIQUE du corps
#    (clés triées récursivement, séparateurs compacts — voir
#    backend/src/services/crypto.service.ts#canonicalJson et le shipper
#    infra/suricata/eve-hmac-shipper.py). Signer la chaîne brute sortante
#    échouerait : ce script canonicalise avec Node avant de signer ;
#  - l'export OSCAL est GET /api/reports/oscal?kind=bundle (bundle
#    {systemSecurityPlan, poamDocument}, OSCAL 1.1.3) ;
#  - l'événement TLS RC4 sans alerte déclenche l'escalade directe
#    SC.L2-3.13.11 du service télémétrie (stored:true, fipsCompliant:false).
#
# Usage : bash tools/verify-live-enclave.sh
#   API_URL=http://127.0.0.1:4000 (défaut) ; ADMIN_TOTP=###### si le compte
#   bootstrap a enrôlé le MFA (requis pour obtenir un jeton d'écriture).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
API_URL="${API_URL:-http://127.0.0.1:4000}"
ENV_FILE="${ENV_FILE:-$ROOT_DIR/.env}"
TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "[!] $*" >&2
  exit 1
}

command -v curl >/dev/null 2>&1 || fail "curl introuvable."
command -v node >/dev/null 2>&1 || fail "node introuvable (parsing JSON + canonicalisation pour la signature HMAC)."

env_value() {
  # Dernière occurrence, sans CR éventuel (fichier édité sous Windows).
  grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r' || true
}

[[ -f "$ENV_FILE" ]] || fail "$ENV_FILE introuvable : lancer d'abord tools/bootstrap-enclave.sh."
WEBHOOK_SECRET="$(env_value WEBHOOK_SECRET)"
ADMIN_EMAIL="$(env_value ADMIN_EMAIL)"
ADMIN_PASSWORD="$(env_value ADMIN_PASSWORD)"
[[ -n "$WEBHOOK_SECRET" ]] || fail "WEBHOOK_SECRET absent de $ENV_FILE."
[[ -n "$ADMIN_EMAIL" && -n "$ADMIN_PASSWORD" ]] || fail "ADMIN_EMAIL/ADMIN_PASSWORD absents de $ENV_FILE."

json_field() {
  # $1 = fichier JSON, $2 = expression JS sur `d` (objet parsé)
  node -e 'const fs = require("fs"); const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); const v = eval(process.argv[2]); console.log(v === undefined || v === null ? "" : v);' "$1" "$2"
}

echo "=== 1. Santé & chaîne d'audit (${API_URL}/api/health) ==="
HTTP_CODE="$(curl -sS -o "$TMP_DIR/health.json" -w '%{http_code}' --max-time 15 "${API_URL}/api/health" || echo 000)"
if [[ "$HTTP_CODE" != "200" ]]; then
  cat "$TMP_DIR/health.json" >&2 || true
  fail "/api/health en HTTP $HTTP_CODE (base ou chaîne d'audit invalide — voir le JSON ci-dessus)."
fi
HEALTH_VERSION="$(json_field "$TMP_DIR/health.json" 'd.version')"
CHAIN_VALID="$(json_field "$TMP_DIR/health.json" 'd.auditChain && d.auditChain.valid')"
CHAIN_COUNT="$(json_field "$TMP_DIR/health.json" 'd.auditChain && d.auditChain.count')"
CHAIN_MODE="$(json_field "$TMP_DIR/health.json" 'd.auditChain && d.auditChain.mode')"
CRYPTO_FIPS="$(json_field "$TMP_DIR/health.json" 'd.cryptoFips')"
[[ "$CHAIN_VALID" == "true" ]] || fail "auditChain.valid != true : $(cat "$TMP_DIR/health.json")"
echo "[+] health ok — version=$HEALTH_VERSION, auditChain.valid=true ($CHAIN_COUNT entrées, $CHAIN_MODE), cryptoFips=$CRYPTO_FIPS"

echo "=== 2. Authentification admin (JWT) ==="
LOGIN_BODY="$(ADMIN_EMAIL="$ADMIN_EMAIL" ADMIN_PASSWORD="$ADMIN_PASSWORD" ADMIN_TOTP="${ADMIN_TOTP:-}" node -e '
  const body = { email: process.env.ADMIN_EMAIL, password: process.env.ADMIN_PASSWORD };
  if (process.env.ADMIN_TOTP) body.totp = process.env.ADMIN_TOTP;
  process.stdout.write(JSON.stringify(body));
')"
HTTP_CODE="$(curl -sS -o "$TMP_DIR/login.json" -w '%{http_code}' --max-time 15 \
  -X POST "${API_URL}/api/auth/login" -H 'Content-Type: application/json' -d "$LOGIN_BODY" || echo 000)"
if [[ "$HTTP_CODE" != "200" ]]; then
  cat "$TMP_DIR/login.json" >&2 || true
  if grep -q 'MFA_REQUIRED' "$TMP_DIR/login.json" 2>/dev/null; then
    fail "login refusé : code TOTP requis (ADMIN_TOTP=###### bash tools/verify-live-enclave.sh)."
  fi
  fail "login en HTTP $HTTP_CODE (voir le corps ci-dessus)."
fi
TOKEN="$(json_field "$TMP_DIR/login.json" 'd.accessToken')"
[[ -n "$TOKEN" ]] || fail "accessToken absent de la réponse de login : $(cat "$TMP_DIR/login.json")"
echo "[+] JWT obtenu (accessToken)."

echo "=== 3. Événement Suricata TLS non-FIPS signé HMAC (SC.L2-3.13.11) ==="
EVE_PAYLOAD="$(TIMESTAMP="$TIMESTAMP" node -e '
  process.stdout.write(JSON.stringify({
    timestamp: process.env.TIMESTAMP,
    event_type: "tls",
    src_ip: "10.10.20.45",
    src_port: 51422,
    dest_ip: "10.10.10.12",
    dest_port: 443,
    proto: "TCP",
    tls: { version: "TLS 1.2", cipher: "TLS_RSA_WITH_RC4_128_SHA" },
  }));
')"
# Signature sur le JSON canonique (clés triées, séparateurs compacts), comme
# le backend (canonicalJson) et le shipper eve — jamais sur la chaîne brute.
SIGNATURE="$(PAYLOAD="$EVE_PAYLOAD" WEBHOOK_SECRET="$WEBHOOK_SECRET" node -e '
  const crypto = require("crypto");
  function canon(v) {
    if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
    if (v && typeof v === "object") {
      return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
    }
    return JSON.stringify(v);
  }
  const body = canon(JSON.parse(process.env.PAYLOAD));
  process.stdout.write(crypto.createHmac("sha256", process.env.WEBHOOK_SECRET).update(body).digest("hex"));
')"
HTTP_CODE="$(curl -sS -o "$TMP_DIR/webhook.json" -w '%{http_code}' --max-time 20 \
  -X POST "${API_URL}/api/traffic/webhooks/suricata" \
  -H 'Content-Type: application/json' \
  -H "X-Defense-Signature: sha256=${SIGNATURE}" \
  -d "$EVE_PAYLOAD" || echo 000)"
cat "$TMP_DIR/webhook.json" || true
echo
[[ "$HTTP_CODE" == "200" || "$HTTP_CODE" == "201" ]] || fail "webhook Suricata en HTTP $HTTP_CODE (signature HMAC ou WEBHOOKS_ENABLED ?)."
WEBHOOK_STORED="$(json_field "$TMP_DIR/webhook.json" 'd.stored')"
WEBHOOK_FIPS="$(json_field "$TMP_DIR/webhook.json" 'd.fipsCompliant')"
WEBHOOK_INCIDENT="$(json_field "$TMP_DIR/webhook.json" 'd.incidentId')"
[[ "$WEBHOOK_STORED" == "true" && "$WEBHOOK_FIPS" == "false" ]] \
  || fail "réponse inattendue : stored=$WEBHOOK_STORED fipsCompliant=$WEBHOOK_FIPS (RC4 doit escalader)."
echo "[+] TLS RC4 stocké et escaladé (fipsCompliant=false, incident=$WEBHOOK_INCIDENT)."

echo "=== 4. IA locale Ollama (POST /api/ai/ask) ==="
HTTP_CODE="$(curl -sS -o "$TMP_DIR/ai.json" -w '%{http_code}' --max-time 120 \
  -X POST "${API_URL}/api/ai/ask" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H 'Content-Type: application/json' \
  -d '{"question":"Quel est le score de conformité actuel et quels POA&M sont prioritaires ?"}' || echo 000)"
if [[ "$HTTP_CODE" != "200" ]]; then
  cat "$TMP_DIR/ai.json" >&2 || true
  fail "/api/ai/ask en HTTP $HTTP_CODE (voir le corps ci-dessus)."
fi
AI_PROVIDER="$(json_field "$TMP_DIR/ai.json" 'd.provider')"
AI_MODEL_BODY="$(json_field "$TMP_DIR/ai.json" 'd.modelUsed')"
echo "[+] provider=$AI_PROVIDER modelUsed=$AI_MODEL_BODY"
[[ "$AI_PROVIDER" == "ollama" ]] \
  || fail "provider != ollama : le modèle n'a pas répondu (pull fait par le bootstrap ? logs ollama/api). Repli règles locales signalé, pas un succès."

echo "=== 5. Export OSCAL (GET /api/reports/oscal?kind=bundle) ==="
HTTP_CODE="$(curl -sS -o "$TMP_DIR/oscal-bundle.json" -w '%{http_code}' --max-time 30 \
  "${API_URL}/api/reports/oscal?kind=bundle" -H "Authorization: Bearer ${TOKEN}" || echo 000)"
[[ "$HTTP_CODE" == "200" ]] || fail "export OSCAL en HTTP $HTTP_CODE : $(cat "$TMP_DIR/oscal-bundle.json" 2>/dev/null || true)"
node -e '
  const fs = require("fs");
  const b = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  if (!b.systemSecurityPlan || !b.poamDocument) throw new Error("bundle sans systemSecurityPlan/poamDocument");
  fs.writeFileSync(process.argv[2], JSON.stringify(b.systemSecurityPlan, null, 2));
  fs.writeFileSync(process.argv[3], JSON.stringify(b.poamDocument, null, 2));
  console.log("[+] bundle OSCAL : clés systemSecurityPlan + poamDocument présentes, oscal-version=" + b.systemSecurityPlan["oscal-version"]);
' "$TMP_DIR/oscal-bundle.json" "$TMP_DIR/ssp.json" "$TMP_DIR/poam.json"
OSCAL_BYTES="$(wc -c < "$TMP_DIR/oscal-bundle.json" | tr -d ' ')"
OSCAL_VALIDATION="non exécutée (oscal-cli absent — syntaxe JSON vérifiée par Node)"
if command -v oscal-cli >/dev/null 2>&1; then
  oscal-cli ssp validate "$TMP_DIR/ssp.json" >/dev/null
  oscal-cli poam validate "$TMP_DIR/poam.json" >/dev/null
  OSCAL_VALIDATION="oscal-cli ssp/poam validate : OK"
  echo "[+] oscal-cli : ssp + poam valides."
else
  echo "[i] oscal-cli absent sur l'hôte : validation limitée à la syntaxe JSON (voir ci-dessus)."
fi

echo "=== 6. Readiness CMMC ↔ DNSSI (GET /api/audit/readiness + /crosswalk) ==="
HTTP_CODE="$(curl -sS -o "$TMP_DIR/readiness.json" -w '%{http_code}' --max-time 20 \
  "${API_URL}/api/audit/readiness" -H "Authorization: Bearer ${TOKEN}" || echo 000)"
[[ "$HTTP_CODE" == "200" ]] || fail "/api/audit/readiness en HTTP $HTTP_CODE."
TOTAL_PRACTICES="$(json_field "$TMP_DIR/readiness.json" 'd.cmmc && d.cmmc.totalPractices')"
ATTESTED_ACTIVE="$(json_field "$TMP_DIR/readiness.json" 'd.cmmc && d.cmmc.attestedActivePractices')"
CROSSWALK_COUNT="$(json_field "$TMP_DIR/readiness.json" 'd.dnssi && d.dnssi.crosswalkMappings')"
echo "[+] pratiques=$TOTAL_PRACTICES, attestées actives=$ATTESTED_ACTIVE, mappings DNSSI=$CROSSWALK_COUNT"

echo
echo "=== Bloc Markdown à coller dans docs/VERIFICATION.md ==="
cat <<EOF
### Campagne de vérification live enclave — ${TIMESTAMP}

- **Cible** : ${API_URL} (enclave mono-instance, DefenseCompliance ${HEALTH_VERSION})
- **Health & chaîne HMAC** : \`/api/health\` 200 — \`auditChain.valid=true\`, ${CHAIN_COUNT} entrées (${CHAIN_MODE}), \`cryptoFips=${CRYPTO_FIPS}\`
- **Suricata HMAC (SC.L2-3.13.11)** : TLS RC4 signé sur JSON canonique → \`${WEBHOOK_STORED}\` (incident ${WEBHOOK_INCIDENT}, \`fipsCompliant=false\`)
- **IA locale** : \`/api/ai/ask\` → provider \`${AI_PROVIDER}\`, modèle \`${AI_MODEL_BODY}\`
- **OSCAL** : bundle \`/api/reports/oscal?kind=bundle\` (${OSCAL_BYTES} octets) — ${OSCAL_VALIDATION}
- **Readiness** : ${TOTAL_PRACTICES} pratiques CMMC, ${ATTESTED_ACTIVE} attestées actives, ${CROSSWALK_COUNT} mappings DNSSI (provisoires)

_Généré par \`tools/verify-live-enclave.sh\` — preuve horodatée UTC, à relire avant collage (ne pas signer un bloc qui contredit la sortie brute ci-dessus)._
EOF
echo
echo "[✓] Vérification live terminée sans écart."
