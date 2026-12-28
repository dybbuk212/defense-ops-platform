#!/usr/bin/env bash
# Bootstrap d'enclave mono-instance : .env + secrets, PostgreSQL, Ollama,
# migrations + seed, puis pile complète (infra/docker/docker-compose.enclave.yml).
#
# Adaptation au dépôt réel :
#  - le seed/migrate n'est pas un seed.js : le runner est
#    backend/dist/database/migrate.js (up|seed) dans le conteneur api ;
#  - les identifiants d'intégration (Wazuh/pfSense/AD/WinRM/Velociraptor)
#    ne sont JAMAIS inventés : vides = non configurés, dry-run seul. Renseigner
#    les vrais secrets de l'enclave dans .env avant d'armer un connecteur ;
#  - les migrations tournent AVANT le premier démarrage de l'API (sinon
#    /api/health reste dégradé : tables absentes = chaîne invérifiable).
#
# Usage : bash tools/bootstrap-enclave.sh
# Surcharge possible : OLLAMA_MODEL=qwen2.5:7b (défaut qwen2.5:14b),
#   REQUIRE_FIPS_CRYPTO=true (hôte FIPS uniquement — voir docs/VERIFICATION.md),
#   SKIP_MODEL_PULL=1 (modèle déjà présent dans le volume ollama_models).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE="$ROOT_DIR/.env"
COMPOSE_FILE="infra/docker/docker-compose.enclave.yml"
OLLAMA_MODEL="${OLLAMA_MODEL:-qwen2.5:14b}"
REQUIRE_FIPS_CRYPTO="${REQUIRE_FIPS_CRYPTO:-false}"

compose() {
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

fail() {
  echo "[!] $*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker introuvable : installer Docker Engine + le plugin compose sur l'hôte cible."
docker compose version >/dev/null 2>&1 || fail "plugin 'docker compose' introuvable."
command -v openssl >/dev/null 2>&1 || fail "openssl introuvable (génération des secrets)."
command -v curl >/dev/null 2>&1 || fail "curl introuvable (attente de santé de l'API)."

if [[ -f "$ENV_FILE" ]]; then
  fail "$ENV_FILE existe déjà : refuser d'écraser des secrets. Sauvegardez-le/chiffrez-le, puis supprimez-le seulement si vous voulez régénérer l'enclave."
fi

echo "[*] Génération des secrets de l'enclave (32 octets, openssl)…"
PG_PASS="$(openssl rand -hex 24)"
JWT_SEC="$(openssl rand -hex 32)"
HMAC_KEY="$(openssl rand -hex 32)"
HOOK_SEC="$(openssl rand -hex 32)"
ADMIN_PASS="$(openssl rand -hex 12)"
ADMIN_EMAIL="admin@enclave.local"

# Écriture manuelle ligne à ligne : aucun secret ne passe par une expansion
# de heredoc ambiguë, et les commentaires restent dans le fichier livré.
{
  printf '%s\n' '# DefenseCompliance — enclave mono-instance (généré par tools/bootstrap-enclave.sh)'
  printf '%s\n' '# Fichier sensible : chmod 600, chiffrement au repos, jamais commité.'
  printf '%s %s\n' 'NODE_ENV=production' ''
  printf '%s=%s\n' 'PORT' '4000'
  printf '%s=%s\n' 'LOG_LEVEL' 'info'
  printf '%s=%s\n' 'API_BASE_URL' 'http://127.0.0.1:4000'
  printf '%s=%s\n' 'CORS_ORIGINS' 'http://127.0.0.1:8080,http://localhost:8080'
  printf '\n%s\n' '# ── PostgreSQL (hôte compose : postgres) ──'
  printf '%s=%s\n' 'POSTGRES_USER' 'defense'
  printf '%s=%s\n' 'POSTGRES_PASSWORD' "$PG_PASS"
  printf '%s=%s\n' 'POSTGRES_DB' 'defense'
  printf '%s=%s\n' 'DATABASE_URL' "postgres://defense:${PG_PASS}@postgres:5432/defense"
  printf '\n%s\n' '# ── Authentification / chaîne d’audit ──'
  printf '%s=%s\n' 'JWT_SECRET' "$JWT_SEC"
  printf '%s=%s\n' 'JWT_EXPIRES_IN' '15m'
  printf '%s=%s\n' 'REFRESH_EXPIRES_IN' '7d'
  printf '%s=%s\n' 'AUDIT_HMAC_KEY' "$HMAC_KEY"
  printf '%s=%s\n' 'AUDIT_HMAC_ENABLED' 'true'
  printf '%s=%s\n' 'AUDIT_STALE_DAYS' '30'
  printf '\n%s\n' '# FIPS (SC.L2-3.13.11) : true seulement sur un hôte dont OpenSSL est en mode FIPS validé (--enable-fips) ; sinon l’API refuse de démarrer.'
  printf '%s=%s\n' 'REQUIRE_FIPS_CRYPTO' "$REQUIRE_FIPS_CRYPTO"
  printf '%s=%s\n' 'DEPLOY_DRY_RUN' 'true'
  printf '\n%s\n' '# ── IA locale (jamais de cloud en mode enclave) ──'
  printf '%s=%s\n' 'AI_PROVIDER' 'ollama'
  printf '%s=%s\n' 'OLLAMA_BASE_URL' 'http://ollama:11434'
  printf '%s=%s\n' 'OLLAMA_MODEL' "$OLLAMA_MODEL"
  printf '%s=%s\n' 'OLLAMA_TIMEOUT_MS' '60000'
  printf '\n%s\n' '# ── Capteurs ──'
  printf '%s=%s\n' 'WEBHOOKS_ENABLED' 'true'
  printf '%s=%s\n' 'WEBHOOK_SECRET' "$HOOK_SEC"
  printf '%s=%s\n' 'SURICATA_INTERFACE' 'eth0'
  printf '%s=%s\n' 'SURICATA_EVE_PATH' ''
  printf '\n%s\n' '# ── Intégrations externes : VIDES = non configurées (dry-run seul).'
  printf '%s\n' '# Renseigner les vrais secrets de l’enclave avant d’armer chaque connecteur ;'
  printf '%s\n' '# ne jamais y mettre de valeur inventée (un faux secret croit l’intégration armée).'
  printf '%s=%s\n' 'WAZUH_API_PASSWORD' ''
  printf '%s=%s\n' 'PFSENSE_API_KEY' ''
  printf '%s=%s\n' 'PFSENSE_API_USER' 'admin'
  printf '%s=%s\n' 'PFSENSE_API_PASSWORD' ''
  printf '%s=%s\n' 'AD_BIND_PASSWORD' ''
  printf '%s=%s\n' 'WINRM_PASSWORD' ''
  printf '%s=%s\n' 'VELOCIRAPTOR_API_URL' 'http://velociraptor:8001'
  printf '%s=%s\n' 'VELOCIRAPTOR_API_TOKEN' ''
  printf '\n%s\n' '# ── Compte bootstrap (seed unique ; MFA à enrôler à la 1re connexion) ──'
  printf '%s=%s\n' 'ADMIN_EMAIL' "$ADMIN_EMAIL"
  printf '%s=%s\n' 'ADMIN_PASSWORD' "$ADMIN_PASS"
  printf '%s=%s\n' 'ADMIN_NAME' 'Administrateur'
  printf '%s=%s\n' 'REPORT_ORG_NAME' '"Acme Defense Enclave"'
} > "$ENV_FILE"
chmod 600 "$ENV_FILE"

echo "[+] $ENV_FILE écrit (chmod 600)."
echo "    Administrateur initial : $ADMIN_EMAIL"
echo "    Mot de passe initial   : $ADMIN_PASS"
echo "    [i] À la première connexion, enrôler le MFA TOTP puis se reconnecter :"
echo "        les écritures (audit:write…) exigent un jeton porteur de MFA."

echo "[*] Démarrage de PostgreSQL et Ollama…"
compose up -d postgres ollama

echo "[*] Attente de PostgreSQL…"
for _ in $(seq 1 30); do
  if compose exec -T postgres pg_isready -U defense -d defense >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
compose exec -T postgres pg_isready -U defense -d defense >/dev/null

if [[ "${SKIP_MODEL_PULL:-0}" != "1" ]]; then
  echo "[*] Téléchargement du modèle Ollama $OLLAMA_MODEL (plusieurs Go, une seule fois)…"
  compose exec -T ollama ollama pull "$OLLAMA_MODEL"
else
  echo "[i] SKIP_MODEL_PULL=1 : téléchargement du modèle sauté."
fi

echo "[*] Build de l’image API puis migrations + seed (avant le premier démarrage du service)…"
compose build api
compose run --rm --no-deps -T api node backend/dist/database/migrate.js up
compose run --rm --no-deps -T api node backend/dist/database/migrate.js seed

echo "[*] Démarrage de la pile enclave complète…"
compose up -d --build

echo "[*] Attente de /api/health (base + chaîne d’audit valides)…"
HEALTH_OK=0
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:4000/api/health" >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 2
done
if [[ "$HEALTH_OK" != "1" ]]; then
  echo "[!] L’API ne répond pas en santé après 120 s. État et logs récents :" >&2
  compose ps >&2 || true
  compose logs --tail=80 api >&2 || true
  fail "bootstrap incomplet : consulter les logs ci-dessus (cause fréquente : REQUIRE_FIPS_CRYPTO=true sur un hôte non-FIPS)."
fi

echo "[+] Enclave opérationnelle : UI http://127.0.0.1:8080 — API http://127.0.0.1:4000/api/health"
echo "[i] Si Suricata s’arrête immédiatement, corriger SURICATA_INTERFACE dans .env puis relancer :"
echo "    docker compose --env-file .env -f $COMPOSE_FILE up -d suricata eve_shipper"
echo "[i] Preuves live : bash tools/verify-live-enclave.sh"
compose ps
