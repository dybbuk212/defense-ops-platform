#!/usr/bin/env python3
"""
Shipper Suricata EVE + tshark pour DefenseCompliance
Emplacement : infra/suricata/eve-hmac-shipper.py (voir eve-hmac-shipper.service
systemd, ou le service Docker `eve-shipper` du profil compose `sensor`).

Rôle : tailer eve.json de Suricata, ne transmettre que les événements à
fort signal (alertes, handshakes TLS non conformes FIPS), capturer une
tranche .pcap de 15 s via tshark sur sévérité 1 / non-FIPS (les .pcap
restent dans le vault de l'enclave — seuls le SHA-256 et la référence
sont envoyés), et POSTer chaque événement signé HMAC-SHA256 vers
/api/traffic/webhooks/suricata (alias historique : /api/webhooks/suricata).

Signature : HMAC-SHA256 sur le JSON CANONIQUE du backend
(services/crypto.service.ts#canonicalJson : clés triées récursivement,
séparateurs compacts) — en-tête « X-Defense-Signature: sha256=<hex> ».
Le shipper et le backend doivent donc canonicaliser de la même façon.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path

EVE_LOG_PATH = Path(os.getenv("SURICATA_EVE_PATH", "/var/log/suricata/eve.json"))
WEBHOOK_URL = os.getenv(
    "DEFENSE_WEBHOOK_URL",
    os.getenv("WEBHOOK_URL", "http://127.0.0.1:4000/api/traffic/webhooks/suricata"),
)
WEBHOOK_SECRET = os.getenv("DEFENSE_WEBHOOK_SECRET", "") or os.getenv("WEBHOOK_SECRET", "")
CAPTURE_IFACE = os.getenv("TSHARK_INTERFACE", "eth0")
PCAP_VAULT_DIR = Path(os.getenv("PCAP_VAULT_DIR", "/var/lib/defensecompliance/pcap-vault"))
FROM_START = os.getenv("EVE_SHIPPER_FROM_START", "").lower() in ("1", "true", "yes", "on")

FIPS_APPROVED_CIPHERS = {
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    # CBC + ECDHE (Schannel/OpenSSL classiques, algorithmes approuvés)
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
}


def canonical_json_bytes(payload: dict) -> bytes:
    """Même canonicalisation que le backend : clés triées, séparateurs compacts."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_payload(payload: dict, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def capture_pcap_evidence(src_ip: str, dest_ip: str, event_id: str) -> dict | None:
    """Capture une tranche .pcap de 15 s scopée au couple d'hôtes ; SHA-256 du fichier."""
    try:
        ipaddress.ip_address(src_ip)
        ipaddress.ip_address(dest_ip)
    except ValueError:
        return None  # jamais de chaîne libre dans le filtre BPF

    PCAP_VAULT_DIR.mkdir(parents=True, exist_ok=True)
    pcap_file = PCAP_VAULT_DIR / f"{event_id}.pcap"
    bpf_filter = f"host {src_ip} and host {dest_ip}"

    try:
        subprocess.run(
            ["tshark", "-i", CAPTURE_IFACE, "-a", "duration:15", "-f", bpf_filter, "-w", str(pcap_file)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=25,
        )
    except Exception:
        return None

    if not pcap_file.exists() or pcap_file.stat().st_size == 0:
        return None
    digest = hashlib.sha256()
    with pcap_file.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return {"sha256": digest.hexdigest(), "storage_ref": str(pcap_file)}


def post_signed_event(payload: dict) -> None:
    if not WEBHOOK_SECRET or WEBHOOK_SECRET.startswith("change-me"):
        raise RuntimeError("DEFENSE_WEBHOOK_SECRET (ou WEBHOOK_SECRET) doit être défini et non être le défaut")

    raw_body = canonical_json_bytes(payload)
    signature = sign_payload(payload, WEBHOOK_SECRET)
    req = urllib.request.Request(
        WEBHOOK_URL,
        data=raw_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Defense-Signature": f"sha256={signature}",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 — URL d'enclave configurée par l'opérateur
        if resp.status >= 300:
            raise RuntimeError(f"Webhook HTTP {resp.status}")


def post_with_retry(payload: dict, attempts: int = 3) -> None:
    last_exc: Exception | None = None
    for attempt in range(attempts):
        try:
            post_signed_event(payload)
            return
        except Exception as exc:  # noqa: BLE001 — on journalise puis on réessaie
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"delivery failed after {attempts} attempts: {last_exc}")


def should_ship(evt: dict) -> tuple[bool, bool, int]:
    """(transmettre, tls_non_fips, sévérité) — filtre anti-bruit côté capteur."""
    event_type = evt.get("event_type")
    if event_type not in ("alert", "tls"):
        return False, False, 3
    tls_cipher = (evt.get("tls") or {}).get("cipher")
    is_non_fips = bool(tls_cipher and tls_cipher not in FIPS_APPROVED_CIPHERS)
    severity = (evt.get("alert") or {}).get("severity", 3)
    has_alert = bool((evt.get("alert") or {}).get("signature"))
    # Un handshake TLS conforme et sans alerte n'est pas un événement de sécurité.
    if event_type == "tls" and not is_non_fips and not has_alert:
        return False, is_non_fips, severity
    return True, is_non_fips, severity


def process_event(evt: dict) -> None:
    ship, is_non_fips, severity = should_ship(evt)
    if not ship:
        return

    # Preuve forensique sur les seuls événements critiques / non-FIPS :
    # la capture bloquée (≤15 s) préserve l'ordre chronologique d'envoi.
    if severity == 1 or is_non_fips:
        event_id = hashlib.sha256(canonical_json_bytes(evt)).hexdigest()[:16]
        pcap_meta = capture_pcap_evidence(str(evt.get("src_ip", "")), str(evt.get("dest_ip", "")), event_id)
        if pcap_meta:
            evt["pcap_metadata"] = pcap_meta
            evt["evidence_sha256"] = pcap_meta["sha256"]  # compat /api/webhooks/suricata

    try:
        post_with_retry(evt)
    except Exception as exc:  # noqa: BLE001
        print(f"[eve-hmac-shipper] delivery error: {exc}", flush=True)


def tail_eve_log() -> None:
    while not EVE_LOG_PATH.exists():
        time.sleep(2)

    fh = EVE_LOG_PATH.open("rb")
    if not FROM_START:
        fh.seek(0, os.SEEK_END)
    inode = os.fstat(fh.fileno()).st_ino

    while True:
        line = fh.readline()
        if not line:
            time.sleep(0.25)
            try:
                st = EVE_LOG_PATH.stat()
            except FileNotFoundError:
                continue
            # Rotation de fichier (nouveau inode ou taille qui recule) : rouvrir.
            if st.st_ino != inode or st.st_size < fh.tell():
                fh.close()
                fh = EVE_LOG_PATH.open("rb")
                inode = os.fstat(fh.fileno()).st_ino
            continue

        try:
            evt = json.loads(line.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            continue  # ligne partielle : la rotation/lecture suivante la complétera ou l'ignorera
        if isinstance(evt, dict):
            process_event(evt)


if __name__ == "__main__":
    tail_eve_log()
