/**
 * Alerting sortant des événements critiques (2.9.0).
 *
 * Les événements qui réveillent un analyste — hôte réintégré après rollback
 * d'isolation alors que son incident est ouvert, attestation qui expire,
 * sauvegarde invérifiable, chaîne d'audit rompue — écrivaient jusqu'ici
 * dans `audit_log` + le panneau de notifications interne. Ce service ajoute
 * la sortie vers l'extérieur de l'enclave, SANS jamais simuler un envoi :
 *
 *  1. **Webhook générique** (`ALERT_WEBHOOK_URL`), corps JSON signé
 *     `X-Enclave-Sig: sha256=<hmac>` sur le corps EXACT envoyé (secret
 *     optionnel `ALERT_WEBHOOK_SECRET`) ; formats adaptés Slack
 *     (`{text}`) et Teams (MessageCard) selon l'URL de réception.
 *  2. **SMTP relais interne** (`SMTP_HOST` + `ALERT_EMAIL_TO`) en repli si
 *     le webhook échoue ou n'est pas configuré (nodemailer, import paresseux).
 *  3. **Aucun canal configuré** → tentative journalisée `channel='disabled'`,
 *     `delivered=false` : visible en base, jamais présentée comme envoyée.
 *
 * Chaque tentative est inscrite dans `outbound_alerts` (migration 009) et
 * dans la chaîne d'audit (`alert.dispatched`), best-effort : un incident
 * d'alerte ne doit jamais faire échouer le job qui l'appelle (garde de
 * rollback, sweep d'expiration, job de sauvegarde). Aucun secret ni URL
 * complète n'est journalisé (CodeQL js/clear-text-logging) : seuls le code
 * d'événement, le canal et un statut/détail tronqué le sont.
 */
import { loadConfig } from '../config/index.js';
import { query } from '../config/database.js';
import { append } from './audit-chain.service.js';
import { hmacSha256Hex } from './crypto.service.js';
import { childLogger } from './logger.js';

const log = childLogger('critical-alerter');

export type AlertLevel = 'critical' | 'warning';

export interface EnclaveAlertEvent {
  level: AlertLevel;
  /** Code stable de l'événement (ex. 'isolation.rollback_unrecovered_host'). */
  code: string;
  title?: string;
  summary: string;
  payload?: Record<string, unknown>;
}

export type AlertChannel = 'webhook' | 'smtp' | 'disabled';

export interface DispatchResult {
  delivered: boolean;
  channel: AlertChannel;
  detail: string;
}

/** Titre humain stable d'un événement (défaut : le code). */
export function alertTitle(event: EnclaveAlertEvent): string {
  return event.title?.trim() ? event.title.trim() : event.code;
}

/**
 * Corps JSON du webhook selon le récepteur : générique par défaut, `{text}`
 * pour Slack, MessageCard pour Teams. La signature HMAC porte sur la chaîne
 * EXACTEMENT envoyée — le récepteur vérifie sur le corps brut reçu.
 */
/**
 * Hostname d'une URL webhook ('' si illisible). La détection Slack/Teams
 * compare le hostname EXACT — jamais une regex non ancrée sur l'URL
 * complète (CodeQL js/missing-regexp-anchor #60/#61, et un host piégé dans
 * le chemin d'une autre URL ne doit pas déclencher le format spécialisé).
 */
export function webhookHostname(webhookUrl: string): string {
  try {
    return new URL(webhookUrl).hostname.toLowerCase();
  } catch {
    return '';
  }
}

export function buildWebhookBody(event: EnclaveAlertEvent, webhookUrl: string, sentAtIso: string): string {
  const title = alertTitle(event);
  const host = webhookHostname(webhookUrl);
  if (host === 'hooks.slack.com') {
    return JSON.stringify({ text: `[enclave][${event.level}] ${title}\n${event.summary}` });
  }
  if (host === 'webhook.office.com' || host === 'outlook.office.com') {
    return JSON.stringify({
      '@type': 'MessageCard',
      '@context': 'https://schema.org/extensions',
      themeColor: event.level === 'critical' ? 'FF0000' : 'FFA500',
      summary: title,
      sections: [{ activityTitle: title, text: event.summary }],
    });
  }
  return JSON.stringify({
    level: event.level,
    code: event.code,
    title,
    summary: event.summary,
    sentAt: sentAtIso,
    payload: event.payload ?? {},
  });
}

/** Signature HMAC-SHA256 hex du corps exact envoyé (en-tête X-Enclave-Sig). */
export function signAlertBody(body: string, secret: string): string {
  return hmacSha256Hex(secret, body);
}

function networkDetail(err: unknown): string {
  const e = err as { name?: string; cause?: { code?: string } };
  const code = e?.cause?.code ?? e?.name ?? 'erreur réseau';
  return `échec réseau (${code})`;
}

async function tryWebhook(event: EnclaveAlertEvent, url: string, secret: string): Promise<DispatchResult> {
  const body = buildWebhookBody(event, url, new Date().toISOString());
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (secret) headers['X-Enclave-Sig'] = `sha256=${signAlertBody(body, secret)}`;
  try {
    const res = await fetch(url, { method: 'POST', headers, body, signal: AbortSignal.timeout(5000) });
    return res.ok
      ? { delivered: true, channel: 'webhook', detail: `HTTP ${res.status}` }
      : { delivered: false, channel: 'webhook', detail: `HTTP ${res.status}` };
  } catch (err) {
    return { delivered: false, channel: 'webhook', detail: networkDetail(err) };
  }
}

async function trySmtp(event: EnclaveAlertEvent): Promise<DispatchResult> {
  const cfg = loadConfig();
  const nodemailer = (await import('nodemailer')).default;
  const transport = nodemailer.createTransport({
    host: cfg.SMTP_HOST,
    port: cfg.SMTP_PORT,
    secure: cfg.SMTP_PORT === 465,
    auth: cfg.SMTP_USER ? { user: cfg.SMTP_USER, pass: cfg.SMTP_PASS } : undefined,
  });
  const title = alertTitle(event);
  const info = await transport.sendMail({
    from: cfg.SMTP_FROM || 'defense-ops@enclave.local',
    to: cfg.ALERT_EMAIL_TO,
    subject: `[enclave][${event.level}] ${title}`,
    text: `${event.summary}\n\nCode : ${event.code}\nPayload : ${JSON.stringify(event.payload ?? {}, null, 2)}`,
  });
  return { delivered: true, channel: 'smtp', detail: `messageId ${info.messageId}` };
}

/** Journalise la tentative (registre + chaîne d'audit), best-effort. */
async function ledger(event: EnclaveAlertEvent, result: DispatchResult): Promise<void> {
  const detail = result.detail.slice(0, 200);
  try {
    await query(
      `INSERT INTO outbound_alerts (event_type, severity, title, payload, channel, delivered, delivery_detail)
       VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7)`,
      [
        event.code,
        event.level === 'critical' ? 'critical' : 'warning',
        alertTitle(event),
        JSON.stringify(event.payload ?? {}),
        result.channel,
        result.delivered,
        detail,
      ],
    );
  } catch {
    // Base indisponible (démarrage, smoke sans DB) : l'alerte elle-même a
    // déjà été tentée ; le journal est un plus, pas une condition.
  }
  try {
    await append({
      actor: 'system:critical-alerter',
      action: 'alert.dispatched',
      target: event.code,
      payload: { level: event.level, channel: result.channel, delivered: result.delivered, detail },
    });
  } catch {
    /* idem : jamais bloquant */
  }
}

/**
 * Dispatche un événement critique vers l'extérieur (webhook signé, sinon
 * relais SMTP). Ne lève JAMAIS : retourne le résultat réel, y compris
 * `channel='disabled'` quand rien n'est configuré.
 */
export async function dispatchEnclaveAlert(event: EnclaveAlertEvent): Promise<DispatchResult> {
  const cfg = loadConfig();
  const detailParts: string[] = [];
  let result: DispatchResult = { delivered: false, channel: 'disabled', detail: 'aucun canal configuré' };

  try {
    if (cfg.ALERT_WEBHOOK_URL) {
      result = await tryWebhook(event, cfg.ALERT_WEBHOOK_URL, cfg.ALERT_WEBHOOK_SECRET);
      if (!result.delivered) detailParts.push(`webhook: ${result.detail}`);
    }
    if (!result.delivered && cfg.SMTP_HOST && cfg.ALERT_EMAIL_TO) {
      try {
        const smtp = await trySmtp(event);
        result = { ...smtp, detail: detailParts.length ? `${detailParts.join(' ; ')} ; smtp: ${smtp.detail}` : smtp.detail };
      } catch (err) {
        const d = networkDetail(err);
        result = {
          delivered: false,
          channel: detailParts.length ? 'webhook' : 'smtp',
          detail: detailParts.length ? `${detailParts.join(' ; ')} ; smtp: ${d}` : d,
        };
      }
    } else if (!result.delivered && detailParts.length) {
      result = { ...result, detail: detailParts.join(' ; ') };
    }
  } catch (err) {
    result = { delivered: false, channel: 'disabled', detail: networkDetail(err) };
  }

  log.info('alerte externe traitée', { code: event.code, channel: result.channel, delivered: result.delivered });
  await ledger(event, result);
  return result;
}
