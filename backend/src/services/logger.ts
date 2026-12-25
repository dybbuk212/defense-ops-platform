/** Logger Winston structuré (JSON en production, coloré en dev). */
import winston from 'winston';
import { loadConfig } from '../config/index.js';

const cfg = loadConfig();

const redact = winston.format((info: winston.Logform.TransformableInfo) => {
  const sensitive = /password|secret|token|authorization|apikey|api_key|hmac/i;
  // Mutations en place : les symboles internes de winston (niveau coloré) doivent survivre.
  const scrub = (value: unknown, depth: number): unknown => {
    if (depth > 4 || value === null || typeof value !== 'object') return value;
    if (Array.isArray(value)) return value.map((v) => scrub(v, depth + 1));
    const out = value as Record<string, unknown>;
    for (const key of Object.keys(out)) {
      out[key] = sensitive.test(key) ? '***' : scrub(out[key], depth + 1);
    }
    return out;
  };
  for (const key of Object.keys(info)) {
    if (key === 'level' || key === 'message') continue;
    (info as unknown as Record<string, unknown>)[key] = sensitive.test(key)
      ? '***'
      : scrub((info as unknown as Record<string, unknown>)[key], 0);
  }
  return info;
});

export const logger = winston.createLogger({
  level: cfg.LOG_LEVEL,
  format: winston.format.combine(
    redact(),
    winston.format.timestamp(),
    cfg.isProd ? winston.format.json() : winston.format.combine(winston.format.colorize(), winston.format.simple()),
  ),
  defaultMeta: { service: 'defensecompliance-api' },
  transports: [new winston.transports.Console({ handleExceptions: false })],
});

export function childLogger(module: string) {
  return logger.child({ module });
}
