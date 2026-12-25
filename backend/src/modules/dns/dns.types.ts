/** Types du module DNS (overrides Unbound + filtrage). */
export interface DnsOverride {
  id: number;
  host: string;
  domain: string;
  ip: string;
  descr: string;
  enabled: boolean;
  createdAt: string;
}

export interface DnsBlocklistEntry {
  domain: string;
  reason: string;
  addedAt: string;
  addedBy: string;
}
