# Analyst SOC dashboard — merge plan (LogRhythm-style)

Goal: rebuild our home dashboard in the layout of the reference screenshot
(LogRhythm "Security: Analyst Dashboard") — trend charts on top, donut and
bar breakdowns in the middle, per-host/per-user/per-country rankings below —
**pixel-aligned**, with your logo/branding, by *merging existing pages* rather
than adding a parallel app. The current pages stay as drill-down destinations;
the new dashboard is their aggregated front page.

Status: plan only (2026-12-28). Nothing in the app changes until you approve
the build. Data shown today would come from the demo captures
(`frontend/public/demo/*.json`); real feeds arrive with the connection phase.

---

## 1. Your current menus, described

| Menu (UI label) | Route | What it does | Data it owns | Role in the SOC dashboard |
|---|---|---|---|---|
| **Tableau de bord** | `/` | CMMC posture home page: conformity score, control families by domain, POA&M counts, agent status strip, recent incidents | `overview.json` (score, families, poam, agents), `agents.json`, `incidents.json` | Becomes the merged Analyst page |
| **Incidents** | `/incidents`, `/incidents/:id` | Alert queue + case file: severity, status, phase, host, MITRE tactics, owner, SLA; detail view with timeline and playbook runner | `incidents.json` (title, severity, status, phase, host, mitre[], detectedAt, owner, playbookId) | LogRhythm **Alarms** + **Cases** |
| **Agents supervisés** | `/agents` | Supervised endpoints: hostname, IP, OS, Wazuh version, status, groups, Sysmon; restart / Sysmon toggles, deploy modal | `agents.json` | **Entities / hosts** inventory |
| **Déploiement** | `/deploy` | "MeraglimFSO v4.3-DEFENSE" deployment plans: dry-run, refusal reasons (422 details), execution | Backend deploy module (no full demo feed) | **Tasks / playbooks** execution |
| **Trafic et isolation** | `/traffic` | pfSense reachability, per-device isolation states, Suricata signatures, top talkers | `traffic.json` (pfReachable, states, topTalkers, suricata.bySignature, isolations) | Seed of the future **Wireshark** per-device analysis |
| **DNS interne** | `/dns` | Internal DNS overrides management | Backend DNS module | DNS **log source** |
| **Mises à jour OTA** | `/ota` | Signed package channels (stable/beta/canary), rollout timeline | Backend OTA module + `ota-distributor` worker | Software distribution (not a SOC widget source) |
| **Rapports** | `/reports` | SSP / executive / POA&M reports (Markdown, HTML, CSV, PDF), preview + download | `preview.json`, `controls/practices/poam.json` | LogRhythm **Reports** |
| **Assistant IA** | `/admin-ai` | AI chat (via the `ai-gateway` Worker → Workers AI) + guardrails panel | Backend AI module | LogRhythm **CloudAI** |
| **Connexion** | `/login` | Password + TOTP MFA. On `*.workers.dev` the app auto-enters demo mode (`demo@local`, read-only) — see `frontend/src/lib/api.ts` | — | — |

Existing dashboard components we reuse: `RiskOverview`, `AgentStatus`,
`RecentIncidents` (`frontend/src/modules/dashboard/`).

## 2. Anatomy of the reference dashboard

- **Top chrome**: product tabs (Dashboards / Alarms / CloudAI / Cases /
  Searches / Reports), global **Search…**, user menu.
- **Toolbar**: dashboard name ("Security: Analyst Dash…"), **Live Data**
  indicator with pause, refresh, print, filter — plus per-widget time ranges
  ("Last 30 Days", "Last 9h 5m") and a **funnel icon** on every widget
  (per-widget filter menu).
- **Widget grammar** (consistent everywhere): title (bold, ~13px) + muted
  blue time-range link on the same line, funnel at top-right, chart below.
  Three chart families only:
  - *Trend lines* (time series, sometimes multi-series with a right-side
    legend list — "Top Alarms", "Top Entity"),
  - *Donuts* with leader-line labels outside ("Top Classification",
    "Top Host (Impacted)", "Top Country …"),
  - *Horizontal bars* with the value printed at the end of the bar
    ("Top Common Event", "Top User", "Top Host (Origin)", "Top Application",
    "Top Log Source Type").
- **Colour families**: alarms = red/magenta, events = blues, hosts =
  amber/orange, countries = teal, entities = yellow/olive lines.
- **Side rails**: `CURRENT CASE` (left) and `INSPECTOR` (right) vertical tabs;
  bottom bar `LOGS` / `TASKS`. Clicking a widget value filters/then opens the
  relevant records.

## 3. Merge map — LogRhythm widget → your pages & data

| # | Reference widget | Merged from (your pages) |grouping key | Demo data today | Real source later |
|---|---|---|---|---|---|
| 1 | Alarms by Day Past 30 Days (red trend) | **Incidents** | `detectedAt` bucketed by day | ⚠️ only 3 demo incidents — honest near-empty trend; needs a bucketed-counts endpoint | Wazuh alerts via `wazuh-proxy` + incidents |
| 2 | Top Alarms (multi-line + legend list) | **Incidents** by title/severity (+ **Assistant IA** labels later) | incident title, colour = severity | 3 incidents (medium/investigating…) | AI-classified alert names (theirs read `AIE: …`) |
| 3 | Top Classification (donut, leader labels) | **Incidents** by phase/MITRE tactic **or** CMMC families from **Tableau de bord** | `phase` / `mitre[]`, or overview `families[].domain` | ✅ families ready (AC, SC, SI, AU… with scores) | Same, live |
| 4 | Top Common Event (blue bars, `16k`-style values) | **Incidents** kinds + audit-chain actions | event kind / audit action | ⚠️ few rows in demo; audit actors/actions not in demo JSON | Wazuh event types, audit log |
| 5 | Top User (Origin) Identity (bars, highlighted row) | **Incidents** `owner` + audit-chain `actor` | user/owner | ⚠️ 1 owner in demo | AD/LDAP via `ldap.service`, audit chain |
| 6 | Top Host (Origin) (amber bars) | **Agents** IP/hostname + **Trafic** top talkers (source side) | source host/IP | ✅ agents (3 hosts); `topTalkers` empty in the demo capture → empty state | **Wireshark/pcap per device** |
| 7 | Top Host (Impacted) (amber donut) | **Incidents** by `host` | impacted host | 3 incidents / 1 host | Same |
| 8 | Top Application (amber bars) | **Trafic** Suricata signatures + **DNS** query types | application/signature | ✅ `suricata.bySignature` (1 signature in demo) | DPI/pcap protocol dissection |
| 9 | Top Log Source Type (amber bars) | Cross-cutting label on every event: agent, DNS, pfSense/Suricata, Wazuh, AD | event source | ❌ needs a `source` field per event (backend aggregation) | All feeds, unified |
| 10 | Top Country (Origin) / (Impacted) (teal donuts) | **Trafic** (future GeoIP enrichment) | source/destination country | ❌ not in demo data | GeoIP on traffic/pcap pipeline |
| 11 | Top Entity (Impacted) (yellow trend lines) | **Agents** as entities, alert volume over time per agent/group | agent/group | ⚠️ derived from 3 incidents | Wazuh agents + traffic per device |
| — | Current Case / Inspector rails | **Incidents/:id** detail (timeline + playbooks) as a slide-over drawer | — | ✅ components exist (`IncidentDetail`, `Timeline`, `PlaybookRunner`) | Same |
| — | Logs / Tasks bottom bar | Audit trail mini-feed + **Déploiement** jobs | — | Partial | Same |

**Key insight**: widgets 1, 3, 6, 7, 8 are producible *today* from demo JSON
(client-side aggregation). Widgets 4, 5, 9, 10, 11 need backend aggregation —
one future endpoint (`GET /api/dashboard/soc` returning all breakdowns in one
payload) feeds the pixel layout when we connect real data, mirroring how the
demo JSON files feed it now.

## 4. Proposed merged page (pixel target)

New page **Analyst SOC** at `/` (replacing today's posture-only home; posture
moves into a "Conformité" widget/tab so nothing is lost), keeping the current
French sidebar with your logo at top. Grid mirroring the screenshot:

```
┌──────────────────────────────────────────────────────────────────┐
│ Toolbar: ● Live Data ⏸ ↻   Période: [24 h ▾]   🔍 Recherche…    │  ← new global bar
├───────────────────────────────┬──────────────────────────────────┤
│ Alarms by Day (30 j)  [trend] │ Top Alarms        [multi-line▸legend]│
├──────────────────┬────────────┴──┬───────────────────────────────┤
│ Top Classification │ Top Common    │ Top User (Origin)  [highlight]│
│ (donut)            │ Event (bars)  │                               │
├────────┬───────────┴──────┬────────┴──────────┬──────────────────┤
│Top Host│ Top Host         │ Top Application   │ Top Log Source   │
|(Origin)│ (Impacted donut) │ (bars)            │ (bars)           │
├────────┴──────────────────┼───────────────────┴──────────────────┤
│ Top Country (Origin)      │ Top Country (Impacted) │ Top Entity  │
│ (donut)                   │ (donut)                │ (trend)     │
└───────────────────────────┴────────────────────────┴──────────────┘
```

- Every widget: title + time-range link + funnel (filter menu: severity,
  status, host…) — clicking a bar/segment navigates to the filtered source
  page (Incidents/Agents/Trafic), exactly like the reference.
- **Live Data** toggle: in demo, a subtle "capturé le …" timestamp + manual
  refresh; when connected, 30 s polling with pause (the ⏸ in the reference).
- KPI strip above the grid (small, LogRhythm has none — keep it thin or drop):
  conformity score, open POA&M, active agents, critical incidents. Optional.
- `CURRENT CASE` rail → our incident detail drawer; `LOGS/TASKS` bottom bar →
  collapsible audit mini-feed + deploy jobs.

## 5. Pixel-perfect & branding — what I need from you

Already aligned: dark theme (`night-*` background), steel text, tabular
numbers, Recharts available for trends/donuts/bars.

To finish the "with my logo" part, provide:
1. **Logo file** (SVG preferred, or PNG with transparency; a light version
   for dark background) — replaces the shield in the sidebar + login page +
   favicon.
2. **Exact product name** as it should read (today: "DefenseCompliance").
3. **Brand colours** (optional): 2–3 hex values, or "keep your night theme".

## 6. Phased build (after your approval)

- **Phase 1 — Demo SOC page**: new widget grid fed by client-side aggregation
  of the 8 demo JSON files; honest empty states where demo rows are missing
  (e.g. `topTalkers []`); Live Data toggle (demo = static + timestamp);
  drill-through links to existing pages. Verifiable in the sandbox preview.
- **Phase 2 — Branding**: your logo/name/colours into sidebar, login,
  favicon, page titles. Pixel-tuning pass against the screenshot
  (widget heights, label placement, bar value labels).
- **Phase 3 — Wireshark per-device traffic**: ingest capture-derived
  summaries into the traffic module (pfSense/Suricata already feeds
  signatures today): per-device top talkers, protocols/applications,
  GeoIP countries → lights up widgets 6, 8, 10 with real data. Only on
  networks you operate/monitor, with retention limits.
- **Phase 4 — AI detection**: `ai-gateway` classifies Wazuh/traffic alerts
  (title, severity, MITRE, summary) → widgets 1, 2, 4 gain the `AI:`-style
  labels; the existing Guardrails panel governs prompts/data egress.
- **Phase 5 — Cases & Searches**: saved searches over incidents + audit;
  incident detail drawer (Inspector) becomes the "Current Case" rail.

## 7. Known demo-data gaps (honest list)

- Incidents: 3 rows → trends/donuts will look sparse until real data.
- `traffic.topTalkers` is empty in the current capture → Top Host (Origin)
  from traffic shows its empty state; agents feed the widget meanwhile.
- No country/GeoIP, no per-event `source` label, no user ranking in demo
  JSON — these arrive with Phases 3–4 / the aggregation endpoint.
