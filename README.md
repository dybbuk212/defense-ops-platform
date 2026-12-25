# 🛡️ Defense Ops Platform

> **End-to-end CMMC Level 2 / NIST SP 800-171 Rev 2 compliance automation for defense contractors**

A production-ready platform that combines Windows endpoint hardening, SIEM integration, AI-powered threat detection, and automated audit reporting — designed specifically for organizations handling Controlled Unclassified Information (CUI) under U.S. Department of Defense contracts.

## 🎯 What This Platform Does

### 🔒 Endpoint Hardening (MeraglimFSO v4.3-DEFENSE)
- **59 technical controls** across 10 phases (logging, identity, network, encryption, Defender, firewall, memory)
- **Automatic NIST 800-171 → CMMC mapping** (e.g., `3.13.8` → `SC.L2-3.13.8`)
- **Honest compliance reporting**: explicitly lists what a script *cannot* satisfy (organizational controls)
- **FIPS 140-2/3 mode**, forced proxy, strict egress isolation to bastion
- **15 verified ASR rules** with correct GUIDs (no fake compliance)
- **Rollback-safe**: snapshot before changes, connectivity safety net, `RECOVERY_EGRESS.txt`

### 📊 Centralized Management (React + Node.js)
- **Real-time compliance dashboard** with radar charts, family coverage, and POA&M tracking
- **Active Directory integration** with RBAC (admin, auditor, deployer, viewer)
- **Immutable audit trail** with SHA-256 hash chain (blockchain-style integrity)
- **Remote deployment engine** via WinRM with canary releases
- **OTA updates** for hardening scripts across all endpoints

### 🚨 AI-Powered Incident Response
- **Cloudflare Workers AI gateway** for real-time threat analysis
- **Automated playbooks**: ransomware containment, credential theft response, lateral movement blocking
- **MITRE ATT&CK mapping** and CMMC impact assessment
- **Wazuh SIEM integration** with custom decoders and rules

### 🌐 Zero Trust Network Architecture
- **Cloudflare Access** with MFA, device posture, and geo-restrictions
- **pfSense gateway** with Suricata IDS/IPS and SSL inspection
- **Strict egress filtering**: endpoints can only reach the bastion server
- **DNS over HTTPS (DoH)** enforcement

### 📋 Automated C3PAO Audit Reporting
- **PDF reports** with executive summary, compliance matrix, and POA&M
- **110-practice CMMC matrix** (CSV) with coverage status per requirement
- **Auditor checklist** with reproducible PowerShell commands
- **Proof package** (ZIP) with all evidence files for audit day


---

## 🧩 Module Overview

| Module | Purpose | Key Files |
|--------|---------|-----------|
| **`scripts/meraglim/`** | Windows hardening (59 controls, NIST 800-171/CMMC L2) | `MeraglimFSO_v4.3-DEFENSE.ps1` |
| **`scripts/sysmon/`** | High-fidelity telemetry (MITRE ATT&CK) | `sysmon-config-highfidelity.xml` |
| **`scripts/wazuh/`** | SIEM agent deployment | `ossec.conf.template` |
| **`backend/modules/audit/`** | Immutable audit trail with SHA-256 hash chain | `audit.service.ts` |
| **`backend/modules/ad/`** | Active Directory SSO + RBAC | `ad.service.ts` |
| **`backend/modules/agents/`** | Wazuh agent management | `agents.service.ts` |
| **`backend/modules/deploy/`** | Remote deployment via WinRM | `deploy.service.ts` |
| **`backend/modules/incidents/`** | AI-powered IR with automated playbooks | `incident-engine.ts` |
| **`backend/modules/ai/`** | Cloudflare Workers AI gateway | `ai-gateway.ts` |
| **`backend/modules/reports/`** | C3PAO PDF report generator | `c3pao-report.service.ts` |
| **`frontend/modules/dashboard/`** | Compliance visualization (radar, gauges) | `Dashboard.tsx` |
| **`frontend/modules/incidents/`** | Incident triage UI | `IncidentList.tsx` |
| **`frontend/modules/admin-ai/`** | AI model configuration | `AIConfigPanel.tsx` |
| **`cloudflare/workers/`** | Edge functions (AI, OTA, proxy) | `ai-gateway.ts` |
| **`infra/pfsense/`** | Network gateway config | `suricata-rules.yaml` |

---

## 🔌 Tech Stack

| Layer | Technology | Version |
|-------|-----------|---------|
| **Frontend** | React + Vite + TypeScript | 18.x |
| **UI** | Tailwind CSS + shadcn/ui | latest |
| **Charts** | Recharts | 2.x |
| **Backend** | Node.js + Express + TypeScript | 20.x |
| **Database** | PostgreSQL | 15.x |
| **Queue** | BullMQ + Redis | 5.x |
| **Auth** | JWT + bcrypt + AD/LDAP | — |
| **SIEM** | Wazuh | 4.7.x |
| **Edge** | Cloudflare Workers + Pages | — |
| **Firewall** | pfSense + Suricata | 2.7.x |
| **Proxy** | Squid (SSL inspection) | 5.x |
| **CI/CD** | GitHub Actions | — |
| **Scanning** | Trivy + Snyk | — |
| **Container** | Docker + Docker Compose | — |
