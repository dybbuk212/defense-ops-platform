/**
 * plan.mjs — construit le plan de déploiement (commandes PowerShell) et, surtout,
 * les garde-fous. Aucune commande n'est exécutée ici : ce module produit un plan
 * vérifiable, que l'opérateur lance lui-même sur le poste.
 *
 * Règles encodées (elles viennent du comportement réel du script v4.3, pas d'une
 * intention marketing) :
 *  - On ne planifie jamais un `-Mode Apply` sans qu'une exécution `-Mode Audit`
 *    n'ait été importée pour ce poste : sans état initial, pas de comparaison.
 *  - `-EnableStrictBastionRouting` exige une IP de bastion ; le script refuse de
 *    s'appliquer si la sonde échoue, et le plan le rappelle.
 *  - Si le SIEM (Wazuh) n'est pas sur l'IP du bastion, ses ports 1514/1515 seront
 *    bloqués par l'isolation : le plan lève une alerte bloquante, car c'est
 *    exactement l'erreur qui coupe un agent de son manager.
 *  - `-EnableFIPSMode` sur un poste joint au domaine : alerte RC4/Kerberos.
 *  - `-Force` n'est jamais proposé par défaut ; il faut le demander explicitement
 *    et la réponse porte l'avertissement.
 *  - Le plan inclut toujours la procédure de retour arrière (RECOVERY_EGRESS).
 */

const DEFAULT_SCRIPT = '.\\MeraglimFSO_v4.3-DEFENSE.ps1';

export function buildPlan(input, ctx = {}) {
  const errors = [];
  const warnings = [];
  const steps = [];

  const target = String(input.hostname || '').trim();
  const profile = String(input.profile || 'DefenseStandard');
  const allowedProfiles = ['DefenseStandard', 'DefenseHighSecurity', 'DefenseAirGapped', 'DefenseKiosk', 'Minimal', 'Workstation'];
  if (!target) errors.push('hostname requis');
  if (!allowedProfiles.includes(profile)) errors.push(`profil inconnu : ${profile}`);

  const bastion = String(input.bastionIp || '').trim();
  const proxyServer = String(input.proxyServer || '').trim();
  const proxyPort = Number(input.proxyPort || 3128);
  const probePort = Number(input.bastionProbePort || 0);
  const wazuhManager = String(input.wazuhManagerIp || '').trim();
  const enableFips = !!input.enableFips;
  const enableProxy = !!input.enableForcedProxy && !!proxyServer;
  const strictEgress = !!input.enableStrictBastionRouting;
  const domainJoined = !!input.domainJoined;
  const force = !!input.force;
  const sysmonPath = String(input.sysmonPath || '').trim();
  const installSysmon = !!input.installSysmon && !!sysmonPath;

  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(bastion) && strictEgress) {
    errors.push('isolation sortante demandée sans adresse de bastion valide (IPv4 attendue)');
  }
  if (enableForcedProxyRequested(input) && !proxyServer) {
    errors.push('proxy forcé demandé sans adresse de proxy');
  }
  if (probePort && (probePort < 1 || probePort > 65535)) errors.push('port de sonde hors plage');

  // --- Garde-fou n°1 : pas d'Apply sans Audit préalable importé
  const hasAuditRun = (ctx.runs || []).some((r) => r.host === target && r.mode === 'Audit');
  if (!hasAuditRun) {
    errors.push(
      `Aucune exécution -Mode Audit importée pour ${target || '(poste non renseigné)'} : ` +
      'un Apply sans état initial ne peut pas être comparé ni annulé proprement.'
    );
  }

  // --- Garde-fou n°2 : le SIEM doit être joignable après isolation
  if (strictEgress && wazuhManager && bastion && wazuhManager !== bastion) {
    errors.push(
      `Le manager Wazuh (${wazuhManager}) n'est PAS l'adresse du bastion (${bastion}) : ` +
      'l isolation sortante n autorise que le bastion, le DNS, le DHCP et les ports du DC — ' +
      'l agent perdrait ses ports 1514/1515. Mettre le bastion sur l IP du manager, ' +
      'ou ajouter une règle dédiée avant d appliquer.'
    );
  }
  if (strictEgress && bastion && wazuhManager && wazuhManager === bastion) {
    warnings.push(
      'Le bastion porte aussi le manager Wazuh : après isolation, un agent non encore installé ' +
      'ne pourra pas se faire enregistrer sur 1515 si le port est filtré sur le manager. ' +
      'Installer l agent AVANT le durcissement, puis vérifier 1514/1515.'
    );
  }

  // --- Garde-fou n°3 : FIPS sur domaine
  if (enableFips && domainJoined) {
    warnings.push(
      'FIPS interdit RC4 : sur un poste joint au domaine, valider les types de chiffrement Kerberos ' +
      'côté AD avant application, sinon l authentification peut échouer au redémarrage.'
    );
  }

  // --- Garde-fou n°4 : -Force jamais implicite
  if (force) {
    warnings.push(
      '-Force contourne la sonde de joignabilité et le refus de BitLocker sans séquestre : ' +
      'le poste peut être isolé sans recours réseau. Exiger une console locale ou un accès iLO/iDRAC.'
    );
  }

  // --- Séquence de commandes
  const auditArgs = [
    DEFAULT_SCRIPT, '-Mode Audit', `-Profile ${profile}`,
    '-ExtendedLogRetention', '-GenerateProofPackage', '-FullCmmcMapping'
  ];
  if (installSysmon) auditArgs.push(`-InstallSysmon -SysmonPath '${sysmonPath}'`);
  steps.push({
    order: 1,
    title: 'Audit (lecture seule) + dossier de preuves',
    why: 'Établit l état initial, produit state_before-*.json, le rapport HTML et la matrice 110 pratiques.',
    command: auditArgs.join(' '),
    expected: 'Code de sortie 0 ; conformityScore affiché ; aucun FAIL inattendu.'
  });

  steps.push({
    order: 2,
    title: 'Pré-vol de l isolation sortante (lecture seule)',
    why: 'La v4.3 sonde le bastion dans TOUS les modes, sans rien modifier. À lancer avant tout Apply.',
    command: strictEgress
      ? `${DEFAULT_SCRIPT} -Mode Audit -Profile ${profile} -EnableStrictBastionRouting -BastionIP '${bastion}'` +
        (probePort ? ` -BastionProbePort ${probePort}` : '')
      : `${DEFAULT_SCRIPT} -Mode Audit -Profile ${profile}`,
    expected: strictEgress
      ? `Pré-vol isolation sortante : bastion ${bastion} joignable sur le port …`
      : 'Non applicable : pas d isolation sortante demandée.'
  });

  const applyArgs = [DEFAULT_SCRIPT, '-Mode Apply', `-Profile ${profile}`, '-ExtendedLogRetention', '-GenerateProofPackage', '-FullCmmcMapping'];
  if (enableFips) applyArgs.push('-EnableFIPSMode');
  if (enableProxy) applyArgs.push(`-EnableForcedProxy -ProxyServer '${proxyServer}' -ProxyPort ${proxyPort}`);
  if (strictEgress) {
    applyArgs.push(`-EnableStrictBastionRouting -BastionIP '${bastion}'`);
    if (probePort) applyArgs.push(`-BastionProbePort ${probePort}`);
  }
  if (installSysmon) applyArgs.push(`-InstallSysmon -SysmonPath '${sysmonPath}'`);
  if (force) applyArgs.push('-Force');

  steps.push({
    order: 3,
    title: 'Simulation d écriture (-WhatIf)',
    why: 'Aucune écriture, mais exécution du catalogue complet : détecte les contrôles non applicables et les erreurs de paramètre.',
    command: applyArgs.join(' ') + ' -WhatIf',
    expected: 'Code 0 ; aucun FAIL ; aucune clé écrite.'
  });

  steps.push({
    order: 4,
    title: 'Application réelle',
    why: 'Chemin d écriture. À ne lancer qu avec une console locale ou un accès hors bande disponible.',
    command: applyArgs.join(' '),
    expected: 'Code 0 ou 3010 (redémarrage requis) ; SUMMARY : APPLIED/PASS sans FAIL.',
    requiresLocalAccess: true
  });

  steps.push({
    order: 5,
    title: 'Retour arrière (si nécessaire)',
    why: 'Restaure l état capturé dans state_before-*.json, y compris DefaultOutboundAction par profil.',
    command: `${DEFAULT_SCRIPT} -Mode Rollback`,
    expected: 'Chaque contrôle restauré listé ; 0 échec.'
  });

  if (strictEgress) {
    steps.push({
      order: 6,
      title: 'Procédure de secours hors bande (à connaître AVANT)',
      why: 'Si le poste est coupé et que le script n est plus accessible, ces deux commandes rétablissent la sortie.',
      command: 'Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow ; ' +
        "Get-NetFirewallRule | Where-Object { $_.Name -match '^MGFSO_EGRESS_' } | Remove-NetFirewallRule",
      expected: 'Sortie réseau rétablie ; fichier RECOVERY_EGRESS.txt conservé dans le dossier de sortie.'
    });
  }

  return {
    schema: 'mfo-platform-plan-1',
    generatedAt: new Date().toISOString(),
    target: { hostname: target, profile, domainJoined },
    options: { enableFips, enableForcedProxy: enableProxy, strictEgress, force, installSysmon, bastion, probePort, wazuhManager },
    executable: errors.length === 0,
    errors,
    warnings,
    steps
  };
}

function enableForcedProxyRequested(input) {
  return !!input.enableForcedProxy;
}
