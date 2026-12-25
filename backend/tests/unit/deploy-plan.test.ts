/**
 * Plan de déploiement : le bloc `param()` du script PowerShell fait foi.
 *
 * Ces tests existent à cause d'un défaut réel : le profil `DefenseStandard`
 * appelait le script avec `-OutputDirectory` et `-NonInteractive`, deux
 * paramètres qui n'existent pas. PowerShell refuse la commande avant la
 * première ligne exécutée. Le guide du script documentait lui aussi six
 * paramètres inventés. Un test qui compare les drapeaux émis au bloc `param()`
 * ferme cette classe entière d'erreurs.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildPlan,
  isScriptParam,
  parseScriptParams,
  quotePs,
  scriptParams,
  COMMON_PARAMS,
} from '../../src/modules/deploy/deploy-plan.service.js';

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, '..', '..', '..');
const SCRIPT = join(repo, 'scripts', 'meraglim', 'MeraglimFSO_v4.3-DEFENSE.ps1');
const GUIDE = join(repo, 'scripts', 'meraglim', 'docs', 'GUIDE_DEFENSE_Compliance.md');

const source = readFileSync(SCRIPT, 'utf8');
const params = parseScriptParams(source);

test('le bloc param() est lu : modes, profil et alias', () => {
  assert.ok(params.size >= 25, `paramètres trouvés : ${params.size}`);
  const mode = params.get('Mode');
  assert.deepEqual(mode?.validateSet, ['Audit', 'Apply', 'Rollback', 'SelfTest']);
  const profile = params.get('HardeningProfile');
  assert.ok(profile?.validateSet?.includes('DefenseStandard'));
  // L'alias `-Profile` est déclaré dans le script et utilisable en ligne de commande.
  assert.deepEqual(profile?.aliases, ['Profile']);
  assert.equal(params.get('SysmonMode')?.type, 'string');
  assert.deepEqual(params.get('SysmonMode')?.validateSet, ['Minimal', 'HighFidelity']);
  assert.equal(params.get('BastionProbePort')?.type, 'int');
  assert.equal(params.get('NoReboot')?.type, 'switch');
});

test('le parseur tourne sur le script réel du dépôt (cache inclus)', () => {
  const live = scriptParams();
  assert.equal(live.available, true);
  assert.equal(live.path, SCRIPT);
  assert.ok(live.params.has('EnableStrictBastionRouting'));
});

test('les paramètres inventés par les plans externes sont rejetés', () => {
  for (const bogus of ['OutputDirectory', 'NonInteractive', 'EnableStrictCertRevocation', 'FipsMode', 'WazuhForward', 'ComplianceMode']) {
    assert.equal(isScriptParam(bogus, params), false, bogus);
  }
  for (const real of ['OutputRoot', 'EnableFIPSMode', 'EnableForcedProxy', 'BastionProbePort', 'StrictSmokeTest']) {
    assert.equal(isScriptParam(real, params), true, real);
  }
  // Les paramètres communs de CmdletBinding sont légitimes sans figurer dans param().
  assert.ok(COMMON_PARAMS.has('WhatIf'));
});

test('profil nominal : tous les drapeaux émis existent dans le script', () => {
  const plan = buildPlan({
    mode: 'Apply',
    profile: 'DefenseStandard',
    options: { enableFips: true, extendedLogRetention: true, generateProofPackage: true, fullCmmcMapping: true },
  });
  assert.equal(plan.executable, true, JSON.stringify(plan.blockers));
  assert.deepEqual(plan.paramCheck.unknown, []);
  for (const flag of plan.paramCheck.verified) assert.ok(isScriptParam(flag, params), flag);
  assert.ok(plan.argv.includes('-EnableFIPSMode'));
  assert.ok(plan.argv.includes('-HardeningProfile'));
  assert.equal(plan.rebootExpected, true);
  assert.match(plan.commandLine, /^-?&? ?'MeraglimFSO_v4\.3-DEFENSE\.ps1' -Mode Apply -HardeningProfile 'DefenseStandard'/);
});

test('aucun drapeau émis par une option quelconque n’est inconnu du script', () => {
  // Toutes les options à la fois : le pire cas de dérive.
  const plan = buildPlan({
    mode: 'Apply',
    profile: 'DefenseHighSecurity',
    options: {
      enableFips: true,
      enableForcedProxy: true,
      proxyServer: '10.0.1.60',
      proxyPort: 3128,
      enableStrictBastionRouting: true,
      bastionIp: '10.0.1.60',
      bastionProbePort: 3128,
      installSysmon: true,
      sysmonMode: 'HighFidelity',
      sysmonPath: 'C:\\Temp\\sysmon64.exe'.replace(/\\/g, '/'),
      extendedLogRetention: true,
      generateProofPackage: true,
      fullCmmcMapping: true,
      asrMode: 'Block',
      defenderMode: 'Block',
      ntlmMode: 'Audit',
      enableIpsecVerification: true,
      enableBitLocker: true,
      bitLockerEscrow: 'AD',
      enableUsbLock: true,
      denyUnencryptedRemovable: true,
      disableRdp: true,
      disableNetBios: true,
      disableWindowsScriptHost: true,
      blockOutboundLegacy: true,
      blockInboundIcmp: true,
      noRestorePoint: true,
      force: true,
    },
  });
  assert.deepEqual(plan.blockers, []);
  assert.deepEqual(plan.paramCheck.unknown, []);
  assert.ok(plan.argv.length > 20);
});

test('un profil accepté par le script mais non orchestré par l’API est signalé', () => {
  const plan = buildPlan({
    mode: 'Apply',
    profile: 'DefenseHighSecurity',
    options: {},
    orchestratedProfiles: ['DefenseStandard'],
  });
  assert.equal(plan.executable, false);
  assert.ok(plan.blockers.some((b) => b.code === 'PROFILE_NOT_ORCHESTRATED'));
  // Le plan reste lisible : la ligne de commande est produite malgré le blocage.
  assert.match(plan.commandLine, /DefenseHighSecurity/);
});

test('proxy activé sans adresse : plan bloqué, jamais exécutable', () => {
  const plan = buildPlan({ mode: 'Apply', profile: 'DefenseStandard', options: { enableForcedProxy: true } });
  assert.equal(plan.executable, false);
  assert.ok(plan.blockers.some((b) => b.code === 'PROXY_SERVER_INVALID'));
  assert.ok(plan.warnings.some((w) => /WinINET/.test(w)), 'la portée réelle du proxy doit être dite');
});

test('isolation sortante sans bastion : refusée, et le pré-vol du script est rappelé', () => {
  const plan = buildPlan({ mode: 'Apply', profile: 'DefenseAirGapped', options: { enableStrictBastionRouting: true } });
  assert.equal(plan.executable, false);
  assert.ok(plan.blockers.some((b) => b.code === 'BASTION_IP_INVALID'));
  assert.ok(plan.warnings.some((w) => /RECOVERY_EGRESS/.test(w)));
});

test('-Force est signalé comme dangereux quand il contourne le pré-vol du bastion', () => {
  const plan = buildPlan({
    mode: 'Apply',
    profile: 'DefenseAirGapped',
    options: { enableStrictBastionRouting: true, bastionIp: '10.0.1.60', force: true },
  });
  assert.equal(plan.executable, true);
  assert.ok(plan.warnings.some((w) => /sans recours réseau/.test(w)));
});

test('les valeurs qui changeraient la ligne de commande sont refusées', () => {
  assert.equal(quotePs('DefenseStandard'), "'DefenseStandard'");
  for (const bad of ["1.2.3.4'; Remove-Item -Recurse C:\\", 'a`b', 'a$(b)', 'a;b', 'a|b', 'a\nb', 'a\\b', '']) {
    assert.throws(() => quotePs(bad), /valeur refusée/, JSON.stringify(bad));
  }
  const plan = buildPlan({ mode: 'Apply', profile: 'DefenseStandard', options: { proxyServer: "10.0.0.1'; whoami", enableForcedProxy: true } });
  assert.equal(plan.executable, false, 'une adresse hostile ne doit jamais produire un plan exécutable');
});

test('le plan ne contient aucun identifiant : les secrets ne transitent pas', () => {
  const plan = buildPlan({
    mode: 'Apply',
    profile: 'DefenseStandard',
    options: { enableForcedProxy: true, proxyServer: '10.0.1.60', proxyPort: 3128 },
  });
  const serialized = JSON.stringify(plan);
  for (const leak of ['password', 'secret', 'token', 'WINRM_PASSWORD', 'AD_BIND']) {
    assert.equal(serialized.toLowerCase().includes(leak.toLowerCase()), false, leak);
  }
});

test('le guide du script ne documente que des paramètres réels', () => {
  const guide = readFileSync(GUIDE, 'utf8');
  const documented = new Set<string>();
  for (const match of guide.matchAll(/`-([A-Za-z][A-Za-z0-9]*)`/g)) documented.add(match[1]!);
  for (const match of guide.matchAll(/^\| `-([A-Za-z][A-Za-z0-9]*)/gm)) documented.add(match[1]!);
  assert.ok(documented.size > 10, `paramètres documentés : ${documented.size}`);
  const unknown = [...documented].filter((flag) => !isScriptParam(flag, params));
  assert.deepEqual(unknown, [], `le guide cite des paramètres inexistants : ${unknown.join(', ')}`);
});
