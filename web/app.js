/**
 * app.js — interface de la plateforme. Aucune dépendance, aucun CDN.
 * Les graphiques sont des SVG inline : rien à charger, rien à exécuter d'externe.
 *
 * Principe de présentation : on n'additionne jamais des statuts hétérogènes.
 * La conformité CMMC n'est pas un pourcentage unique — le script mesure une
 * couverture technique. L'interface affiche donc quatre compteurs distincts.
 */

const state = {
  lang: localStorage.getItem('mfo-lang') || 'fr',
  view: 'overview',
  overview: null,
  controls: null,
  practices: null,
  poam: null,
  endpoints: null,
  plan: null,
  form: null,
  audit: null,
  verify: null
};

const I18N = {
  fr: {
    'view.overview': "Vue d'ensemble", 'view.controls': 'Contrôles', 'view.matrix': 'Matrice 110',
    'view.poam': 'POA&M', 'view.plan': 'Plan de déploiement', 'view.audit': "Journal d'audit",
    'view.runbook': 'Runbook', 'view.evidence': 'Preuves',
    'sub.overview': "Données importées d'une exécution réelle du script d'endurcissement.",
    'sub.controls': 'Catalogue complet, tel que rapporté par le script — aucune note ajoutée.',
    'sub.matrix': 'Les 110 pratiques CMMC Niveau 2, avec le statut produit par le script.',
    'sub.poam': 'Écarts constatés, convertis en actions datées. Rien de plus.',
    'sub.plan': "Construction des commandes de déploiement, avec les garde-fous bloquants.",
    'sub.audit': "Journal chaîné : chaque action de l'interface y laisse une trace vérifiable.",
    'sub.runbook': "Ordre d'exploitation et pièges connus, y compris ceux qui coupent un poste.",
    'sub.evidence': 'Pièces du dossier de preuves, servies telles quelles.',
    'kpi.conform': 'Conformes', 'kpi.todo': 'À appliquer', 'kpi.fail': 'Échecs', 'kpi.skip': 'Hors périmètre',
    'kpi.score': 'Couverture pondérée', 'kpi.controls': 'Contrôles évalués',
    'chart.families': 'Couverture par famille NIST 800-171',
    'chart.practices': 'Répartition des 110 pratiques',
    'honesty': 'Ce que ces chiffres ne disent pas',
    'plan.run': 'Construire le plan', 'plan.errors': 'Bloquant', 'plan.warnings': 'Avertissements',
    'audit.verify': "Vérifier l'intégrité de la chaîne",
    'matrix.covered': 'Couvertes', 'matrix.gap': 'Écart', 'matrix.tech': 'Technique non outillée', 'matrix.org': 'Organisationnel'
  },
  es: {
    'view.overview': 'Panel', 'view.controls': 'Controles', 'view.matrix': 'Matriz 110',
    'view.poam': 'POA&M', 'view.plan': 'Plan de despliegue', 'view.audit': 'Registro de auditoría',
    'view.runbook': 'Runbook', 'view.evidence': 'Evidencias',
    'sub.overview': 'Datos importados de una ejecución real del script de endurecimiento.',
    'sub.controls': 'Catálogo completo, tal como lo reporta el script — sin notas añadidas.',
    'sub.matrix': 'Las 110 prácticas CMMC Nivel 2, con el estado que produce el script.',
    'sub.poam': 'Brechas constatadas, convertidas en acciones con fecha. Nada más.',
    'sub.plan': 'Construcción de los comandos de despliegue, con los bloqueos de seguridad.',
    'sub.audit': 'Registro encadenado: cada acción de la interfaz deja una huella verificable.',
    'sub.runbook': 'Orden de explotación y trampas conocidas, incluidas las que cortan un puesto.',
    'sub.evidence': 'Piezas del expediente de evidencias, servidas tal cual.',
    'kpi.conform': 'Conformes', 'kpi.todo': 'Por aplicar', 'kpi.fail': 'Fallos', 'kpi.skip': 'Fuera de alcance',
    'kpi.score': 'Cobertura ponderada', 'kpi.controls': 'Controles evaluados',
    'chart.families': 'Cobertura por familia NIST 800-171',
    'chart.practices': 'Reparto de las 110 prácticas',
    'honesty': 'Lo que estas cifras no dicen',
    'plan.run': 'Construir el plan', 'plan.errors': 'Bloqueante', 'plan.warnings': 'Advertencias',
    'audit.verify': 'Verificar la integridad de la cadena',
    'matrix.covered': 'Cubiertas', 'matrix.gap': 'Brecha', 'matrix.tech': 'Técnica no cubierta', 'matrix.org': 'Organizacional'
  }
};

const t = (k) => (I18N[state.lang] && I18N[state.lang][k]) || (I18N.fr[k] || k);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const api = async (path, opts) => {
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok && r.status >= 500) throw new Error(body.message || r.statusText);
  return { ok: r.ok, status: r.status, body };
};

/* ------------------------------------------------------------------ charts */
function donut(parts, size = 190) {
  const total = parts.reduce((s, p) => s + p.value, 0) || 1;
  const r = size / 2 - 14;
  const c = size / 2;
  let angle = -Math.PI / 2;
  const seg = parts.filter((p) => p.value > 0).map((p) => {
    const sweep = (p.value / total) * Math.PI * 2;
    const x1 = c + r * Math.cos(angle), y1 = c + r * Math.sin(angle);
    angle += sweep;
    const x2 = c + r * Math.cos(angle), y2 = c + r * Math.sin(angle);
    const large = sweep > Math.PI ? 1 : 0;
    return `<path d="M ${c} ${c} L ${x1.toFixed(2)} ${y1.toFixed(2)} A ${r} ${r} 0 ${large} 1 ${x2.toFixed(2)} ${y2.toFixed(2)} Z" fill="${p.color}" opacity="0.92"/>`;
  }).join('');
  return `<svg viewBox="0 0 ${size} ${size}" class="chart" role="img">
    ${seg}
    <circle cx="${c}" cy="${c}" r="${r * 0.58}" fill="#0b1725"/>
    <text x="${c}" y="${c - 2}" text-anchor="middle" fill="#e8eef5" font-size="26" font-weight="700">${total}</text>
    <text x="${c}" y="${c + 18}" text-anchor="middle" fill="#93a7bb" font-size="11">pratiques</text>
  </svg>`;
}

function bars(rows) {
  const max = Math.max(...rows.map((r) => r.value), 1);
  return rows.map((r) => `
    <div class="bar-row">
      <span class="name">${esc(r.label)}</span>
      <span class="bar"><i style="width:${((r.value / max) * 100).toFixed(1)}%"></i></span>
      <span class="val">${r.total === '100 %' ? r.value + ' %' : r.value + '/' + r.total}</span>
    </div>`).join('');
}

/* ------------------------------------------------------------------ views */
function viewOverview() {
  const o = state.overview;
  if (!o) return `<div class="empty">Aucune donnée importée. Lancer <code>node tools/import-artifacts.mjs &lt;dossier&gt;</code>.</div>`;
  const s = o.score;
  const p = o.practices;
  const honesty = o.honesty.notes.map((n) => `<li>${esc(n)}</li>`).join('');
  const famRows = o.families.map((f) => ({ label: `${f.Family} ${f.CmmcDomain}`, value: Math.round(f.Score), total: '100 %' }));
  const pie = [
    { label: t('matrix.covered'), value: p.covered_conform + p.covered_gap, color: '#2f9e6f' },
    { label: t('matrix.tech'), value: p.technical_not_covered, color: '#c9922a' },
    { label: t('matrix.org'), value: p.organisational, color: '#3a7ca5' }
  ];
  return `
  <div class="banner info">
    <b>Provenance :</b> ${esc(o.host)} · ${esc(o.profile)} · <code>${esc(o.scriptVersion)}</code> · run <code>${esc(o.runId)}</code> ·
    mode ${esc(o.mode)} — importé le ${esc(new Date(o.generatedAt).toLocaleString())}.
  </div>

  <div class="grid g4">
    <div class="card"><h2>${t('kpi.score')}</h2><div class="kpi">${s.ConformityScore}<small> %</small></div>
      <div class="kpi-label">${t('kpi.controls')} : ${s.ControlsEvaluated}</div></div>
    <div class="card"><h2>${t('kpi.conform')}</h2><div class="kpi" style="color:#8ee0b7">${s.Pass}</div>
      <div class="kpi-label">PASS — état constaté conforme</div></div>
    <div class="card"><h2>${t('kpi.todo')}</h2><div class="kpi" style="color:#f0d79a">${s.WouldChange}</div>
      <div class="kpi-label">WOULD_CHANGE — écart mesuré, non appliqué</div></div>
    <div class="card"><h2>${t('kpi.fail')} / ${t('kpi.skip')}</h2><div class="kpi" style="color:#f0b3a8">${s.Failed}<small> / ${s.Skipped}</small></div>
      <div class="kpi-label">FAIL &amp; hors profil</div></div>
  </div>

  <div class="grid g2" style="margin-top:16px">
    <div class="card">
      <h2>${t('chart.families')}</h2>
      ${bars(famRows)}
      <div class="legend"><span>Score par famille : contrôles conformes / contrôles applicables de la famille.</span></div>
    </div>
    <div class="card">
      <h2>${t('chart.practices')}</h2>
      ${donut(pie)}
      <div class="legend">
        <span><i style="background:#2f9e6f"></i>${t('matrix.covered')} ${p.covered_conform + p.covered_gap}</span>
        <span><i style="background:#c9922a"></i>${t('matrix.tech')} ${p.technical_not_covered}</span>
        <span><i style="background:#3a7ca5"></i>${t('matrix.org')} ${p.organisational}</span>
      </div>
    </div>
  </div>

  <div class="grid g3" style="margin-top:16px">
    <div class="card"><h2>Contrôles par phase</h2>
      ${Object.entries(o.controls.byPhase).map(([k, v]) => `<div class="bar-row"><span class="name">${esc(k.slice(0, 8))}</span><span class="bar"><i style="width:${(v / 8 * 100).toFixed(0)}%"></i></span><span class="val">${v}</span></div>`).join('')}
    </div>
    <div class="card"><h2>Sévérité</h2>
      ${Object.entries(o.controls.bySeverity).map(([k, v]) => `<div class="bar-row"><span class="name">${esc(k)}</span><span class="bar"><i style="width:${(v / o.controls.total * 100).toFixed(0)}%"></i></span><span class="val">${v}</span></div>`).join('')}
      <div class="divider"></div>
      <div class="kpi-label">POA&M ouverts : <b>${o.poam.open}</b> · exigences non outillées : <b>${o.poam.notTooled}</b></div>
    </div>
    <div class="card"><h2>Dossier de preuves</h2>
      <div class="kpi-label" style="line-height:1.9">
        Snapshot capturé : <b>${o.evidence.stateCaptured ? 'oui' : 'non'}</b> (${o.evidence.stateControls} contrôles)<br>
        Vérifications auditeur : <b>${o.evidence.checklistChecks}</b><br>
        Événements de journal : <b>${o.evidence.journalEvents}</b><br>
        Source : <code>${esc(o.source.evidence)}</code>
      </div>
    </div>
  </div>

  <div class="banner warn" style="margin-top:16px">
    <b>${t('honesty')}</b>
    <ul class="tight">${honesty}</ul>
  </div>`;
}

function viewControls() {
  const d = state.controls;
  if (!d) return `<div class="empty">Aucune donnée.</div>`;
  const badge = (r) => {
    const cls = r === 'PASS' ? 'b-pass' : r === 'FAIL' ? 'b-fail' : r === 'SKIPPED' ? 'b-skip' : 'b-would';
    return `<span class="badge ${cls}">${esc(r)}</span>`;
  };
  return `
  <div class="banner info"><b>${d.controls.length}</b> contrôles — filtres disponibles via l'API (<code>/api/controls?phase=&amp;result=&amp;severity=</code>).</div>
  <div class="scroll">
    <table>
      <thead><tr><th>Contrôle</th><th>Phase</th><th>Sév.</th><th>Résultat</th><th>NIST 800-171</th><th>CMMC</th><th>Détail</th></tr></thead>
      <tbody>
      ${d.controls.map((c) => `
        <tr>
          <td><div class="mono">${esc(c.ControlId)}</div><div class="kpi-label">${esc(c.Title)}</div></td>
          <td>${esc(c.Phase)}</td>
          <td><span class="badge b-${esc(String(c.Severity).toLowerCase())}">${esc(c.Severity)}</span></td>
          <td>${badge(c.Result)}</td>
          <td class="mono">${esc(c.Nist800171)}</td>
          <td class="mono">${esc(c.Cmmc)}</td>
          <td class="truncate" title="${esc(c.Detail)}">${esc(c.Detail)}</td>
        </tr>`).join('')}
      </tbody>
    </table>
  </div>`;
}

function viewMatrix() {
  const d = state.practices;
  const o = state.overview;
  if (!d) return `<div class="empty">Aucune donnée.</div>`;
  const klass = (s) => s.startsWith('Couvert — conforme') ? 'b-pass'
    : s.startsWith('Couvert — écart') ? 'b-would'
    : s.startsWith('Non outillé') ? 'b-fail' : 'b-skip';
  return `
  <div class="grid g4">
    <div class="card"><h2>${t('matrix.covered')}</h2><div class="kpi">${o.practices.covered_conform + o.practices.covered_gap}</div><div class="kpi-label">dont ${o.practices.covered_gap} avec écart mesuré</div></div>
    <div class="card"><h2>${t('matrix.tech')}</h2><div class="kpi" style="color:#f0d79a">${o.practices.technical_not_covered}</div><div class="kpi-label">aucun contrôle technique dans ce script</div></div>
    <div class="card"><h2>${t('matrix.org')}</h2><div class="kpi" style="color:#a9c9e4">${o.practices.organisational}</div><div class="kpi-label">SSP, formation, réponse à incident…</div></div>
    <div class="card"><h2>Total</h2><div class="kpi">${d.practices.length}</div><div class="kpi-label">pratiques CMMC Niveau 2 (NIST 800-171 Rev 2)</div></div>
  </div>
  <div class="banner warn" style="margin-top:16px">
    <b>Lecture correcte :</b> ${o.practices.covered_conform + o.practices.covered_gap}/110 est une couverture <i>technique partielle</i>.
    Aucun de ces quatre compteurs ne doit être converti en « taux de conformité CMMC ».
  </div>
  <div class="scroll">
    <table>
      <thead><tr><th>Exigence</th><th>Pratique CMMC</th><th>Famille</th><th>Statut</th><th>Contrôles</th><th>Points ouverts</th></tr></thead>
      <tbody>
      ${d.practices.map((p) => `
        <tr>
          <td class="mono">${esc(p.Requirement)}</td>
          <td class="mono">${esc(p.CmmcPractice)}</td>
          <td>${esc(p.Family)} ${esc(p.Domain || '')}</td>
          <td><span class="badge ${klass(p.Status || '')}">${esc(p.Status)}</span></td>
          <td class="mono truncate" title="${esc(p.Controls)}">${esc(p.Controls || '—')}</td>
          <td class="truncate" title="${esc(p.OpenItems)}">${esc(p.OpenItems || '—')}</td>
        </tr>`).join('')}
      </tbody>
    </table>
  </div>`;
}

function viewPoam() {
  const d = state.poam;
  if (!d) return `<div class="empty">Aucune donnée.</div>`;
  return `
  <div class="grid g3">
    <div class="card"><h2>Actions issues des contrôles</h2><div class="kpi">${d.items.length}</div><div class="kpi-label">écarts mesurés, datés selon la sévérité (30/90/180 j)</div></div>
    <div class="card"><h2>Exigences non outillées</h2><div class="kpi">${d.notTooled.length}</div><div class="kpi-label">à traiter par un autre moyen (GPO, MDM, procédure)</div></div>
    <div class="card"><h2>Propriétaire</h2><div class="kpi" style="font-size:22px">ISSO</div><div class="kpi-label">à réaffecter dans l'outil de suivi réel</div></div>
  </div>
  <div class="scroll" style="margin-top:16px">
    <table>
      <thead><tr><th>ID</th><th>Faiblesse</th><th>Sév.</th><th>Exigence</th><th>Échéance</th><th>État</th></tr></thead>
      <tbody>
      ${[...d.items, ...d.notTooled.slice(0, 30)].map((p) => `
        <tr>
          <td class="mono">${esc(p.id)}</td>
          <td><div>${esc(p.weakness)}</div><div class="kpi-label mono">${esc(p.controlId || p.cmmc || '')}</div></td>
          <td><span class="badge b-${esc(String(p.severity).toLowerCase())}">${esc(p.severity)}</span></td>
          <td class="mono">${esc(p.nist800171 || '—')}</td>
          <td>J+${p.dueDays}</td>
          <td><span class="badge b-neutral">${esc(p.status)}</span></td>
        </tr>`).join('')}
      </tbody>
    </table>
  </div>
  <div class="banner info" style="margin-top:14px">
    Ce POA&amp;M est <b>dérivé automatiquement</b> des résultats du script. Il ne remplace pas le POA&amp;M contractuel :
    il fournit la liste des écarts techniques à intégrer, avec leurs références NIST/CMMC.
  </div>`;
}

function viewPlan() {
  const plan = state.plan;
  // Les valeurs saisies sont conservées après génération : un opérateur qui corrige
  // une IP ne doit pas ressaisir tout le formulaire.
  const f = state.form || {
    hostname: 'POSTE-DEMO', profile: 'DefenseStandard', bastionIp: '', wazuhManagerIp: '',
    proxyServer: '', bastionProbePort: 3128, sysmonPath: '', domainJoined: false,
    enableStrictBastionRouting: false, enableFips: false, enableForcedProxy: false, force: false
  };
  const chk = (v) => (v ? 'checked' : '');
  return `
  <div class="card">
    <h2>Paramètres du poste cible</h2>
    <div class="form" id="plan-form">
      <div class="field"><label>Nom du poste</label><input id="f-host" value="${esc(f.hostname)}" autocomplete="off"></div>
      <div class="field"><label>Profil</label>
        <select id="f-profile">
          ${['DefenseStandard', 'DefenseHighSecurity', 'DefenseAirGapped', 'DefenseKiosk']
            .map((p) => `<option ${p === f.profile ? 'selected' : ''}>${p}</option>`).join('')}
        </select>
      </div>
      <div class="field"><label>Bastion (IPv4)</label><input id="f-bastion" placeholder="10.0.0.50" value="${esc(f.bastionIp)}" autocomplete="off"></div>
      <div class="field"><label>Manager Wazuh (IPv4)</label><input id="f-wazuh" placeholder="10.0.0.50" value="${esc(f.wazuhManagerIp)}" autocomplete="off"></div>
      <div class="field"><label>Proxy</label><input id="f-proxy" placeholder="10.0.0.50" value="${esc(f.proxyServer)}" autocomplete="off"></div>
      <div class="field"><label>Port proxy / sonde</label><input id="f-port" type="number" value="${Number(f.bastionProbePort) || 3128}" min="1" max="65535"></div>
      <div class="field"><label>Chemin Sysmon</label><input id="f-sysmon" placeholder="C:\\Temp\\sysmon64.exe" value="${esc(f.sysmonPath)}" autocomplete="off"></div>
      <div class="field"><label>Joint au domaine ?</label>
        <select id="f-domain">
          <option value="false" ${f.domainJoined ? '' : 'selected'}>Non</option>
          <option value="true" ${f.domainJoined ? 'selected' : ''}>Oui</option>
        </select>
      </div>
      <div class="field"><label>Options</label>
        <div class="check"><input type="checkbox" id="f-strict" ${chk(f.enableStrictBastionRouting)}><label for="f-strict">Isolation sortante</label></div>
        <div class="check"><input type="checkbox" id="f-fips" ${chk(f.enableFips)}><label for="f-fips">Mode FIPS</label></div>
        <div class="check"><input type="checkbox" id="f-proxyon" ${chk(f.enableForcedProxy)}><label for="f-proxyon">Proxy forcé</label></div>
        <div class="check"><input type="checkbox" id="f-force" ${chk(f.force)}><label for="f-force">-Force (danger)</label></div>
      </div>
    </div>
    <div class="divider"></div>
    <button class="primary" id="plan-go">${t('plan.run')}</button>
    <span class="kpi-label" style="margin-left:12px">Le serveur ne lance rien : il produit un plan vérifiable, journalisé.</span>
  </div>
  ${plan ? renderPlan(plan) : ''}`;
}

function renderPlan(p) {
  const block = (title, list, cls) => list.length
    ? `<div class="banner ${cls}"><b>${esc(title)}</b><ul class="tight">${list.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>`
    : '';
  return `
  <div style="margin-top:16px">
    ${block(t('plan.errors'), p.errors, 'bad')}
    ${block(t('plan.warnings'), p.warnings, 'warn')}
    <div class="steps">
      ${p.steps.map((s) => `
        <div class="step">
          <h3>${s.order}. ${esc(s.title)} ${s.requiresLocalAccess ? '<span class="badge b-high">accès local requis</span>' : ''}</h3>
          <p class="why">${esc(s.why)}</p>
          <pre>${esc(s.command)}</pre>
          <p class="expected"><b>Attendu :</b> ${esc(s.expected)}</p>
        </div>`).join('')}
    </div>
  </div>`;
}

function viewAudit() {
  const d = state.audit;
  const v = state.verify;
  if (!d) return `<div class="empty">Chargement…</div>`;
  return `
  <div class="grid g3">
    <div class="card"><h2>Entrées</h2><div class="kpi">${d.total}</div><div class="kpi-label">append-only, chaînées par SHA-256</div></div>
    <div class="card"><h2>Intégrité</h2>
      <div class="kpi" style="font-size:20px;color:${v && v.valid ? '#8ee0b7' : '#f0b3a8'}">${v ? (v.valid ? 'chaîne valide' : 'RUPTURE') : '—'}</div>
      <div class="kpi-label">${v && v.brokenAt != null ? 'point de rupture : entrée ' + v.brokenAt : 'vérification recalculée côté serveur'}</div>
      <div class="divider"></div>
      <button class="ghost" id="verify-go">${t('audit.verify')}</button>
    </div>
    <div class="card"><h2>Note manuelle</h2>
      <div class="field"><input id="note-text" placeholder="Observation à horodater…" autocomplete="off"></div>
      <div class="divider"></div>
      <button class="ghost" id="note-go">Ajouter au journal</button>
    </div>
  </div>
  <div class="scroll" style="margin-top:16px">
    <table>
      <thead><tr><th>Horodatage</th><th>Acteur</th><th>Action</th><th>Cible</th><th>Résultat</th><th>Hachage</th></tr></thead>
      <tbody>
      ${d.entries.map((e) => `
        <tr>
          <td class="mono">${esc(new Date(e.at).toLocaleString())}</td>
          <td>${esc(e.actor)}</td>
          <td class="mono">${esc(e.action)}</td>
          <td>${esc(e.target || '—')}</td>
          <td><span class="badge ${e.result === 'success' ? 'b-pass' : e.result === 'blocked' ? 'b-would' : 'b-fail'}">${esc(e.result)}</span></td>
          <td class="mono">${esc(String(e.hash || '').slice(0, 14))}…</td>
        </tr>`).join('')}
      </tbody>
    </table>
  </div>
  <div class="banner info" style="margin-top:14px">
    ${v && v.limit ? esc(v.limit) : 'La chaîne détecte une altération de fichier ; elle ne protège pas de la réécriture complète.'}
  </div>`;
}

function viewRunbook() {
  return `
  <div class="banner bad">
    <b>Le piège qui coupe un poste :</b> si l'on applique <code>-EnableStrictBastionRouting</code> avec
    <code>-BastionIP</code> = proxy/passerelle alors que l'agent Wazuh pointe sur une autre IP, l'agent
    perd ses ports <code>1514/1515</code> et le poste disparaît du SIEM — sans erreur visible côté Windows.
  </div>

  <div class="grid g2">
    <div class="card">
      <h2>Ordre d'exploitation</h2>
      <ol>
        <li><b>Agent SIEM installé et enregistré</b> avant le durcissement (port 1515), et joignable sur 1514.</li>
        <li><b>Audit</b> <code>-Mode Audit -GenerateProofPackage -FullCmmcMapping</code> : état initial + preuves.</li>
        <li><b>Pré-vol</b> <code>-Mode Audit -EnableStrictBastionRouting -BastionIP …</code> : la sonde ne modifie rien.</li>
        <li><b>WhatIf</b> <code>-Mode Apply … -WhatIf</code> : catalogue complet, zéro écriture.</li>
        <li><b>Apply réel</b> avec console locale ou accès hors bande (iLO/iDRAC) disponible.</li>
        <li><b>Vérification</b> : <code>Test-NetConnection &lt;manager&gt; -Port 1514</code>, apparition de l'agent dans le SIEM.</li>
      </ol>
    </div>
    <div class="card">
      <h2>Garde-fous du script v4.3</h2>
      <ul class="tight">
        <li>Sonde de joignabilité <b>avant</b> toute écriture ; refus si le bastion ne répond pas.</li>
        <li><code>RECOVERY_EGRESS.txt</code> écrit <b>avant</b> la bascule en <code>Block</code>.</li>
        <li>Règles <code>Allow</code> créées avant la bascule, jamais l'inverse.</li>
        <li>Rollback qui restaure la valeur <b>capturée</b> par profil (un <code>Private=Block</code> préexistant reste <code>Block</code>).</li>
        <li>BitLocker refuse de s'appliquer sans séquestre de clé déclaré.</li>
        <li>Retour arrière de connectivité automatique si la mesure chute après application.</li>
      </ul>
    </div>
  </div>

  <div class="grid g2" style="margin-top:16px">
    <div class="card">
      <h2>Portée réelle des options</h2>
      <table>
        <thead><tr><th>Option</th><th>Effet réel</th><th>Ce qu'elle ne fait pas</th></tr></thead>
        <tbody>
          <tr><td class="mono">-EnableFIPSMode</td><td>Stratégie système <code>FipsAlgorithmPolicy</code></td><td>Ne certifie pas FIPS 140 du produit ; sans effet sur OpenSSL/Java embarqués</td></tr>
          <tr><td class="mono">-EnableForcedProxy</td><td>Proxy machine WinINET/WinHTTP/.NET</td><td>N'arrête pas un binaire en TCP brut</td></tr>
          <tr><td class="mono">Certificate_Revocation</td><td>Révocation côté WinINET</td><td>Ne force pas OCSP/CRL pour toutes les piles TLS</td></tr>
          <tr><td class="mono">-EnableStrictBastionRouting</td><td><code>DefaultOutboundAction=Block</code> + règles minimales</td><td>N'est pas un « un clic » : refuse si le bastion est injoignable</td></tr>
        </tbody>
      </table>
    </div>
    <div class="card">
      <h2>Ce que cette plateforme n'est pas</h2>
      <ul class="tight">
        <li>Elle n'exécute <b>aucune</b> commande sur les postes : le plan est à lancer par l'opérateur.</li>
        <li>Elle n'interroge <b>aucun</b> SIEM : les alertes affichées sont des événements d'audit locaux.</li>
        <li>Elle n'authentifie personne : à placer derrière un proxy qui porte l'identité (Cloudflare Access, SSO).</li>
        <li>Elle ne calcule <b>pas</b> de « taux de conformité CMMC » : quatre compteurs distincts, jamais additionnés.</li>
      </ul>
    </div>
  </div>`;
}

function viewEvidence() {
  const o = state.overview;
  const files = [
    ['evidence (JSON)', 'evidence'],
    ['summary (CSV)', 'summary'],
    ['matrice 110 pratiques (CSV)', 'cmmc'],
    ['checklist auditeur (MD)', 'CHECKLIST_AUDITEUR'],
    ['snapshot avant modification (JSON)', 'state_before'],
    ['journal d exécution (JSONL)', 'journal'],
    ['rapport HTML', 'report-defense']
  ];
  return `
  <div class="banner info">Les fichiers sont servis depuis <code>data/seed/raw/</code>, sans transformation.</div>
  <div class="grid g2">
    <div class="card">
      <h2>Pièces du dossier</h2>
      ${o ? `<ul class="tight">${files.map(([label, name]) => `<li>${esc(label)} : <a class="link" href="/artifacts/${esc(o.source[name] || '')}">${esc(o.source[name] || '—')}</a></li>`).join('')}</ul>`
        : '<div class="empty">Aucune donnée importée.</div>'}
    </div>
    <div class="card">
      <h2>Comment ce dossier se régénère</h2>
      <pre>${esc(`# sur un poste Windows, en console élevée
.\\MeraglimFSO_v4.3-DEFENSE.ps1 -Mode Audit -Profile DefenseStandard \\
    -ExtendedLogRetention -GenerateProofPackage -FullCmmcMapping

# puis, ici
node tools/import-artifacts.mjs "C:\\ProgramData\\MeraglimFSO\\proof-XXXX"`)}</pre>
      <p class="kpi-label" style="margin-top:10px">
        L'import refuse toute matrice qui ne ferait pas exactement 110 pratiques : un total faux ne peut pas
        entrer dans l'interface.
      </p>
    </div>
  </div>`;
}

/* ------------------------------------------------------------------ router */
const VIEWS = {
  overview: viewOverview, controls: viewControls, matrix: viewMatrix, poam: viewPoam,
  plan: viewPlan, audit: viewAudit, runbook: viewRunbook, evidence: viewEvidence
};

async function loadData(view) {
  if (view === 'overview' && !state.overview) state.overview = (await api('/api/overview')).body;
  if (view === 'controls' && !state.controls) state.controls = (await api('/api/controls')).body;
  if (view === 'matrix' && (!state.practices || !state.overview)) {
    state.practices = (await api('/api/practices')).body;
    state.overview = state.overview || (await api('/api/overview')).body;
  }
  if (view === 'poam' && !state.poam) state.poam = (await api('/api/poam')).body;
  if (view === 'audit') {
    state.audit = (await api('/api/audit?limit=200')).body;
    state.verify = state.verify || (await api('/api/audit/verify')).body;
  }
  if ((view === 'plan' || view === 'evidence') && !state.overview) state.overview = (await api('/api/overview')).body;
}

function render() {
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === state.view));
  document.getElementById('view-title').textContent = t('view.' + state.view);
  document.getElementById('view-sub').textContent = t('sub.' + state.view);
  document.getElementById('app').innerHTML = VIEWS[state.view]();
  wire();
}

function wire() {
  if (state.view === 'plan') {
    document.getElementById('plan-go')?.addEventListener('click', submitPlan);
  }
  if (state.view === 'audit') {
    document.getElementById('verify-go')?.addEventListener('click', async () => {
      state.verify = (await api('/api/audit/verify')).body;
      render();
    });
    document.getElementById('note-go')?.addEventListener('click', async () => {
      const input = document.getElementById('note-text');
      const note = input.value.trim();
      if (!note) return;
      await api('/api/notes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-actor': 'operator' },
        body: JSON.stringify({ note, target: state.overview?.host })
      });
      input.value = '';
      state.audit = (await api('/api/audit?limit=200')).body;
      render();
    });
  }
}

async function submitPlan() {
  const payload = {
    hostname: document.getElementById('f-host').value.trim(),
    profile: document.getElementById('f-profile').value,
    bastionIp: document.getElementById('f-bastion').value.trim(),
    wazuhManagerIp: document.getElementById('f-wazuh').value.trim(),
    proxyServer: document.getElementById('f-proxy').value.trim(),
    proxyPort: Number(document.getElementById('f-port').value || 3128),
    bastionProbePort: Number(document.getElementById('f-port').value || 0),
    sysmonPath: document.getElementById('f-sysmon').value.trim(),
    domainJoined: document.getElementById('f-domain').value === 'true',
    enableStrictBastionRouting: document.getElementById('f-strict').checked,
    enableFips: document.getElementById('f-fips').checked,
    enableForcedProxy: document.getElementById('f-proxyon').checked,
    installSysmon: !!document.getElementById('f-sysmon').value.trim(),
    force: document.getElementById('f-force').checked
  };
  state.form = { ...payload };
  const btn = document.getElementById('plan-go');
  btn.disabled = true;
  try {
    const r = await api('/api/plan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-actor': 'operator' },
      body: JSON.stringify(payload)
    });
    state.plan = r.body;
    render();
    state.audit = null;
  } finally {
    btn.disabled = false;
  }
}

function setLang(lang) {
  state.lang = lang;
  localStorage.setItem('mfo-lang', lang);
  document.getElementById('lang-fr').classList.toggle('active', lang === 'fr');
  document.getElementById('lang-es').classList.toggle('active', lang === 'es');
  document.documentElement.lang = lang;
  document.querySelectorAll('.nav-item').forEach((b) => {
    b.innerHTML = `<span>${b.dataset.view.slice(0, 2).toUpperCase()}</span> `;
  });
  renderNavLabels();
  render();
}

function renderNavLabels() {
  const prefix = { overview: '01', controls: '02', matrix: '03', poam: '04', plan: '05', audit: '06', runbook: '07', evidence: '08' };
  document.querySelectorAll('.nav-item').forEach((b) => {
    b.innerHTML = `<span>${prefix[b.dataset.view]}</span> ${esc(t('view.' + b.dataset.view))}`;
  });
}

async function boot() {
  document.querySelectorAll('.nav-item').forEach((b) => {
    b.addEventListener('click', async () => {
      state.view = b.dataset.view;
      await loadData(state.view);
      render();
    });
  });
  document.getElementById('lang-fr').addEventListener('click', () => setLang('fr'));
  document.getElementById('lang-es').addEventListener('click', () => setLang('es'));

  try {
    const h = await api('/api/health');
    const el = document.getElementById('health');
    el.textContent = `API OK · ${h.body.node} · head ${String(h.body.auditHead).slice(0, 8)}…`;
    el.classList.add('ok');
  } catch {
    const el = document.getElementById('health');
    el.textContent = 'API indisponible';
    el.classList.add('bad');
  }

  await loadData('overview');
  renderNavLabels();
  render();

  const o = state.overview;
  document.getElementById('side-meta').innerHTML = o
    ? `${esc(o.host)}<br>${esc(o.scriptVersion)}<br>run ${esc(o.runId)}`
    : 'aucune donnée importée';
  document.getElementById('foot-right').textContent = o
    ? `${o.scriptVersion} · importé ${new Date(o.generatedAt).toLocaleDateString()}`
    : '';
}

boot();
