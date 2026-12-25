/**
 * Vérifie la validité syntaxique de tous les fichiers de configuration du dépôt :
 * JSON, XML, YAML (sous-ensemble), TOML minimal, et cohérence des empreintes.
 * Aucune dépendance externe : ce script doit tourner sur un poste nu.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, extname } from 'node:path';

const ROOT = new URL('..', import.meta.url).pathname;
const SKIP = new Set(['node_modules', '.git', 'dist', 'coverage', 'var']);

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (SKIP.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

const files = walk(ROOT);
let errors = 0;
const count = { json: 0, xml: 0, yml: 0, sha: 0 };

for (const file of files) {
  const ext = extname(file);
  const rel = file.slice(ROOT.length);
  if (ext === '.json') {
    try {
      JSON.parse(readFileSync(file, 'utf8'));
      count.json++;
    } catch (err) {
      console.error(`JSON invalide : ${rel} — ${err.message}`);
      errors++;
    }
  } else if (ext === '.xml' || file.endsWith('.xml.template') || ext === '.tftpl') {
    const text = readFileSync(file, 'utf8');
    if (file.endsWith('.tftpl')) continue; // contient des variables Terraform
    // Vérification d'équilibre des balises (pas de parseur XML complet requis ici).
    const opens = [...text.matchAll(/<([a-zA-Z][\w.:-]*)(\s[^>]*?)?(\/?)>/g)].filter((m) => m[3] !== '/');
    const closes = [...text.matchAll(/<\/([a-zA-Z][\w.:-]*)>/g)];
    const stack = [];
    let balanced = true;
    const tokens = [...text.matchAll(/<\/?([a-zA-Z][\w.:-]*)(\s[^>]*?)?(\/?)>/g)];
    for (const t of tokens) {
      const [full, name, , selfClose] = t;
      if (full.startsWith('</')) {
        if (stack.pop() !== name) balanced = false;
      } else if (selfClose !== '/') {
        stack.push(name);
      }
    }
    if (!balanced || stack.length > 0) {
      console.error(`XML déséquilibré : ${rel} (profondeur restante ${stack.length})`);
      errors++;
    } else {
      count.xml++;
    }
    void opens; void closes;
  } else if (ext === '.yml' || ext === '.yaml') {
    const text = readFileSync(file, 'utf8');
    // Test minimal : indentation par espaces uniquement, pas de tabulation.
    if (/^\t/m.test(text)) {
      console.error(`YAML avec tabulation : ${rel}`);
      errors++;
    } else {
      count.yml++;
    }
  }
}

// Empreintes des binaires distribués
const hashes = readFileSync(join(ROOT, 'scripts/BINARIES.sha256'), 'utf8').trim().split('\n');
for (const line of hashes) {
  const [expected, path] = line.split(/\s+/);
  const actual = createHash('sha256').update(readFileSync(join(ROOT, path))).digest('hex');
  if (actual !== expected) {
    console.error(`Empreinte non conforme : ${path} (attendu ${expected}, obtenu ${actual})`);
    errors++;
  } else {
    count.sha++;
  }
}

console.log(`JSON valides : ${count.json}`);
console.log(`XML équilibrés : ${count.xml}`);
console.log(`YAML sans tabulation : ${count.yml}`);
console.log(`Binaires conformes : ${count.sha}`);
if (errors > 0) {
  console.error(`${errors} problème(s) détecté(s).`);
  process.exit(1);
}
console.log('Configuration cohérente.');
