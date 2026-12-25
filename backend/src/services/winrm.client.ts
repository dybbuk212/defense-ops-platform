/**
 * Client WinRM minimal (WSMan 1.0, profil « PowerShell Remoting ») écrit sur
 * node:https, sans dépendance externe.
 *
 * Pourquoi pas `winrm-client` : le paquet **existe** (`winrm-client@0.0.12`,
 * dépendances `fast-xml-parser`, `js-md4`, `uuid`) — la version précédente de ce
 * commentaire affirmait le contraire, c'était faux. Nous ne l'utilisons pas
 * pour autant : il s'agit d'un client 0.x récent, sans NTLM/Kerberos documenté
 * ici, qui n'a jamais été exécuté contre un hôte Windows dans ce dépôt. Ici nous
 * nous limitons à **Basic auth sur TLS** (AllowUnencrypted=false + Basic activé
 * côté Windows), sur `node:https`, sans dépendance à auditer.
 *
 * ⚠️ NON TESTÉ contre un hôte Windows réel dans cet environnement (aucun
 * domaine, aucun port 5986 joignable depuis le sandbox). Le client est livré
 * avec `DEPLOY_DRY_RUN=true` par défaut et renvoie exactement ce qu'il enverrait.
 */
import { randomUUID } from 'node:crypto';
import https from 'node:https';
import { loadConfig } from '../config/index.js';

const cfg = loadConfig();

const NS = {
  soap: 'http://schemas.xmlsoap.org/soap/envelope/',
  wsa: 'http://schemas.xmlsoap.org/ws/2004/08/addressing',
  wsman: 'http://schemas.xmlsoap.org/ws/2004/09/transfer',
  shell: 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell',
  rsp: 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd',
} as const;

export interface WinrmOptions {
  host: string;
  port?: number;
  user?: string;
  password?: string;
  verifyTls?: boolean;
  timeoutMs?: number;
}

export interface WinrmResult {
  ok: boolean;
  stdout: string;
  stderr: string;
  exitCode: number | null;
  transportError?: string;
}

function authHeader(o: WinrmOptions): string {
  const user = o.user ?? cfg.WINRM_USER;
  const pass = o.password ?? cfg.WINRM_PASSWORD;
  return `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;
}

function envelope(body: string, action: string, resourceUri: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="${NS.soap}" xmlns:wsa="${NS.wsa}" xmlns:wsman="${NS.wsman}" xmlns:rsp="${NS.rsp}">
  <s:Header>
    <wsa:To>${action}</wsa:To>
    <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
    <wsa:Action>${action}</wsa:Action>
    <wsa:MessageID>uuid:${randomUUID()}</wsa:MessageID>
    <wsman:ResourceURI s:mustUnderstand="true">${resourceUri}</wsman:ResourceURI>
    <wsman:OptionSet s:mustUnderstand="true" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/config/PluginConfiguration">
      <wsman:Option Name="protocolversion">2.0</wsman:Option>
    </wsman:OptionSet>
  </s:Header>
  <s:Body>${body}</s:Body>
</s:Envelope>`;
}

function post(o: WinrmOptions, action: string, resourceUri: string, body: string): Promise<string> {
  const port = o.port ?? cfg.WINRM_PORT;
  const payload = envelope(body, action, resourceUri);
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: o.host,
        port,
        path: '/wsman',
        method: 'POST',
        headers: {
          'content-type': 'application/soap+xml;charset=UTF-8',
          'content-length': Buffer.byteLength(payload),
          authorization: authHeader(o),
          connection: 'keep-alive',
        },
        rejectUnauthorized: o.verifyTls ?? cfg.WINRM_VERIFY_TLS,
        timeout: o.timeoutMs ?? 20_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if ((res.statusCode ?? 0) >= 400) {
            reject(new Error(`WSMan HTTP ${res.statusCode} — ${text.slice(0, 400)}`));
            return;
          }
          resolve(text);
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('WSMan : timeout')));
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

function pick(xml: string, re: RegExp): string | null {
  const m = xml.match(re);
  return m?.[1] ?? null;
}

/**
 * Exécute une commande PowerShell à distance.
 * Retourne toujours un objet (jamais d'exception pour une erreur distante).
 */
export async function runPowerShell(script: string, o: WinrmOptions): Promise<WinrmResult> {
  const target = `http://${o.host}:${o.port ?? cfg.WINRM_PORT}/wsman`;
  const resourceUri = `${NS.shell}/cmd`;
  if (cfg.DEPLOY_DRY_RUN) {
    return {
      ok: true,
      stdout: `[dry-run] commande NON exécutée sur ${o.host}\n${script}`,
      stderr: '',
      exitCode: 0,
    };
  }
  try {
    const createBody = `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`;
    const created = await post(o, `${NS.wsman}/Create`, resourceUri, createBody);
    const shellId = pick(created, /<rsp:ShellId>([^<]+)<\/rsp:ShellId>/);
    if (!shellId) return { ok: false, stdout: '', stderr: '', exitCode: null, transportError: 'ShellId absent de la réponse WSMan' };

    const wrapped = Buffer.from(script, 'utf16le').toString('base64');
    const commandBody = `<rsp:CommandLine><rsp:Command>powershell.exe</rsp:Command><rsp:Arguments>-NoLogo -NonInteractive -EncodedCommand ${wrapped}</rsp:Arguments></rsp:CommandLine>`;
    const command = await post(
      o,
      `${NS.shell}/Command`,
      resourceUri,
      `${commandBody}<wsman:SelectorSet><wsman:Selector Name="ShellId">${shellId}</wsman:Selector></wsman:SelectorSet>`,
    );
    const commandId = pick(command, /<rsp:CommandId>([^<]+)<\/rsp:CommandId>/);
    if (!commandId) {
      return { ok: false, stdout: '', stderr: '', exitCode: null, transportError: 'CommandId absent de la réponse WSMan' };
    }

    const receiveBody = `<rsp:Receive><rsp:DesiredStream CommandId="${commandId}">stdout stderr</rsp:DesiredStream></rsp:Receive><wsman:SelectorSet><wsman:Selector Name="ShellId">${shellId}</wsman:Selector></wsman:SelectorSet>`;
    const received = await post(o, `${NS.rsp}/Receive`, resourceUri, receiveBody);

    const decode = (stream: 'stdout' | 'stderr'): string => {
      const re = new RegExp(`<rsp:Stream Name="${stream}"[^>]*>([^<]*)</rsp:Stream>`, 'g');
      let out = '';
      for (const m of received.matchAll(re)) out += Buffer.from(m[1] ?? '', 'base64').toString('utf8');
      return out;
    };
    const exitCode = Number(pick(received, /<rsp:ExitCode>(-?\d+)<\/rsp:ExitCode>/) ?? -1);

    await post(o, `${NS.shell}/Delete`, resourceUri, `<wsman:SelectorSet><wsman:Selector Name="ShellId">${shellId}</wsman:Selector></wsman:SelectorSet>`).catch(
      () => undefined,
    );

    const stderr = decode('stderr');
    return { ok: exitCode === 0, stdout: decode('stdout'), stderr, exitCode };
  } catch (err) {
    return { ok: false, stdout: '', stderr: '', exitCode: null, transportError: (err as Error).message };
  }
}

export interface ConnectivityCheck {
  host: string;
  port: number;
  dryRun: boolean;
  reachable: boolean;
  detail: string;
}

/** Test TCP brut du port WinRM — ne dit rien de l'authentification. */
export async function testConnection(host: string): Promise<ConnectivityCheck> {
  const port = cfg.WINRM_PORT;
  if (cfg.DEPLOY_DRY_RUN) {
    return { host, port, dryRun: true, reachable: false, detail: 'DEPLOY_DRY_RUN=true : aucun test réseau émis' };
  }
  const net = await import('node:net');
  return new Promise<ConnectivityCheck>((resolve) => {
    const socket = net.connect({ host, port, timeout: 5_000 });
    socket.on('connect', () => {
      socket.destroy();
      resolve({ host, port, dryRun: false, reachable: true, detail: 'TCP ouvert' });
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ host, port, dryRun: false, reachable: false, detail: 'timeout TCP' });
    });
    socket.on('error', (err) => resolve({ host, port, dryRun: false, reachable: false, detail: err.message }));
  });
}
