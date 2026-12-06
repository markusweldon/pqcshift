/**
 * TLS settings in nginx and Apache httpd configuration: protocol versions, cipher lists and key
 * exchange groups, for the server side and for connections to upstream (proxied) servers.
 * Browser-safe (no Node built-ins). One finding per directive; settings left unset are not
 * reported, because the server's defaults depend on its version and its OpenSSL.
 */
import type { Observation } from '../../core/model';
import { tlsDraft, versionRange } from '../../rules/tls';

const TEMPLATE_EXT = /\.(j2|jinja2?|erb|tmpl|tpl|template|in|epp)$/;
const CONF_DIRS = /(^|\/)(nginx|apache2?|httpd|conf\.d|sites-(available|enabled)|conf-(available|enabled)|mods-(available|enabled)|vhosts?\.d|http\.d|stream\.d)\//;

/** nginx and Apache configuration files, including templates of them. */
export function isWebServerConfig(path: string): boolean {
  const p = path.toLowerCase();
  const base = p.split('/').pop()!.replace(TEMPLATE_EXT, '');
  if (/^(nginx|httpd|apache2?|ssl|default-ssl|mod_ssl)\.conf$/.test(base)) return true;
  if (/\.conf$/.test(base)) return true;
  // Debian and Ubuntu site files are often named after the site (example.com) or have no extension.
  if (/(^|\/)sites-(available|enabled)\/[^/]+$/.test(p)) return true;
  return /(^|\/)conf\.d\/[^/.]+$/.test(p) || (CONF_DIRS.test(p) && /\.(vhost|site)$/.test(base));
}

type Server = 'nginx' | 'apache';
type Kind = 'protocols' | 'ciphers' | 'groups';
interface Directive { server: Server; kind: Kind; proxy: boolean }

const DIRECTIVES: Record<string, Directive> = {
  ssl_protocols: { server: 'nginx', kind: 'protocols', proxy: false },
  ssl_ciphers: { server: 'nginx', kind: 'ciphers', proxy: false },
  ssl_ecdh_curve: { server: 'nginx', kind: 'groups', proxy: false },
  proxy_ssl_protocols: { server: 'nginx', kind: 'protocols', proxy: true },
  proxy_ssl_ciphers: { server: 'nginx', kind: 'ciphers', proxy: true },
  grpc_ssl_protocols: { server: 'nginx', kind: 'protocols', proxy: true },
  grpc_ssl_ciphers: { server: 'nginx', kind: 'ciphers', proxy: true },
  uwsgi_ssl_protocols: { server: 'nginx', kind: 'protocols', proxy: true },
  uwsgi_ssl_ciphers: { server: 'nginx', kind: 'ciphers', proxy: true },
  sslprotocol: { server: 'apache', kind: 'protocols', proxy: false },
  sslciphersuite: { server: 'apache', kind: 'ciphers', proxy: false },
  sslproxyprotocol: { server: 'apache', kind: 'protocols', proxy: true },
  sslproxyciphersuite: { server: 'apache', kind: 'ciphers', proxy: true },
};

/** OpenSSL SSL_CONF commands, passed through nginx `ssl_conf_command` and Apache `SSLOpenSSLConfCmd`. */
const CONF_COMMANDS: Record<string, Kind | 'min' | 'max'> = {
  groups: 'groups', curves: 'groups', ecdhparameters: 'groups', cipherstring: 'ciphers', ciphersuites: 'ciphers', minprotocol: 'min', maxprotocol: 'max', protocol: 'protocols',
};

const VERSION: Record<string, string> = { sslv2: 'SSLv2', sslv3: 'SSLv3', tlsv1: 'TLSv1', 'tlsv1.0': 'TLSv1', 'tlsv1.1': 'TLSv1.1', 'tlsv1.2': 'TLSv1.2', 'tlsv1.3': 'TLSv1.3' };
const APACHE_ALL = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
const VARIABLE = /\{\{|\{%|<%|\$\{|@@|\$[A-Za-z_]/;
const LIB = { nginx: { name: 'nginx', ecosystem: 'builtin' as const }, apache: { name: 'Apache httpd (mod_ssl)', ecosystem: 'builtin' as const } };

/** Versions an Apache `SSLProtocol` line enables: `all`, `+X` and bare names add, `-X` removes. */
function apacheProtocols(tokens: string[]): { versions: string[]; notes: string[] } {
  const on = new Set<string>();
  const notes: string[] = [];
  for (const t of tokens) {
    const sign = t[0] === '-' ? '-' : '+';
    const name = t.replace(/^[+-]/, '').toLowerCase();
    const set = name === 'all' ? APACHE_ALL : VERSION[name] ? [VERSION[name]] : [];
    if (name === 'all') notes.push('`all` enables every protocol the linked OpenSSL supports, including TLS 1.0 and 1.1 unless they are removed.');
    for (const v of set) (sign === '-' ? on.delete(v) : on.add(v));
  }
  return { versions: [...on], notes };
}

function unquote(v: string): string {
  return v.trim().replace(/^(['"])(.*)\1$/, '$2');
}

/**
 * Statements on a line: nginx separates them with `;` and opens and closes blocks with braces;
 * Apache has one directive per line. Apache `${VAR}` references are kept whole.
 */
function statements(line: string): string[] {
  const vars: string[] = [];
  const masked = line.replace(/\$\{[^}]*\}/g, (v) => `\u0000${vars.push(v) - 1}\u0000`);
  return masked.split(/[;{}]/).map((s) => s.replace(/\u0000(\d+)\u0000/g, (_, n) => vars[Number(n)]).trim()).filter(Boolean);
}

export function detectWebServer(path: string, source: string): Observation[] {
  const out: Observation[] = [];
  source.split('\n').forEach((raw, i) => {
    const text = raw.replace(/#.*/, '');
    for (const stmt of statements(text)) {
      const m = /^([A-Za-z_]+)\s+(.+)$/.exec(stmt);
      if (!m) continue;
      let name = m[1].toLowerCase();
      let value = m[2].trim();
      let d: Directive | undefined = DIRECTIVES[name];
      let confKind: Kind | 'min' | 'max' | undefined;
      if (name === 'ssl_conf_command' || name === 'proxy_ssl_conf_command' || name === 'sslopensslconfcmd') {
        const c = /^(\S+)\s+(.+)$/.exec(value);
        confKind = c ? CONF_COMMANDS[unquote(c[1]).toLowerCase()] : undefined;
        if (!c || !confKind) continue;
        name = `${m[1]} ${unquote(c[1])}`;
        value = c[2].trim();
        d = { server: m[1].toLowerCase() === 'sslopensslconfcmd' ? 'apache' : 'nginx', kind: confKind === 'min' || confKind === 'max' ? 'protocols' : confKind, proxy: m[1].toLowerCase().startsWith('proxy_') };
      }
      if (!d) continue;
      const api = `${d.server}.${d.server === 'nginx' ? name.split(' ')[0] : m[1]}`;
      const common = {
        ruleId: `tls-config.${d.server}.${d.kind}`, ruleVersion: 1, location: { path, line: i + 1, column: 1 }, language: 'webserver' as const, evidence: 'config-file' as const,
        snippet: raw.trim().slice(0, 160), api, library: LIB[d.server],
      };
      const role = d.proxy ? 'Connections to upstream servers (proxy).' : undefined;
      if (VARIABLE.test(value)) {
        out.push({ ...common, params: {}, operation: 'configure', purpose: 'transport-security', resolution: 'unresolved', confidence: 'medium', notes: ['The value comes from a variable or template; check the rendered configuration.', ...(role ? [role] : [])] });
        continue;
      }
      const words = unquote(value).split(/\s+/).filter(Boolean);
      let draft;
      if (d.kind === 'protocols') {
        let notes: string[] = [];
        let versions: string[];
        if (confKind === 'min' || confKind === 'max') {
          const v = VERSION[words[0]?.toLowerCase()];
          if (!v) continue;
          versions = [v];
          draft = tlsDraft({ ...(confKind === 'min' ? { min: v } : { max: v }), runtimeNote: '' });
        } else {
          ({ versions, notes } = d.server === 'apache' ? apacheProtocols(words) : { versions: words.map((w) => VERSION[w.toLowerCase()]).filter(Boolean), notes: [] });
          if (!versions.length) continue;
          draft = tlsDraft({ ...versionRange(versions), runtimeNote: '' });
        }
        draft.notes = [`Enabled: ${versions.join(', ')}.`, ...notes];
        draft.resolution = 'resolved';
      } else if (d.kind === 'ciphers') {
        // Apache: `SSLCipherSuite TLSv1.3 <suites>` configures TLS 1.3 suites separately.
        const list = d.server === 'apache' && /^(SSL|TLSv1\.3)$/i.test(words[0] ?? '') && words.length > 1 ? words.slice(1).join(' ') : words.join(' ');
        draft = tlsDraft({ ciphers: list, runtimeNote: '' });
        draft.notes = [];
        draft.resolution = 'resolved';
      } else {
        const groups = words.join(':').split(':').filter(Boolean);
        if (groups.length === 1 && /^auto(matic)?$/i.test(groups[0])) {
          draft = tlsDraft({ runtimeNote: '`auto` leaves the key exchange groups to OpenSSL\'s defaults, which depend on its version: from OpenSSL 3.5 the defaults include and prefer hybrid ML-KEM groups and offer an X25519MLKEM768 key share.' });
        } else draft = tlsDraft({ groups, runtimeNote: '' });
      }
      if (role) draft.notes.push(role);
      out.push({ ...common, ...draft });
    }
  });
  return out;
}
