// All lookups use public data only — no account logins needed.
import tls from 'node:tls';
import dns from 'node:dns/promises';
import net from 'node:net';
import { detectTech, guessHosting, guessDnsProvider, guessMailProvider } from './fingerprints.js';

const UA = 'Mozilla/5.0 (compatible; SiteDashboard/1.0; +https://vercel.com)';

export function normalizeDomain(input) {
  let d = String(input || '').trim().toLowerCase();
  d = d.replace(/^[a-z]+:\/\//, '').split(/[/?#]/)[0].split(':')[0].replace(/\.$/, '');
  if (!/^(?!-)[a-z0-9-]{1,63}(\.(?!-)[a-z0-9-]{1,63})+$/.test(d)) return null;
  return d;
}

async function fetchJson(url, ms = 8000) {
  const r = await fetch(url, {
    headers: { accept: 'application/rdap+json, application/json', 'user-agent': UA },
    signal: AbortSignal.timeout(ms),
    redirect: 'follow',
  });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// ---------- Domain registration (RDAP, the modern WHOIS) ----------
let bootstrap = null;
async function rdapServerFor(tld) {
  if (!bootstrap) bootstrap = await fetchJson('https://data.iana.org/rdap/dns.json');
  for (const [tlds, urls] of bootstrap.services) {
    if (tlds.includes(tld)) return urls.find((u) => u.startsWith('https')) || urls[0];
  }
  return null;
}

function vcardName(entity) {
  const v = entity?.vcardArray?.[1];
  if (!Array.isArray(v)) return null;
  const fn = v.find((x) => x[0] === 'fn') || v.find((x) => x[0] === 'org');
  return fn ? String(fn[3]).trim() || null : null;
}

function parseRdap(data, source) {
  const ev = (name) => data.events?.find((e) => e.eventAction === name)?.eventDate || null;
  const registrar = data.entities?.find((e) => e.roles?.includes('registrar'));
  return {
    name: data.ldhName?.toLowerCase() || null,
    registrar: vcardName(registrar) || registrar?.handle || null,
    expires: ev('expiration'),
    created: ev('registration'),
    updated: ev('last changed') || ev('last update of RDAP database'),
    status: data.status || [],
    nameservers: (data.nameservers || []).map((n) => n.ldhName?.toLowerCase().replace(/\.$/, '')).filter(Boolean),
    source,
  };
}

// Try the name itself, then parent names (so "www.shop.example.com" still finds example.com).
function nameCandidates(domain) {
  const labels = domain.split('.');
  const out = [];
  for (let i = 0; i <= labels.length - 2 && out.length < 3; i++) out.push(labels.slice(i).join('.'));
  return out;
}

// RDAP first; if it fails or has no expiry date (e.g. .io .co .me .us .tech .site .online .store), fall back to classic WHOIS.
export async function lookupDomain(domain) {
  const rdap = await lookupRdap(domain);
  if (rdap.expires) return rdap;
  const whois = await lookupWhois(domain);
  if (whois.expires || !rdap.name) {
    if (!whois.name && rdap.error) return { error: `RDAP: ${rdap.error}; WHOIS: ${whois.error}` };
    const base = rdap.error ? {} : rdap;
    return {
      ...base, ...whois,
      registrar: whois.registrar || base.registrar || null,
      nameservers: base.nameservers?.length ? base.nameservers : whois.nameservers || [],
      status: base.status?.length ? base.status : whois.status || [],
      source: [base.source, whois.source].filter(Boolean).join(' + '),
      error: whois.expires ? null : whois.error || null,
    };
  }
  return { ...rdap, error: 'Registry does not publish the expiry date. Set domainExpiryOverride in data/sites.json' };
}

async function lookupRdap(domain) {
  const labels = domain.split('.');
  const candidates = nameCandidates(domain);
  const tld = labels[labels.length - 1];
  let lastErr = 'Registry does not publish RDAP data';
  let base = null;
  try { base = await rdapServerFor(tld); } catch (e) { lastErr = e.message; }

  for (const name of candidates) {
    const urls = [];
    if (base) urls.push(base.replace(/\/?$/, '/') + 'domain/' + name);
    urls.push('https://rdap.org/domain/' + name);
    for (const url of urls) {
      try {
        const data = await fetchJson(url);
        const parsed = parseRdap(data, new URL(url).host);
        // Registry may omit the registrar's own link; follow it for more detail if expiry missing.
        if (!parsed.expires) {
          const rel = data.links?.find((l) => l.rel === 'related' && /rdap/.test(l.href || ''));
          if (rel) {
            try {
              const more = parseRdap(await fetchJson(rel.href), new URL(rel.href).host);
              parsed.expires ||= more.expires;
              parsed.registrar ||= more.registrar;
            } catch {}
          }
        }
        return { ...parsed, registeredDomain: name };
      } catch (e) {
        lastErr = e.message === 'HTTP 404' ? 'Not found in registry' : e.message;
      }
    }
  }
  return { error: lastErr };
}

// ---------- Classic WHOIS (port 43) ----------
function whoisQuery(server, query, ms = 8000) {
  return new Promise((resolve, reject) => {
    let data = '';
    const s = net.connect(43, server, () => s.write(query + '\r\n'));
    s.setTimeout(ms, () => { s.destroy(); reject(new Error(`${server} timed out`)); });
    s.on('data', (c) => { data += c; if (data.length > 200_000) s.destroy(); });
    s.on('close', () => resolve(data));
    s.on('error', (e) => reject(new Error(`${server}: ${e.code || e.message}`)));
  });
}

const whoisServers = new Map();
async function whoisServerFor(tld) {
  if (whoisServers.has(tld)) return whoisServers.get(tld);
  const r = await whoisQuery('whois.iana.org', tld);
  const server = /^(?:whois|refer):\s*(\S+)/im.exec(r)?.[1] || null;
  whoisServers.set(tld, server);
  return server;
}

function toIso(v) {
  if (!v) return null;
  const s = v.trim().replace(/\s+\(.*\)$/, '').replace(/^(\d{4})\.(\d{2})\.(\d{2})/, '$1-$2-$3').replace(/^(\d{4})\/(\d{2})\/(\d{2})/, '$1-$2-$3');
  const t = Date.parse(s);
  return isNaN(t) ? v.trim() : new Date(t).toISOString();
}

function field(text, names) {
  const re = new RegExp(`^\\s*(?:${names})\\s*[:.]+[ \\t]*(.+)$`, 'im');
  return re.exec(text)?.[1]?.trim() || null;
}

export function parseWhois(text) {
  const expires = field(text, 'Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date|Expiry date|Expires On|Expiration Time|Expire Date|paid-till|expire|expires|Renewal Date|Valid Until|validity');
  let registrar = field(text, 'Registrar|Sponsoring Registrar|Registrar Name|registrar name');
  if (registrar && /^(Name|URL|IANA|WHOIS|Abuse)/i.test(registrar)) registrar = field(text, 'Registrar Name|Sponsoring Registrar');
  return {
    expires: toIso(expires),
    created: toIso(field(text, 'Creation Date|Created On|Registered on|Registration Time|created|Domain Registration Date')),
    updated: toIso(field(text, 'Updated Date|Last Updated On|Last Modified|changed|last-update')),
    registrar,
    nameservers: [...text.matchAll(/^\s*(?:Name Server|nserver|Nameserver|Host Name)\s*:\s*(\S+)/gim)].map((m) => m[1].toLowerCase().replace(/\.$/, '')),
    status: [...text.matchAll(/^\s*(?:Domain Status|Status)\s*:\s*(\S+)/gim)].map((m) => m[1]).slice(0, 6),
    referral: field(text, 'Registrar WHOIS Server|Whois Server'),
  };
}

const NO_MATCH = /no match|not found|no data found|no entries found|status:\s*(free|available)|is available|domain not registered/i;

async function lookupWhois(domain) {
  const tld = domain.split('.').pop();
  let server;
  try { server = await whoisServerFor(tld); } catch (e) { return { error: e.message }; }
  if (!server) return { error: `No WHOIS server for .${tld}` };
  let lastErr = 'Not found in WHOIS';
  for (const name of nameCandidates(domain)) {
    try {
      const text = await whoisQuery(server, server === 'whois.denic.de' ? `-T dn ${name}` : name);
      const p = parseWhois(text);
      if (!p.expires && !p.registrar && !p.nameservers.length && NO_MATCH.test(text)) continue;
      // Thin registries point to the registrar's own WHOIS for the expiry date.
      if (!p.expires && p.referral && p.referral !== server) {
        try {
          const more = parseWhois(await whoisQuery(p.referral.replace(/^https?:\/\//, '').replace(/\/.*$/, ''), name));
          p.expires ||= more.expires; p.registrar ||= more.registrar; p.created ||= more.created;
        } catch {}
      }
      delete p.referral;
      return {
        name, registeredDomain: name, ...p, source: server,
        error: p.expires ? null : 'Registry does not publish the expiry date. Set domainExpiryOverride in data/sites.json',
      };
    } catch (e) {
      lastErr = e.message;
    }
  }
  return { error: lastErr };
}

// ---------- SSL certificate ----------
export function lookupSsl(host) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 8000 }, () => {
      const c = socket.getPeerCertificate();
      const out = {
        validFrom: c.valid_from ? new Date(c.valid_from).toISOString() : null,
        expires: c.valid_to ? new Date(c.valid_to).toISOString() : null,
        issuer: c.issuer?.O || c.issuer?.CN || null,
        subject: c.subject?.CN || null,
        altNames: (c.subjectaltname || '').replace(/DNS:/g, '').split(/,\s*/).filter(Boolean).slice(0, 20),
        valid: socket.authorized,
        problem: socket.authorized ? null : String(socket.authorizationError || 'untrusted'),
        protocol: socket.getProtocol(),
      };
      socket.end();
      resolve(out);
    });
    socket.on('timeout', () => { socket.destroy(); resolve({ error: 'Timed out connecting on port 443' }); });
    socket.on('error', (e) => resolve({ error: e.code === 'ECONNREFUSED' ? 'No HTTPS (port 443 closed)' : e.message }));
  });
}

// ---------- DNS ----------
async function settle(p) { try { return await p; } catch { return []; } }

export async function lookupDns(host, zone) {
  const [a, aaaa, ns, mx, cname] = await Promise.all([
    settle(dns.resolve4(host)),
    settle(dns.resolve6(host)),
    settle(dns.resolveNs(zone)),
    settle(dns.resolveMx(zone)),
    settle(dns.resolveCname(host)),
  ]);
  return {
    a, aaaa,
    cname,
    ns: ns.map((n) => n.toLowerCase()).sort(),
    mx: mx.sort((x, y) => x.priority - y.priority).map((m) => m.exchange.toLowerCase()),
  };
}

export function isPrivateIp(ip) {
  if (!net.isIP(ip)) return true;
  return /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) ||
    /^(::1|fc|fd|fe80)/i.test(ip);
}

// ---------- Who owns the server IP ----------
export async function lookupIp(ip) {
  if (!ip) return {};
  const token = process.env.IPINFO_TOKEN ? `?token=${process.env.IPINFO_TOKEN}` : '';
  try {
    const d = await fetchJson(`https://ipinfo.io/${ip}/json${token}`, 6000);
    if (d.org || d.country) {
      const m = /^(AS\d+)\s+(.*)$/.exec(d.org || '');
      return { ip, asn: m?.[1] || null, org: m?.[2] || d.org || null, country: d.country || null, city: d.city || null };
    }
  } catch {}
  try {
    const d = await fetchJson(`https://rdap.org/ip/${ip}`, 6000);
    const ent = d.entities?.find((e) => e.roles?.includes('registrant')) || d.entities?.[0];
    return { ip, asn: null, org: vcardName(ent) || d.name || null, country: d.country || null };
  } catch (e) {
    return { ip, error: e.message };
  }
}

// ---------- Website (headers + HTML) ----------
export async function lookupHttp(host) {
  for (const scheme of ['https', 'http']) {
    const started = Date.now();
    try {
      const r = await fetch(`${scheme}://${host}/`, {
        headers: { 'user-agent': UA, accept: 'text/html,*/*' },
        redirect: 'follow',
        signal: AbortSignal.timeout(10000),
      });
      const ms = Date.now() - started;
      const headers = Object.fromEntries([...r.headers].map(([k, v]) => [k.toLowerCase(), v]));
      const cookies = (r.headers.getSetCookie?.() || []).map((c) => c.split('=')[0]);
      let html = '';
      if (/html|text/i.test(headers['content-type'] || '')) html = (await r.text()).slice(0, 600_000);
      const title = /<title[^>]*>([^<]{0,200})/i.exec(html)?.[1]?.trim() || null;
      const generator = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i.exec(html)?.[1] ||
        /<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i.exec(html)?.[1] || null;
      return {
        status: r.status, ok: r.ok, finalUrl: r.url, ms, scheme,
        server: headers.server || null,
        poweredBy: headers['x-powered-by'] || null,
        title: decodeEntities(title)?.trim() || null, generator,
        _headers: headers, _cookies: cookies, _html: html,
      };
    } catch (e) {
      if (scheme === 'http') return { error: e.name === 'TimeoutError' ? 'Timed out' : (e.cause?.code || e.message) };
    }
  }
}

function decodeEntities(s) {
  if (!s) return s;
  return s.replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n));
}

// ---------- Everything for one site ----------
export async function checkSite(domain) {
  const domainInfoP = lookupDomain(domain);
  const zone = domain.split('.').length > 2 && /^www\./.test(domain) ? domain.slice(4) : domain;
  const dnsInfo = await lookupDns(domain, zone);
  const ip = dnsInfo.a[0] || dnsInfo.aaaa[0] || null;
  const publicIp = ip && !isPrivateIp(ip);

  const [domainInfo, ssl, http, ipInfo] = await Promise.all([
    domainInfoP,
    publicIp ? lookupSsl(domain) : { error: ip ? 'Private IP — skipped' : 'Domain does not resolve' },
    publicIp ? lookupHttp(domain) : { error: ip ? 'Private IP — skipped' : 'Domain does not resolve' },
    publicIp ? lookupIp(ip) : {},
  ]);

  // DNS fallback for nameservers if the zone lookup was empty.
  if (!dnsInfo.ns.length && domainInfo.nameservers?.length) dnsInfo.ns = domainInfo.nameservers;

  const tech = http && !http.error ? detectTech(http._headers, http._cookies, http._html, http.generator) : { tech: [], languages: [] };
  const hosting = {
    provider: guessHosting(http?._headers || {}, ipInfo.org, dnsInfo.cname),
    dns: guessDnsProvider(dnsInfo.ns),
    mail: guessMailProvider(dnsInfo.mx),
  };
  if (http) { delete http._headers; delete http._cookies; delete http._html; }

  return {
    domain,
    checkedAt: new Date().toISOString(),
    domainInfo, ssl, http, dns: dnsInfo, ip: ipInfo, hosting,
    tech: tech.tech, languages: tech.languages, webServer: tech.webServer,
  };
}
