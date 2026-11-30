import { checkSite, normalizeDomain } from '../lib/checks.js';
import { authorized, passwordEnabled, query, send } from '../lib/http.js';

// GET /api/check?domain=example.com[&fresh=1]
export default async function handler(req, res) {
  if (!authorized(req)) return send(res, 401, { error: 'Password required' });
  const { domain: raw, fresh } = query(req);
  const domain = normalizeDomain(raw);
  if (!domain) return send(res, 400, { error: 'Pass ?domain=example.com' });

  try {
    const result = await checkSite(domain);
    // Cache results for 6h on Vercel's CDN (only when the dashboard is public; a shared CDN cache would bypass the password).
    // Don't keep a failed lookup in the CDN cache for long.
    const partial = result.domainInfo?.error || result.ssl?.error || result.http?.error;
    const cache = fresh ? 'no-store'
      : partial ? (passwordEnabled() ? 'private, max-age=60' : 'public, max-age=0, s-maxage=300')
      : passwordEnabled() ? 'private, max-age=3600'
      : 'public, max-age=0, s-maxage=21600, stale-while-revalidate=86400';
    send(res, 200, result, cache);
  } catch (e) {
    send(res, 500, { domain, error: e.message || 'Check failed' });
  }
}
