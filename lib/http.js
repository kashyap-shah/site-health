import { timingSafeEqual } from 'node:crypto';

// Optional password: set DASHBOARD_PASSWORD in Vercel → Settings → Environment Variables.
export function passwordEnabled() {
  return Boolean(process.env.DASHBOARD_PASSWORD);
}

export function authorized(req) {
  const expected = process.env.DASHBOARD_PASSWORD;
  if (!expected) return true;
  const given = String(req.headers['x-dashboard-key'] || '');
  const a = Buffer.from(given);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function query(req) {
  return Object.fromEntries(new URL(req.url, 'http://localhost').searchParams);
}

export function send(res, status, body, cacheControl = 'no-store') {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', cacheControl);
  res.end(JSON.stringify(body));
}
