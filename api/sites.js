import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { authorized, passwordEnabled, send } from '../lib/http.js';

// GET /api/sites → the list in data/sites.json (kept out of the public folder on purpose).
export default async function handler(req, res) {
  if (!authorized(req)) return send(res, 401, { error: 'Password required', passwordRequired: true });
  try {
    const file = path.join(process.cwd(), 'data', 'sites.json');
    const json = JSON.parse(await readFile(file, 'utf8'));
    send(res, 200, { sites: json.sites || [], passwordEnabled: passwordEnabled() });
  } catch (e) {
    send(res, 500, { error: 'Could not read data/sites.json: ' + e.message });
  }
}
