// Local preview without the Vercel CLI:  npm run dev  →  http://localhost:3000
// Serves /public and routes /api/<name> to api/<name>.js, like Vercel does.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const root = process.cwd();
const port = Number(process.env.PORT) || 3000;
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    const api = /^\/api\/([a-z0-9-]+)$/i.exec(url.pathname);
    if (api) {
      const mod = await import(pathToFileURL(path.join(root, 'api', api[1] + '.js')).href + '?t=' + Date.now());
      return await mod.default(req, res);
    }
    const rel = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    const file = path.join(root, 'public', path.normalize(rel));
    if (!file.startsWith(path.join(root, 'public'))) throw Object.assign(new Error('forbidden'), { code: 'ENOENT' });
    const body = await readFile(file);
    res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' });
    res.end(body);
  } catch (e) {
    res.writeHead(e.code === 'ENOENT' || e.code === 'ERR_MODULE_NOT_FOUND' ? 404 : 500, { 'Content-Type': 'text/plain' });
    res.end(e.code === 'ENOENT' ? 'Not found' : String(e.stack || e));
  }
}).listen(port, () => console.log(`Site Dashboard → http://localhost:${port}`));
