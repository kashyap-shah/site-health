# Site Dashboard

One page that shows, for every site you own, regardless of which Gmail, host or registrar it lives on:

- **Domain expiry** and registrar (from RDAP, the modern WHOIS)
- **SSL certificate expiry**, issuer and validity
- **Hosting provider** and network (from response headers and IP ownership)
- **Web server, DNS provider and mail provider**
- **Languages and tech** (WordPress, PHP, Next.js, React, Laravel, Shopify…)
- Up/down status and response time

All of it comes from public data, so you never log into those accounts. No dependencies and no database.

## Add your domains

Edit `data/sites.json`. Only `domain` is required:

```json
{
  "sites": [
    { "domain": "mysite.com", "label": "Main site", "googleAccount": "me.work@gmail.com",
      "registrarAccount": "GoDaddy (me.work)", "hostingAccount": "Hostinger (me.personal)",
      "hostingRenewal": "2027-03-15", "notes": "" }
  ]
}
```

- `hostingRenewal`: hosting plan renewal dates aren't public, so enter them yourself.
- `domainExpiryOverride`: use this when a registry doesn't publish expiry dates (some country domains).

You can also click **+ Add domain** on the dashboard. Those are saved in your browser only. Move them into the file to keep them.

## Deploy to Vercel

**Option A: GitHub (recommended, auto-deploys on every edit)**
1. Push this folder to a **private** GitHub repo.
2. On vercel.com: **Add New → Project →** import the repo → **Deploy**. No settings to change.

**Option B: CLI**
```
npx vercel        # preview
npx vercel --prod # production
```

## Protect it with a password (recommended)

The site list can include your Gmail addresses. In Vercel → Project → **Settings → Environment Variables**, add:

| Name | Value |
|---|---|
| `DASHBOARD_PASSWORD` | any password |

Redeploy. The page will ask for it once per browser.

Optional: `IPINFO_TOKEN` (free at ipinfo.io) gives higher limits for IP/network lookups.

## Run locally

```
npm run dev
```
Then open http://localhost:3000 (Node 20+).

`npm run dev` trusts Windows' certificate store (`--use-system-ca`, Node 22.15+), so it works on networks with HTTPS inspection. The SSL column may then show your proxy as the issuer. On Vercel it shows the real certificate. On older Node, use `npm run dev:plain`. Restart the server after editing anything in `lib/` or `api/`.

## Where expiry dates come from

RDAP first. If the registry has no RDAP or it gives no expiry date (.io, .co, .me, .us, .tech, .site, .online, .store…), classic WHOIS on port 43. A few registries never publish expiry dates (.de, for example). For those, set `domainExpiryOverride` in `data/sites.json`.

## How it works

- `public/index.html` is the dashboard (plain HTML/JS).
- `api/sites.js` returns your list from `data/sites.json`.
- `api/check.js?domain=x.com` runs every check for one domain. Results are cached for 6 h (on Vercel's CDN when public, in the browser when password-protected). **Refresh all** bypasses the cache.
- `lib/fingerprints.js` has the tech, hosting, DNS and mail detection rules. Add your own.

Limits: sites behind Cloudflare show "Cloudflare" because the real host is hidden. Tech detection only sees what a site exposes publicly.
