// Lightweight technology fingerprints (same idea as the Wappalyzer extension).
// Each rule: name, category, language (optional), and tests on html / headers / cookies / generator.
// Add your own rules freely — first match wins per name.

const RULES = [
  // CMS & site builders
  { name: 'WordPress', cat: 'CMS', lang: 'PHP', html: /\/wp-(content|includes)\//i, headers: { link: /wp-json/i }, gen: /WordPress/i },
  { name: 'WooCommerce', cat: 'E-commerce', lang: 'PHP', html: /woocommerce/i },
  { name: 'Elementor', cat: 'Page builder', html: /elementor/i },
  { name: 'Divi', cat: 'Page builder', html: /et_pb_|\/Divi\//i },
  { name: 'Joomla', cat: 'CMS', lang: 'PHP', gen: /Joomla/i, html: /\/media\/jui\//i },
  { name: 'Drupal', cat: 'CMS', lang: 'PHP', gen: /Drupal/i, headers: { 'x-generator': /Drupal/i, 'x-drupal-cache': /./ } },
  { name: 'Magento', cat: 'E-commerce', lang: 'PHP', html: /Mage\.Cookies|\/static\/version\d+\/frontend\//i },
  { name: 'PrestaShop', cat: 'E-commerce', lang: 'PHP', html: /prestashop/i, gen: /PrestaShop/i },
  { name: 'OpenCart', cat: 'E-commerce', lang: 'PHP', html: /catalog\/view\/theme/i },
  { name: 'Shopify', cat: 'E-commerce', lang: 'Ruby', html: /cdn\.shopify\.com/i, headers: { 'x-shopid': /./, 'x-shopify-stage': /./ } },
  { name: 'Wix', cat: 'Site builder', html: /static\.wixstatic\.com|static\.parastorage\.com/i, headers: { 'x-wix-request-id': /./ } },
  { name: 'Squarespace', cat: 'Site builder', html: /static1\.squarespace\.com/i, headers: { server: /Squarespace/i } },
  { name: 'Webflow', cat: 'Site builder', html: /data-wf-page|assets\.website-files\.com/i, gen: /Webflow/i },
  { name: 'Framer', cat: 'Site builder', html: /framerusercontent\.com|framer\.com\/m\//i },
  { name: 'Hostinger Website Builder', cat: 'Site builder', html: /zyrosite|zyro\.com|hostinger-builder/i },
  { name: 'GoDaddy Website Builder', cat: 'Site builder', html: /img1\.wsimg\.com\/blobby|godaddy-websites/i },
  { name: 'Google Sites', cat: 'Site builder', html: /sites\.google\.com\/|gstatic\.com\/atari/i },
  { name: 'Blogger', cat: 'CMS', gen: /blogger/i },
  { name: 'Ghost', cat: 'CMS', lang: 'JavaScript', gen: /Ghost/i },
  { name: 'Hugo', cat: 'Static site generator', lang: 'Go', gen: /Hugo/i },
  { name: 'Jekyll', cat: 'Static site generator', lang: 'Ruby', gen: /Jekyll/i },

  // Back-end frameworks / languages
  { name: 'Laravel', cat: 'Framework', lang: 'PHP', cookies: /^laravel_session$/i },
  { name: 'CodeIgniter', cat: 'Framework', lang: 'PHP', cookies: /^ci_session$/i },
  { name: 'PHP', cat: 'Language', lang: 'PHP', headers: { 'x-powered-by': /PHP/i }, cookies: /^PHPSESSID$/i },
  { name: 'ASP.NET', cat: 'Framework', lang: 'C#', headers: { 'x-powered-by': /ASP\.NET/i, 'x-aspnet-version': /./ }, cookies: /^ASP\.NET_SessionId$/i, html: /__VIEWSTATE/ },
  { name: 'Express', cat: 'Framework', lang: 'JavaScript', headers: { 'x-powered-by': /Express/i } },
  { name: 'Django', cat: 'Framework', lang: 'Python', html: /csrfmiddlewaretoken/i, cookies: /^django_language$/i },
  { name: 'Flask', cat: 'Framework', lang: 'Python', headers: { server: /Werkzeug/i } },
  { name: 'Ruby on Rails', cat: 'Framework', lang: 'Ruby', html: /name=["']csrf-param["'] content=["']authenticity_token/i },
  { name: 'Java', cat: 'Language', lang: 'Java', cookies: /^JSESSIONID$/i, headers: { 'x-powered-by': /Servlet|JSP/i } },

  // Front-end frameworks
  { name: 'Next.js', cat: 'Framework', lang: 'JavaScript', implies: 'React', html: /__NEXT_DATA__|\/_next\/static\//, headers: { 'x-powered-by': /Next\.js/i, 'x-nextjs-cache': /./ } },
  { name: 'Nuxt', cat: 'Framework', lang: 'JavaScript', implies: 'Vue.js', html: /__NUXT__|\/_nuxt\//, headers: { 'x-powered-by': /Nuxt/i } },
  { name: 'Gatsby', cat: 'Framework', lang: 'JavaScript', implies: 'React', html: /___gatsby/, gen: /Gatsby/i },
  { name: 'Remix', cat: 'Framework', lang: 'JavaScript', implies: 'React', html: /__remixContext/ },
  { name: 'Astro', cat: 'Framework', lang: 'JavaScript', html: /astro-island|\/_astro\//, gen: /Astro/i },
  { name: 'SvelteKit', cat: 'Framework', lang: 'JavaScript', implies: 'Svelte', html: /__sveltekit|data-sveltekit/ },
  { name: 'Angular', cat: 'JS library', lang: 'TypeScript', html: /ng-version=/ },
  { name: 'React', cat: 'JS library', lang: 'JavaScript', html: /data-reactroot|react-dom(\.production)?(\.min)?\.js/ },
  { name: 'Vue.js', cat: 'JS library', lang: 'JavaScript', html: /data-v-[0-9a-f]{8}|vue(\.global)?(\.prod)?(\.min)?\.js/ },
  { name: 'Svelte', cat: 'JS library', lang: 'JavaScript', html: /svelte-[a-z0-9]{6}/ },
  { name: 'Vite', cat: 'Build tool', lang: 'JavaScript', html: /\/@vite\/client|<script type="module" crossorigin src="\/assets\/index-/ },
  { name: 'jQuery', cat: 'JS library', lang: 'JavaScript', html: /jquery[.-]?(\d[\d.]*)?(\.min)?\.js/i },
  { name: 'Bootstrap', cat: 'CSS', html: /bootstrap(\.bundle)?(\.min)?\.(css|js)/i },
  { name: 'Tailwind CSS', cat: 'CSS', html: /tailwind/i },

  // Analytics & misc
  { name: 'Google Analytics', cat: 'Analytics', html: /googletagmanager\.com\/gtag\/js|google-analytics\.com\/(analytics|ga)\.js/i },
  { name: 'Google Tag Manager', cat: 'Analytics', html: /googletagmanager\.com\/gtm\.js/i },
  { name: 'Meta Pixel', cat: 'Analytics', html: /connect\.facebook\.net\/[^"']+\/fbevents\.js/i },
  { name: 'Hotjar', cat: 'Analytics', html: /static\.hotjar\.com/i },
  { name: 'Vercel Analytics', cat: 'Analytics', html: /\/_vercel\/insights/i },
  { name: 'Cloudflare', cat: 'CDN', headers: { server: /cloudflare/i, 'cf-ray': /./ } },
  { name: 'reCAPTCHA', cat: 'Security', html: /google\.com\/recaptcha/i },
];

const WEB_SERVERS = [
  [/nginx/i, 'Nginx'], [/apache/i, 'Apache'], [/litespeed/i, 'LiteSpeed'], [/microsoft-iis/i, 'IIS'],
  [/openresty/i, 'OpenResty'], [/caddy/i, 'Caddy'], [/cloudflare/i, 'Cloudflare'], [/vercel/i, 'Vercel'],
  [/netlify/i, 'Netlify'], [/github\.com/i, 'GitHub Pages'], [/gws|google frontend|gfe/i, 'Google'],
  [/AmazonS3/i, 'Amazon S3'], [/envoy/i, 'Envoy'], [/gunicorn/i, 'Gunicorn'], [/Kestrel/i, 'Kestrel'],
];

export function detectTech(headers = {}, cookies = [], html = '', generator = '') {
  const found = new Map();
  for (const r of RULES) {
    let hit = false;
    if (r.html && html && r.html.test(html)) hit = true;
    if (!hit && r.gen && generator && r.gen.test(generator)) hit = true;
    if (!hit && r.cookies && cookies.some((c) => r.cookies.test(c))) hit = true;
    if (!hit && r.headers) {
      for (const [h, re] of Object.entries(r.headers)) if (headers[h] && re.test(headers[h])) { hit = true; break; }
    }
    if (hit && !found.has(r.name)) {
      found.set(r.name, r);
      if (r.implies && !found.has(r.implies)) {
        const imp = RULES.find((x) => x.name === r.implies);
        if (imp) found.set(imp.name, imp);
      }
    }
  }
  const tech = [...found.values()].map((r) => ({ name: r.name, category: r.cat }));
  const languages = [...new Set([...found.values()].map((r) => r.lang).filter(Boolean))];
  if (/PHP\/?([\d.]+)?/i.test(headers['x-powered-by'] || '')) {
    const v = /PHP\/([\d.]+)/i.exec(headers['x-powered-by']);
    if (v) languages[languages.indexOf('PHP')] = `PHP ${v[1]}`;
  }
  const server = headers.server || '';
  const webServer = WEB_SERVERS.find(([re]) => re.test(server))?.[1] || (server ? server.split('/')[0] : null);
  return { tech, languages, webServer };
}

// "dns1.example.co.uk" -> "example.co.uk"
function baseName(host) {
  const p = host.replace(/\.$/, "").split(".");
  const sld = p[p.length - 2] || "";
  const n = p.length > 2 && (/^(co|com|net|org|gov|ac|edu|ltd|plc|or|ne|gen|firm|ind)$/.test(sld)) ? 3 : 2;
  return p.slice(-n).join(".");
}

// ---------- Hosting / DNS / mail provider guesses ----------
const HOST_HEADERS = [
  ['x-vercel-id', 'Vercel'], ['x-nf-request-id', 'Netlify'], ['x-github-request-id', 'GitHub Pages'],
  ['x-wix-request-id', 'Wix'], ['x-shopid', 'Shopify'], ['fly-request-id', 'Fly.io'], ['x-render-origin-server', 'Render'],
  ['x-railway-request-id', 'Railway'], ['x-azure-ref', 'Microsoft Azure'], ['x-amz-cf-id', 'AWS CloudFront'],
  ['x-hcdn-request-id', 'Hostinger'], ['x-firebase-hosting', 'Firebase'], ['x-kinsta-cache', 'Kinsta'],
  ['x-wpe-backend', 'WP Engine'], ['x-sucuri-id', 'Sucuri'], ['x-pantheon-styx-hostname', 'Pantheon'],
];
const HOST_SERVER = [
  [/^vercel/i, 'Vercel'], [/netlify/i, 'Netlify'], [/github\.com/i, 'GitHub Pages'], [/Squarespace/i, 'Squarespace'],
  [/Google Frontend/i, 'Google Cloud'], [/hostinger|hcdn/i, 'Hostinger'], [/Firebase/i, 'Firebase'],
];
const ORG_NAMES = [
  [/amazon|aws/i, 'Amazon Web Services'], [/google/i, 'Google Cloud'], [/microsoft|azure/i, 'Microsoft Azure'],
  [/digitalocean/i, 'DigitalOcean'], [/hostinger/i, 'Hostinger'], [/godaddy|go daddy|secureserver/i, 'GoDaddy'],
  [/namecheap/i, 'Namecheap'], [/bluehost|unified layer|newfold|endurance/i, 'Bluehost / Newfold'],
  [/hetzner/i, 'Hetzner'], [/ovh/i, 'OVHcloud'], [/linode|akamai/i, 'Akamai / Linode'], [/vultr|choopa/i, 'Vultr'],
  [/cloudflare/i, 'Cloudflare'], [/vercel/i, 'Vercel'], [/netlify/i, 'Netlify'], [/fastly/i, 'Fastly'],
  [/a2 hosting/i, 'A2 Hosting'], [/siteground/i, 'SiteGround'], [/dreamhost/i, 'DreamHost'], [/ionos|1&1/i, 'IONOS'],
  [/contabo/i, 'Contabo'], [/oracle/i, 'Oracle Cloud'], [/wix/i, 'Wix'], [/shopify/i, 'Shopify'], [/automattic/i, 'WordPress.com'],
];

export function guessHosting(headers = {}, ipOrg = '', cname = []) {
  let provider = null;
  for (const [h, name] of HOST_HEADERS) if (headers[h]) { provider = name; break; }
  if (!provider) provider = HOST_SERVER.find(([re]) => re.test(headers.server || ''))?.[1] || null;
  const network = ORG_NAMES.find(([re]) => re.test(ipOrg || ''))?.[1] || ipOrg || null;
  const behindCloudflare = /cloudflare/i.test(headers.server || '') || Boolean(headers['cf-ray']);
  const cn = (cname || []).join(' ');
  if (!provider && /vercel-dns|vercel\.app/i.test(cn)) provider = 'Vercel';
  if (!provider && /netlify/i.test(cn)) provider = 'Netlify';
  if (!provider && /github\.io/i.test(cn)) provider = 'GitHub Pages';
  return {
    name: provider || (behindCloudflare ? null : network),
    network,
    cdn: behindCloudflare ? 'Cloudflare' : headers['x-amz-cf-id'] ? 'AWS CloudFront' : /fastly/i.test(headers['x-served-by'] || headers.via || '') ? 'Fastly' : null,
    note: behindCloudflare && !provider ? 'Behind Cloudflare — real host is hidden' : null,
  };
}

const DNS_PROVIDERS = [
  [/cloudflare\.com/, 'Cloudflare'], [/domaincontrol\.com/, 'GoDaddy'], [/awsdns/, 'AWS Route 53'],
  [/registrar-servers\.com/, 'Namecheap'], [/dns-parking\.com|hostinger/, 'Hostinger'], [/vercel-dns\.com/, 'Vercel'],
  [/nsone\.net/, 'NS1'], [/googledomains\.com|google\.com/, 'Google'], [/azure-dns/, 'Azure DNS'],
  [/digitalocean\.com/, 'DigitalOcean'], [/bluehost\.com/, 'Bluehost'], [/hostgator/, 'HostGator'],
  [/siteground/, 'SiteGround'], [/netlify/, 'Netlify'], [/wixdns\.net/, 'Wix'], [/squarespacedns|squarespace/, 'Squarespace'],
  [/name-services\.com/, 'Enom'], [/porkbun\.com/, 'Porkbun'], [/dnsimple/, 'DNSimple'], [/ui-dns|ionos/, 'IONOS'],
  [/bigrock|mydnsbiz/, 'BigRock'], [/zoho/, 'Zoho'], [/hetzner/, 'Hetzner'], [/ovh\.net/, 'OVHcloud'],
];
export function guessDnsProvider(ns = []) {
  const s = ns.join(' ');
  return DNS_PROVIDERS.find(([re]) => re.test(s))?.[1] || (ns[0] ? baseName(ns[0]) : null);
}

const MAIL_PROVIDERS = [
  [/google\.com|googlemail\.com/, 'Google Workspace'], [/outlook\.com|protection\.outlook/, 'Microsoft 365'],
  [/zoho/, 'Zoho Mail'], [/titan\.email/, 'Titan'], [/hostinger/, 'Hostinger Mail'], [/secureserver\.net/, 'GoDaddy Mail'],
  [/improvmx/, 'ImprovMX'], [/mailgun/, 'Mailgun'], [/protonmail|proton\.me/, 'Proton Mail'], [/yandex/, 'Yandex'],
  [/forwardemail/, 'Forward Email'], [/messagingengine/, 'Fastmail'], [/registrar-servers\.com|privateemail/, 'Namecheap Mail'],
  [/icloud\.com/, 'iCloud'], [/mx\.cloudflare\.net/, 'Cloudflare Email Routing'],
];
export function guessMailProvider(mx = []) {
  if (!mx.length) return null;
  const s = mx.join(' ');
  return MAIL_PROVIDERS.find(([re]) => re.test(s))?.[1] || baseName(mx[0]);
}
