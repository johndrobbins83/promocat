// thepromocat.com/@handle — an artist's public page. _routes.json sends only /@… addresses here;
// everything else on the site is served as it always was. This adds the page's name, line and
// picture for link previews (chat apps don't run the page's script), then serves artist.html.
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SECURITY = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'SAMEORIGIN', 'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Strict-Transport-Security': 'max-age=31536000', 'Content-Security-Policy': "frame-ancestors 'self'; base-uri 'self'; object-src 'none'",
  'Cache-Control': 'no-cache', 'X-Robots-Tag': 'noindex, nofollow',   // reached through links artists share, not search engines
};
export async function onRequest(ctx) {
  let seg = '';
  try { seg = decodeURIComponent(String(ctx.params.handle || '')); } catch (e) {}
  if (!seg.startsWith('@') || seg.length < 2) return ctx.next();
  const shell = await ctx.env.ASSETS.fetch(new URL('/artist', ctx.request.url));
  let html = await shell.text(), status = 200;
  try {
    const api = ctx.env.PC_API || 'https://api.thepromocat.com';
    const r = await fetch(api + '/p/' + encodeURIComponent(seg.slice(1)), { headers: { 'X-From': 'pages' } });
    if (r.status === 404) status = 404;
    if (r.ok) {
      const { page: p, snippets = [] } = await r.json();
      const url = new URL(ctx.request.url).origin + '/@' + encodeURIComponent(p.handle);
      const title = p.name + (p.verified ? ' ✓' : '') + ' on PromoCat';
      const desc = [p.tagline, p.genre, p.location].filter(Boolean).join(' · ') || (snippets.length ? `Listen to ${snippets.length} 30-second previews.` : 'Artist on PromoCat');
      const meta = [`<title>${esc(title)}</title>`, `<meta name="description" content="${esc(desc)}">`,
        `<meta property="og:type" content="profile">`, `<meta property="og:site_name" content="PromoCat">`, `<meta property="og:url" content="${esc(url)}">`,
        `<meta property="og:title" content="${esc(title)}">`, `<meta property="og:description" content="${esc(desc)}">`,
        p.photo || p.heroImage ? `<meta property="og:image" content="${esc(p.photo || p.heroImage)}">` : '',
        `<meta name="twitter:card" content="${p.heroImage ? 'summary_large_image' : 'summary'}">`, `<link rel="canonical" href="${esc(url)}">`].join('\n');
      html = html.replace(/<title>[^<]*<\/title>/, meta);
    }
  } catch (e) { /* the page loads its own data anyway */ }
  return new Response(html, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', ...SECURITY } });
}
