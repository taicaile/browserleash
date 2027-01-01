const homepage = "https://browserleash.taicaile.com/";
const robots = `User-agent: *
Allow: /
Sitemap: ${homepage}sitemap.xml
`;
const sitemap = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${homepage}</loc></url>
</urlset>
`;

const policy = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'none'",
].join("; ");

/**
 * @param {Request} request
 * @param {{ASSETS: {fetch(request: Request): Promise<Response>}}} env
 */
async function route(request, env) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method not allowed", {
      status: 405,
      headers: { Allow: "GET, HEAD" },
    });
  }
  switch (new URL(request.url).pathname) {
    case "/robots.txt":
      return new Response(robots, {
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    case "/sitemap.xml":
      return new Response(sitemap, {
        headers: { "Content-Type": "application/xml; charset=utf-8" },
      });
    case "/version.json":
      return Response.json({ version: "v2027.01.3", app: "browserleash" });
    default:
      return env.ASSETS.fetch(request);
  }
}

export default {
  /** @type {typeof route} */
  async fetch(request, env) {
    const response = await route(request, env).catch(
      () => new Response("Assets unavailable", { status: 503 }),
    );
    // Asset responses (including redirects and 304s) have immutable headers.
    const headers = new Headers(response.headers);
    headers.delete("X-Robots-Tag");
    headers.set("Content-Security-Policy", policy);
    headers.set("Referrer-Policy", "no-referrer");
    headers.set("X-Content-Type-Options", "nosniff");
    return new Response(request.method === "HEAD" ? null : response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  },
};
