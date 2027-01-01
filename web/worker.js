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
      return new Response("User-agent: *\nDisallow: /\n", {
        headers: { "Content-Type": "text/plain" },
      });
    case "/version.json":
      return Response.json({ version: "v2027.01.1", app: "browserleash" });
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
    headers.set("X-Robots-Tag", "noindex, nofollow");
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
