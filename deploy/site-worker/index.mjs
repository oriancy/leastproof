// Serves site/ as-is with strict security headers: "/" -> index.html, *.html and *.txt/*.xml served directly.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/") url.pathname = "/index.html";
    const resp = await env.ASSETS.fetch(new Request(url, request));
    const headers = new Headers(resp.headers);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("X-Frame-Options", "DENY");
    headers.set(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src https://api.polar.sh; frame-ancestors 'none'; base-uri 'self';",
    );
    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers });
  },
};
