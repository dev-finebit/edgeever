const HSTS_HEADER_VALUE = "max-age=31536000; includeSubDomains";
const PERMISSIONS_POLICY_VALUE =
  "geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()";

const isLocalOrPrivateHost = (hostname: string): boolean => {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host) return true;
  if (
    host === "localhost" ||
    host === "::1" ||
    host === "0.0.0.0" ||
    host.endsWith(".local") ||
    host.endsWith(".lan") ||
    host.endsWith(".home") ||
    host.endsWith(".home.arpa") ||
    host.endsWith(".internal") ||
    host.endsWith(".localdomain") ||
    host.endsWith(".ts.net") ||
    !host.includes(".")
  ) {
    return true;
  }

  if (host.includes(":")) {
    return /^(?:fc|fd|fe[89ab])/i.test(host);
  }

  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }

  return false;
};

const applySecurityHeaders = (response: Response, isPublicHttps: boolean): Response => {
  if (response.status === 101 || (response as Response & { webSocket?: unknown }).webSocket) {
    return response;
  }

  const headers = new Headers(response.headers);
  if (isPublicHttps && !headers.has("Strict-Transport-Security")) {
    headers.set("Strict-Transport-Security", HSTS_HEADER_VALUE);
  }
  if (!headers.has("X-Content-Type-Options")) {
    headers.set("X-Content-Type-Options", "nosniff");
  }
  if (!headers.has("X-Frame-Options")) {
    headers.set("X-Frame-Options", "DENY");
  }
  if (!headers.has("Referrer-Policy")) {
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  }
  if (!headers.has("Permissions-Policy")) {
    headers.set("Permissions-Policy", PERMISSIONS_POLICY_VALUE);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
};

/**
 * Enforces HTTPS and baseline browser security headers on public Cloudflare
 * deployments (`*.workers.dev` and custom domains).
 *
 * - Plain HTTP GET/HEAD requests on public hosts receive a 301 redirect to HTTPS.
 * - Plain HTTP non-GET/HEAD requests on public hosts receive 403 so credentials
 *   and payloads are never accepted over cleartext HTTP.
 * - Responses receive baseline security headers without clobbering stricter
 *   route-specific headers (e.g. `Content-Security-Policy: sandbox` or
 *   `Referrer-Policy: no-referrer`).
 * - Localhost, LAN, and private `.internal` hosts are left on their original
 *   scheme for local development and self-hosted LAN usage.
 */
export const enforceWorkersDevHttps = async (
  request: Request,
  next: () => Promise<Response>,
): Promise<Response> => {
  const url = new URL(request.url);
  const isPublicHost = !isLocalOrPrivateHost(url.hostname);

  if (isPublicHost && url.protocol !== "https:") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return applySecurityHeaders(
        new Response("HTTPS required\n", {
          status: 403,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        }),
        false,
      );
    }
    url.protocol = "https:";
    return applySecurityHeaders(Response.redirect(url.toString(), 301), false);
  }

  const response = await next();
  return applySecurityHeaders(response, isPublicHost && url.protocol === "https:");
};
