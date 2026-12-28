const HSTS_HEADER_VALUE = "max-age=31536000; includeSubDomains";

/**
 * Enforces HTTPS for `*.workers.dev` deployments, which have no Cloudflare zone
 * SSL/TLS settings page.
 *
 * - Plain HTTP GET/HEAD requests receive a 301 redirect to HTTPS.
 * - Plain HTTP non-GET/HEAD requests receive 403 so credentials and payloads are
 *   never accepted over cleartext HTTP.
 * - HTTPS responses on `*.workers.dev` include HSTS so browsers upgrade future
 *   navigations before sending cleartext requests.
 */
export const enforceWorkersDevHttps = async (
  request: Request,
  next: () => Promise<Response>,
): Promise<Response> => {
  const url = new URL(request.url);
  if (!url.hostname.toLowerCase().endsWith(".workers.dev")) {
    return next();
  }

  if (url.protocol !== "https:") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("HTTPS required\n", {
        status: 403,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }
    url.protocol = "https:";
    return Response.redirect(url.toString(), 301);
  }

  const response = await next();
  if (response.status === 101 || (response as Response & { webSocket?: unknown }).webSocket) {
    return response;
  }
  if (response.headers.has("Strict-Transport-Security")) {
    return response;
  }

  const headers = new Headers(response.headers);
  headers.set("Strict-Transport-Security", HSTS_HEADER_VALUE);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
};
