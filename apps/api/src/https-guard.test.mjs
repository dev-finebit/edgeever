import { describe, expect, test } from "bun:test";
import worker from "./index.ts";
import { enforceWorkersDevHttps } from "./https-guard.ts";

describe("public HTTPS enforcement and security headers", () => {
  test("redirects plain HTTP GET and HEAD requests on public hosts to HTTPS with 301", async () => {
    for (const host of ["edgeever.slowie.workers.dev", "notes.example.com"]) {
      for (const method of ["GET", "HEAD"]) {
        for (const path of ["/", "/index.html", "/api/health", "/api/v1/memos?limit=10"]) {
          let called = false;
          const response = await enforceWorkersDevHttps(
            new Request(`http://${host}${path}`, { method }),
            async () => {
              called = true;
              return new Response("ok");
            },
          );
          expect(called).toBe(false);
          expect(response.status).toBe(301);
          expect(response.headers.get("Location")).toBe(`https://${host}${path}`);
        }
      }
    }
  });

  test("rejects plain HTTP non-GET/HEAD requests on public hosts with 403", async () => {
    for (const host of ["edgeever.slowie.workers.dev", "notes.example.com"]) {
      for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
        let called = false;
        const response = await enforceWorkersDevHttps(
          new Request(`http://${host}/api/v1/auth/login`, {
            method,
            body: "{}",
          }),
          async () => {
            called = true;
            return new Response("ok");
          },
        );
        expect(called).toBe(false);
        expect(response.status).toBe(403);
        expect(await response.text()).toBe("HTTPS required\n");
      }
    }
  });

  test("allows HTTPS requests on public hosts and attaches baseline security headers", async () => {
    const response = await enforceWorkersDevHttps(
      new Request("https://notes.example.com/api/health"),
      async () => Response.json({ ok: true }),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("Strict-Transport-Security")).toBe(
      "max-age=31536000; includeSubDomains",
    );
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
    expect(response.headers.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");
    expect(response.headers.get("Permissions-Policy")).toContain("geolocation=()");
    expect(await response.json()).toEqual({ ok: true });
  });

  test("preserves stricter route-specific security headers", async () => {
    const response = await enforceWorkersDevHttps(
      new Request("https://notes.example.com/share/abc"),
      async () =>
        new Response("ok", {
          headers: {
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; sandbox",
          },
        }),
    );
    expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(response.headers.get("Content-Security-Policy")).toBe("default-src 'none'; sandbox");
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
  });

  test("does not redirect localhost, LAN, or internal hosts", async () => {
    for (const url of [
      "http://localhost:8787/api/health",
      "http://127.0.0.1:8787/",
      "http://192.168.1.10:3000/api/v1/memos",
      "http://10.0.0.5:8080/api/health",
      "http://edgeever.internal/api/v1/memos",
      "http://nas.local/api/health",
    ]) {
      const response = await enforceWorkersDevHttps(
        new Request(url, { method: "POST" }),
        async () => new Response("ok"),
      );
      expect(response.status).toBe(200);
      expect(response.headers.get("Strict-Transport-Security")).toBeNull();
      expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    }
  });

  test("worker.fetch enforces HTTPS and headers on public hosts before touching assets or storage", async () => {
    const getRes = await worker.fetch(
      new Request("http://edgeever.slowie.workers.dev/"),
      {},
      {},
    );
    expect(getRes.status).toBe(301);
    expect(getRes.headers.get("Location")).toBe("https://edgeever.slowie.workers.dev/");

    const postRes = await worker.fetch(
      new Request("http://notes.example.com/api/v1/memos", { method: "POST" }),
      {},
      {},
    );
    expect(postRes.status).toBe(403);

    const httpsRes = await worker.fetch(
      new Request("https://notes.example.com/"),
      { ASSETS: { fetch: async () => new Response("<html></html>") } },
      {},
    );
    expect(httpsRes.status).toBe(200);
    expect(httpsRes.headers.get("Strict-Transport-Security")).toBe(
      "max-age=31536000; includeSubDomains",
    );
    expect(httpsRes.headers.get("X-Frame-Options")).toBe("DENY");
    expect(httpsRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
  });
});
