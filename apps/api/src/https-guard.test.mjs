import { describe, expect, test } from "bun:test";
import worker from "./index.ts";
import { enforceWorkersDevHttps } from "./https-guard.ts";

describe("workers.dev HTTPS enforcement", () => {
  test("redirects plain HTTP GET and HEAD requests on *.workers.dev to HTTPS with 301", async () => {
    for (const method of ["GET", "HEAD"]) {
      for (const path of ["/", "/index.html", "/api/health", "/api/v1/memos?limit=10"]) {
        let called = false;
        const response = await enforceWorkersDevHttps(
          new Request(`http://edgeever.slowie.workers.dev${path}`, { method }),
          async () => {
            called = true;
            return new Response("ok");
          },
        );
        expect(called).toBe(false);
        expect(response.status).toBe(301);
        expect(response.headers.get("Location")).toBe(`https://edgeever.slowie.workers.dev${path}`);
      }
    }
  });

  test("rejects plain HTTP non-GET/HEAD requests on *.workers.dev with 403", async () => {
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      let called = false;
      const response = await enforceWorkersDevHttps(
        new Request("http://edgeever.slowie.workers.dev/api/v1/auth/login", {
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
  });

  test("allows HTTPS requests on *.workers.dev and adds HSTS header", async () => {
    const response = await enforceWorkersDevHttps(
      new Request("https://edgeever.slowie.workers.dev/api/health"),
      async () => Response.json({ ok: true }),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("Strict-Transport-Security")).toBe(
      "max-age=31536000; includeSubDomains",
    );
    expect(await response.json()).toEqual({ ok: true });
  });

  test("leaves non-workers.dev hosts untouched (localhost, LAN, custom domains)", async () => {
    for (const url of [
      "http://localhost:8787/api/health",
      "http://127.0.0.1:8787/",
      "http://192.168.1.10:3000/api/v1/memos",
      "http://edgeever.internal/api/v1/memos",
      "http://notes.example/api/health",
    ]) {
      const original = new Response("ok");
      const response = await enforceWorkersDevHttps(
        new Request(url, { method: "POST" }),
        async () => original,
      );
      expect(response).toBe(original);
    }
  });

  test("worker.fetch enforces HTTPS on *.workers.dev before touching assets or storage", async () => {
    const getRes = await worker.fetch(
      new Request("http://edgeever.slowie.workers.dev/"),
      {},
      {},
    );
    expect(getRes.status).toBe(301);
    expect(getRes.headers.get("Location")).toBe("https://edgeever.slowie.workers.dev/");

    const postRes = await worker.fetch(
      new Request("http://edgeever.slowie.workers.dev/api/v1/memos", { method: "POST" }),
      {},
      {},
    );
    expect(postRes.status).toBe(403);

    const httpsRes = await worker.fetch(
      new Request("https://edgeever.slowie.workers.dev/"),
      { ASSETS: { fetch: async () => new Response("<html></html>") } },
      {},
    );
    expect(httpsRes.status).toBe(200);
    expect(httpsRes.headers.get("Strict-Transport-Security")).toBe(
      "max-age=31536000; includeSubDomains",
    );
  });
});
