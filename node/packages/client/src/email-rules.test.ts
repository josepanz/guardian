import { describe, expect, it } from "vitest";
import { basic } from "./strategies.js";
import { createEmailRulesClient } from "./email-rules.js";

const json = (body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });

describe("createEmailRulesClient", () => {
  it("consulta con la autenticación M2M configurada y respeta la decisión", async () => {
    const seen: { url: string; auth: string | null; body: string }[] = [];
    const client = createEmailRulesClient({
      connection: {
        baseUrl: "https://guardian.example.com",
        auth: basic("sistema-a", "s3cret"),
        fetch: (url, init) => {
          seen.push({
            url,
            auth: new Headers(init?.headers).get("authorization"),
            body: new TextDecoder().decode(init?.body as Uint8Array),
          });
          return Promise.resolve(json({ decision: "deny", reason: "default", version: 3 }));
        },
      },
    });
    const r = await client.evaluate("alta-usuarios", "ana@example.org");
    expect(r).toMatchObject({ decision: "deny", allowed: false, version: 3 });
    expect(seen[0]?.url).toBe("https://guardian.example.com/v1/email-rules/evaluate");
    expect(seen[0]?.auth).toMatch(/^Basic /);
    expect(JSON.parse(seen[0]?.body ?? "{}")).toEqual({
      ruleset: "alta-usuarios",
      email: "ana@example.org",
    });
  });

  it("modo shadow: no bloquea aunque el servicio diga deny", async () => {
    const client = createEmailRulesClient({
      mode: "shadow",
      connection: {
        baseUrl: "https://guardian.example.com",
        auth: basic("a", "b"),
        fetch: () => Promise.resolve(json({ decision: "deny", reason: "rule", version: 1 })),
      },
    });
    expect((await client.evaluate("alta", "x@example.com")).allowed).toBe(true);
  });

  it("expone matchedBy y canonicalEmail del servicio (opcionales)", async () => {
    const client = createEmailRulesClient({
      connection: {
        baseUrl: "https://guardian.example.com",
        auth: basic("a", "b"),
        fetch: () =>
          Promise.resolve(
            json({
              decision: "deny",
              reason: "alias-not-allowed",
              matchedBy: "alias-policy",
              canonicalEmail: "x@example.com",
              version: 2,
            }),
          ),
      },
    });
    expect(await client.evaluate("alta", "x+1@example.com")).toMatchObject({
      allowed: false,
      matchedBy: "alias-policy",
      canonicalEmail: "x@example.com",
    });
  });
});
