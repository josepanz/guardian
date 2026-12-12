import { describe, expect, it } from "vitest";
import { buildCsp, injectCspMeta } from "../csp";

describe("CSP de login-ui", () => {
  it("es estricta: sin unsafe-inline, unsafe-eval ni comodines", () => {
    const csp = buildCsp();
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|unsafe-hashes/);
    expect(csp).not.toMatch(/\s\*(\s|;|$)/);
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("style-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
  });

  it("se inyecta como meta en el <head> sin tocar lo demás", () => {
    const html = "<!doctype html><html><head><title>x</title></head><body></body></html>";
    const out = injectCspMeta(html);
    expect(out).toContain('<meta http-equiv="Content-Security-Policy"');
    expect(out).toContain("<title>x</title>");
    expect(out).not.toMatch(/<script(?![^>]*src=)/);
  });
});
