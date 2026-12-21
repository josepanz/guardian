import { describe, expect, it } from "vitest";
import { targetFor } from "./navigation";
import { interactionIdFrom, resolveRoute } from "./router";

describe("router", () => {
  it("resuelve las rutas conocidas y manda el resto al error genérico", () => {
    expect(resolveRoute("/login")).toBe("login");
    expect(resolveRoute("/")).toBe("login");
    expect(resolveRoute("/consent/")).toBe("consent");
    for (const r of ["reset", "register", "mfa", "stepup", "logout", "error", "device"] as const)
      expect(resolveRoute(`/${r}`)).toBe(r);
    expect(resolveRoute("/mfa/enroll")).toBe("mfa-enroll");
    for (const bad of ["/admin", "/__proto__", "/constructor", "/login/../x"])
      expect(resolveRoute(bad)).toBe("error");
  });

  it("valida el interaction_id opaco", () => {
    expect(interactionIdFrom("?interaction_id=abcDEF0123456789_-xyz")).toBe(
      "abcDEF0123456789_-xyz",
    );
    for (const bad of [
      "",
      "?interaction_id=corto",
      "?interaction_id=<script>alert(1)</script>",
      `?interaction_id=${"a".repeat(200)}`,
    ]) {
      expect(interactionIdFrom(bad)).toBeUndefined();
    }
  });
});

describe("navegación de salida", () => {
  it("resume solo va a la ruta del servidor en el mismo origen", () => {
    expect(
      targetFor({
        next: "resume",
        resumeUrl: "http://localhost:3000/oauth2/authorize/resume?interaction_id=a",
      }),
    ).toBe("/oauth2/authorize/resume?interaction_id=a");
    expect(
      targetFor({ next: "resume", resumeUrl: "https://evil.example.com/otra?x=1" }),
    ).toBeUndefined();
    expect(targetFor({ next: "resume", resumeUrl: "javascript:alert(1)" })).toBeUndefined();
  });
  it("redirect solo a http(s) o a un esquema propio de dominio inverso (app nativa)", () => {
    expect(
      targetFor({ next: "redirect", redirectUrl: "com.example.app:/cb?error=access_denied" }),
    ).toBe("com.example.app:/cb?error=access_denied");
    for (const bad of [
      "myapp:/cb",
      "data:text/html,x",
      "file:///etc/passwd",
      "intent://x/",
      "chrome.example.app:/cb",
      "vbscript:x",
    ]) {
      expect(targetFor({ next: "redirect", redirectUrl: bad })).toBeUndefined();
    }
    expect(
      targetFor({
        next: "redirect",
        redirectUrl: "https://app.example.com/cb?error=access_denied",
      }),
    ).toBe("https://app.example.com/cb?error=access_denied");
    expect(targetFor({ next: "redirect", redirectUrl: "javascript:alert(1)" })).toBeUndefined();
    expect(targetFor({ next: "consent" })).toBeUndefined();
  });
});
