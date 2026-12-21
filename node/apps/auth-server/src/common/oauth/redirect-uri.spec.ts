import {
  DENIED_NATIVE_SCHEMES,
  nativeRedirectRejection,
  isPrivateSchemeUri,
  redirectUriMatches,
} from "./redirect-uri";

describe("redirect URI de cliente nativo (RFC 8252)", () => {
  it.each([
    "com.example.app:/callback",
    "com.example.app:/oauth2redirect",
    "com.example.app:/cb?x=1",
    "com.example.app://callback",
    "org.example.my-app+beta:/cb",
    "https://app.example.com/cb",
    "https://app.example.com/.well-known/app-link",
    "http://127.0.0.1/callback",
    "http://127.0.0.1:8080/callback",
    "http://127.0.0.1:65535/cb",
    "http://[::1]/callback",
    "http://[::1]:51234/callback",
    "http://127.0.0.1",
    "http://127.0.0.1:8000",
  ])("acepta %s", (uri) => {
    expect(nativeRedirectRejection(uri)).toBeNull();
  });

  it.each<[string, string]>([
    ["javascript:alert(1)", "scheme.denied"],
    ["JavaScript:alert(1)", "scheme.denied"],
    ["vbscript:msgbox(1)", "scheme.denied"],
    ["data:text/html,<b>x</b>", "scheme.denied"],
    ["file:///etc/passwd", "scheme.denied"],
    ["about:blank", "scheme.denied"],
    ["blob:https://x.example.com/uuid", "scheme.denied"],
    ["intent://scan/", "scheme.denied"],
    ["intent://scan/#Intent;scheme=zxing;end", "fragment"],
    ["chrome://settings", "scheme.denied"],
    ["chrome.example.app:/cb", "scheme.denied"],
    ["ftp://files.example.com/cb", "scheme.denied"],
    ["myapp:/callback", "scheme.noDomain"],
    ["app:/callback", "scheme.noDomain"],
    ["com..example:/cb", "scheme.noDomain"],
    ["com.example.:/cb", "scheme.noDomain"],
    [".com.example:/cb", "scheme.noDomain"],
    ["1com.example.app:/cb", "scheme.noDomain"],
    ["com.exam_ple.app:/cb", "scheme.noDomain"],
    ["Com.Example.App:/callback", "scheme.uppercase"],
    ["com.example.APP:/callback", "scheme.uppercase"],
    ["HTTPS://app.example.com/cb", "scheme.uppercase"],
    ["com.example.app:callback", "scheme.noPath"],
    ["com.example.app:", "scheme.noPath"],
    ["com.example.app:/cb#frag", "fragment"],
    ["https://app.example.com/cb#frag", "fragment"],
    ["com.example.app://user:pw@host/cb", "userinfo"],
    ["https://u:p@app.example.com/cb", "userinfo"],
    ["com.example.app:/*", "malformed"],
    ["com.example.app:/a b", "malformed"],
    ["com.example.app:/a\\b", "malformed"],
    ["com.example.app:/a\u0001b", "malformed"],
    ["", "malformed"],
    ["/relativa", "malformed"],
    ["http://localhost/cb", "loopback.localhost"],
    ["http://localhost:8080/cb", "loopback.localhost"],
    ["http://LOCALHOST:8080/cb", "loopback.localhost"],
    ["http://127.0.0.1:0/cb", "loopback.port"],
    ["http://127.0.0.1:65536/cb", "loopback.port"],
    ["http://127.0.0.1:080/cb", "loopback.port"],
    ["http://127.1/cb", "loopback.notIp"],
    ["http://127.0.0.2/cb", "loopback.notIp"],
    ["http://[0:0:0:0:0:0:0:1]/cb", "loopback.notIp"],
    ["http://app.example.com/cb", "loopback.notIp"],
    ["http://u:p@127.0.0.1/cb", "userinfo"],
    ["http://127.0.0.1/cb#x", "fragment"],
    [`com.example.app:/${"a".repeat(2100)}`, "malformed"],
  ])("rechaza %s (%s)", (uri, reason) => {
    expect(nativeRedirectRejection(uri)).toBe(reason);
  });

  it("la lista de esquemas denegados no incluye nada válido y cubre lo peligroso", () => {
    for (const s of [
      "javascript",
      "data",
      "file",
      "vbscript",
      "about",
      "blob",
      "intent",
      "chrome",
    ]) {
      expect(DENIED_NATIVE_SCHEMES).toContain(s);
    }
  });

  it("distingue esquema propio de http(s)", () => {
    expect(isPrivateSchemeUri("com.example.app:/cb")).toBe(true);
    expect(isPrivateSchemeUri("https://app.example.com/cb")).toBe(false);
    expect(isPrivateSchemeUri("http://127.0.0.1/cb")).toBe(false);
  });
});

describe("comparación de redirect URI", () => {
  const registered = [
    "com.example.app:/callback",
    "https://app.example.com/cb",
    "http://127.0.0.1/cb",
    "http://[::1]:9/cb?a=1",
  ];

  it("web: exacta, el loopback no ignora el puerto", () => {
    expect(redirectUriMatches("web", registered, "com.example.app:/callback")).toBe(true);
    expect(redirectUriMatches("web", registered, "http://127.0.0.1/cb")).toBe(true);
    expect(redirectUriMatches("web", registered, "http://127.0.0.1:5000/cb")).toBe(false);
    expect(redirectUriMatches("web", registered, "http://[::1]:5/cb?a=1")).toBe(false);
  });

  it("nativo: ignora el puerto solo del loopback IP", () => {
    expect(redirectUriMatches("native", registered, "http://127.0.0.1:5000/cb")).toBe(true);
    expect(redirectUriMatches("native", registered, "http://127.0.0.1:65535/cb")).toBe(true);
    expect(redirectUriMatches("native", registered, "http://[::1]:5/cb?a=1")).toBe(true);
  });

  it("nativo: el host, el path y la query deben coincidir", () => {
    expect(redirectUriMatches("native", registered, "http://[::1]:5/cb")).toBe(false);
    expect(redirectUriMatches("native", registered, "http://[::1]:5/cb?a=2")).toBe(false);
    expect(redirectUriMatches("native", registered, "http://127.0.0.1:5000/other")).toBe(false);
    expect(redirectUriMatches("native", registered, "http://127.0.0.1:5000/cb/x")).toBe(false);
    expect(redirectUriMatches("native", registered, "http://[::1]:5000/other")).toBe(false);
    expect(redirectUriMatches("native", ["http://127.0.0.1/cb"], "http://[::1]:5/cb")).toBe(false);
  });

  it("nativo: localhost, puertos inválidos, userinfo y fragmento no coinciden", () => {
    for (const uri of [
      "http://localhost:5000/cb",
      "http://127.0.0.1:0/cb",
      "http://127.0.0.1:70000/cb",
      "http://u@127.0.0.1:5000/cb",
      "http://127.0.0.1:5000/cb#x",
      "http://127.1:5000/cb",
    ]) {
      expect(redirectUriMatches("native", registered, uri)).toBe(false);
    }
  });

  it("nativo: el esquema propio y el https siguen siendo exactos", () => {
    expect(redirectUriMatches("native", registered, "com.example.app:/other")).toBe(false);
    expect(redirectUriMatches("native", registered, "com.example.app:/callback/")).toBe(false);
    expect(redirectUriMatches("native", registered, "https://app.example.com:8443/cb")).toBe(false);
    expect(redirectUriMatches("native", registered, "https://app.example.com/cb")).toBe(true);
  });
});
