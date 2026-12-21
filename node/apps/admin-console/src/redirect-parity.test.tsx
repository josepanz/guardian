// Espejo de validación de redirect URIs (19b/20e): la consola aplica la MISMA regla que el servidor.
// Las tablas de abajo son las de `auth-server/src/common/oauth/redirect-uri.spec.ts` (nativos) y las
// reglas de `oauth-client-rules` (web, que dependen de producción). La bandera la da el servidor.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { redirectProblem } from "./pages/redirect-rules";
import { mount, page } from "./test/harness";

describe("nativos: mismos casos que el servidor", () => {
  it.each([
    "com.example.app:/callback",
    "com.example.app:/cb?x=1",
    "com.example.app://callback",
    "org.example.my-app+beta:/cb",
    "https://app.example.com/cb",
    "http://127.0.0.1/callback",
    "http://127.0.0.1:65535/cb",
    "http://[::1]:51234/callback",
    "http://127.0.0.1",
  ])("acepta %s", (uri) => {
    expect(redirectProblem(uri, "native")).toBeUndefined();
  });

  it.each<[string, string]>([
    ["javascript:alert(1)", "scheme.denied"],
    ["JavaScript:alert(1)", "scheme.denied"],
    ["blob:https://x.example.com/uuid", "scheme.denied"],
    ["intent://scan/#Intent;scheme=zxing;end", "fragment"],
    ["chrome.example.app:/cb", "scheme.denied"],
    ["ftp://files.example.com/cb", "scheme.denied"],
    ["myapp:/callback", "scheme.noDomain"],
    ["com..example:/cb", "scheme.noDomain"],
    ["com.example.:/cb", "scheme.noDomain"],
    ["1com.example.app:/cb", "scheme.noDomain"],
    ["com.exam_ple.app:/cb", "scheme.noDomain"],
    ["com.example.APP:/callback", "scheme.uppercase"],
    ["HTTPS://app.example.com/cb", "scheme.uppercase"],
    ["com.example.app:callback", "scheme.noPath"],
    ["com.example.app:", "scheme.noPath"],
    ["https://app.example.com/cb#frag", "fragment"],
    ["com.example.app://user:pw@host/cb", "userinfo"],
    ["https://u:p@app.example.com/cb", "userinfo"],
    ["com.example.app:/*", "malformed"],
    ["com.example.app:/a b", "malformed"],
    ["com.example.app:/a\\b", "malformed"],
    ["com.example.app:/a\u0001b", "malformed"],
    ["", "malformed"],
    ["/relativa", "malformed"],
    ["http://LOCALHOST:8080/cb", "loopback.localhost"],
    ["http://127.0.0.1:0/cb", "loopback.port"],
    ["http://127.0.0.1:65536/cb", "loopback.port"],
    ["http://127.0.0.1:080/cb", "loopback.port"],
    ["http://127.1/cb", "loopback.notIp"],
    ["http://127.0.0.2/cb", "loopback.notIp"],
    ["http://[0:0:0:0:0:0:0:1]/cb", "loopback.notIp"],
    ["http://app.example.com/cb", "loopback.notIp"],
    ["http://u:p@127.0.0.1/cb", "userinfo"],
    ["http://u:p@localhost/cb", "loopback.localhost"],
    ["http://127.0.0.1/cb#x", "fragment"],
    [`com.example.app:/${"a".repeat(2100)}`, "malformed"],
  ])("rechaza %s (%s)", (uri, reason) => {
    expect(redirectProblem(uri, "native")).toBe(reason);
  });

  it("los nativos no dependen del entorno", () => {
    expect(redirectProblem("http://127.0.0.1:8080/cb", "native", true)).toBeUndefined();
    expect(redirectProblem("http://127.0.0.1:8080/cb", "native", false)).toBeUndefined();
  });
});

describe("web: http a loopback solo fuera de producción", () => {
  it.each(["http://localhost:5173/cb", "http://127.0.0.1/cb", "http://[::1]:3000/cb"])(
    "%s",
    (uri) => {
      expect(redirectProblem(uri, "web", false)).toBeUndefined();
      expect(redirectProblem(uri, "web", true)).toBe("web.scheme");
      expect(redirectProblem(uri, "web")).toBe("web.scheme"); // por defecto: producción
    },
  );

  it("https vale en ambos entornos; http a un host real, nunca", () => {
    expect(redirectProblem("https://app.example.com/cb", "web", true)).toBeUndefined();
    expect(redirectProblem("https://app.example.com/cb", "web", false)).toBeUndefined();
    expect(redirectProblem("http://app.example.com/cb", "web", false)).toBe("web.scheme");
    expect(redirectProblem("com.example.app:/cb", "web", false)).toBe("web.scheme");
    expect(redirectProblem("https://app.example.com/cb#f", "web", false)).toBe("fragment");
    expect(redirectProblem("https://u:p@app.example.com/cb", "web", false)).toBe("userinfo");
    expect(redirectProblem("https://*.example.com/cb", "web", false)).toBe("malformed");
  });
});

describe("formulario: la bandera viene del servidor", () => {
  const T = "/v1/admin/tenants/t-demo";
  const run = async (production: boolean): Promise<void> => {
    const user = userEvent.setup();
    mount("/oauth-clients", (c) => {
      if (c.method === "GET" && c.path === `${T}/clients/rules`) {
        return { status: 200, body: { production } };
      }
      return c.method === "GET" ? page([]) : undefined;
    });
    await user.type(
      await screen.findByLabelText("Redirect URIs (una por línea)"),
      "http://localhost:5173/cb",
    );
  };

  it("en producción marca http a localhost", async () => {
    await run(true);
    expect(await screen.findByText(/una app web usa https/)).toBeInTheDocument();
  });

  it("fuera de producción lo acepta (como el servidor)", async () => {
    await run(false);
    await waitFor(() => {
      expect(screen.queryByText(/una app web usa https/)).not.toBeInTheDocument();
    });
  });
});
