// IdP OIDC falso en proceso para los tests (jose): endpoint de token (verifica PKCE S256, secreto
// del cliente y redirect_uri) y JWKS. Permite emitir `id_token` válidos y variantes rotas para los
// casos negativos (nonce, aud, iss, expirado, otra clave, alg none).
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { pkceS256Verify } from "@josepanz/guardian-core";
import { SignJWT, exportJWK, generateKeyPair, type JWK } from "jose";

export interface IdpCode {
  readonly sub: string;
  readonly email?: string;
  readonly emailVerified?: boolean;
  /** Claim `name`; `null` lo omite (por defecto lleva uno: el login no pasa por el aviso de nombre faltante). */
  readonly name?: string | null;
  /** `amr` que el IdP declara en el id_token (RFC 8176). */
  readonly amr?: readonly string[];
  readonly nonce: string;
  readonly challenge: string;
  readonly redirectUri: string;
  readonly tamper?:
    "aud" | "iss" | "nonce" | "expired" | "other-key" | "none" | "no-id-token" | "bad-secret";
}

export interface FakeIdp {
  readonly issuer: string;
  readonly hostPort: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly jwk: JWK;
  readonly tokenRequests: URLSearchParams[];
  issueCode(code: string, spec: IdpCode): void;
  close(): Promise<void>;
}

export async function startFakeIdp(clock: () => number): Promise<FakeIdp> {
  const clientId = "guardian-fed";
  const clientSecret = "idp-client-secret-0001";
  const { privateKey, publicKey } = await generateKeyPair("ES256");
  const other = await generateKeyPair("ES256");
  const jwk = { ...(await exportJWK(publicKey)), kid: "idp-1", alg: "ES256", use: "sig" };
  const codes = new Map<string, IdpCode>();
  const tokenRequests: URLSearchParams[] = [];
  let issuer = "";

  async function idToken(spec: IdpCode): Promise<string> {
    const now = clock();
    const claims: Record<string, unknown> = {
      sub: spec.sub,
      ...(spec.name === null ? {} : { name: spec.name ?? "Usuario Federado" }),
      nonce: spec.tamper === "nonce" ? "otro-nonce" : spec.nonce,
      ...(spec.email === undefined ? {} : { email: spec.email }),
      ...(spec.emailVerified === undefined ? {} : { email_verified: spec.emailVerified }),
      ...(spec.amr === undefined ? {} : { amr: spec.amr }),
    };
    const jwt = new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", kid: "idp-1", typ: "JWT" })
      .setIssuer(spec.tamper === "iss" ? "https://evil.example.org" : issuer)
      .setAudience(spec.tamper === "aud" ? "otro-cliente" : clientId)
      .setIssuedAt(now)
      .setExpirationTime(spec.tamper === "expired" ? now - 3600 : now + 300);
    if (spec.tamper === "none") {
      const header = Buffer.from('{"alg":"none","typ":"JWT"}').toString("base64url");
      const payload = Buffer.from(
        JSON.stringify({ ...claims, iss: issuer, aud: clientId, iat: now, exp: now + 300 }),
      ).toString("base64url");
      return `${header}.${payload}.`;
    }
    return jwt.sign(spec.tamper === "other-key" ? other.privateKey : privateKey);
  }

  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    if (req.method === "GET" && url.pathname === "/jwks") {
      res
        .writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ keys: [jwk] }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/token") {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
        tokenRequests.push(form);
        const spec = codes.get(form.get("code") ?? "");
        const valid =
          spec !== undefined &&
          form.get("grant_type") === "authorization_code" &&
          form.get("client_id") === clientId &&
          form.get("client_secret") === (spec.tamper === "bad-secret" ? "x" : clientSecret) &&
          form.get("redirect_uri") === spec.redirectUri &&
          pkceS256Verify(form.get("code_verifier") ?? "", spec.challenge);
        if (spec === undefined || !valid) {
          res
            .writeHead(400, { "Content-Type": "application/json" })
            .end('{"error":"invalid_grant"}');
          return;
        }
        codes.delete(form.get("code") ?? ""); // un solo uso, como un IdP real
        void (async () => {
          const body =
            spec.tamper === "no-id-token"
              ? { access_token: "x" }
              : { access_token: "x", token_type: "Bearer", id_token: await idToken(spec) };
          res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(body));
        })();
      });
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const hostPort = `127.0.0.1:${String((server.address() as AddressInfo).port)}`;
  issuer = `http://${hostPort}`;
  return {
    issuer,
    hostPort,
    clientId,
    clientSecret,
    jwk,
    tokenRequests,
    issueCode: (code, spec) => {
      codes.set(code, spec);
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
        server.closeAllConnections();
      }),
  };
}
