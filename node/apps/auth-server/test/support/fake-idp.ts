// IdP OIDC falso en proceso para los tests (jose): endpoint de token (verifica PKCE S256, secreto
// del cliente y redirect_uri) y JWKS. Permite emitir `id_token` válidos y variantes rotas para los
// casos negativos (nonce, aud, iss, expirado, otra clave, alg none).
import { verify, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { pkceS256Verify } from "@josepanz/guardian-core";
import { SignJWT, exportJWK, generateKeyPair, type JWK } from "jose";

/** Modo Sign in with Apple: el `client_secret` debe ser un JWT ES256 válido de esa Team/Key. */
export interface AppleMode {
  readonly teamId: string;
  readonly keyId: string;
  /** Clave pública P-256 que corresponde a la `.p8` configurada en la fuente. */
  readonly publicKey: KeyObject;
}

export interface IdpCode {
  readonly sub: string;
  readonly email?: string;
  readonly emailVerified?: boolean;
  /** Claim `name`; `null` lo omite (por defecto lleva uno: el login no pasa por el aviso de nombre faltante). */
  readonly name?: string | null;
  /** `amr` que el IdP declara en el id_token (RFC 8176). */
  readonly amr?: readonly string[];
  /** Audiencia del id_token (por defecto el `client_id`). */
  readonly aud?: string;
  /** `email_verified` como texto ("true"/"false"), como hace Apple. */
  readonly emailVerifiedAsText?: boolean;
  /** Claims extra del id_token (`hd`, `is_private_email`...). */
  readonly extraClaims?: Readonly<Record<string, unknown>>;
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

export async function startFakeIdp(clock: () => number, apple?: AppleMode): Promise<FakeIdp> {
  const clientId = "guardian-fed";
  const clientSecret = "idp-client-secret-0001";
  /** Valida el `client_secret` JWT de Apple: firma ES256, kid, iss, sub, aud y vigencia. */
  const appleSecretOk = (jwt: string | null): boolean => {
    try {
      return appleSecretOk0(jwt);
    } catch {
      return false; // un JWT mal formado es un secreto inválido, nunca una excepción del servidor
    }
  };
  const appleSecretOk0 = (jwt: string | null): boolean => {
    if (apple === undefined || jwt === null) return false;
    const [h, p, sig] = jwt.split(".");
    if (h === undefined || p === undefined || sig === undefined) return false;
    const header = JSON.parse(Buffer.from(h, "base64url").toString("utf8")) as Record<
      string,
      unknown
    >;
    const claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<
      string,
      unknown
    >;
    const now = clock();
    return (
      header.alg === "ES256" &&
      header.kid === apple.keyId &&
      claims.iss === apple.teamId &&
      claims.sub === clientId &&
      claims.aud === "https://appleid.apple.com" &&
      typeof claims.exp === "number" &&
      claims.exp > now &&
      claims.exp <= now + 15_552_000 &&
      verify(
        "sha256",
        Buffer.from(`${h}.${p}`),
        { key: apple.publicKey, dsaEncoding: "ieee-p1363" },
        Buffer.from(sig, "base64url"),
      )
    );
  };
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
      ...(spec.emailVerified === undefined
        ? {}
        : {
            email_verified:
              spec.emailVerifiedAsText === true ? String(spec.emailVerified) : spec.emailVerified,
          }),
      ...(spec.extraClaims ?? {}),
      ...(spec.amr === undefined ? {} : { amr: spec.amr }),
    };
    const jwt = new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", kid: "idp-1", typ: "JWT" })
      .setIssuer(spec.tamper === "iss" ? "https://evil.example.org" : issuer)
      .setAudience(spec.tamper === "aud" ? "otro-cliente" : (spec.aud ?? clientId))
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
          (apple === undefined
            ? form.get("client_secret") === (spec.tamper === "bad-secret" ? "x" : clientSecret)
            : appleSecretOk(form.get("client_secret"))) &&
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
