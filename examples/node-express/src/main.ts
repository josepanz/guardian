// Ejemplo mínimo: API Express con los middlewares de guardian. Las variables de entorno se leen
// acá (las librerías de guardian no leen `process.env`).
import express from "express";
import {
  createGuardian,
  currentPrincipal,
  grsRawBodyMiddleware,
  jwtCredential,
  rawBodySaver,
} from "@josepanz/guardian-express";
import { captcha } from "@josepanz/guardian-express/captcha";

const issuer = process.env.GUARDIAN_ISSUER ?? "http://localhost:3000";

const guardian = createGuardian({
  credentials: [
    jwtCredential({
      jwksUri: `${issuer}/.well-known/jwks.json`,
      issuer,
      audience: process.env.GUARDIAN_AUDIENCE ?? `${issuer}/v1/client`,
      allowInsecureHttp: issuer.startsWith("http://"), // solo desarrollo local
    }),
  ],
});

const app = express();
// Cuerpo crudo para GRS-1: antes de los parsers (multipart/binario) y `verify` en JSON/urlencoded.
app.use(grsRawBodyMiddleware({ limitBytes: 1_048_576 }));
app.use(express.json({ verify: rawBodySaver }));

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.get("/orders", guardian.requirePermissions("orders:read"), (req, res) => {
  res.json({ subject: currentPrincipal(req).subject });
});

// Usuario con permiso O cliente máquina con scope.
app.get(
  "/reports",
  guardian.anyOf({ permissions: ["reports:read"] }, { scopes: ["reports:read"] }),
  (req, res) => {
    res.json({ kind: currentPrincipal(req).kind });
  },
);

// Step-up (RFC 9470): 401 con WWW-Authenticate si el token no tiene MFA reciente.
app.post("/orders/refund", guardian.requireAcr("urn:guardian:acr:2", 900), (_req, res) => {
  res.json({ ok: true });
});

// Formulario público protegido por captcha (siteverify del auth-server).
app.post(
  "/contact",
  captcha({
    siteverifyUrl: `${issuer}/captcha/v1/siteverify`,
    secret: process.env.CAPTCHA_SECRET ?? "",
    allowInsecureHttp: issuer.startsWith("http://"),
  }),
  (_req, res) => {
    res.status(202).end();
  },
);

app.listen(Number(process.env.PORT ?? 4001));
