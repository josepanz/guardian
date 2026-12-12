import { Module } from "@nestjs/common";
import {
  GuardianModule,
  RemoteCredentialClient,
  jwtCredential,
  remoteApiKeyCredential,
} from "@josepanz/guardian-nestjs";
import { OrdersController } from "./orders.controller.js";

const issuer = process.env.GUARDIAN_ISSUER ?? "http://localhost:3000";
const insecure = issuer.startsWith("http://"); // solo desarrollo local; en producción, https

// API key GAK-1: se verifica en el auth-server (`POST /v1/credentials/verify`). Este servicio se
// autentica con un API Client propio que tiene el scope `credentials:verify`.
const apiKeys = new RemoteCredentialClient({
  verifyUrl: `${issuer}/v1/credentials/verify`,
  validatorAuth: {
    authorization: `Basic ${Buffer.from(
      `${process.env.GUARDIAN_VALIDATOR_ID ?? ""}:${process.env.GUARDIAN_VALIDATOR_SECRET ?? ""}`,
    ).toString("base64")}`,
  },
  allowInsecureHttp: insecure,
});

@Module({
  imports: [
    GuardianModule.forRoot({
      // Fallo cerrado: el guard es global; toda ruta declara @Public() o una exigencia de acceso.
      credentials: [
        jwtCredential({
          jwksUri: `${issuer}/.well-known/jwks.json`,
          issuer,
          audience: process.env.GUARDIAN_AUDIENCE ?? `${issuer}/v1/client`,
          // Solo para desarrollo local con http://localhost; en producción, https.
          allowInsecureHttp: insecure,
        }),
        remoteApiKeyCredential(apiKeys, { prefix: process.env.GUARDIAN_API_KEY_PREFIX ?? "gdn" }),
      ],
    }),
  ],
  controllers: [OrdersController],
})
export class AppModule {}
