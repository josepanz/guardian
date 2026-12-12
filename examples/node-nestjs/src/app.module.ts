import { Module } from "@nestjs/common";
import { GuardianModule, jwtCredential } from "@josepanz/guardian-nestjs";
import { OrdersController } from "./orders.controller.js";

const issuer = process.env.GUARDIAN_ISSUER ?? "http://localhost:3000";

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
          allowInsecureHttp: issuer.startsWith("http://"),
        }),
      ],
    }),
  ],
  controllers: [OrdersController],
})
export class AppModule {}
