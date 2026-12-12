// Ejemplo mínimo: API NestJS que acepta tokens del auth-server (JWKS remota). Configuración por
// variables de entorno LEÍDAS ACÁ (las librerías de guardian no leen `process.env`).
import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { grsRawBodyMiddleware } from "@josepanz/guardian-nestjs";
import { AppModule } from "./app.module.js";

const app = await NestFactory.create(AppModule);
// Solo necesario si la API acepta requests firmadas con GRS-1 con cuerpo no JSON (multipart, binario).
app.use(grsRawBodyMiddleware({ limitBytes: 1_048_576 }));
await app.listen(Number(process.env.PORT ?? 4000));
