// Marca de ruta pública (anti-BFLA). Patrón: metadata declarativa — toda ruta declara
// `@Public()` o `@RequirePermissions(...)`; un test e2e recorre las rutas y falla si falta.
import { SetMetadata } from "@nestjs/common";

export const IS_PUBLIC_KEY = "guardian:isPublic";
export const Public = (): MethodDecorator & ClassDecorator => SetMetadata(IS_PUBLIC_KEY, true);
