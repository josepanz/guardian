// Módulo global de configuración. Patrón: provider por token — se inyecta `APP_CONFIG` ya validado;
// los tests lo reemplazan con `parseEnv({...})` sin tocar el entorno del proceso.
import { Global, Module } from "@nestjs/common";
import { APP_CONFIG } from "./app-config";
import { loadAppConfig } from "./load-config";

@Global()
@Module({
  providers: [{ provide: APP_CONFIG, useFactory: loadAppConfig }],
  exports: [APP_CONFIG],
})
export class ConfigModule {}
