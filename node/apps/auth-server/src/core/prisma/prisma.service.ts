// Cliente de Prisma como provider de Nest. Patrón: adapter con ciclo de vida — conecta al
// arrancar y cierra al apagar. Las capas de módulos dependen de esta clase, no de `new PrismaClient`,
// para poder reemplazarla en tests (e2e sin base).
import { Injectable, type OnModuleDestroy, type OnModuleInit } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
import { Inject } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../config";

@Injectable()
export class PrismaService extends PrismaClient implements OnModuleInit, OnModuleDestroy {
  constructor(@Inject(APP_CONFIG) config: AppConfig) {
    super({ datasourceUrl: config.databaseUrl, log: ["warn", "error"] });
  }

  async onModuleInit(): Promise<void> {
    await this.$connect();
  }

  async onModuleDestroy(): Promise<void> {
    await this.$disconnect();
  }
}
