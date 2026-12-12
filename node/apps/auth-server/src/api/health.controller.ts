// Health checks para el orquestador. Públicos y fuera del rate limit (las probes no deben recibir
// 429); responden solo `ok`/`unavailable` y el estado por dependencia, sin detalles internos.
import { Controller, Get, HttpCode, Res } from "@nestjs/common";
import { SkipThrottle } from "@nestjs/throttler";
import type { Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import { HealthService } from "../modules/health/health.service";

@Public()
@SkipThrottle()
@Controller("health")
export class HealthController {
  constructor(private readonly health: HealthService) {}

  @Get("live")
  @HttpCode(200)
  live(): { status: "ok" } {
    return { status: "ok" };
  }

  @Get("ready")
  async ready(
    @Res({ passthrough: true }) res: Response,
  ): Promise<{ status: "ok" | "unavailable"; checks: unknown }> {
    const report = await this.health.readiness();
    res.status(report.ready ? 200 : 503);
    res.setHeader("Cache-Control", "no-store");
    return { status: report.ready ? "ok" : "unavailable", checks: report.checks };
  }
}
