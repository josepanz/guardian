// API de administración de webhooks salientes, por tenant. Capa `api`: solo HTTP; cada ruta declara
// `@RequirePermissions`. La clave de firma viaja UNA vez (alta, rotación o restore) en `signingKey`;
// ninguna lectura la devuelve.
import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Query,
  Res,
} from "@nestjs/common";
import type { Response } from "express";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { StepUp } from "../../common/decorators/step-up.decorator";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import {
  AdminWebhooksService,
  type SigningKeyOnce,
  type WebhookView,
} from "../../modules/admin/admin-webhooks.service";
import {
  AdminWebhookDeliveriesService,
  type CatalogView,
  type DeliveryDetail,
  type DeliveryView,
} from "../../modules/admin/admin-webhook-deliveries.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import { IncludeDeletedQuery } from "./admin-dto";
import {
  CreateWebhookDto,
  UpdateWebhookDto,
  WebhookDeliveriesQuery,
  WebhookStatusDto,
} from "./admin-gaps-dto";

const STEP_UP = { acr: ACR_MFA, maxAge: 900 } as const;

@Controller("v1/admin/tenants/:tenantId/webhooks")
export class AdminWebhooksController {
  constructor(
    private readonly webhooks: AdminWebhooksService,
    private readonly visibility: AdminVisibilityService,
    private readonly deliveries: AdminWebhookDeliveriesService,
  ) {}

  @Get()
  @RequirePermissions("webhooks:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<WebhookView>> {
    return this.webhooks.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  /** Catálogo cerrado de eventos suscribibles (la consola lo usa para el selector). */
  @Get("events")
  @RequirePermissions("webhooks:read")
  catalog(): CatalogView {
    return this.deliveries.catalog();
  }

  @Post()
  @RequirePermissions("webhooks:create")
  @StepUp(STEP_UP)
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateWebhookDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<WebhookView & { signingKey: SigningKeyOnce }> {
    res.status(201);
    const { webhook, signingKey } = await this.webhooks.create(admin, dto);
    return { ...webhook, signingKey };
  }

  @Get(":webhookId")
  @RequirePermissions("webhooks:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
  ): Promise<WebhookView> {
    return this.webhooks.get(admin.tenantId, webhookId);
  }

  @Patch(":webhookId")
  @RequirePermissions("webhooks:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
    @Body() dto: UpdateWebhookDto,
  ): Promise<WebhookView> {
    return this.webhooks.update(admin, webhookId, dto);
  }

  @Patch(":webhookId/status")
  @RequirePermissions("webhooks:update")
  setStatus(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
    @Body() dto: WebhookStatusDto,
  ): Promise<WebhookView> {
    return this.webhooks.setStatus(admin, webhookId, dto.status);
  }

  /** Rota el secreto de firma: la clave nueva viaja solo en esta respuesta. */
  @Post(":webhookId/rotate-secret")
  @HttpCode(200)
  @RequirePermissions("webhooks:update")
  @StepUp(STEP_UP)
  async rotateSecret(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
  ): Promise<WebhookView & { signingKey: SigningKeyOnce }> {
    const { webhook, signingKey } = await this.webhooks.rotateSecret(admin, webhookId);
    return { ...webhook, signingKey };
  }

  @Delete(":webhookId")
  @HttpCode(204)
  @RequirePermissions("webhooks:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
  ): Promise<void> {
    return this.webhooks.remove(admin, webhookId);
  }

  /** Restaura un webhook borrado: vuelve `disabled` y con el secreto de firma rotado. */
  @Post(":webhookId/restore")
  @HttpCode(200)
  @RequirePermissions("webhooks:update")
  @StepUp(STEP_UP)
  async restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
  ): Promise<WebhookView & { signingKey: SigningKeyOnce }> {
    const { webhook, signingKey } = await this.webhooks.restore(admin, webhookId);
    return { ...webhook, signingKey };
  }

  // ------------------------------------------------------------------ entregas (oleada 18c)

  @Get(":webhookId/deliveries")
  @RequirePermissions("webhooks:read")
  listDeliveries(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
    @Query() q: WebhookDeliveriesQuery,
  ): Promise<Page<DeliveryView>> {
    return this.deliveries.list(admin.tenantId, webhookId, q);
  }

  @Get(":webhookId/deliveries/:deliveryId")
  @RequirePermissions("webhooks:read")
  getDelivery(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
    @Param("deliveryId") deliveryId: string,
  ): Promise<DeliveryDetail> {
    return this.deliveries.get(admin.tenantId, admin.tenantPublicId, webhookId, deliveryId);
  }

  /** Reentrega: una entrega nueva del mismo evento (mismo `id`). */
  @Post(":webhookId/deliveries/:deliveryId/redeliver")
  @HttpCode(202)
  @RequirePermissions("webhooks:update")
  redeliver(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
    @Param("deliveryId") deliveryId: string,
  ): Promise<DeliveryView> {
    return this.deliveries.redeliver(admin, webhookId, deliveryId);
  }

  /** Envía un evento de prueba (`webhook.test`) a este endpoint. */
  @Post(":webhookId/test")
  @HttpCode(202)
  @RequirePermissions("webhooks:update")
  sendTest(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("webhookId") webhookId: string,
  ): Promise<DeliveryView> {
    return this.deliveries.sendTest(admin, webhookId);
  }
}
