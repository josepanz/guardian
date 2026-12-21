// API de administración de clientes OAuth del tenant (capa `api`: solo HTTP). Cada ruta declara
// `@RequirePermissions`. El secreto de un cliente confidencial viaja UNA vez (alta o rotación) y
// ninguna lectura lo devuelve. Crear, cambiar y rotar credenciales exigen step-up.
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
import {
  AdminOAuthClientsService,
  type ClientResourcePermissionsView,
  type IssuedClientSecret,
  type OAuthClientView,
} from "../../modules/admin/admin-oauth-clients.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import { IncludeDeletedQuery } from "./admin-dto";
import {
  AddJwkDto,
  CreateOAuthClientDto,
  GraceDto,
  StatusDto,
  UpdateOAuthClientDto,
} from "./admin-gaps-dto";

const STEP_UP_MAX_AGE_SECONDS = 900;
const STEP_UP = { acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS } as const;

@Controller("v1/admin/tenants/:tenantId/clients")
export class AdminOAuthClientsController {
  constructor(
    private readonly clients: AdminOAuthClientsService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("clients:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<OAuthClientView>> {
    return this.clients.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  /** Alta: el secreto (confidencial con `client_secret_*`) viaja solo en esta respuesta. */
  @Post()
  @RequirePermissions("clients:create")
  @StepUp(STEP_UP)
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateOAuthClientDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<unknown> {
    res.status(201);
    const { client, secret } = await this.clients.create(admin, dto);
    return secret === undefined ? client : { ...client, secret: secret.secret };
  }

  /**
   * Reglas de validación que dependen del entorno, para que la consola use la MISMA que el servidor
   * (espejo de `oauth-client-rules`): hoy solo si es producción (en producción un cliente web no
   * acepta `http` a loopback). Va antes de `:clientId` para no ser tomada como un id.
   */
  @Get("rules")
  @RequirePermissions("clients:read")
  rules(): { production: boolean } {
    return this.clients.rules();
  }

  @Get(":clientId")
  @RequirePermissions("clients:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
  ): Promise<OAuthClientView> {
    return this.clients.get(admin.tenantId, clientId);
  }

  /** Permisos de recursos asignados al cliente (solo lectura; se editan desde el recurso). */
  @Get(":clientId/resource-permissions")
  @RequirePermissions("clients:read")
  resourcePermissions(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
  ): Promise<readonly ClientResourcePermissionsView[]> {
    return this.clients.resourcePermissions(admin.tenantId, clientId);
  }

  @Patch(":clientId")
  @RequirePermissions("clients:update")
  @StepUp(STEP_UP)
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Body() dto: UpdateOAuthClientDto,
  ): Promise<OAuthClientView> {
    return this.clients.update(admin, clientId, dto);
  }

  @Patch(":clientId/status")
  @RequirePermissions("clients:update")
  setStatus(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Body() dto: StatusDto,
  ): Promise<OAuthClientView> {
    return this.clients.setStatus(admin, clientId, dto.status);
  }

  /** Borrado lógico: revoca secretos, claves y refresh tokens del cliente. */
  @Delete(":clientId")
  @HttpCode(204)
  @RequirePermissions("clients:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
  ): Promise<void> {
    return this.clients.remove(admin, clientId);
  }

  /** Restaura un cliente borrado: vuelve `suspended` y sin credenciales (hay que emitir nuevas). */
  @Post(":clientId/restore")
  @HttpCode(200)
  @RequirePermissions("clients:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
  ): Promise<OAuthClientView> {
    return this.clients.restore(admin, clientId);
  }

  /** Rota el secreto; el nuevo viaja solo en esta respuesta y el anterior vale hasta la gracia. */
  @Post(":clientId/secret")
  @HttpCode(200)
  @RequirePermissions("clients:update")
  @StepUp(STEP_UP)
  async rotateSecret(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Body() dto: GraceDto,
  ): Promise<OAuthClientView & { secret: string }> {
    const { client, secret }: { client: OAuthClientView; secret: IssuedClientSecret } =
      await this.clients.rotateSecret(admin, clientId, dto.graceSeconds ?? 0);
    return { ...client, secret: secret.secret };
  }

  @Post(":clientId/jwks")
  @RequirePermissions("clients:update")
  @StepUp(STEP_UP)
  async addJwk(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Body() dto: AddJwkDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<OAuthClientView & { kid: string }> {
    res.status(201);
    const { client, kid } = await this.clients.addJwk(admin, clientId, dto.publicJwk);
    return { ...client, kid };
  }

  /** Retira una clave: revocada ya, o con gracia (`graceSeconds`) para rotar sin corte. */
  @Post(":clientId/jwks/:kid/retire")
  @HttpCode(200)
  @RequirePermissions("clients:update")
  retireJwk(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Param("kid") kid: string,
    @Body() dto: GraceDto,
  ): Promise<OAuthClientView> {
    return this.clients.retireJwk(admin, clientId, kid, dto.graceSeconds ?? 0);
  }
}
