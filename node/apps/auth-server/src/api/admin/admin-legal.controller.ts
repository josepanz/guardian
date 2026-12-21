// API de administración de documentos legales versionados (términos y privacidad, oleada 19d), por
// tenant. Capa `api`: solo HTTP; cada ruta declara `@RequirePermissions`. Publicar y borrar una versión
// cambian lo que el login exige a todas las personas: piden step-up. La lista de personas que aceptaron
// exige `legal:users` y el CSV `legal:export` (además de `legal:read` por ser `legal:*` del rol admin).
import { Body, Controller, Delete, Get, HttpCode, Param, Post, Query, Res } from "@nestjs/common";
import type { Response } from "express";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { StepUp } from "../../common/decorators/step-up.decorator";
import {
  AdminLegalService,
  type LegalAcceptanceRow,
  type LegalDocumentView,
} from "../../modules/admin/admin-legal.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import { IncludeDeletedQuery, PageQuery } from "./admin-dto";
import { PublishLegalDto } from "./admin-legal-dto";

const STEP_UP = { acr: ACR_MFA, maxAge: 900 } as const;

@Controller("v1/admin/tenants/:tenantId/legal/documents")
export class AdminLegalController {
  constructor(
    private readonly legal: AdminLegalService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("legal:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<LegalDocumentView>> {
    return this.legal.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  /** Publica una versión NUEVA (las anteriores quedan); nunca edita una publicada. */
  @Post()
  @RequirePermissions("legal:create")
  @StepUp(STEP_UP)
  async publish(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: PublishLegalDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<LegalDocumentView> {
    res.status(201);
    return this.legal.publish(admin, dto);
  }

  @Get(":documentId")
  @RequirePermissions("legal:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("documentId") documentId: string,
  ): Promise<LegalDocumentView> {
    return this.legal.get(admin.tenantId, documentId);
  }

  @Delete(":documentId")
  @HttpCode(204)
  @RequirePermissions("legal:delete")
  @StepUp(STEP_UP)
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("documentId") documentId: string,
  ): Promise<void> {
    return this.legal.remove(admin, documentId);
  }

  @Post(":documentId/restore")
  @HttpCode(200)
  @RequirePermissions("legal:delete")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("documentId") documentId: string,
  ): Promise<LegalDocumentView> {
    return this.legal.restore(admin, documentId);
  }

  /** Personas que aceptaron esta versión (identidades: permiso propio `legal:users`). */
  @Get(":documentId/acceptances")
  @RequirePermissions("legal:users")
  acceptances(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("documentId") documentId: string,
    @Query() q: PageQuery,
  ): Promise<Page<LegalAcceptanceRow>> {
    return this.legal.acceptances(admin.tenantId, documentId, q);
  }

  @Get(":documentId/acceptances/export")
  @RequirePermissions("legal:export")
  async exportCsv(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("documentId") documentId: string,
    @Res({ passthrough: true }) res: Response,
  ): Promise<string> {
    const { filename, csv, truncated } = await this.legal.exportCsv(admin, documentId);
    res.set({
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="${filename}"`,
      "X-Content-Type-Options": "nosniff",
      ...(truncated ? { "X-Export-Truncated": "true" } : {}),
    });
    return csv;
  }
}
