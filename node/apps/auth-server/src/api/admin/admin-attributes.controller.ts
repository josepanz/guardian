// API de administración de las definiciones de atributos extensibles de un tenant (oleada 22). Capa
// `api`: solo HTTP; leer exige `attributes:read` y escribir `attributes:write` (el rol `admin` del
// tenant las trae por `attributes:*`). El valor de los atributos va dentro de los endpoints de cada
// entidad (usuarios, roles, clientes…), no aquí.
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
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import {
  AttributeDefinitionsService,
  type AttributeDefinitionView,
} from "../../modules/attributes/attribute-definitions.service";
import {
  AttributeDefinitionsQuery,
  CreateAttributeDefinitionDto,
  UpdateAttributeDefinitionDto,
} from "./admin-attributes-dto";

@Controller("v1/admin/tenants/:tenantId/attribute-definitions")
export class AdminAttributesController {
  constructor(
    private readonly definitions: AttributeDefinitionsService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("attributes:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: AttributeDefinitionsQuery,
  ): Promise<Page<AttributeDefinitionView>> {
    return this.definitions.list(admin.tenantId, {
      ...(await this.visibility.options(admin, q)),
      entity: q.entity,
    });
  }

  @Post()
  @RequirePermissions("attributes:write")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateAttributeDefinitionDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<AttributeDefinitionView> {
    res.status(201);
    return this.definitions.create(admin, dto);
  }

  @Get(":definitionId")
  @RequirePermissions("attributes:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("definitionId") definitionId: string,
  ): Promise<AttributeDefinitionView> {
    return this.definitions.get(admin.tenantId, definitionId);
  }

  @Patch(":definitionId")
  @RequirePermissions("attributes:write")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("definitionId") definitionId: string,
    @Body() dto: UpdateAttributeDefinitionDto,
  ): Promise<AttributeDefinitionView> {
    return this.definitions.update(admin, definitionId, dto);
  }

  @Delete(":definitionId")
  @HttpCode(204)
  @RequirePermissions("attributes:write")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("definitionId") definitionId: string,
  ): Promise<void> {
    return this.definitions.remove(admin, definitionId);
  }

  @Post(":definitionId/restore")
  @HttpCode(200)
  @RequirePermissions("attributes:write")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("definitionId") definitionId: string,
  ): Promise<AttributeDefinitionView> {
    return this.definitions.restore(admin, definitionId);
  }
}
