// Guard del binding de la interacción al navegador (oleada 20d): se declara a nivel de controlador en
// toda API cuya ruta lleve `:id` (el `interaction_id` opaco) y corre ANTES de CSRF y captcha, así un
// paso ajeno no consume nada (ni el token de captcha, de un solo uso). Fail-closed: una ruta sin `:id`
// se rechaza. Ver `interaction-binding.ts` y `InteractionService.assertBrowser`.
import {
  type CanActivate,
  type ExecutionContext,
  Injectable,
  NotFoundException,
} from "@nestjs/common";
import type { Request } from "express";
import { InteractionService } from "./interaction.service";

const ID_MAX = 128;

@Injectable()
export class InteractionBindingGuard implements CanActivate {
  constructor(private readonly interactions: InteractionService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request>();
    const id = (req.params as Readonly<Record<string, string | undefined>>).id;
    if (id === undefined || id === "") throw new NotFoundException();
    const cookie = req.headers.cookie;
    await this.interactions.assertBrowser(id.slice(0, ID_MAX), cookie);
    return true;
  }
}
