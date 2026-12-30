// Textos em português do Brasil. Tipado contra `Messages` (as chaves de `es.ts`): uma chave
// faltante é erro de typecheck.
import type { core, Messages } from "./es";
import { captchaConfig } from "./groups/captcha-config";
import { captchaEscalation } from "./groups/captcha-escalation";
import { captchaGuard } from "./groups/captcha-guard";
import { captchaSite } from "./groups/captcha-site";
import { captchaConsole } from "./groups/captcha-console";
import { branding } from "./groups/branding";
import { identity } from "./groups/identity";
import { emailRules } from "./groups/email-rules";
import { attributes } from "./groups/attributes";
import { legal } from "./groups/legal";
import { resources } from "./groups/resources";
import { help } from "./groups/help";
import { integrations } from "./groups/integrations";
import { security } from "./groups/security";

const corePt: { readonly [K in keyof typeof core]: string } = {
  "app.name": "Guardian · Console",
  "app.skip": "Ir para o conteúdo principal",
  "app.nav": "Seções",
  "app.logout": "Sair",
  "app.operatingOn": " · operando sobre {tenant}",
  "app.notFound": "Não encontrado",
  "app.screenMissing": "A tela não existe.",
  "app.forbidden": "Você não tem permissão para ver esta tela.",
  "app.stepUp.label": "Reautenticação necessária",
  "app.stepUp.text":
    "Esta operação exige verificar sua identidade novamente (mais forte ou mais recente).",
  "app.stepUp.button": "Verificar novamente",
  "lang.label": "Idioma",
  "session.title": "Console de administração",
  "session.loading": "Carregando…",
  "session.failed": "Não foi possível iniciar sua sessão. Tente novamente.",
  "session.login": "Entrar",
  "err.trace": " (rastreio {id})",
  "err.invalidReasons": "Os dados não são válidos ({reasons}).",
  "reason.url.format": "a URL não é válida (deve ser absoluta, sem usuário nem fragmento)",
  "reason.url.scheme": "a URL deve ser https (http só para localhost e fora de produção)",
  "reason.url.query": "a URL não pode ter parâmetros (?…)",
  "reason.url.host":
    "o host não está na lista de destinos permitidos do servidor (OUTBOUND_ALLOWED_HOSTS)",
  "reason.url.destination": "o destino não é público (localhost, rede interna ou IP privado)",
  "reason.permission.unknown": "a permissão «{key}» não existe no catálogo",
  "reason.permission.format":
    "uma permissão não tem o formato recurso:ação (por exemplo users:read)",
  "reason.permission.hint":
    "Escolha as permissões da lista do catálogo: um curinga como users:* cobre todas as ações do recurso.",
  "err.invalid": "Os dados não são válidos.",
  "err.forbidden": "Você não tem permissão para esta operação.",
  "err.notFound": "Não existe ou não pertence a este tenant.",
  "err.conflict": "A operação entra em conflito com o estado atual.",
  "err.rateLimited": "Tentativas demais. Aguarde um momento.",
  "err.generic": "Não foi possível concluir a operação.",
  "route.home": "Início",
  "route.tenants": "Tenants",
  "route.users": "Usuários",
  "route.roles": "Papéis",
  "route.clients": "Clients",
  "route.oauth-clients": "Clientes OAuth",
  "route.trusted-issuers": "Emissores confiáveis",
  "route.webhooks": "Webhooks",
  "route.email-rules": "Regras de e-mail",
  "route.consumers": "Consumers",
  "route.sources": "Identidades",
  "route.captcha": "Captcha",
  "route.login-policy": "Política de login",
  "route.providers": "Notificações",
  "route.master-keys": "Chaves mestras",
  "route.signing-keys": "Chaves de assinatura",
  "route.maintenance": "Manutenção",
  "route.branding": "Branding",
  "route.audit": "Auditoria",
  "route.data-audit": "Auditoria de dados",
  "route.approvals": "Aprovações",
  "common.loading": "Carregando…",
  "common.empty": "Não há registros.",
  "common.more": "Carregar mais",
  "common.confirm": "Confirmar",
  "common.confirmGroup": "Confirmar: {label}",
  "common.cancel": "Cancelar",
  "common.save": "Salvar",
  "common.create": "Criar",
  "common.delete": "Excluir",
  "common.edit": "Editar",
  "common.none": "—",
  "common.secret.once": "Copie agora: não será exibido novamente.",
  "common.secret.copied": "Copiado",
  "common.secret.copy": "Copiar {label}",
  "common.secret.done": "Já salvei",
  "common.deleted": "excluído",
  "common.includeDeleted": "Incluir excluídos",
  "common.restore": "Restaurar {name}",
  "common.deactivate": "Inativar {name}",
  "common.activate": "Ativar {name}",
  "home.session": "Sua sessão",
  "home.account": "Conta",
  "home.homeTenant": "Tenant de origem",
  "home.operatingOn": "Operando sobre",
  "home.acr": "Nível de autenticação",
  "home.noAcr": "sem dado",
  "home.permissions": "Permissões",
  "home.permissionsHint":
    "As permissões só orientam o que você vê: cada operação é autorizada pelo servidor.",
  "home.permissionsGranted": "Permissões concedidas",
};

export const pt: Messages = {
  ...corePt,
  ...branding.pt,
  ...identity.pt,
  ...integrations.pt,
  ...security.pt,
  ...captchaConfig.pt,
  ...captchaSite.pt,
  ...captchaGuard.pt,
  ...captchaEscalation.pt,
  ...captchaConsole.pt,
  ...emailRules.pt,
  ...resources.pt,
  ...legal.pt,
  ...attributes.pt,
  ...help.pt,
};
