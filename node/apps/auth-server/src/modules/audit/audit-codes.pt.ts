// Textos en portugués de Brasil del catálogo de auditoría. Van aparte del catálogo (es/en) y se
// tipan contra `AuditCode`: si se agrega un código sin traducir, no compila. Las plantillas usan
// las mismas `{{claves}}` que las de es/en (lo comprueba el spec de paridad).
import type { AuditCode } from "./audit-codes";

interface PtText {
  readonly name: string;
  readonly description: string;
}

export const AUDIT_TEXTS_PT: Readonly<Record<AuditCode, PtText>> = {
  LOGIN_SUCCEEDED: {
    name: "Login",
    description: "Login realizado com sucesso no cliente {{clientId}}.",
  },
  LOGIN_FAILED: {
    name: "Falha no login",
    description: "Credenciais incorretas ou conta indisponível ({{reason}}).",
  },
  LOGIN_BLOCKED: {
    name: "Login bloqueado",
    description:
      "O login foi bloqueado por excesso de tentativas a partir do mesmo IP ({{reason}}).",
  },
  LOGIN_PASSKEY_SUCCEEDED: {
    name: "Login com passkey",
    description: "Login sem senha com passkey.",
  },
  LOGIN_PASSKEY_FAILED: {
    name: "Passkey rejeitada",
    description: "Falha no login com passkey ({{reason}}).",
  },
  LOGOUT: { name: "Logout", description: "A sessão foi encerrada." },
  JIT_PROVISIONED: {
    name: "Usuário provisionado",
    description: "Um usuário foi criado a partir de uma fonte de identidade externa.",
  },
  JIT_LINKED: {
    name: "Conta vinculada por e-mail",
    description:
      "Uma conta local foi vinculada a uma fonte de identidade externa por e-mail verificado ({{reason}}).",
  },
  JIT_DENIED: {
    name: "Provisionamento negado",
    description: "A criação de um usuário externo foi negada ({{reason}}).",
  },
  MFA_VERIFIED: {
    name: "Segundo fator verificado",
    description: "O segundo fator foi verificado ({{method}}).",
  },
  MFA_VERIFY_FAILED: {
    name: "Segundo fator rejeitado",
    description: "Falha na verificação do segundo fator ({{method}}, {{reason}}).",
  },
  MFA_ENROLLED: {
    name: "Fator cadastrado",
    description: "Um fator de autenticação foi cadastrado ({{method}}).",
  },
  MFA_ENROLL_FAILED: {
    name: "Falha no cadastro do fator",
    description: "Não foi possível cadastrar o fator ({{method}}, {{reason}}).",
  },
  TOKEN_ISSUED: { name: "Token emitido", description: "Um token foi emitido." },
  TOKEN_DENIED: {
    name: "Emissão de token negada",
    description: "A emissão de um token foi recusada ({{reason}}).",
  },
  REFRESH_REUSE_DETECTED: {
    name: "Reutilização de refresh token",
    description: "Foi detectada a reutilização de um refresh token; a família foi revogada.",
  },
  AUTH_CODE_REUSE_DETECTED: {
    name: "Reutilização de código de autorização",
    description: "Foi detectada a reutilização de um código de autorização.",
  },
  CLIENT_AUTH_SUCCEEDED: {
    name: "Cliente autenticado",
    description: "Um cliente de API foi autenticado.",
  },
  CLIENT_AUTH_FAILED: {
    name: "Falha na autenticação do cliente",
    description: "Um cliente de API falhou ao se autenticar ({{reason}}).",
  },
  CLIENT_ACCESS_DENIED: {
    name: "Acesso do cliente negado",
    description: "Um cliente de API tentou acessar sem permissão ({{reason}}).",
  },
  CREDENTIALS_VERIFIED: {
    name: "Credencial verificada",
    description: "Uma credencial de um integrador foi verificada.",
  },
  ADMIN_ACCESS_DENIED: {
    name: "Acesso administrativo negado",
    description: "O acesso a uma rota de administração foi negado ({{reason}}).",
  },
  MAKER_CHECKER_SUBMITTED: {
    name: "Solicitação de aprovação",
    description: "Foi solicitada aprovação para {{reason}}.",
  },
  MAKER_CHECKER_APPROVED: {
    name: "Solicitação aprovada",
    description: "Uma solicitação de aprovação foi aprovada ({{reason}}).",
  },
  MAKER_CHECKER_APPROVAL_FAILED: {
    name: "Aprovação sem efeito",
    description:
      "Tentou-se aprovar uma solicitação, mas não foi possível executá-la e ela segue pendente ({{reason}}).",
  },
  MAKER_CHECKER_REJECTED: {
    name: "Solicitação rejeitada",
    description: "Uma solicitação de aprovação foi rejeitada ({{reason}}).",
  },
  KEY_GENERATED: { name: "Chave gerada", description: "Uma chave de assinatura foi gerada." },
  KEY_ROTATED: { name: "Chave rotacionada", description: "A chave de assinatura foi rotacionada." },
  KEY_ACCESS_DENIED: {
    name: "Uso de chave rejeitado",
    description: "Um uso não permitido de uma chave foi rejeitado ({{reason}}).",
  },
  KEY_EXPORTED: { name: "Chave exportada", description: "Uma chave foi exportada." },
  KEY_IMPORTED: { name: "Chave importada", description: "Uma chave foi importada." },
  MASTER_KEY_ROTATED: {
    name: "Master key rotacionada",
    description: "A versão {{version}} da master key foi ativada.",
  },
  MASTER_KEY_RETIRED: {
    name: "Master key aposentada",
    description: "A versão {{version}} da master key foi aposentada.",
  },
  MASTER_KEY_VERIFIED: {
    name: "Master key verificada",
    description: "A master key foi verificada (KCV).",
  },
  AUDIT_CHAIN_VERIFIED: {
    name: "Cadeia de auditoria verificada",
    description: "A cadeia de auditoria foi verificada.",
  },
  DATA_AUDIT_ANCHORED: {
    name: "Auditoria de dados ancorada",
    description: "O topo do log de auditoria de dados foi ancorado.",
  },
  LOGIN_POLICY_CHANGED: {
    name: "Política de login alterada",
    description: "A política de tentativas e bloqueios do tenant foi alterada.",
  },
  PLATFORM_LOGIN_POLICY_CHANGED: {
    name: "Política de login da plataforma alterada",
    description: "A política de bloqueio por IP da plataforma foi alterada.",
  },
  BRANDING_CHANGED: {
    name: "Branding alterado",
    description: "O branding do tenant foi alterado.",
  },
  PLATFORM_BRANDING_CHANGED: {
    name: "Branding da plataforma alterado",
    description: "O branding da plataforma foi alterado.",
  },
  NOTIFICATION_PROVIDER_CHANGED: {
    name: "Provedor de notificação alterado",
    description: "A ação “{{verb}}” foi aplicada a um provedor de notificação.",
  },
  NOTIFICATION_PROVIDER_TESTED: {
    name: "Teste de provedor de notificação",
    description: "Um envio por um provedor de notificação foi testado.",
  },
  SIGNING_KEY_ROTATED: {
    name: "Rotação de chaves de assinatura solicitada",
    description: "Uma nova chave de assinatura foi pré-publicada ({{resourceId}}).",
  },
  SIGNING_KEY_RETIRED: {
    name: "Chave de assinatura aposentada",
    description: "Uma chave de assinatura foi aposentada ({{resourceId}}).",
  },
  LEGAL_ACCEPTED: {
    name: "Termos aceitos",
    description: "Uma pessoa aceitou a versão vigente do documento legal {{resourceId}}.",
  },
  LEGAL_EXPORTED: {
    name: "Aceites exportados",
    description: "O CSV de aceites do documento legal {{resourceId}} foi exportado.",
  },
  PURGE_REQUESTED: {
    name: "Limpeza sob demanda",
    description: "Foi solicitada a limpeza de linhas vencidas ({{total}} linhas).",
  },
  FEDERATION_BINDING_MISMATCH: {
    name: "Binding de federação não coincide",
    description:
      "Um callback de federação chegou de um navegador diferente do que iniciou o fluxo (fonte {{source}}, interação {{interaction}}); foi descartado.",
  },
  FEDERATION_APPLE_NOTIFICATION: {
    name: "Notificação da Apple recebida",
    description:
      "A Apple notificou «{{reason}}» para a fonte {{source}} (usuário {{user}}; identidade desvinculada: {{unlinked}}).",
  },
  INTERACTION_BINDING_MISMATCH: {
    name: "Interação de outro navegador",
    description:
      "Uma etapa da interação {{interaction}} (cliente {{clientId}}) foi rejeitada: não veio do navegador que a iniciou.",
  },
  APP_ATTESTATION_VERIFIED: {
    name: "Atestação do app verificada",
    description: "O app do cliente {{clientId}} passou na atestação ({{reason}}, modo {{mode}}).",
  },
  APP_ATTESTATION_FAILED: {
    name: "Atestação do app falhou",
    description:
      "A atestação do app do cliente {{clientId}} falhou ou não foi enviada ({{reason}}, modo {{mode}}).",
  },
  CLIENT_ATTESTATION_CHANGED: {
    name: "Atestação de app do cliente alterada",
    description:
      "A configuração de atestação de app de um cliente nativo foi alterada ({{resourceId}}).",
  },
  USERS_IMPORTED: {
    name: "Usuários importados",
    description:
      "Importação de usuários: {{created}} criados, {{skipped}} ignorados, {{rejected}} rejeitados (simulação: {{dryRun}}).",
  },
  TOKEN_PROFILE_CHANGED: {
    name: "Perfil de assinatura de tokens alterado",
    description: "O perfil criptográfico de assinatura de tokens foi alterado ({{resourceId}}).",
  },
  CLIENT_TRUSTED_FIRST_PARTY_CHANGED: {
    name: "Cliente nativo de confiança alterado",
    description:
      "A marca de cliente próprio de confiança de um app nativo foi alterada ({{resourceId}}).",
  },
  CLIENT_RESOURCE_ALLOWLIST_CHANGED: {
    name: "Allowlist de recursos do cliente alterada",
    description:
      "A lista de recursos (audiências) que um cliente OAuth pode solicitar foi alterada ({{resourceId}}).",
  },
  MFA_POLICY_CHANGED: {
    name: "Política MFA alterada",
    description: "A política MFA foi alterada ({{resourceId}}).",
  },
  WEBHOOK_REDELIVERED: {
    name: "Evento de webhook reentregue",
    description: "Um evento foi reentregue a um webhook ({{resourceId}}).",
  },
  WEBHOOK_TEST_SENT: {
    name: "Evento de teste de webhook enviado",
    description: "Um evento de teste foi enviado a um webhook ({{resourceId}}).",
  },
  DEVICE_AUTHORIZATION_STARTED: {
    name: "Autorização de dispositivo iniciada",
    description: "Um dispositivo solicitou autorização (device grant) para o cliente {{clientId}}.",
  },
  DEVICE_AUTHORIZATION_APPROVED: {
    name: "Dispositivo autorizado",
    description: "Um usuário aprovou a autorização de um dispositivo do cliente {{clientId}}.",
  },
  DEVICE_AUTHORIZATION_DENIED: {
    name: "Dispositivo recusado",
    description: "Um usuário recusou a autorização de um dispositivo do cliente {{clientId}}.",
  },
  DEVICE_USER_CODE_LOCKED: {
    name: "Código de dispositivo bloqueado",
    description:
      "Uma autorização de dispositivo foi bloqueada por excesso de códigos incorretos ({{reason}}).",
  },
  MAKER_CHECKER_POLICY_CHANGED: {
    name: "Política de dupla aprovação alterada",
    description: "A política de dupla aprovação do tenant foi alterada.",
  },
  IDENTITY_MAPPING_SYNCED: {
    name: "Mapeamento de identidade ressincronizado",
    description:
      "Os papéis e claims mapeados de um usuário foram ressincronizados ({{rolesAdded}} papéis adicionados, {{rolesRemoved}} removidos, {{claims}} claims).",
  },
  CONFIG_CREATED: { name: "Configuração criada", description: "{{resource}} foi criado." },
  CONFIG_UPDATED: {
    name: "Configuração alterada",
    description: "{{resource}} foi alterado ({{verb}}).",
  },
  CONFIG_DELETED: { name: "Configuração excluída", description: "{{resource}} foi excluído." },
  CONFIG_RESTORED: { name: "Configuração restaurada", description: "{{resource}} foi restaurado." },
  EMAIL_RULESET_CHANGED: {
    name: "Ruleset de e-mail alterado",
    description: "O ruleset de e-mail {{resourceId}} foi alterado ({{verb}}).",
  },
  EMAIL_RULES_CHANGED: {
    name: "Regra de e-mail alterada",
    description: "Uma regra do ruleset de e-mail {{resourceId}} foi alterada ({{verb}}).",
  },
  EMAIL_RULES_IMPORTED: {
    name: "Regras de e-mail importadas",
    description:
      "{{created}} regras foram importadas para o ruleset de e-mail {{resourceId}} ({{skipped}} ignoradas).",
  },
  EMAIL_RULES_FLOWS_CHANGED: {
    name: "Uso de regras de e-mail alterado",
    description: "Foi alterado onde as regras de e-mail se aplicam nos fluxos próprios do tenant.",
  },
  EMAIL_RULES_FLOW_BLOCKED: {
    name: "E-mail rejeitado pelas regras",
    description:
      "O fluxo {{flow}} rejeitou um e-mail com o ruleset {{resourceId}} ({{matchedBy}}, impressão {{emailHash}}).",
  },
  EMAIL_RULES_FLOW_SHADOW: {
    name: "E-mail que as regras teriam rejeitado",
    description:
      "Modo sombra: o fluxo {{flow}} teria rejeitado um e-mail com o ruleset {{resourceId}} ({{matchedBy}}, impressão {{emailHash}}); foi deixado passar.",
  },
  EMAIL_RULES_FLOW_CONFIG_ERROR: {
    name: "Erro de configuração das regras de e-mail",
    description:
      "O fluxo {{flow}} não conseguiu avaliar o ruleset {{resourceId}} ({{matchedBy}}, impressão {{emailHash}}); em modo enforce foi rejeitado (falha fechada).",
  },
  CAPTCHA_BYPASS_CHANGED: {
    name: "Bypass do captcha alterado",
    description:
      "O comportamento do site de captcha {{resourceId}} quando suspenso foi alterado ({{reason}}).",
  },
  CAPTCHA_GATEWAY_SECRET_CHANGED: {
    name: "Segredo do provedor de captcha substituído",
    description:
      "O segredo do provedor do site de captcha {{resourceId}} foi substituído ({{reason}}).",
  },
  CAPTCHA_CLIENT_DATA_CLEARED: {
    name: "IP e User-Agent do captcha apagados",
    description:
      "O IP e o User-Agent em claro guardados nos eventos do site de captcha {{resourceId}} foram apagados ({{reason}}).",
  },
  CAPTCHA_EVENTS_EXPORTED: {
    name: "Eventos de captcha exportados",
    description:
      "Foram exportados eventos do site de captcha {{resourceId}}, que podem incluir IP e User-Agent ({{reason}}).",
  },
  OTHER_EVENT: { name: "Evento", description: "Evento de segurança ({{action}})." },
};
