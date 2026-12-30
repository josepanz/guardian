// Textos de la oleada 16b del captcha: tasa de verificación, gracia al rotar, validación del proveedor
// (puntaje y failover), límite de tasa por sitio, IP y User-Agent en claro (datos personales),
// filtros de métricas por proveedor y nivel, y filtros/columnas de IP y User-Agent en los eventos.
// `es` define las claves; `en` y `pt` las repiten.
import type { Pack } from "./pack";

const es = {
  // Lista y detalle
  "captcha.col.verifiedRate": "Verificados (24 h)",
  "captcha.verifiedRate.tip":
    "Tokens verificados en siteverify sobre desafíos emitidos en las últimas 24 horas. Una tasa baja puede indicar bots que no completan el flujo o un backend que no llama a siteverify. Sin emisiones se muestra «—».",
  "captchaCfg.verifiedRate": "Verificados en las últimas 24 h: {value}",
  "captcha.graceHours": "Gracia al rotar (horas, 0 a 168)",
  "help.captcha.graceHours":
    "Cuánto tiempo siguen valiendo la secreta o la sitekey anteriores después de rotar. Vacío usa el valor global del servidor; 0 las invalida al instante. La elección queda en la auditoría.",
  "captcha.graceInvalid": "La gracia debe ser un entero de 0 a 168 horas.",
  // Gateway
  "captchaCfg.gateway.minScore": "Puntaje mínimo de reCAPTCHA v3 (0 a 1)",
  "help.captcha.minScore":
    "Si el proveedor devuelve un puntaje menor, se rechaza y cuenta como fallo de la IP. Por defecto 0,5. No aplica a Turnstile ni hCaptcha.",
  "captchaCfg.gateway.extraBits": "Bits extra de PoW si el proveedor falla en el navegador (0 a 8)",
  "help.captcha.extraBits":
    "Con failover permitido, si el script del proveedor no carga, da error o vence en el navegador, el servidor emite un PoW local más difícil (bits del máximo + estos) con la casilla forzada y suma un fallo a la IP.",
  // Límite de tasa por sitio
  "captchaCfg.rateLimit": "Límite de tasa por sitio e IP (opcional)",
  "captchaCfg.rateLimit.hint":
    "Peticiones por minuto de una misma IP a este sitio; vacío = sin límite propio (rige solo el límite global del servidor). Al superarlo se responde 429 con Retry-After.",
  "captchaCfg.rate.issue": "Emisiones (issue) por minuto",
  "captchaCfg.rate.redeem": "Resoluciones y canjes (solve y redeem) por minuto",
  "captchaCfg.rate.siteverify": "Verificaciones (siteverify) por minuto",
  // Datos del cliente en los eventos
  "captchaCfg.events": "Datos del cliente en los eventos",
  "captchaCfg.events.hint":
    "Cada evento guarda un hash de la IP con fecha y el navegador y sistema en categorías gruesas. Además, la IP y el User-Agent en claro se guardan por defecto: sirven para investigar abusos, son datos personales y podés apagarlos acá.",
  "captchaCfg.events.storeIp": "Guardar la IP en claro en los eventos",
  "captchaCfg.events.storeUa": "Guardar el User-Agent en claro en los eventos",
  "captchaCfg.events.retention": "Retención de los eventos de este sitio (días, vacío = la global)",
  "captchaCfg.events.warning":
    "Atención: la IP y el User-Agent son datos personales. La base legal, el aviso a las personas y la retención son responsabilidad de quien opera el sitio; definí una retención corta. Al apagar la opción los eventos nuevos dejan de guardarlos, pero los ya guardados quedan hasta que los borres o venza la retención.",
  "captchaCfg.events.clear": "Borrar IP y User-Agent ya guardados",
  "captchaCfg.events.cleared": "Se borraron la IP y el User-Agent de {count} eventos.",
  "captchaCfg.problem.gateway.minScore": "El puntaje mínimo va de 0 a 1.",
  "captchaCfg.problem.gateway.clientFailoverExtraBits": "Los bits extra de failover van de 0 a 8.",
  "captchaCfg.problem.rateLimit.invalid": "La sección de límite de tasa no es válida.",
  "captchaCfg.problem.rateLimit.issuePerMinute": "El límite de emisiones va de 1 a 100000.",
  "captchaCfg.problem.rateLimit.redeemPerMinute": "El límite de canjes va de 1 a 100000.",
  "captchaCfg.problem.rateLimit.siteverifyPerMinute":
    "El límite de verificaciones va de 1 a 100000.",
  "captchaCfg.problem.events.invalid": "La sección de datos del cliente no es válida.",
  "captchaCfg.problem.events.storeClientIp": "Guardar la IP debe ser sí o no.",
  "captchaCfg.problem.events.storeUserAgent": "Guardar el User-Agent debe ser sí o no.",
  "captchaCfg.problem.events.retentionDays": "La retención va de 1 a 365 días.",
  // Analytics
  "captchaSite.analytics.provider": "Proveedor",
  "captchaSite.analytics.level": "Nivel",
  "captchaSite.provider.local": "Local (motor propio)",
  "captchaSite.level.pow": "PoW",
  "captchaSite.level.arithmetic": "Aritmética",
  "captchaSite.level.riddle": "Acertijo",
  "captchaSite.level.slider": "Slider",
  "captchaSite.level.gateway": "Gateway",
  "captchaSite.level.bypass": "Bypass",
  "captchaSite.level.failover": "Failover endurecido",
  // Eventos
  "captchaSite.events.clientFilters": "Filtros por IP y User-Agent",
  "captchaSite.events.clientFilters.hint":
    "Solo encuentran eventos de sitios que guardan esos datos (ver Configuración). La IP se busca exacta o por prefijo con punto o dos puntos final: 192.168. o 2001:db8:",
  "captchaSite.events.ip": "IP exacta",
  "captchaSite.events.ipPrefix": "Prefijo de IP",
  "captchaSite.events.userAgent": "User-Agent contiene",
  "captchaSite.events.applyClient": "Aplicar filtros de IP y User-Agent",
  "captchaSite.events.col.ip": "IP",
  "captchaSite.events.col.userAgent": "User-Agent",
  "captchaSite.events.eventsNote":
    "La IP y el User-Agent aparecen solo si el sitio los guarda y los eventos aún no vencieron.",
} as const;

export const captchaGuard: Pack<typeof es> = {
  es,
  en: {
    "captcha.col.verifiedRate": "Verified (24 h)",
    "captcha.verifiedRate.tip":
      "Tokens verified at siteverify over challenges issued in the last 24 hours. A low rate may mean bots that do not finish the flow, or a backend that never calls siteverify. Shows “—” when nothing was issued.",
    "captchaCfg.verifiedRate": "Verified in the last 24 h: {value}",
    "captcha.graceHours": "Grace period when rotating (hours, 0 to 168)",
    "help.captcha.graceHours":
      "How long the previous secret or sitekey stays valid after rotating. Empty uses the server-wide value; 0 invalidates them immediately. The choice is recorded in the audit log.",
    "captcha.graceInvalid": "The grace period must be a whole number from 0 to 168 hours.",
    "captchaCfg.gateway.minScore": "Minimum reCAPTCHA v3 score (0 to 1)",
    "help.captcha.minScore":
      "If the provider returns a lower score the request is rejected and counts as an IP failure. Default 0.5. Does not apply to Turnstile or hCaptcha.",
    "captchaCfg.gateway.extraBits":
      "Extra PoW bits when the provider fails in the browser (0 to 8)",
    "help.captcha.extraBits":
      "With failover allowed, if the provider script fails to load, errors out or expires in the browser, the server issues a harder local PoW (maximum bits + these) with the checkbox forced and adds a failure to the IP.",
    "captchaCfg.rateLimit": "Per-site, per-IP rate limit (optional)",
    "captchaCfg.rateLimit.hint":
      "Requests per minute from a single IP to this site; empty = no own limit (only the server-wide limit applies). Going over it returns 429 with Retry-After.",
    "captchaCfg.rate.issue": "Issues per minute",
    "captchaCfg.rate.redeem": "Solves and redeems per minute",
    "captchaCfg.rate.siteverify": "Verifications (siteverify) per minute",
    "captchaCfg.events": "Client data in events",
    "captchaCfg.events.hint":
      "Each event stores a dated hash of the IP and the browser and system in coarse buckets. The plain IP and User-Agent are also stored by default: they help investigate abuse, they are personal data and you can turn them off here.",
    "captchaCfg.events.storeIp": "Store the plain IP in events",
    "captchaCfg.events.storeUa": "Store the plain User-Agent in events",
    "captchaCfg.events.retention": "Retention of this site's events (days, empty = the global one)",
    "captchaCfg.events.warning":
      "Warning: the IP and the User-Agent are personal data. The legal basis, the notice to people and the retention are the responsibility of whoever operates the site; set a short retention. Turning the option off stops storing them in new events, but what was already stored stays until you delete it or the retention expires.",
    "captchaCfg.events.clear": "Delete the IP and User-Agent already stored",
    "captchaCfg.events.cleared": "The IP and User-Agent of {count} events were deleted.",
    "captchaCfg.problem.gateway.minScore": "The minimum score goes from 0 to 1.",
    "captchaCfg.problem.gateway.clientFailoverExtraBits": "The extra failover bits go from 0 to 8.",
    "captchaCfg.problem.rateLimit.invalid": "The rate limit section is not valid.",
    "captchaCfg.problem.rateLimit.issuePerMinute": "The issue limit goes from 1 to 100000.",
    "captchaCfg.problem.rateLimit.redeemPerMinute": "The redeem limit goes from 1 to 100000.",
    "captchaCfg.problem.rateLimit.siteverifyPerMinute":
      "The verification limit goes from 1 to 100000.",
    "captchaCfg.problem.events.invalid": "The client data section is not valid.",
    "captchaCfg.problem.events.storeClientIp": "Storing the IP must be yes or no.",
    "captchaCfg.problem.events.storeUserAgent": "Storing the User-Agent must be yes or no.",
    "captchaCfg.problem.events.retentionDays": "The retention goes from 1 to 365 days.",
    "captchaSite.analytics.provider": "Provider",
    "captchaSite.analytics.level": "Level",
    "captchaSite.provider.local": "Local (own engine)",
    "captchaSite.level.pow": "PoW",
    "captchaSite.level.arithmetic": "Arithmetic",
    "captchaSite.level.riddle": "Riddle",
    "captchaSite.level.slider": "Slider",
    "captchaSite.level.gateway": "Gateway",
    "captchaSite.level.bypass": "Bypass",
    "captchaSite.level.failover": "Hardened failover",
    "captchaSite.events.clientFilters": "IP and User-Agent filters",
    "captchaSite.events.clientFilters.hint":
      "They only find events from sites that store that data (see Configuration). The IP is searched exactly or by prefix with a trailing dot or colon: 192.168. or 2001:db8:",
    "captchaSite.events.ip": "Exact IP",
    "captchaSite.events.ipPrefix": "IP prefix",
    "captchaSite.events.userAgent": "User-Agent contains",
    "captchaSite.events.applyClient": "Apply IP and User-Agent filters",
    "captchaSite.events.col.ip": "IP",
    "captchaSite.events.col.userAgent": "User-Agent",
    "captchaSite.events.eventsNote":
      "The IP and User-Agent appear only if the site stores them and the events have not expired yet.",
  },
  pt: {
    "captcha.col.verifiedRate": "Verificados (24 h)",
    "captcha.verifiedRate.tip":
      "Tokens verificados no siteverify sobre desafios emitidos nas últimas 24 horas. Uma taxa baixa pode indicar bots que não concluem o fluxo ou um backend que não chama o siteverify. Sem emissões mostra «—».",
    "captchaCfg.verifiedRate": "Verificados nas últimas 24 h: {value}",
    "captcha.graceHours": "Carência ao rotacionar (horas, 0 a 168)",
    "help.captcha.graceHours":
      "Por quanto tempo a secret ou a sitekey anteriores continuam válidas após rotacionar. Vazio usa o valor global do servidor; 0 as invalida na hora. A escolha fica na auditoria.",
    "captcha.graceInvalid": "A carência deve ser um inteiro de 0 a 168 horas.",
    "captchaCfg.gateway.minScore": "Pontuação mínima do reCAPTCHA v3 (0 a 1)",
    "help.captcha.minScore":
      "Se o provedor devolver uma pontuação menor, a requisição é rejeitada e conta como falha do IP. Padrão 0,5. Não se aplica ao Turnstile nem ao hCaptcha.",
    "captchaCfg.gateway.extraBits": "Bits extras de PoW se o provedor falhar no navegador (0 a 8)",
    "help.captcha.extraBits":
      "Com failover permitido, se o script do provedor não carregar, der erro ou expirar no navegador, o servidor emite um PoW local mais difícil (bits do máximo + estes) com a caixa forçada e soma uma falha ao IP.",
    "captchaCfg.rateLimit": "Limite de taxa por site e IP (opcional)",
    "captchaCfg.rateLimit.hint":
      "Requisições por minuto de um mesmo IP a este site; vazio = sem limite próprio (vale só o limite global do servidor). Ao ultrapassar, responde 429 com Retry-After.",
    "captchaCfg.rate.issue": "Emissões (issue) por minuto",
    "captchaCfg.rate.redeem": "Resoluções e resgates (solve e redeem) por minuto",
    "captchaCfg.rate.siteverify": "Verificações (siteverify) por minuto",
    "captchaCfg.events": "Dados do cliente nos eventos",
    "captchaCfg.events.hint":
      "Cada evento guarda um hash do IP com data e o navegador e sistema em categorias amplas. O IP e o User-Agent em claro também são guardados por padrão: ajudam a investigar abusos, são dados pessoais e você pode desligá-los aqui.",
    "captchaCfg.events.storeIp": "Guardar o IP em claro nos eventos",
    "captchaCfg.events.storeUa": "Guardar o User-Agent em claro nos eventos",
    "captchaCfg.events.retention": "Retenção dos eventos deste site (dias, vazio = a global)",
    "captchaCfg.events.warning":
      "Atenção: o IP e o User-Agent são dados pessoais. A base legal, o aviso às pessoas e a retenção são responsabilidade de quem opera o site; defina uma retenção curta. Ao desligar a opção, os novos eventos deixam de guardá-los, mas o que já foi guardado permanece até você apagar ou a retenção vencer.",
    "captchaCfg.events.clear": "Apagar IP e User-Agent já guardados",
    "captchaCfg.events.cleared": "O IP e o User-Agent de {count} eventos foram apagados.",
    "captchaCfg.problem.gateway.minScore": "A pontuação mínima vai de 0 a 1.",
    "captchaCfg.problem.gateway.clientFailoverExtraBits":
      "Os bits extras de failover vão de 0 a 8.",
    "captchaCfg.problem.rateLimit.invalid": "A seção de limite de taxa não é válida.",
    "captchaCfg.problem.rateLimit.issuePerMinute": "O limite de emissões vai de 1 a 100000.",
    "captchaCfg.problem.rateLimit.redeemPerMinute": "O limite de resgates vai de 1 a 100000.",
    "captchaCfg.problem.rateLimit.siteverifyPerMinute":
      "O limite de verificações vai de 1 a 100000.",
    "captchaCfg.problem.events.invalid": "A seção de dados do cliente não é válida.",
    "captchaCfg.problem.events.storeClientIp": "Guardar o IP deve ser sim ou não.",
    "captchaCfg.problem.events.storeUserAgent": "Guardar o User-Agent deve ser sim ou não.",
    "captchaCfg.problem.events.retentionDays": "A retenção vai de 1 a 365 dias.",
    "captchaSite.analytics.provider": "Provedor",
    "captchaSite.analytics.level": "Nível",
    "captchaSite.provider.local": "Local (motor próprio)",
    "captchaSite.level.pow": "PoW",
    "captchaSite.level.arithmetic": "Aritmética",
    "captchaSite.level.riddle": "Enigma",
    "captchaSite.level.slider": "Slider",
    "captchaSite.level.gateway": "Gateway",
    "captchaSite.level.bypass": "Bypass",
    "captchaSite.level.failover": "Failover reforçado",
    "captchaSite.events.clientFilters": "Filtros por IP e User-Agent",
    "captchaSite.events.clientFilters.hint":
      "Só encontram eventos de sites que guardam esses dados (veja Configuração). O IP é buscado exato ou por prefixo com ponto ou dois-pontos final: 192.168. ou 2001:db8:",
    "captchaSite.events.ip": "IP exato",
    "captchaSite.events.ipPrefix": "Prefixo de IP",
    "captchaSite.events.userAgent": "User-Agent contém",
    "captchaSite.events.applyClient": "Aplicar filtros de IP e User-Agent",
    "captchaSite.events.col.ip": "IP",
    "captchaSite.events.col.userAgent": "User-Agent",
    "captchaSite.events.eventsNote":
      "O IP e o User-Agent aparecem só se o site os guarda e os eventos ainda não venceram.",
  },
};
