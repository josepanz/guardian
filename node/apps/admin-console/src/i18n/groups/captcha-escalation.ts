// Textos de la oleada 17 del captcha: escalada por volumen (editor de la config del sitio).
// `es` define las claves; `en` y `pt` las repiten.
import type { Pack } from "./pack";

const es = {
  "captchaCfg.escalation": "Escalada por volumen",
  "captchaCfg.escalation.hint":
    "Un bot que resuelve siempre nunca falla, así que el riesgo por fallos no lo frena. Esta sección endurece el desafío según cuántos pasos hace una misma IP en la ventana.",
  "captchaCfg.escalation.enabled": "Escalada por volumen activa",
  "captchaCfg.escalation.window": "Ventana (segundos, 60 a 3600)",
  "captchaCfg.escalation.every": "Escalar cada N pasos (2 a 1000)",
  "captchaCfg.escalation.powBits": "Bits de PoW por tramo (0 a 8)",
  "captchaCfg.escalation.requireGateway": "Exigir el gateway desde N pasos (vacío = nunca)",
  "captchaCfg.escalation.blockAt": "Bloquear con 429 desde N pasos (vacío = sin bloqueo)",
  "captchaCfg.escalation.failoverQuota": "Cupo de failover del navegador por ventana (0 a 20)",
  "captchaCfg.escalation.noGateway":
    "El sitio no tiene gateway configurado: el umbral para exigirlo no tendrá efecto hasta que lo configures.",
  "help.captcha.escalation":
    "La PoW es un COSTO para quien automatiza, no una prueba de que sea una persona: un bot con paciencia la resuelve. Por eso, en alta de usuarios y login configurá un gateway (Turnstile, hCaptcha o reCAPTCHA): con gateway configurado, al llegar al umbral de exigencia se fuerza el proveedor sin importar la escalera. Cada paso del flujo (emitir, resolver y canjear) suma uno al volumen de la IP; un intento completo suma 3.",
  "help.captcha.escWindow":
    "Ventana fija del contador por sitio e IP. Al vencer, el volumen vuelve a cero. La IP nunca se guarda: solo su hash con fecha.",
  "help.captcha.escEvery":
    "Cada N pasos de una IP en la ventana sube un escalón de la escalera (PoW, aritmética, slider...). Pasado el último escalón se va al gateway si existe, o queda el último tipo local con PoW al máximo.",
  "help.captcha.escPowBits":
    "Mientras el escalón sea PoW, cada tramo suma estos bits de dificultad (tope absoluto 24). 0 no endurece la PoW.",
  "help.captcha.escRequireGateway":
    "Desde este volumen, y solo si el sitio tiene gateway, se exige el proveedor externo sin importar la escalera. Vacío = nunca forzarlo.",
  "help.captcha.escBlockAt":
    "Desde este volumen emitir, resolver y canjear responden 429 con Retry-After hasta el fin de la ventana. Sin valor = apagado: tras una NAT corporativa muchas personas comparten IP, así que definilo con cuidado. Debe ser mayor que el umbral de exigencia del gateway.",
  "help.captcha.escFailoverQuota":
    "Cuántas veces por ventana se acepta que el navegador declare caído al proveedor (y solo con volumen bajo). Agotado el cupo se sigue exigiendo el gateway. 0 lo desactiva.",
  "captchaCfg.problem.escalation.invalid": "La sección de escalada por volumen no es válida.",
  "captchaCfg.problem.escalation.enabled": "Activar la escalada debe ser sí o no.",
  "captchaCfg.problem.escalation.windowSeconds": "La ventana va de 60 a 3600 segundos.",
  "captchaCfg.problem.escalation.everyAttempts": "El tramo va de 2 a 1000 pasos.",
  "captchaCfg.problem.escalation.powBitsPerStep": "Los bits por tramo van de 0 a 8.",
  "captchaCfg.problem.escalation.requireGatewayAt":
    "El umbral para exigir el gateway va de 1 a 100000.",
  "captchaCfg.problem.escalation.blockAt":
    "El bloqueo va de 1 a 100000 y debe ser mayor que el umbral del gateway.",
  "captchaCfg.problem.escalation.failoverQuota": "El cupo de failover va de 0 a 20.",
} as const;

export const captchaEscalation: Pack<typeof es> = {
  es,
  en: {
    "captchaCfg.escalation": "Volume escalation",
    "captchaCfg.escalation.hint":
      "A bot that always solves never fails, so failure-based risk does not slow it down. This section hardens the challenge according to how many steps one IP performs in the window.",
    "captchaCfg.escalation.enabled": "Volume escalation enabled",
    "captchaCfg.escalation.window": "Window (seconds, 60 to 3600)",
    "captchaCfg.escalation.every": "Escalate every N steps (2 to 1000)",
    "captchaCfg.escalation.powBits": "PoW bits per tranche (0 to 8)",
    "captchaCfg.escalation.requireGateway": "Require the gateway from N steps (empty = never)",
    "captchaCfg.escalation.blockAt": "Block with 429 from N steps (empty = no blocking)",
    "captchaCfg.escalation.failoverQuota": "Browser failover quota per window (0 to 20)",
    "captchaCfg.escalation.noGateway":
      "The site has no gateway configured: the threshold that requires it has no effect until you configure one.",
    "help.captcha.escalation":
      "PoW is a COST for whoever automates, not proof of being a person: a patient bot solves it. That is why, for sign-up and login, you should configure a gateway (Turnstile, hCaptcha or reCAPTCHA): with a gateway configured, reaching the requirement threshold forces the provider regardless of the ladder. Every step of the flow (issue, solve and redeem) adds one to the IP volume; a complete attempt adds 3.",
    "help.captcha.escWindow":
      "Fixed window of the per-site, per-IP counter. When it ends the volume goes back to zero. The IP is never stored: only its dated hash.",
    "help.captcha.escEvery":
      "Every N steps from one IP in the window climbs one rung of the ladder (PoW, arithmetic, slider...). Past the last rung it goes to the gateway if there is one, or stays on the last local type with maximum PoW.",
    "help.captcha.escPowBits":
      "While the rung is PoW, each tranche adds this many difficulty bits (absolute cap 24). 0 does not harden the PoW.",
    "help.captcha.escRequireGateway":
      "From this volume, and only if the site has a gateway, the external provider is required regardless of the ladder. Empty = never force it.",
    "help.captcha.escBlockAt":
      "From this volume issue, solve and redeem answer 429 with Retry-After until the window ends. No value = off: behind a corporate NAT many people share an IP, so set it carefully. It must be greater than the gateway requirement threshold.",
    "help.captcha.escFailoverQuota":
      "How many times per window the browser may declare the provider down (and only at low volume). Once the quota is used up the gateway is still required. 0 disables it.",
    "captchaCfg.problem.escalation.invalid": "The volume escalation section is not valid.",
    "captchaCfg.problem.escalation.enabled": "Enabling escalation must be yes or no.",
    "captchaCfg.problem.escalation.windowSeconds": "The window goes from 60 to 3600 seconds.",
    "captchaCfg.problem.escalation.everyAttempts": "The tranche goes from 2 to 1000 steps.",
    "captchaCfg.problem.escalation.powBitsPerStep": "The bits per tranche go from 0 to 8.",
    "captchaCfg.problem.escalation.requireGatewayAt":
      "The gateway requirement threshold goes from 1 to 100000.",
    "captchaCfg.problem.escalation.blockAt":
      "Blocking goes from 1 to 100000 and must be greater than the gateway threshold.",
    "captchaCfg.problem.escalation.failoverQuota": "The failover quota goes from 0 to 20.",
  },
  pt: {
    "captchaCfg.escalation": "Escalada por volume",
    "captchaCfg.escalation.hint":
      "Um bot que sempre resolve nunca falha, então o risco por falhas não o freia. Esta seção endurece o desafio conforme quantos passos um mesmo IP faz na janela.",
    "captchaCfg.escalation.enabled": "Escalada por volume ativa",
    "captchaCfg.escalation.window": "Janela (segundos, 60 a 3600)",
    "captchaCfg.escalation.every": "Escalar a cada N passos (2 a 1000)",
    "captchaCfg.escalation.powBits": "Bits de PoW por faixa (0 a 8)",
    "captchaCfg.escalation.requireGateway": "Exigir o gateway a partir de N passos (vazio = nunca)",
    "captchaCfg.escalation.blockAt": "Bloquear com 429 a partir de N passos (vazio = sem bloqueio)",
    "captchaCfg.escalation.failoverQuota": "Cota de failover do navegador por janela (0 a 20)",
    "captchaCfg.escalation.noGateway":
      "O site não tem gateway configurado: o limite que o exige não terá efeito até você configurá-lo.",
    "help.captcha.escalation":
      "A PoW é um CUSTO para quem automatiza, não prova de ser uma pessoa: um bot com paciência a resolve. Por isso, em cadastro e login configure um gateway (Turnstile, hCaptcha ou reCAPTCHA): com gateway configurado, ao atingir o limite de exigência o provedor é forçado, independentemente da escada. Cada passo do fluxo (emitir, resolver e resgatar) soma um ao volume do IP; uma tentativa completa soma 3.",
    "help.captcha.escWindow":
      "Janela fixa do contador por site e IP. Ao vencer, o volume volta a zero. O IP nunca é guardado: só o seu hash com data.",
    "help.captcha.escEvery":
      "A cada N passos de um IP na janela sobe um degrau da escada (PoW, aritmética, slider...). Passado o último degrau vai ao gateway se existir, ou fica o último tipo local com PoW máxima.",
    "help.captcha.escPowBits":
      "Enquanto o degrau for PoW, cada faixa soma estes bits de dificuldade (teto absoluto 24). 0 não endurece a PoW.",
    "help.captcha.escRequireGateway":
      "A partir deste volume, e só se o site tiver gateway, o provedor externo é exigido independentemente da escada. Vazio = nunca forçá-lo.",
    "help.captcha.escBlockAt":
      "A partir deste volume emitir, resolver e resgatar respondem 429 com Retry-After até o fim da janela. Sem valor = desligado: atrás de um NAT corporativo muitas pessoas compartilham o IP, então defina com cuidado. Deve ser maior que o limite de exigência do gateway.",
    "help.captcha.escFailoverQuota":
      "Quantas vezes por janela se aceita que o navegador declare o provedor fora do ar (e só com volume baixo). Esgotada a cota o gateway continua sendo exigido. 0 desativa.",
    "captchaCfg.problem.escalation.invalid": "A seção de escalada por volume não é válida.",
    "captchaCfg.problem.escalation.enabled": "Ativar a escalada deve ser sim ou não.",
    "captchaCfg.problem.escalation.windowSeconds": "A janela vai de 60 a 3600 segundos.",
    "captchaCfg.problem.escalation.everyAttempts": "A faixa vai de 2 a 1000 passos.",
    "captchaCfg.problem.escalation.powBitsPerStep": "Os bits por faixa vão de 0 a 8.",
    "captchaCfg.problem.escalation.requireGatewayAt":
      "O limite para exigir o gateway vai de 1 a 100000.",
    "captchaCfg.problem.escalation.blockAt":
      "O bloqueio vai de 1 a 100000 e deve ser maior que o limite do gateway.",
    "captchaCfg.problem.escalation.failoverQuota": "A cota de failover vai de 0 a 20.",
  },
};
