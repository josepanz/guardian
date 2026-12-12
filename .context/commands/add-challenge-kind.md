# Comando: add-challenge-kind

Agrega un tipo de desafío (`ChallengeKind`, plugin) al motor de captcha propio.

## Tipos existentes

`pow` (dificultad adaptativa), `arithmetic`, `riddle` (banco configurable por sitio, con i18n), `slider` (offset validado en el servidor); `honeypot` y señales de timing están siempre activos.

## Pasos

1. Propuesta en `openspec/`: qué señal o prueba aporta, su accesibilidad y cómo se verifica **en el servidor**.
2. Implementar la interfaz `ChallengeKind` (`issue`, `verify`) con comentario de cabecera (strategy y por qué). **Todo tipo de desafío tiene verificación en servidor**; nunca se confía en un nivel o resultado declarado por el cliente.
3. Estado del desafío guardado con HMAC (clave derivada `SK("captcha", v, ["site:"+siteId])`); la respuesta se normaliza y se compara en tiempo constante.
4. Integrarlo en la **escalera de riesgo** del sitio: umbral de puntuación a partir del cual se emite este tipo y qué escalón le sigue.
5. Canje con token GCT-1 de un solo uso (`cid` único en `captcha_redemption`, condicional atómico).
6. Respetar proxies de confianza (CIDR) para la IP, `frame-ancestors` por sitio y rate limit del endpoint.
7. Métricas por hora y sitio; sin PII en logs.
8. Tests: emisión, verificación correcta, respuesta incorrecta, reuso, expiración, manipulación del lado del cliente y configuración de sitio ausente (fallo cerrado).

## Checklist de salida

Verificación en servidor demostrada por test, sin fallo abierto sin secreto configurado, i18n cubierta, documentación actualizada.
