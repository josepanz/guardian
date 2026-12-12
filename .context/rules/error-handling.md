# Regla: manejo de errores

## Hacia afuera: genérico y consistente

- Los errores HTTP siguen el formato del protocolo: OAuth (`error`, `error_description` genérico) en `/oauth2/*` y RFC 9457 `application/problem+json` en la API de administración, ambos con `traceId`.
- Mensajes genéricos: nunca revelan si una cuenta existe, qué validación específica falló en autenticación ni el texto del error de un IdP, LDAP o verificador remoto.
- Mapa mínimo: 400 entrada inválida; 401 autenticación (con `WWW-Authenticate`; `insufficient_user_authentication` para step-up, RFC 9470); 403 permiso insuficiente; 404 inexistente **o ajeno**; 409 conflicto; 429 rate limit (con `Retry-After`); 503 dependencia crítica caída (fallo cerrado, p. ej. store de nonces).
- Nunca devolver stack traces ni mensajes de excepción internos.

## Hacia adentro: específico y con contexto

- Jerarquía de errores propia y tipada (`GuardianError` con `code` estable); un código por causa, documentado. En Java, excepciones específicas; sin `catch (Exception)` que traguen.
- Se preserva la causa (`cause`) y el `traceId`; el detalle va a logs estructurados **sin secretos ni PII** (enmascarar identificadores, últimos 4 como `hint`).
- Violaciones de uso de claves (GKB-1: firmar con `verify-only`, exportar con `exportability=none`) lanzan error y quedan en la auditoría.

## Reglas

1. **Fallo cerrado:** ante duda o dependencia caída, se rechaza. Se prohíbe "continuar sin verificar".
2. **No reintentar lo no idempotente.** Los reintentos (clientes de IdP, notificaciones) usan backoff exponencial con jitter, tope y circuit breaker por proveedor; las operaciones con efectos llevan clave de idempotencia.
3. **Timeouts** explícitos en toda llamada de red; sin esperas infinitas.
4. Un fallo en un canal de notificación activa el failover del siguiente proveedor; el ledger registra cada intento con el destinatario enmascarado.
5. Los errores de validación de entrada se agrupan por campo sin reflejar el valor recibido.
6. Las excepciones no se usan para control de flujo normal. El resultado de verificar (válido, inválido, expirado, revocado) es un valor, no una excepción, en el core.
7. Tiempo de respuesta uniforme en autenticación: usuario inexistente compara contra hash señuelo.

## Auditoría

Todo rechazo de seguridad relevante (reuso de refresh, firma inválida, replay, permiso denegado en ruta sensible) genera un evento en la cadena `audit-chain` con actor, recurso y razón interna, aunque la respuesta externa sea genérica.
