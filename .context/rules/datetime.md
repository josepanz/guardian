# Regla: fechas, tiempo y reloj

El tiempo es una entrada de seguridad: skew, TTL y expiración deciden si algo es válido.

## Reglas

1. **UTC siempre** en almacenamiento, tokens y APIs. `timestamptz` en PostgreSQL; ISO-8601 con `Z` en JSON; `unix` en segundos (enteros) en claims JWT y en GRS-1.
2. **Reloj inyectado**: el core recibe un `Clock` (`() => number` en TS, `java.time.Clock` en Java). Prohibido llamar a `Date.now()` o `System.currentTimeMillis()` en lógica de dominio; así los vectores fijan el tiempo.
3. **Java 8:** `java.time` (`Instant`, `Duration`); prohibido `Date`/`Calendar`/`SimpleDateFormat` salvo en el borde con APIs heredadas.
4. **Claims JWT:** `exp`, `iat`, `nbf` y `auth_time` en segundos desde epoch; se validan con tolerancia de reloj configurable (por defecto 60 s) y nunca se acepta un token sin `exp`.
5. **GRS-1:** `ts` en unix; skew de +-300 s configurable; el nonce se retiene 2 x skew.
6. **TTL por defecto:** access token 5 a 15 min; OTP 5 min con 5 intentos; refresh con TTL absoluto y de inactividad; período de gracia de rotación de API key 24 h (rango 0 a 30 días); caché positiva de credenciales <= 60 s.
7. **Formato de `notAfter`** (GKB-1): ISO-8601 UTC o cadena vacía; las comparaciones se hacen sobre `Instant`, no sobre texto.
8. **Fecha en claves derivadas** (`ipH` de GCT-1): `yyyy-mm-dd` en UTC, nunca fecha local.
9. **Zonas horarias:** solo se aplican al renderizar en UI o en plantillas de notificación; el valor persistido sigue en UTC.
10. Tests de tiempo con reloj falso; sin `sleep`. Probar siempre los bordes (justo antes, justo en y justo después del límite).

## Antipatrones

- Comparar fechas como strings sin normalizar.
- Usar la hora del servidor de base de datos como fuente de verdad de expiración mezclada con la del proceso.
- Calcular expiración con `iat + ttl` sin validar desbordamiento ni `ttl` negativo.
