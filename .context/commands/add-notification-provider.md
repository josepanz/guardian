# Comando: add-notification-provider

Agrega un proveedor de SMS o email al subsistema de notificaciones del `auth-server`.

## Proveedores existentes

SMS: `twilio`, `infobip`, `aws-sns`, `console`. Email: `smtp`, `ses`, `sendgrid`, `console`.

## Pasos

1. Elegir el canal (SMS o email) e implementar la interfaz del canal (adapter): `send(message): Promise<DeliveryResult>`. Un archivo por proveedor con comentario de cabecera (adapter y por qué).
2. Configuración validada por DTO; credenciales por variables de entorno o gestor de secretos, nunca en código ni en fixtures.
3. Registrar el proveedor en la cadena de failover y asignarle **circuit breaker propio**, timeout explícito y reintentos con backoff exponencial y jitter (solo operaciones idempotentes, con clave de idempotencia).
4. Plantillas con i18n; el prefijo telefónico por defecto sale de la configuración, no del código.
5. Registrar cada envío en el ledger con el **destinatario enmascarado**; nunca el cuerpo con OTP ni tokens.
6. Normalizar errores del proveedor a un código interno; no reenviar el texto del proveedor hacia afuera.
7. Tests con el proveedor simulado (por ejemplo, servidor HTTP local): éxito, 5xx con failover, timeout, circuit breaker abierto y enmascarado en ledger.
8. Documentar variables de entorno nuevas en `docs/` y en el reporte.

## Checklist de salida

Sin PII ni secretos en logs, failover probado, cooldown de reenvíos respetado, `console` sigue siendo el proveedor de desarrollo.
