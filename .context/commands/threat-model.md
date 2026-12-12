# Comando: threat-model

Construye o actualiza el modelo de amenazas (`docs/THREAT-MODEL.md`) de una funcionalidad con STRIDE.

## Uso

`threat-model <funcionalidad>` (por ejemplo: "grant token-exchange", "captcha pow", "remote-verifier").

## Pasos

1. **Describir** la funcionalidad en un párrafo y dibujar el flujo de datos con sus fronteras de confianza (cliente, gateway, auth-server, DB, Redis, IdP externo, proveedor de notificaciones).
2. **Activos:** secretos (master key, claves de firma, secretos de clientes), tokens, datos de usuario, auditoría.
3. **Actores:** usuario legítimo, atacante anónimo, cliente malicioso, tenant vecino, integrador comprometido, insider con acceso de lectura a la DB.
4. **STRIDE por elemento:**
   - Spoofing: suplantación de cliente o usuario, replay.
   - Tampering: alteración de requests, tokens, filas de DB, cadena de auditoría.
   - Repudiation: acciones sin registro; `audit-chain`.
   - Information disclosure: logs, errores, timing, caché, cross-tenant.
   - Denial of service: agotamiento de rate limit, hashes costosos, regex, desafíos.
   - Elevation of privilege: BFLA, BOLA, confusión de tenant, downgrade de algoritmo.
5. **Controles existentes** (del WORKPLAN y de las reglas) y **brechas**.
6. **Riesgo residual** y decisión: mitigar, aceptar (con dueño) o diferir (con issue).
7. Derivar **tests de seguridad** concretos y enlazarlos a cada amenaza.

## Salida

Sección de `docs/THREAT-MODEL.md` con diagrama (texto o Mermaid), tabla de amenazas `id | STRIDE | escenario | control | estado` y lista de tests derivados.
