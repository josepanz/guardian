# REMOTE-VERIFIER — Contrato del verificador remoto de un integrador

Versión del formato: `1`. Vectores: `spec/vectors/remote-verifier.json`. Depende de GKD-1 (convenciones, HKDF) y de GRS-1 (firma de requests y anti-replay).

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Una fuente de identidad `remote-verifier` delega la verificación de credenciales en un sistema del integrador que guardian no aloja. guardian envía `{tenant, email, password}` firmado con GRS-1; el integrador responde `{subject, claims}` también firmado, ligado a ESE pedido. guardian emite sus propios tokens a partir de la respuesta. Este documento fija el contrato para que un integrador Node o Java lo implemente con el core de guardian, sin reimplementar criptografía.

## 2. Secreto compartido y claves por dirección

Ambas partes comparten un secreto de **32 bytes o más** (`shared`), generado por guardian con CSPRNG y entregado al integrador una sola vez. Una implementación MUST rechazar un secreto más corto (`BAD_SHARED_SECRET`).

```
K_dir = HKDF-Expand(PRK = shared, info = "rv1" ‖ LP(direction), L = 32)      direction ∈ { "request", "response" }
```

Otra dirección: `BAD_DIRECTION`. `shared` se usa directo como PRK (ya es uniforme y de 256 bits o más). Las dos claves son distintas: una firma de una dirección MUST NOT verificar en la otra (un atacante no puede reflejar el pedido como respuesta).

## 3. Pedido (guardian → integrador)

```
POST <url del integrador>      Content-Type: application/json
Authorization: GRS1-HMAC-SHA256 kid=gdn,ts=<unix>,nonce=<b64u 16B>,headers=host;content-type,sig=<b64u>
{"tenant":"<slug>","email":"<email en minúscula>","password":"<contraseña>"}
```

- Firma GRS-1 con `K_request`, `kid = gdn`, headers firmados `host;content-type`, método `POST` y el request-target exacto (`/ruta?query`).
- El integrador MUST verificar firma y skew (GRS-1 §5, default ±300 s) y MUST registrar `gdn:<nonce>` en un store de nonces (`SET NX`, TTL 2 × skew) para rechazar repeticiones; sin store responde 503.
- Credenciales rechazadas: cualquier 4xx. 5xx, timeout o respuesta no verificable se trata como rechazo (fallo cerrado).

## 4. Respuesta (integrador → guardian)

```
200 OK      Content-Type: application/json
x-gdn-request-nonce: <nonce del Authorization del pedido>
Authorization: GRS1-HMAC-SHA256 kid=rv,ts=<unix>,nonce=<b64u 16B>,headers=host;content-type;x-gdn-request-nonce,sig=<b64u>
{"subject":"<id estable>","claims":{ ... }}
```

- La firma de la respuesta es GRS-1 con `K_response` y `kid = rv`, calculada sobre **el mismo método, el mismo request-target y el mismo `host` del pedido**, con el `content-type` de la respuesta y el header `x-gdn-request-nonce`, y el cuerpo de la respuesta como body.
- `x-gdn-request-nonce` MUST ser el `nonce` del `Authorization` del pedido. Esto liga la respuesta a un pedido: una respuesta capturada de otro pedido no sirve aunque su firma sea válida.
- guardian verifica en este orden y se detiene en el primer fallo:
  1. Hay `Authorization` y `x-gdn-request-nonce`: `MISSING_RESPONSE_SIGNATURE`.
  2. El eco coincide con el nonce del pedido (tiempo constante): `NONCE_MISMATCH`.
  3. Firma GRS-1 de `K_response` con `kid = rv` (`UNKNOWN_KID`, `ALG_MISMATCH`, `TS_OUT_OF_SKEW`, `INVALID_SIGNATURE`; GRS-1 §5 pasos 1 a 4). El nonce de la respuesta NO se consume: la unicidad la garantiza el nonce del pedido, que es único por construcción.
- `subject` es una cadena no vacía de hasta 256 caracteres; `claims` es un objeto. Cualquier otra forma es un rechazo.

## 5. API de referencia

| Operación                     | Node (`@josepanz/guardian-core`)                    | Java (`io.github.josepanz.guardian.core.grs.RemoteVerifier1`) |
| ----------------------------- | --------------------------------------------------- | ------------------------------------------------------------- |
| Clave de una dirección        | `remoteVerifierKey`                                 | `key`                                                         |
| guardian: firmar pedido       | `signRemoteVerifierRequest`                         | `signRequest`                                                 |
| Integrador: verificar pedido  | `verifyRemoteVerifierRequest` + `NonceStore` propio | `verifyRequest` (recibe el `NonceStore`)                      |
| Integrador: firmar respuesta  | `signRemoteVerifierResponse`                        | `signResponse`                                                |
| guardian: verificar respuesta | `verifyRemoteVerifierResponse`                      | `verifyResponse`                                              |

## 6. Consideraciones de seguridad

- **Dominios separados:** una clave por dirección y `kid` distinto evitan el reflejo del pedido como respuesta.
- **Ligadura al pedido:** el eco del nonce, firmado, impide reutilizar respuestas viejas o de otro pedido. La skew limita además la antigüedad.
- **Tiempo constante** en el eco y el HMAC. **Cuerpo:** el hash del cuerpo está en el canonical (GRS-1 §2); un proxy que reescriba el JSON rompe la firma.
- **Secreto:** se guarda cifrado en reposo con GEE-1 y nunca se loguea. Rotarlo exige coordinar ambas partes.
- **SSRF:** guardian solo llama a hosts de una allowlist, con timeout, tope de tamaño y circuit breaker; nunca reenvía el error del integrador al usuario.
- **Contraseña en tránsito:** el pedido lleva la contraseña en claro dentro de TLS; el canal MUST ser TLS fuera de localhost.

## 7. Decisiones sobre ambigüedades

- El eco va en un header y no en el cuerpo: así el cuerpo `{subject, claims}` queda libre de metadatos de transporte y el nonce entra en el canonical como header firmado.
- El método y el target de la respuesta son los del pedido (no "200"): evita un canonical sin método y reutiliza GRS-1 sin cambios.
- El nonce de la respuesta no entra al store: si entrara, un fallo del store de guardian no debería invalidar una respuesta ya ligada a un pedido único.

## 8. Vectores

`remote-verifier.json`: `rv-direction-key` (ambas direcciones, secretos de 32 y 64 bytes, secreto corto y dirección inválida), `rv-sign-request`, `rv-verify-request` (borde de skew, cuerpo, target, host y content-type alterados, otro secreto, kid cruzado), `rv-sign-response` y `rv-verify-response` (borde de skew, cuerpo alterado, nonce de otro pedido, eco alterado o ausente, sin `Authorization`, reflejo con la clave de ida, kid cruzado, otro target, otro content-type, otro secreto).
