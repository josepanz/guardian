# GCT-1 — Token de captcha de un solo uso

Versión del formato: `gct1`. Vectores: `spec/vectors/gct1.json`. Depende de GKD-1.

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Token firmado que el motor de captcha emite al resolver un desafío y que el backend del sitio canjea una sola vez (`siteverify`). Está ligado a un sitio, a un host, a una acción y, opcionalmente, a la IP del cliente.

## 2. Construcción

```
token    = "gct1." b64u(payloadJSON) "." b64u(HMAC-SHA256(SK("captcha", v, ["site:" + sid]), "gct1." ‖ payloadB64))
payload  = { v, sid, cid, kind, lvl, act, host, ipH, iat, exp [, cdata] }
ipH      = b64u( HMAC-SHA256(SK("captcha", v, ["scope:ip"]), LP(ip) ‖ LP(yyyy-mm-dd))[0..16] )
```

- La entrada del MAC es el literal ASCII `gct1.` seguido de los caracteres de `payloadB64` tal como viajan (no se re-serializa el JSON). Como `b64u` no contiene `.`, la concatenación es inequívoca.
- `v`: versión de la master key (entero ≥ 1). `sid`: id del sitio. `cid`: id único del desafío. `kind`: tipo de desafío (`pow`, `arithmetic`, `riddle`, `slider`, …). `lvl`: nivel de la escalera de riesgo (entero ≥ 0). `act`: acción protegida. `host`: hostname del sitio. `ipH`: ver abajo. `iat` y `exp`: segundos Unix.
- **Serialización del payload (emisor):** JSON compacto (sin espacios), esas 10 claves en ese orden y, opcionalmente, `cdata` al final, UTF-8 sin escapar los caracteres no ASCII. Un verificador no depende del orden ni del formato: valida los campos tras verificar el MAC.
- **`ipH`:** el primer medio (16 bytes) del HMAC, en `b64u` (22 caracteres). `ip` es la dirección en su forma textual canónica (IPv4 decimal con puntos; IPv6 en minúscula comprimida según RFC 5952; el llamador la normaliza). La fecha es el día UTC de `iat` en formato `yyyy-mm-dd`. Sin ligadura de IP, `ipH` es la cadena vacía. La IP nunca viaja en claro.

## 3. Verificación

Orden obligatorio:

1. Tres partes separadas por `.` con la primera igual a `gct1` (`BAD_FORMAT`). `payloadB64` y el MAC con `b64u` estricto (`BAD_ENCODING`).
2. Parsear el JSON con detección de claves duplicadas (`BAD_JSON`) y extraer **solo** `v` (entero) y `sid` (cadena); si no están: `BAD_PAYLOAD`. Ningún otro campo es confiable todavía.
3. Estado de `v`: desconocida `UNKNOWN_VERSION`; `retired` `VERSION_RETIRED`.
4. Derivar `SK("captcha", v, ["site:" + sid])`, recalcular el MAC y comparar en tiempo constante: `INVALID_MAC`.
5. Validar el payload completo: las 10 claves y, como mucho, `cdata`; tipos correctos (`v`, `lvl`, `iat`, `exp` enteros; `sid`, `cid`, `kind`, `act`, `host`, `ipH` cadenas; `cid` no vacío; `cdata`, si está, cadena de 1 a 255 caracteres). Si no: `BAD_PAYLOAD`.
6. `sid` igual al sitio que canjea: `SITE_MISMATCH`.
7. TTL: `exp > iat` y `exp − iat <= 600` (`INVALID_TTL`).
8. `now >= exp`: `EXPIRED`. `iat > now + 60`: `NOT_YET_VALID`.
9. Si el sitio espera un host: `host` igual (`HOST_MISMATCH`).
10. Si el servidor conoce la IP del cliente: `ipH` MUST ser no vacío y coincidir con el recalculado con el día UTC de `iat` (tiempo constante); si no, `IP_MISMATCH`.

### 3.1 Canje de un solo uso

Tras verificar, el canje inserta `cid` en `captcha_redemption` con restricción de unicidad (insert atómico). Si ya existe: `REPLAYED_CID`. La verificación sin canje (previsualización) MUST NOT marcar el `cid`. El registro se conserva al menos hasta `exp`.

## 4. Consideraciones de seguridad

- **Un solo uso** depende del store atómico; sin él, el sitio MUST fallar cerrado.
- **Sin IP en claro:** `ipH` está truncado y con HMAC con clave y fecha, por lo que no sirve para rastrear usuarios entre días ni se puede revertir sin la clave.
- **Clave por sitio:** un sitio comprometido no permite falsificar tokens de otro.
- **TTL corto** (default 300 s, máximo 600 s) limita el valor de un token robado.
- **Confianza:** nada del payload se usa antes de verificar el MAC, salvo `v` y `sid` necesarios para derivar la clave; ambos se validan contra listas conocidas (versión registrada, sitio registrado).
- **Fallo cerrado:** una configuración de secreto ausente rechaza todos los canjes; nunca se acepta un token sin verificar.
- **IP real:** `ip` se toma solo de proxies de confianza explícitos (CIDR), nunca de `X-Forwarded-For` arbitrario.

## 5. Decisiones sobre ambigüedades

- El plan escribe el segmento de la clave de IP como `["ip"]`; GKD-1 exige `tipo:valor`, por lo que se usa `scope:ip`.
- La fecha de `ipH` es la de `iat` (UTC): el verificador la reconstruye del propio token, sin depender de la hora de canje.
- Se fija un máximo de 600 s al TTL y 60 s de tolerancia a `iat` futuro, no definidos en el plan.

- `cdata` (desde guardian 1.13.0) es un dato del integrador: solo se emite si se pidió, así que los tokens sin él no cambian. Un verificador anterior rechaza (`BAD_PAYLOAD`) los tokens que lo traen: actualizar los verificadores locales antes de usarlo.

## 6. Vectores

`gct1.json`: `gct1-ip-hash`, `gct1-issue` (con ligadura de IP, unicode, `ipH` vacío, rechazo de orden de campos), `gct1-verify` (válido; expirado en el borde `now == exp`; `iat` futuro; TTL excesivo; sitio, host e IP distintos; MAC alterado; payload cambiado; versión retirada o desconocida; formato) y `gct1-redeem-sequence` (segundo canje de un `cid` rechazado).
