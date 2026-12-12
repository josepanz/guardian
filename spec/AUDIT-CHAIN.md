# AUDIT-CHAIN — Cadena de auditoría con hash encadenado

Versión del formato: `ac1`. Vectores: `spec/vectors/audit-chain.json`. Depende de GKD-1 (purpose `audit-chain`).

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Registro append-only de eventos de seguridad (rechazos, operaciones con claves, cambios sensibles) donde cada evento queda ligado al anterior por un MAC con clave. Quien modifique, borre o reordene una fila intermedia rompe la cadena y la verificación lo detecta. La cadena es **por ámbito** (`scope`): un tenant o el ámbito global.

## 2. Construcción

```
K        = SK("audit-chain", v, [scope])        scope = "tenant:<publicId>" | "scope:global"
GENESIS  = 64 caracteres "0"                    (hash previo del primer evento de una cadena)
canon    = "AC1" ‖ LP(prev) ‖ LP(dec(seq)) ‖ LP(dec(at)) ‖ LP(actor) ‖ LP(action)
                 ‖ LP(resource) ‖ LP(outcome) ‖ LP(reason)
hash     = hex(HMAC-SHA256(K, canon))           64 caracteres hex en minúscula
```

- `"AC1"` son 3 bytes ASCII sin LP. `prev` es el `hash` del evento anterior (o `GENESIS`), en hex como viaja y se guarda.
- `seq`: entero ≥ 1, consecutivo dentro del ámbito. `at`: segundos Unix (entero ≥ 0), UTC.
- `actor`, `action`: cadenas no vacías. `resource`, `reason`: cadenas, vacías permitidas. Ningún campo supera 1024 bytes UTF-8 ni contiene caracteres de control.
- `outcome` ∈ `success`, `failure`, `denied`.
- `v` es la versión de la master key con la que se calculó el MAC; se guarda con el evento (no entra en `canon`: ya está ligada por la clave).
- `reason` es un código interno estable (por ejemplo `sign:MODE_VIOLATION`); MUST NOT contener secretos, tokens ni PII sin enmascarar.

## 3. Alta de un evento

1. Tomar el último evento del ámbito (serializado por el almacén: transacción con bloqueo o restricción única `(scope, seq)`).
2. `seq = último.seq + 1` (o 1) y `prev = último.hash` (o `GENESIS`).
3. Calcular `hash` con la versión `active`: `VERSION_NOT_ACTIVE` si no lo es (GKD-1 §3.5).

## 4. Verificación de un tramo

Entrada: eventos consecutivos de un ámbito, `start_seq` (1 para la cadena completa) y `anchor` (el `hash` del evento `start_seq - 1`, o `GENESIS` si `start_seq = 1`). Para cada evento, en orden:

1. Formato: `prev` y `hash` de 64 hex en minúscula, campos válidos según §2 (`BAD_FORMAT`).
2. Estado de `v`: desconocida `UNKNOWN_VERSION`; `retired` `VERSION_RETIRED`. `active` y `verify-only` validan.
3. `seq` igual al esperado (`SEQ_GAP`).
4. `prev` igual al hash del evento anterior o al `anchor`, en tiempo constante (`PREV_MISMATCH`).
5. `hash` igual al recalculado, en tiempo constante (`HASH_MISMATCH`).

Resultado válido: `{ "valid": true, "length": n, "head_hex": <hash del último> }` (con tramo vacío, `head_hex = anchor`). El primer fallo corta la verificación.

## 5. Consideraciones de seguridad

- **Detecta manipulación, no truncado de la cola:** quitar los últimos eventos deja una cadena válida. Para detectarlo, el `head` (`seq` y `hash`) se ancla fuera de la base (log inmutable, otro servicio) y se pasa como referencia al verificar.
- **MAC con clave** (no un hash pelado): quien solo tiene acceso de escritura a la base no puede recalcular la cadena tras editar.
- **Clave por ámbito:** una cadena de tenant no se puede reescribir con la clave de otro; delegar `SK(audit-chain, v, [tenant:x])` permite verificar a un tercero sin la ROOT.
- **Rotación de master key:** los eventos antiguos conservan su `v`; mientras `v` sea `verify-only` se verifican. Retirarla exige antes anclar el head y archivar el tramo.
- **Sin UPDATE ni DELETE** sobre la tabla; el permiso de DB se revoca cuando es posible.

## 6. Decisiones sobre ambigüedades

- El plan no fija los campos; se eligen los mínimos que identifican quién, qué, sobre qué y con qué resultado. Datos libres (payloads) quedan fuera de la cadena para no filtrar PII.
- Los segmentos de la clave usan `tipo:valor` (GKD-1): `tenant:<publicId>` y `scope:global`.
- `hash` en hex (no `b64u`) para poder inspeccionarlo y compararlo a simple vista en la base.
- Pendiente: la implementación Java (`java/guardian-core`) llega en una oleada posterior; en esta oleada solo la cubren la referencia en Python y el core Node.

## 7. Vectores

`audit-chain.json`: `audit-chain-hash` (genesis, encadenado, unicode, ámbito global, otra versión, rechazos de campos y de versión no activa) y `audit-chain-verify` (cadena válida, tramo con ancla, tramo vacío, evento alterado, `prev` roto, hueco de `seq`, reordenado, versión `verify-only` y `retired`, ámbito equivocado).
