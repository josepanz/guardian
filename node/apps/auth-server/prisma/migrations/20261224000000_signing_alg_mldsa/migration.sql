-- Oleada 14f: claves de firma ML-DSA-65 (revisado a mano; no lo genera `migrate diff`).
-- Compatible hacia atrás. El valor nuevo del enum no puede usarse en esta misma transacción: los
-- índices que lo referencian van en la migración siguiente.
ALTER TYPE "signing_alg" ADD VALUE IF NOT EXISTS 'ML-DSA-65';
