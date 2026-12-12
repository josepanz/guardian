-- Pre-publicación de claves de firma: estado `pending` y marca de publicación.
-- Compatible hacia atrás. El valor nuevo del enum no puede usarse en esta misma transacción:
-- el índice que lo referencia va en la migración siguiente.
ALTER TYPE "signing_key_state" ADD VALUE IF NOT EXISTS 'pending';

ALTER TABLE "signing_key" ADD COLUMN "published_at" TIMESTAMPTZ(3);
