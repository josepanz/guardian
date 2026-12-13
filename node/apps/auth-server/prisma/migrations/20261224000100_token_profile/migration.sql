-- Oleada 14f: perfiles de firma de tokens por tenant y por cliente (revisado a mano).
-- Compatible hacia atrás: el tenant nace en `classic` y el cliente hereda (nulo).
CREATE TYPE "token_profile" AS ENUM ('classic', 'hybrid', 'pq');

ALTER TABLE "tenant" ADD COLUMN "token_profile" "token_profile" NOT NULL DEFAULT 'classic';
ALTER TABLE "client" ADD COLUMN "token_profile" "token_profile";

-- Una clave `active` y una `pending` por FAMILIA (clásica: ES256 y RS256; PQ: ML-DSA-65), no una sola
-- en total: el perfil `hybrid` firma con una clásica y una PQ a la vez.
DROP INDEX "signing_key_single_active";
DROP INDEX "signing_key_single_pending";
CREATE UNIQUE INDEX "signing_key_single_active" ON "signing_key" ((("alg" = 'ML-DSA-65'))) WHERE "state" = 'active';
CREATE UNIQUE INDEX "signing_key_single_pending" ON "signing_key" ((("alg" = 'ML-DSA-65'))) WHERE "state" = 'pending';

SELECT fn_guardian_data_audit_sync();
