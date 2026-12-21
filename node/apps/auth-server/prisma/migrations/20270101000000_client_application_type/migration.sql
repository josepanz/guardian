-- Oleada 19b: tipo de aplicación del cliente OAuth (`web` | `native`, RFC 8252) y bandera auditada de
-- cliente propio de confianza (revisado a mano). Compatible hacia atrás: los clientes existentes quedan
-- `web` y sin la bandera, o sea con exactamente las reglas de antes. Un cliente nativo solo puede ser
-- público (sin secreto); la regla fina (redirects, consentimiento) la valida la aplicación.

CREATE TYPE "application_type" AS ENUM ('web', 'native');

ALTER TABLE "client"
  ADD COLUMN "application_type" "application_type" NOT NULL DEFAULT 'web',
  ADD COLUMN "trusted_first_party" BOOLEAN NOT NULL DEFAULT false,
  ADD CONSTRAINT "client_native_public_check" CHECK ("application_type" <> 'native' OR "type" = 'public'),
  ADD CONSTRAINT "client_trusted_first_party_native_check" CHECK (NOT "trusted_first_party" OR "application_type" = 'native');

SELECT fn_guardian_data_audit_sync();
