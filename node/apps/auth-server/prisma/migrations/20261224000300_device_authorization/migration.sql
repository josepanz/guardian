-- Oleada 14f: device authorization grant (RFC 8628). Tabla nueva, compatible hacia atrás.
-- `device_code` y `user_code` se guardan solo como HMAC con clave (nunca en claro).
CREATE TYPE "device_auth_status" AS ENUM ('pending', 'approved', 'denied', 'consumed');

CREATE TABLE "device_authorization" (
  "id"                 UUID                  NOT NULL,
  "tenant_id"          UUID                  NOT NULL,
  "client_id"          UUID                  NOT NULL,
  "device_code_hash"   TEXT                  NOT NULL,
  "user_code_hash"     TEXT                  NOT NULL,
  "master_key_version" INTEGER               NOT NULL,
  "scope"              TEXT                  NOT NULL,
  "audience"           TEXT,
  "status"             "device_auth_status"  NOT NULL DEFAULT 'pending',
  "claimed_at"         TIMESTAMPTZ(3),
  "session_id"         UUID,
  "interval_seconds"   INTEGER               NOT NULL,
  "last_polled_at"     TIMESTAMPTZ(3),
  "expires_at"         TIMESTAMPTZ(3)        NOT NULL,
  "created_at"         TIMESTAMPTZ(3)        NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at"         TIMESTAMPTZ(3)        NOT NULL,
  CONSTRAINT "device_authorization_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "device_authorization_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "client" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "device_authorization_device_code_hash_key" ON "device_authorization" ("device_code_hash");
CREATE UNIQUE INDEX "device_authorization_user_code_hash_key" ON "device_authorization" ("user_code_hash");
CREATE INDEX "device_authorization_tenant_id_idx" ON "device_authorization" ("tenant_id");
CREATE INDEX "device_authorization_expires_at_idx" ON "device_authorization" ("expires_at");
