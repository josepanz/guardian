-- A lo sumo UNA clave de firma pendiente a la vez (revisado a mano; no lo genera `migrate diff`).
CREATE UNIQUE INDEX "signing_key_single_pending" ON "signing_key" ("state") WHERE "state" = 'pending';
