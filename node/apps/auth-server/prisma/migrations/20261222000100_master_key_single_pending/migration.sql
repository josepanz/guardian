-- A lo sumo UNA master key pendiente de aprobación a la vez (revisado a mano; no lo genera `migrate diff`).
CREATE UNIQUE INDEX "master_key_single_pending" ON "master_key_version" ("state") WHERE "state" = 'pending';
