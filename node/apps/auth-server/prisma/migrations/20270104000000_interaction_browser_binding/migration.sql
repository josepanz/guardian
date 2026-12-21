-- Oleada 20d: la interacción de login/consentimiento queda ligada al navegador que la inició
-- (revisado a mano). Solo agrega una columna nula: HMAC del valor de la cookie `__Secure-gd_ix_*`.
-- Nula en las interacciones nativas (sin navegador, exentas); una interacción de navegador sin hash se
-- rechaza (fail-closed), así que las que estaban en vuelo al desplegar vuelven a empezar (TTL corto).
-- `notice_pending`: el login terminó con términos pendientes Y con avisos no bloqueantes; tras aceptar los
-- términos la UI los muestra antes de seguir (antes se perdían). Booleano con default: compatible.
ALTER TABLE "oauth_interaction"
  ADD COLUMN "browser_binding_hash" TEXT,
  ADD COLUMN "notice_pending" BOOLEAN NOT NULL DEFAULT false;
