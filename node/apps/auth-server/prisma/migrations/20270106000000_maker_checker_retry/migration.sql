-- Oleada 22: un pedido de doble control cuya ejecución falla vuelve a `pending` y registra el código
-- cerrado del fallo (sin datos sensibles) y cuántos intentos de aprobación hubo (revisado a mano).
-- Compatible hacia atrás: columnas nuevas, nulas / con default 0.
ALTER TABLE "maker_checker_request" ADD COLUMN "last_error_code" TEXT;
ALTER TABLE "maker_checker_request" ADD COLUMN "attempts" INTEGER NOT NULL DEFAULT 0;
