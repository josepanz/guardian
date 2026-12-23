-- Oleada 22 (extensibilidad): las reglas `map` de una fuente de identidad pueden escribir un atributo
-- extensible del usuario (`set_attribute`). El valor se agrega solo en esta migración y se usa en la
-- siguiente (PostgreSQL no deja usar un valor de enum nuevo dentro de la misma transacción).
ALTER TYPE "map_action" ADD VALUE IF NOT EXISTS 'set_attribute';
