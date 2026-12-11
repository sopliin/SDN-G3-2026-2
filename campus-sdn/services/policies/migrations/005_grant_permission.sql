-- 005_grant_permission.sql — permiso de la concesión.
-- La aprobación de una elevación (P29) escribe la concesión con su
-- permiso (P03) y el motor la limita a ese permiso, pero la columna no
-- existía en la base: aprobar fallaba con «columnas desconocidas en
-- dir_resource_grants: ['permission']». Se añade de forma idempotente;
-- NULL significa «cualquier permiso», como ya lo interpreta el motor.

ALTER TABLE dir_resource_grants ADD COLUMN IF NOT EXISTS permission TEXT;
