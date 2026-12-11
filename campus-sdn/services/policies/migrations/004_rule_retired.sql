-- 004_rule_retired.sql — baja lógica de reglas desde la consola.
-- Una regla eliminada pasa a 'retired': el motor solo aplica 'active' y el
-- listado la oculta, pero sus versiones y las decisiones que la citan se
-- conservan para la auditoría.

ALTER TABLE policy_rules DROP CONSTRAINT IF EXISTS policy_rules_status_check;
ALTER TABLE policy_rules ADD CONSTRAINT policy_rules_status_check
    CHECK (status IN ('active', 'disabled', 'draft', 'retired'));
