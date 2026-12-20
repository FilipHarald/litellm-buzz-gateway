-- Run as a DBA. The gateway role receives EXECUTE only, not table access.
BEGIN;
-- Expected LiteLLM-compatible tables; VerificationToken.token contains SHA-256.
CREATE SCHEMA IF NOT EXISTS buzz_gateway;
REVOKE ALL ON SCHEMA buzz_gateway FROM PUBLIC;

CREATE OR REPLACE FUNCTION buzz_gateway.authorize_key(p_token_hash text, p_required_tag text)
-- The required tag is checked against current authoritative row metadata.
RETURNS TABLE(key_alias text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT k.key_alias
    FROM public."LiteLLM_VerificationToken" AS k
    LEFT JOIN public."LiteLLM_TeamTable" AS t ON t.team_id = k.team_id
    LEFT JOIN public."LiteLLM_UserTable" AS u ON u.user_id = k.user_id
   WHERE k.token = p_token_hash
     AND k.key_alias IS NOT NULL AND k.key_alias <> ''
     AND k.blocked IS NOT TRUE
     AND coalesce(k.metadata::jsonb ->> 'password_reset_required', 'false') = 'false'
     AND (k.expires IS NULL OR k.expires > now())
     AND (k.team_id IS NULL OR t.team_id IS NOT NULL AND t.blocked IS NOT TRUE)
     AND (k.user_id IS NULL OR u.user_id IS NOT NULL)
     AND jsonb_typeof(k.metadata::jsonb -> 'tags') = 'array'
     AND (k.metadata::jsonb -> 'tags') ? p_required_tag
     AND k.key_alias ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$'
     AND lower(k.key_alias) NOT LIKE 'sk-%'
     AND lower(k.key_alias) NOT LIKE 'nsec1%'
     AND k.key_alias !~ '^[0-9a-fA-F]{64}$'
     AND NOT EXISTS (SELECT 1 FROM public."LiteLLM_VerificationToken" k2
                      WHERE k2.key_alias = k.key_alias AND k2.token <> k.token)
$$;

REVOKE ALL ON FUNCTION buzz_gateway.authorize_key(text, text) FROM PUBLIC;
-- Replace buzz_gateway_role with the dedicated gateway DB role at installation.
GRANT USAGE ON SCHEMA buzz_gateway TO buzz_gateway_role;
GRANT EXECUTE ON FUNCTION buzz_gateway.authorize_key(text, text) TO buzz_gateway_role;
COMMIT;
