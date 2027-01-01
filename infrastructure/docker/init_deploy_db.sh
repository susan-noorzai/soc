#!/bin/sh
set -eu

psql \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    --set ON_ERROR_STOP=1 <<'SQL'
\getenv app_password DEPLOY_DB_PASSWORD

CREATE ROLE sentinelsoc_deploy
    LOGIN PASSWORD :'app_password';

ALTER DATABASE sentinelsoc_deploy
    OWNER TO sentinelsoc_deploy;

ALTER SCHEMA public
    OWNER TO sentinelsoc_deploy;
SQL
