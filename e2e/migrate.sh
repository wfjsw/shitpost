#!/bin/sh
# Wait for postgres, then apply every migration in filename order, stopping on
# the first SQL error. `docker compose run` re-starts one-shot dependencies, so
# this may run several times against the same database: record what has been
# applied and skip it the next time.
set -eu

until pg_isready -U "$PGUSER" -d "$PGDATABASE"; do
    sleep 1
done

psql -v ON_ERROR_STOP=1 -q <<'SQL'
CREATE TABLE IF NOT EXISTS e2e_schema_migrations (
    filename   text PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);
SQL

# Shell glob order is deterministic: portable migrations first, then native
# PostgreSQL additions. SQLite-only `.sql.sqlite` files stay off this runner.
for file in /migrations/*.sql /migrations/*.sql.postgres; do
    name=$(basename "$file")
    if [ "$(psql -tAc "SELECT 1 FROM e2e_schema_migrations WHERE filename = '$name'")" = "1" ]; then
        echo "skipping $file (already applied)"
        continue
    fi
    echo "applying $file"
    psql -v ON_ERROR_STOP=1 -f "$file"
    psql -v ON_ERROR_STOP=1 -q -c "INSERT INTO e2e_schema_migrations (filename) VALUES ('$name')"
done
