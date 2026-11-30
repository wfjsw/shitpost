#!/bin/sh
# Wait for postgres, then apply every migration in filename order, stopping on
# the first SQL error.
set -eu

until pg_isready -U "$PGUSER" -d "$PGDATABASE"; do
    sleep 1
done

for file in /migrations/*.sql; do
    echo "applying $file"
    psql -v ON_ERROR_STOP=1 -f "$file"
done
