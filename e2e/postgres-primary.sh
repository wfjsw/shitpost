#!/bin/sh
set -eu
echo "host replication shitpost 0.0.0.0/0 trust" >> /var/lib/postgresql/data/pg_hba.conf
