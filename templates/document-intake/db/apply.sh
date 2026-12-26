#!/bin/sh
# Applies schema and roles in one transaction: completely or not at all. Safe to run again.
# Needs psql, the PG* variables of the owner, INTAKE_WORKER_PASSWORD and INTAKE_REVIEW_PASSWORD.
set -eu
: "${INTAKE_WORKER_PASSWORD:?not set}" "${INTAKE_REVIEW_PASSWORD:?not set}"
cd "$(dirname "$0")"
PGOPTIONS="-c client_min_messages=warning" exec psql -X -q -v ON_ERROR_STOP=1 --single-transaction \
  -f 001_schema.sql -f 002_roles.sql
