-- Fingerprint of every table: number of rows and a sum of row hashes (PROJ-25, docs/backup.md).
-- Two tables with the same fingerprint have the same content. One source for all: ops/backup.sh,
-- ops/restore-test.sh and the real restore by hand. Changes nothing. As the owner, one database at a time:
--   psql -X -q -At -v ON_ERROR_STOP=1 -d <database> -f - < ops/fingerprints.sql
--
-- Prints `fingerprint|<schema>.<table>|<rows>|<sum>`. The first word tells these lines from warnings on stderr.
-- The settings make the text form of a row independent of the server's configuration.
-- `(t.*)` and not `t`: in a table with a column named t, `t` alone would be that column only.
SET TimeZone='UTC'; SET DateStyle='ISO, YMD'; SET IntervalStyle='postgres'; SET extra_float_digits=1; SET search_path=pg_catalog;
SELECT format('SELECT %L, %L, count(*), coalesce(sum(hashtextextended((t.*)::text, 0)::numeric), 0) FROM %I.%I t',
              'fingerprint', n.nspname || '.' || c.relname, n.nspname, c.relname)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_'
 ORDER BY 1 \gexec
