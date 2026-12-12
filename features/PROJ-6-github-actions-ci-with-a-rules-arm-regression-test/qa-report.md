# QA-Bericht: PROJ-6 GitHub Actions CI with a rules-arm regression test (#17)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-12 · **Commit:** `566572a` (vor dem QA-Commit)

## Ergebnis
**Produktionsreif:** Ja (mit Einschränkung: der Workflow selbst und der Postgres-Job wurden nicht auf GitHub ausgeführt)
- Akzeptanzkriterien (im PR): 5 von 5 bestanden
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: `ci/ci.yml` und `ci/README.md` existieren; kein `.github/`-Ordner im Repo.
- ✅ AK-2: `ruff check`, `ruff format --check`, `mypy` grün; `pytest -q`: 205 passed, 8 skipped (die 8 bekannten Postgres-Tests ohne `TEST_DATABASE_URL`).
- ✅ AK-3: `test_ci_workflow.py` (6 Tests) grün gegen `ci/ci.yml`: fünf Job-IDs, alle `uses:` auf 40-stellige SHA gepinnt, `permissions: {contents: read}`, kein `secrets.`, Postgres-Image gleich dem aus `compose.yaml`.
- ✅ AK-4: `test_evals_rules_regression.py` (3 Tests) grün: 22/22 Regel-Prioritäten stimmen, missed P1 = 4 ({c01, c02, c03, c18}), unjustified downgrades = 5, agreement 0.7273, schema failure 0.0, Kosten 0.0.
- ✅ AK-5: Diff gegen `main` berührt nur README.md, docs/stack.md, docs/cve-triage/evals.md, ci/, die zwei Testdateien und die Feature-Dateien (design.md, qa-report.md, INDEX.md). spec.md unverändert. Nichts in src/, pyproject.toml, uv.lock, .factory/setup.json, compose.yaml.

## Edge Cases
- ✅ Gegentest: Schwelle in `rule_priority` testweise von 9.0 auf 8.5 geändert → Test (a) schlägt fehl, nennt die betroffenen Fälle und den Folgeschritt-Text aus der Spec. Änderung danach zurückgesetzt.
- ✅ Skip-Prüfung des Postgres-Jobs: das Inline-Skript aus `ci.yml` gegen echtes JUnit-XML eines Laufs ohne Datenbank ausgeführt → `tests=213 skipped=8`, Exit-Code 1.
- ✅ Shell-Suite lokal: `bash ops/tests/test_run_job.sh` → passed 19, failed 0.
- ⚠️ Nicht ausgeführt: der Workflow auf GitHub und der Postgres-Job (kein Postgres und keine Actions in der Factory). Migrationsschleife läuft mit `set -euo pipefail` und `ON_ERROR_STOP=1`, damit bricht ein Fehler in jeder Datei den Schritt ab. Erste echte Prüfung: Abnahme-Punkt 6 durch den Maintainer.

## Bugs
- keine

## Sicherheit
- Token read-only (`contents: read`), keine Job-Erweiterung, `persist-credentials: false`, keine Secrets, nur zwei SHA-gepinnte Actions. Datenbank-Zugangsdaten nur für den Wegwerf-Service-Container. Keine Netzwerkaufrufe zu Modellanbietern oder LangSmith.

## Automatisierte Tests
- Unit: 9 neue Tests (6 Workflow-Guard, 3 Regression). Kein E2E (keine UI).

## Screenshots
- keine (keine sichtbare Oberfläche, siehe docs/stack.md "No UI")
