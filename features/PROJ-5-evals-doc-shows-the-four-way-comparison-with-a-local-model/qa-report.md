# QA-Bericht: PROJ-5 Evals doc shows the four-way comparison with a local model (#14)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-12 · **Commit:** `e5f3b51`

## Ergebnis
**Produktionsreif:** Ja
- Akzeptanzkriterien: 9 von 9 bestanden (AK-10 ist für den Maintainer)
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: `git diff --name-only main...HEAD` zeigt nur `docs/cve-triage/evals.md` und Feature-Dateien (`features/INDEX.md`, `design.md`, `qa-report.md`). README unverändert.
- ✅ AK-2: `### v1 four-way comparison, 2026-12-12` steht direkt über `### v1 baseline, 2026-12-12`. Überschrift, Metadatenzeile und alle vier Tabellenzeilen per `grep -xF` zeichengleich mit der Spec.
- ✅ AK-3: Alle Zahlen (Tabelle, 16 GB, 4-bit, ~8 Minuten, Schwelle 0 / 2 / 10 %, 0, 1 gegen 2, 4.5 %, 7 / 6 / 5 of 7, 7×, 20 s gegen 2.7 s) stammen aus der Spec; keine weiteren Messwerte.
- ✅ AK-4: Hinweis zu den wiederholten Zeilen, Schwelle, fünf nummerierte Findings (eingeleitet mit „These are observations from one run of 22 cases, not general claims“) und die „Next:“-Zeile mit `--repetitions` sind vorhanden.
- ✅ AK-5: Im Baseline-Eintrag ändert sich nur die „Next:“-Zeile: `Next: done in the four-way comparison above.`
- ✅ AK-6: „Arms“ (letzter Bullet + Satz zu `ollama`), „Run“ (Absatz „Local model“ mit Befehl und `OLLAMA_*`-Zeile nach „To compare models …“), „What leaves the host“ (+ Satz zu `OLLAMA_BASE_URL`). Der Diff entfernt nur die drei Zeilen, die ergänzt bzw. ersetzt werden.
- ✅ AK-7: Namen gegen den Code geprüft: `--arm`, `--dataset-tag`, `--max-concurrency`, `--repetitions`, `--git-commit` (`evals/run.py`); `TRIAGE_LLM_PROVIDER`, `TRIAGE_PRICE_IN_PER_MTOK`, `TRIAGE_PRICE_OUT_PER_MTOK` (`triage.py`, `evals/run.py`); `OLLAMA_BASE_URL` u. a. (`assess.py`, `.env.example`); `LANGSMITH_API_KEY`, `LANGSMITH_ENDPOINT` (`.env.example`, Docstring `run.py`); `missed_p1_count`, `schema_failure` (`evals/metrics.py`); `Assessment` (`assess.py`); Arm `model-recall`; Ablehnung von `ollama` im Triage-Job (`triage.py`).
- ✅ AK-8: Keine Bilder, keine URLs (`grep -E 'https?://|smith\.langchain|!\['` im Diff leer), keine Org-IDs oder Hostnamen außer dem synthetischen `fw-edge-01` aus der Spec.
- ✅ AK-9: ruff check, ruff format --check, mypy grün; pytest 196 passed, 8 skipped.
- ➖ AK-10: Denylist-Prüfung durch den Maintainer, nicht Teil der Factory.

## Bugs
- Keine

## Sicherheit
- Reine Doku. Keine Secrets, keine URLs, keine echten Hostnamen.

## Automatisierte Tests
- Keine neuen Tests (keine Verhaltensänderung, wie in der Spec festgelegt); bestehende Suite grün.

## Screenshots
- Keine (laut Spec keine Bilder; keine UI)
