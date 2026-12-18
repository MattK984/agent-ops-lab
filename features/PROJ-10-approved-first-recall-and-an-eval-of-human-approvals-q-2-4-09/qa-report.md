# QA-Bericht: PROJ-10 Approved-first recall and an eval of human approvals (#30)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-18 · **Commit:** `fdff350` (Code-Stand)

## Ergebnis
**Produktionsreif:** Ja (Postgres-Test läuft nur in CI, siehe unten)
- Akzeptanzkriterien: 6 von 6 bestanden (AK-2/AK-6 Postgres-Teil: in CI zu bestätigen)
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: `parse_order` (leer/None/Leerzeichen → similarity, Groß-/Kleinschreibung egal, unbekannt → ValueError mit gültigen Namen) und `order_recall` (approved zuerst, stabile Reihenfolge je Gruppe, Schnitt auf k, filtert nicht, ändert Eingabe nicht) – `tests/test_recall_order.py`.
- ✅ AK-2: MemoryStore: similarity unverändert; approved_first holt approved Zeilen von Rang 4–6 nach vorn, Rang 7 bleibt draußen (2·k-Fenster); abgelehnte und unapproved-flagged Zeilen im Fenster kommen nie zurück; Tier-Filter wirkt vor dem Fenster. PostgresStore: SQL unverändert (git diff zeigt keine geänderte SQL-Zeile), nur `LIMIT` ist bei approved_first 2·k; gleicher Fall als Postgres-Test in `tests/test_trust_pg.py` (lokal kein Postgres → übersprungen, läuft in CI).
- ✅ AK-3: Job liest `TRIAGE_RECALL_ORDER` (Test über `triage.main` mit gefakter DB) und gibt es an `store.recall` weiter; `TRIAGE_RECALL_ORDER=bogus python -m cve_triage.triage` endet sofort mit der Meldung, vor Credential-Check, DB, NVD, Modell. Run-Ebene: `recall_order` in den LangSmith-Trace-Metadaten des Laufs (keine Spalte, keine Migration).
- ✅ AK-4: `approvals.yaml` mit Header und 29 Einträgen, per diff identisch mit Appendix A. Tests: jeder Eintrag trifft eine unconfirmed-Zeile; nur c12/c23 doppelt; source-Zeilen in c03–c06 mit gleichen Schlüsseln bleiben source; nur die c25/c26-Fehlzeilen bleiben unconfirmed und erreichen den Prompt nicht; Warnung auf stderr mit Anzahl bei nicht passenden Einträgen; Env-Tiers/-Order wirken; vier neue Metadaten-Schlüssel; ein Lauf ohne neue Optionen liefert für alle 26 Fälle dieselben Zeilen wie PROJ-9; `--arm`-Auswahl unverändert.
- ✅ AK-5: trust.md (Reihenfolge, Env, 2·k, Default bis zum Urteil), scheduling.md (neben TIERS, `-e`), evals.md (Run mit `--approvals` und exakten Befehlen, bekannte Grenze Top 3 vs. Top 6, Methodenabschnitt, Appendix B per diff wortgleich, leerer Abschnitt "Approved-first recall"), GLOSSARY (Recall order, Eval approvals file).
- ✅ AK-6: ruff, ruff format, mypy, pytest grün (404 passed lokal, Postgres-Tests übersprungen mangels Datenbank). Keine Migration, `assess.py`/Prompt, `frozen.jsonl`, `cases.yaml` unverändert. Geänderte Dateien: nur die in der Spec genannten plus Factory-Artefakte (`features/INDEX.md`, design.md, qa-report.md).

## Edge Cases
- ✅ Unbekannte Order im Eval-Runner stoppt vor jedem Modellaufruf.
- ✅ `--approvals` auf eine Datei mit Eintrag ohne Pflichtschlüssel → Abbruch mit Meldung.
- ✅ k=1 bei approved_first: Fenster 2, keine approved Zeile darin → nur die ähnlichste.

## Bugs
- keine

## Sicherheit
- YAML mit `yaml.safe_load`; die Approvals ändern nur eine Kopie im Speicher, nie Datenbank oder Datensatz. `approved_first` kann keine durch die Recall-Regeln ausgeschlossene Zeile zurückbringen (Filter laufen vor dem Fenster). Keine Netzaufrufe in Tests (LangSmith-Client im Test injiziert).

## Automatisierte Tests
- Unit/Integration: `tests/test_recall_order.py` (36 Tests), Postgres: `test_recall_order_approved_first_looks_at_two_k` in `tests/test_trust_pg.py`. Kein E2E (keine UI).

## Screenshots
- keine (keine UI, siehe docs/stack.md)
