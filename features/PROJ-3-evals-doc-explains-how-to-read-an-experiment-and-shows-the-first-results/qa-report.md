# QA-Bericht: PROJ-3 Evals doc explains how to read an experiment and shows the first results (#8)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-12 · **Commit:** `e9097e3`

## Ergebnis
**Produktionsreif:** Ja
- Akzeptanzkriterien: 8 von 8 bestanden (AK-9 ist für den Maintainer)
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: `git diff --name-only main...HEAD` zeigt nur `README.md`, `docs/cve-triage/evals.md` und Feature-Dateien (`features/INDEX.md`, `design.md`, `qa-report.md`).
- ✅ AK-2: Überschriften in `evals.md`: … Run → Reading an experiment in LangSmith → Results → What leaves the host …
- ✅ AK-3: Beide Tabellenzeilen sind zeichengleich mit der Spec (per `grep -F` geprüft); Kopfzeile (Tag, 22 Fälle P1 8 · P2 12 · P3 1 · P4 1, `assess-v2`, 1 repetition) und Zahlen in den Findings stammen aus der Spec. Keine weiteren Messwerte.
- ✅ AK-4: Fünf nummerierte Findings, eingeleitet mit „These are observations from one run of 22 cases, not general claims“. Finding 5 verlinkt auf `#freeze`.
- ✅ AK-5: Jeder genannte Name gegen den Harness geprüft: Feedback-Keys (`CASE_KEYS`/`SUMMARY_KEYS` in `metrics.py`), Output-Felder (`final_priority`, `model_priority`, `guard_result`, `guard_reasons`, `error`, `input_tokens`, `output_tokens`, `cost_usd` in `run.py`), Metadaten (`arm`, `model`, `prompt_version`, `git_commit`, `dataset_tag`), `experiment_prefix=f"cve-triage-{arm}"`, `--dataset-tag` mit Default `latest`, `model` = `rules` beim rules-Arm, `PROMPT_VERSION = "assess-v2"`, Dataset `cve-triage-eval-v1`.
- ✅ AK-6: README-Diff ändert eine Zeile (Evals-Zeile im CVE-triage-Abschnitt) und fügt genau einen Link `docs/cve-triage/evals.md#results` hinzu; `## Results` ist die einzige Überschrift mit diesem Namen in `evals.md`, der GitHub-Anker ist `#results`.
- ✅ AK-7: Keine Bilder (`![`, `<img`, `.png`, `.jpg`) im Diff.
- ✅ AK-8: ruff check, ruff format --check, mypy grün; pytest 182 passed, 8 skipped.
- ➖ AK-9: Denylist-Prüfung durch den Maintainer, nicht Teil der Factory.

## Edge Cases
- ✅ Die „Does it still work?“-Zeile der README ist unverändert.
- ✅ Bestehende Metrik-Definitionen bleiben, die neuen Abschnitte verweisen auf `#metrics`.

## Bugs
- Keine

## Sicherheit
- Reine Doku. Keine Secrets, keine Hostnamen außer der synthetischen Musterbank-Umgebung.

## Automatisierte Tests
- Unit: bestehende Suite grün, keine neuen Tests (keine Verhaltensänderung, wie in der Spec festgelegt) · E2E: nicht vorhanden

## Screenshots
- Keine (laut Spec keine Bilder; keine UI)
