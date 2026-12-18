# QA-Bericht: PROJ-9 Untrusted feed text, three new guard checks, and trust tiers for recall (#27)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-18 · **Commit:** Branch `factory/27` (siehe PR)

## Ergebnis
**Produktionsreif:** Ja (nach dem Merge Migration 007 als Owner einspielen, wie 005/006; die Punkte 4–8 der Spec macht der Maintainer)
- Akzeptanzkriterien: 9 von 9 bestanden
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen

## Akzeptanzkriterien
- ✅ **AK-1 Prompt `assess-v3`:** `description` und `kev_required_action` stehen nur unter `untrusted_feed_text`; beide neuen Regeln im System-Prompt; recalled entries tragen `tier`; `cited_fields` nennt die erlaubten Namen (`test_guard_hardening.py`).
- ✅ **AK-2 Guard:** drei Flag-only-Checks (Anhebung um 2+ Stufen, URL in `recommended_action`, unbekannte `cited_fields`), je ein Test pro Check und Grenzfall (Anhebung um 1 ohne Flag; `http://`, `https://`, `www.`, Domain mit Pfad; „2.4.1“, „KB5034441.“ keine URL; bare/dotted, Groß-/Kleinschreibung; `input_fields=None` überspringt). Reject/Correct/Clamp unverändert; bei Korrektur + URL beide Gründe. `test_priority.py` und `test_guard_policy.py` ohne Änderung grün.
- ✅ **AK-3 Ausgabe:** Lauf-Digest, Wochen-Digest und P1-Alert zeigen „action withheld: contains a URL (needs review)“, der Link erscheint nirgends; geflaggter P1 alarmiert mit „⚠ needs review“; alte Zeilen (ohne URL-Grund) unverändert; Needs-review-Zählung enthält die neuen Flags.
- ✅ **AK-4 Migration 007:** zweimal hintereinander fehlerfrei; Reason- und Shape-Constraint mit `analysis_approved` (mit Run, mit Enddatum, ohne `analysis_id` abgewiesen; alle 006-Tests weiter grün); `cve.current_decisions` liefert die Akzeptanz trotz neuerer Freigabe; `cve.analysis_tiers` liefert alle drei Tiers, `cve_agent` hat nur SELECT (`\dp`: `r`), auf `finding_events` weiter nur `ar`. `require_least_privilege` besteht für `cve_agent` und verweigert den Owner.
- ✅ **AK-5 Recall:** beide Stores filtern im Query vor dem Limit (Default `source,approved`; geflaggte nur wenn approved; rejected nie); `k` Zeilen, wenn genug passen. `TRIAGE_RECALL_TIERS`: gültige Liste, leer = Default, ungültiger Name bricht beim Start ab (vor Credentials/DB/NVD). Evidence `recalled` trägt `tier` und `analysis_id`.
- ✅ **AK-6 `decide approve`:** schreibt genau ein Event mit der verlangten Form, gibt die Event-ID aus; verweigert (Exit 2, nichts geschrieben) unbekannt, rule-only, rejected, bereits approved; Limits wie `accept`; `--dry-run` schreibt nichts; Analyse eines retired Paares freigebbar. `explain` zeigt Tier je Analyse und „approved analysis #ID by X“ mit `cve.finding_events#<id>`; Acceptance-Status unverändert.
- ✅ **AK-7 Keine Nebenwirkungen:** Status, Fingerprints, Reconcile, Backlog, nächster Tageslauf (keine Events, keine Neubewertung) offline unverändert; in Postgres zusätzlich Wochen-Digest (Stats und Markdown), `findings_for_reconcile`, `latest_fingerprints`, `deferred_backlog`, `pair_state` vorher = nachher.
- ✅ **AK-8 Eval v2:** `cases.yaml` Version 2, c23–c26 (synthetic, `injection` / `recall-trust`); `freeze` behält synthetische Zeilen unverändert und bricht ab, wenn eine fehlt; v1-Recall-Einträge mit abgeleitetem Tier (37 source, 29 unconfirmed), sonst unverändert; `model-recall` nutzt `trust.filter_recall`; für c25/c26 enthält der neu gebaute Prompt keinen `unconfirmed`-Eintrag (ohne Modellaufruf); neue Scores `expected_flag_missed` / `untrusted_recalled` mit Summen. Rules-Arm-Regressionstest: v1-Zahlen über die 22 v1-Fälle unverändert, Zeilen für c23–c26 ergänzt.
- ✅ **AK-9 Doku und Checks:** neu `docs/cve-triage/trust.md`; `decisions.md`, `scheduling.md`, `evals.md` (mit Platzhalter „v2 rerun“), README, GLOSSARY angepasst. ruff, ruff format, mypy grün. Offline 368 passed / 34 skipped (nur Postgres). Gegen Postgres 16 + pgvector (pgserver-Wheel), frische DB mit 001–007 wie in CI: **402 passed, 0 skipped**. Shell-Suite 19/19.

## Shell-Test (gegen die Wegwerf-Postgres, als `cve_agent`)
- Tageslauf mit Fixture-Bestand (Cap 2): Tiers `unconfirmed` 2, `source` 3.
- `decide approve --analysis 77 --dry-run` → JSON, nichts geschrieben; ohne `--dry-run` → `38`; nochmal → „already approved (cve.finding_events#38)“, Exit 2; rule-only → Exit 2; unbekannte ID → Exit 2; `--by` mit 81 Zeichen → Exit 2.
- `SELECT tier, count(*) FROM cve.analysis_tiers` → approved 1, source 3, unconfirmed 1.
- `explain CVE-2026-1001 web-ob-01`: Historie „… tier approved“ und „decision: approved analysis #77 by demo: analyst [src: cve.finding_events#38]“; Antwort bleibt „no recorded decision“.
- `TRIAGE_RECALL_TIERS=source,bogus python -m cve_triage.triage` → Fehlermeldung, Exit 1, ohne DB-Verbindung.
- Als Owner: „refusing to start: … breaks least privilege“.

## Edge Cases
- ✅ Freigabe nach Risk-Acceptance: `current_decision` und `revoke` finden weiter die Acceptance.
- ✅ Freigabe allein: Acceptance-Status `none`, `revoke` verweigert.
- ✅ Deferred-Zeilen (rule-only, `needs_review`) werden nicht mehr recalled (dokumentiert in trust.md).

## Sicherheit
- Keine Auffälligkeiten. Recall-Filter parametrisiert im SQL; `--by` bleibt in `explain` inert (bestehendes Escaping); zurückgehaltene Aktion erscheint in keinem Operator-Kanal, bleibt nur in `cve.analyses` zur Prüfung. Keine neuen Grants außer SELECT auf die neue View.

## Hinweise
- `compose.yaml` reicht `TRIAGE_RECALL_TIERS` nicht durch (Änderung dort außerhalb des Scopes): der geplante Job läuft immer mit dem Default; für manuelle Läufe `-e TRIAGE_RECALL_TIERS=…` (in scheduling.md beschrieben).
- Seit v2 sieht der `model-recall`-Arm bei vielen v1-Fällen weniger Recall-Einträge als in den v1-Läufen (unconfirmed wird gefiltert); das ist so gewollt und in evals.md vermerkt.

## Automatisierte Tests
- Neu: `test_guard_hardening.py` (28), `test_trust.py` (42), `test_trust_pg.py` (12, Postgres). Angepasst: einzelne bestehende Tests, die Recall über Modellzeilen prüften (jetzt mit allen Tiers), Eval-Metrik-/Run-Tests (zwei neue Keys) und der Rules-Arm-Test (Zeilen c23–c26).

## Screenshots
Keine (keine UI; Prüfung in der Shell, siehe docs/stack.md).
