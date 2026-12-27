# QA-Bericht: PROJ-22 Only a person can accept a risk (#81)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-27 · **Commit:** `1a954a4` (danach nur Doku)

## Ergebnis
**Produktionsreif:** Ja. Offen ist nur der erste echte Aufruf über Docker Compose
- Akzeptanzkriterien: 14 von 14
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Was hier nicht geprüft werden konnte
- **Kein Docker im Factory-Container.** `docker compose run --rm cve-decide`, der Image-Build und `docker compose config` liefen nicht. Die CI baut das Image des CVE-Agents auch nicht. Ein Test liest den Service aus `compose.yaml`. Der Befehl selbst lief als `python -m cve_triage.decide` an einem Pseudo-Terminal.
- **Kein Postgres 17.** Die Datenbanktests liefen hier auf einem lokalen Postgres 16.2 mit pgvector. Auf Postgres 17 liefen sie in der CI des Pull Requests, alle grün.
- **Der fest benannte Image-Name nach `git pull` (C5)** ist nicht ausprobiert. Die Doku sagt das.

## Akzeptanzkriterien
- ✅ AK-1: alle Reihen grün, die Datenbankreihen mit 0 übersprungen (Zahlen unten), dazu die CI mit Postgres 17
- ✅ AK-2: 008 zweimal eingespielt, auch nach einer alten Entscheidung und in PGlite; 002 bis 007 unverändert
- ✅ AK-3: alle drei Gründe und `SET ROLE` für `cve_agent` abgelehnt; ein Lauf schreibt `retired` und `reopened` mit Login `cve_agent`
- ✅ AK-4: Rechte der Rolle einzeln geprüft, jede Zeile aus Anhang B mit ihrem Ergebnis
- ✅ AK-5: eine Abfrage, erst nach Grenzen, Datum und Maßnahme; ohne Terminal oder mit gesetzter Variable abgelehnt; jede Ablehnung eine Zeile, Exit 2
- ✅ AK-6: genau eine der beiden Angaben; Rationale als Ganzes verglichen; geänderte Software sperrt `accept`, nicht `revoke`
- ✅ AK-7: Startprüfung lehnt ohne 008 und nach erneutem 005 ab, nach 008 läuft sie wieder
- ✅ AK-8: einmal neu bewertet und gezählt, keine Welle, Digest-Zeile unverändert
- ✅ AK-9: Maßnahme oder Lücke, Login, Fakten mit Quelle, zwei neue Prüfungen; alte Entscheidungen mit gleichem Antwortsatz
- ✅ AK-10: vier Setup-Skripte und `ops/dashboard.sh grant` lehnen den Namen ab
- ✅ AK-11: kein Unterschied in `hive/`, `agents/doc_triage/`, Dashboard-Code, Abhängigkeiten, `.github/`, `.factory/`, `ci/`
- ✅ AK-12: Suche über den ganzen Diff: nur Wegwerfwerte für Testdatenbanken
- ✅ AK-13: Doku aus Abschnitt 7 angepasst, mit C2, C5 und Grenzen des Logins
- ✅ AK-14: Testliste der Spec durchgegangen, alle vorhanden

## Von Hand auf einer frischen Datenbank
Mit einer erfundenen CVE auf `fw-ot-01` der Plant Estate:
1. Dokumentierter `\password`-Befehl mit zwei verschiedenen Eingaben: Rolle bleibt aus. Mit gleichen: Rolle ist an.
2. `accept` ohne Maßnahme: nummerierte Liste, keine Passwortabfrage.
3. `accept --control 1`: Explain zeigt Maßnahme, Login `cve_risk_owner` und die Fakten an der Entscheidung.
4. `accept --no-control` mit HTML im Grund: als Lücke gezeigt, Zeichen maskiert.
5. `revoke`: Explain zeigt den Widerruf mit Login.

## Bugs
Keine offenen.

## Sicherheit
- Das Passwort erscheint in keiner Ausgabe, keinem Fehler und nicht auf dem Terminal (geprüft im Test und von Hand).
- Text aus Entscheidungen und Fakten bleibt in Markdown wirkungslos.
- Bekannt und dokumentiert: Der Datenbank-Owner kann weiter alles schreiben oder abschalten, und ein Login kann geteilt werden.

## Automatisierte Tests
- `agents/cve_triage`: 670 mit Postgres, 0 übersprungen (75 davon nur mit Postgres), mit Eval-Regression
- `hive`: 490, `agents/doc_triage`: 471, Dashboard: 106, alle mit Postgres und 0 übersprungen; Dashboard-Build grün
- `ops/tests/`: estate 24, docs 42, hive 47, news 21, dashboard 64, run_job 61, doc-approver 20, hive-mcp 22, alle ohne Fehler

## Screenshots
Keine: keine sichtbare Änderung an einer Oberfläche.
