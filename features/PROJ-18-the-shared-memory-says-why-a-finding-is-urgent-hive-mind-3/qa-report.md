# QA-Bericht: PROJ-18 The shared memory says why a finding is urgent (#63)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-24 · **Commit:** `424a82b`

## Ergebnis
**Produktionsreif:** Ja, sobald die CI Postgres 17 gezeigt hat
- Akzeptanzkriterien: 12 von 12 bestanden, bei AK-2 mit Einschränkung
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen

## Akzeptanzkriterien
- ✅ AK-1: `ruff`, `mypy`, `pytest` in `hive` und alle acht Shell-Suiten grün. Die übrigen Checks laufen mit `factory-verify`, Ergebnis im PR.
- ✅ AK-2: 409 Tests in `hive`, davon 74 gegen ein echtes Postgres, 0 übersprungen. **Einschränkung:** Es war ein lokal gestartetes Postgres 16, die Produktion hat 17. In `factory-verify` sind die Postgres-Tests übersprungen. Postgres 17 muss die CI zeigen.
- ✅ AK-3: Keine Änderung unter `agents/*/src/`, `db/`, `ops/` und `dashboard/`.
- ✅ AK-4: `cve CVE-2025-22226` nennt die Begründung von selbst. Alle sieben Antworten aus Anhang A stimmen, je mit exaktem Text getestet.
- ✅ AK-5: Erster Sync 1250 Begründungen, zweiter 0. Die 2070 Fakten des alten Codes (aus `main` erzeugt) haben dieselben Hashes. Fehlerhafte Werte stoppen den Sync nicht, auch nicht in Postgres.
- ✅ AK-6: Für alle 15 Assets geprüft: jede Begründung hat die Quellzeile ihrer Bewertung. Mit `--as-of`, fehlend und verborgen eigene Tests.
- ✅ AK-7: Markierter Text in `rationale`, `rejected_output`, `model_error`, `cited_fields` und `compensating_control` kommt in keiner Antwort vor, ebenso kein `rationale` eines Modells aus den Beispieldaten in `overview`, `changes` und allen Assets.
- ✅ AK-8: Angehoben und gesenkt steht im Klartext da; vom Guard zurückgesetzte Prioritäten sind keins von beidem. `explain` wird nur für Zustand und Verlauf genannt.
- ✅ AK-9: Reihenfolge und obere Zeile wie in der Spec, Postgres und Arbeitsspeicher gleich, als Text und als JSON.
- ✅ AK-10: Größte Asset-Antwort `fw-ot-01` mit rund 21.000 Zeichen; alle 8 und 10 Beispielaufrufe über HTTP unter der Grenze.
- ✅ AK-11: Doku und Glossar korrigiert, nur Platzhalter-Namen.
- ✅ AK-12: Alle genannten Tests vorhanden, die meisten in `hive/tests/test_reasons.py`.

## Edge Cases
- ✅ `changes` seit Beginn der Beispieldaten hat 45.693 Zeichen und wird über MCP gekürzt. Das ist laut Spec akzeptiert.
- ✅ Gleiche P1: `bkp-01` vor `scada-01`. P1 ohne bekanntes KEV-Datum stehen am Ende, ohne CVSS am Ende ihrer Gruppe.

## Sicherheit
- Die Abfrage wählt nur zwei weitere Schlüssel aus `evidence`. Zitierter Modelltext wird vor dem Speichern entfernt.
- Begründungen werden entschärft ausgegeben (Links, HTML, Überschriften, Zeilenumbrüche getestet).

## Nicht geprüft
- Image-Build und Postgres 17 (kein Docker im Job).
- Tailscale-Weiterleitung und Open WebUI: Die Doku folgt den Angaben der Spec, nicht einem eigenen Versuch.

## Aufgefallen, nicht geändert
- Das Dashboard zeigt bei einem unbekannten zitierten Control weiterhin den Text des Modells (laut Spec nicht Teil dieses Auftrags).
- Der Kommentar in `db/roles/hive_source_reader_cve.sql` nennt noch drei Schlüssel statt fünf (laut Spec unverändert).

## Screenshots
Keine, es gibt keine Oberfläche.
