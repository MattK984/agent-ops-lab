# QA-Bericht: PROJ-16 One shared memory for all agents (#57)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-24 · **Commit:** `8fe4529`

## Ergebnis
**Produktionsreif:** Ja, sobald die CI Postgres 17 und den Image-Build gezeigt hat
- Akzeptanzkriterien: 12 von 12 bestanden, bei AK-2 mit Einschränkung
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen (einer beim Testen gefunden und behoben, siehe unten)

## Akzeptanzkriterien
- ✅ AK-1: `ruff`, `mypy`, `pytest` in `hive` grün, Shell-Tests grün (60, dazu 23, 20, 39, 44 und 20). Die bestehenden Checks laufen mit `factory-verify`, Ergebnis im PR.
- ✅ AK-2: 187 Tests gegen ein echtes Postgres, 0 übersprungen. **Einschränkung:** Es war ein lokal gestartetes Postgres 16, die Produktion hat 17. Docker gibt es im Job nicht. Postgres 17 und den Image-Build muss die CI zeigen. In `factory-verify` sind die Postgres-Tests übersprungen, dort gibt es keine Datenbank.
- ✅ AK-3: Keine Änderung unter `agents/*/src/`, `db/init/`, `db/migrations/`, `db/news/`, `db/docs/`.
- ✅ AK-4: `uv run python tests/sample_hive.py` läuft ohne Datenbank und zeigt alle zehn Antworten aus Anhang B.
- ✅ AK-5: Alle in "Testing Decisions" genannten Tests vorhanden, je Zeile der Tabelle in Abschnitt 2 mindestens einer.
- ✅ AK-6: Zweimal laden ergibt 0 neue Fakten. Gleicher Inhalt mit neuem Datum ergibt nichts, A, B, A ergibt drei Fakten. Zwei Sitzungen bleiben beide sichtbar.
- ✅ AK-7: Die Prüfung vergleicht mit dem echten `cve.current_findings`. Eine absichtlich geänderte Priorität lässt den Lauf scheitern und wird mit CVE und Asset genannt.
- ✅ AK-8: Ändern, Löschen und Leeren von `hive.facts` scheitert auch als Eigentümer. `hive_reader` und `hive_source_reader` können nicht schreiben. Dokumenttext, Modellantwort und Telegram-Nummer sind für die Quell-Rolle gesperrt.
- ✅ AK-9: Kein Name eines Technikers, keine Telegram-Nummer, keine abgelehnte Modellantwort in irgendeiner Tabelle.
- ✅ AK-10: `hive/suppliers.yaml` wortgleich mit Anhang A (ein Test vergleicht mit der Spec).
- ✅ AK-11: CI-Jobs in `ci/hive.yml`, nichts unter `.github/` geändert.
- ✅ AK-12: Kein Modellaufruf und keine Embeddings (ein Test prüft Code und Abhängigkeiten).

## Durchlauf von Hand
- `ops/create-hive-db.sh` zweimal gegen echtes Postgres (Docker durch lokales `psql` ersetzt): angelegt, dann ohne Fehler wiederholt.
- Die Befehle des CI-Jobs `hive-test-postgres` auf einem frischen Postgres: vier Datenbanken angelegt, 187 Tests, 0 übersprungen.
- Installation wie im Image (ohne Entwicklungspakete, ohne `doc_triage`): beide Programme starten und nennen die fehlenden Zugangsdaten.
- Ausgabe des Probelaufs Frage für Frage mit Anhang B verglichen.

## Gefunden und behoben
- Die Eigenschaften eines Assets kamen aus Postgres in anderer Reihenfolge als im Probelauf. Die Reihenfolge steht jetzt fest. Ein Test vergleicht alle zehn Antworten aus Datenbank und Probelauf.
- Aus der Abnahme, Runde 1: `docs/hive/README.md`, `GLOSSARY.md` und `README.md` nannten Fakten von einer Person `source`. Jetzt steht dort wie in der Spec `approved`. Nur Text geändert. Nachgestellt mit `cve CVE-2026-144371`: `--tier source` zeigt keine Risikoentscheidung, `--tier approved` zeigt sie.

## Nicht geprüft
- Image-Build, `docker compose config`, systemd-Timer, Postgres 17.
- Die echten Datenbanken auf dem Server. Dort zeigt zuerst der Probelauf (`docker compose run --rm -T hive`), was geladen würde.

## Sicherheit
- Drei Rollen, jedes Programm prüft seine beim Start und verweigert den Eigentümer. Der Fragen-Dienst kennt nur das Passwort der Leserolle.
- Fremder Text wird entschärft ausgegeben: HTML, Markdown, Zeilenumbrüche, nackte Adressen. In JSON steht er getrennt.
- Passwörter erscheinen weder in Argumenten noch in Ausgaben.
- Restrisiken, alle in der Doku: Dateinamen können einen Personennamen enthalten. Die Quell-Rolle darf zwei JSON-Spalten als Ganzes lesen, darin steht auch der Name des Technikers; der Sync nimmt nur einzelne Schlüssel. Niemand prüft, wer ein Dokument geschrieben hat.

## Screenshots
Keine, es gibt keine Oberfläche.
