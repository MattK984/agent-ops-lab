# QA-Bericht: PROJ-20 Skeleton of the document intake template (#72)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-26 · **Commit:** `3478b68`

## Ergebnis
**Produktionsreif:** Ja, sobald die CI den echten Docker-Lauf und bash 3.2 gezeigt hat
- Akzeptanzkriterien: 11 von 13 hier gezeigt, AK-2 und AK-3 brauchen zusätzlich die CI
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Was hier nicht geprüft werden konnte
Im Factory-Container gibt es **kein Docker** und **kein bash 3.2**. Ersatzweise:
- `tests/check_demo.sh` lief vollständig durch: echtes `intake.sh`, echtes Postgres 17.12, echter Worker, echte Seite. Nur der Befehl `docker` war durch ein Skript ersetzt, das dieselben Programme als Prozesse startet.
- Nicht gezeigt sind damit: der Bau des Images, `compose.yaml` in Docker, die Netze, der Healthcheck im Container.
- `intake.sh` lief mit bash 5.2. Es meidet Funktionen, die bash 3.2 nicht hat; den Beweis bringt der Job `intake-bash-3-2`.

## Akzeptanzkriterien
- ✅ AK-1: `ruff`, `mypy`, `pytest` grün, Ordner in `.factory/setup.json`
- ⏳ AK-2: 284 Tests, 0 übersprungen, gegen ein lokales Postgres 17.12. Der CI-Job muss es noch zeigen
- ⏳ AK-3: Ablauf mit nachgebildetem `docker` bestanden, aus fremdem Ordner und Pfad mit Leerzeichen. Echtes Docker und bash 3.2: CI
- ✅ AK-4: c01 `schedule`, c05 `ask` mit A1, c08 `escalate` mit E1; Dokumente wörtlich aus Anhang A
- ✅ AK-5: eine Freigabe, eine Ablehnung, `audit` zeigt beide, Download gleich dem Text der Prüfsumme
- ✅ AK-6: Rechte, Freigabe-Trigger, `by_hand` und sechs nur ergänzbare Tabellen auf Postgres geprüft
- ✅ AK-7: alle Schutzprüfungen, `Referrer-Policy: same-origin`; Anmeldung und Entscheidung in echtem Chromium
- ✅ AK-8: 8 Tage alt: `approve` abgewiesen, `reject` und `take_over` möglich
- ✅ AK-9: `down` und `reset` mit nachgebildetem `docker`; fremde Compose-Variablen kommen nicht durch
- ✅ AK-10: Suche nach Wörtern des Packs, zweites Pack vom Einlesen bis zur Freigabe
- ✅ AK-11: `ci/document-intake.yml` mit sechs Jobs. **Der Maintainer verschiebt die Datei vor dem Merge**
- ✅ AK-12: Dokumente angepasst, sonst nichts außerhalb des Ordners geändert
- ✅ AK-13: alle genannten Tests vorhanden

## Sicherheit
- Formular von einer fremden Website in Chromium: 403. Keine CSP-Meldung in der Konsole.
- Text aus Dokumenten erscheint nur als Text, unsichtbare Zeichen als Code.
- Passwörter erscheinen weder in Befehlszeilen noch in Ausgaben, der Zugangscode in keinem Protokoll.
- Bekannt und in der README genannt: Das zweite Netz der Seite hat einen Weg nach außen.

## Automatisierte Tests
- 249 ohne Postgres, 284 mit Postgres (Stand `3478b68`, seitdem ein Test mehr); 42 Prüfungen für `intake.sh` laufen in `pytest` mit

## Nachtrag: Befund B-1 aus der Abnahme (behoben)
- Lange Wörter (URL im Ablehnungsgrund, lange Namen in „Refused files“) schoben die Seite seitlich hinaus. Der Umbruch gilt jetzt für die ganze Seite.
- In Chromium geprüft: Liste und vier Vorschläge, offen und entschieden, bei 1440, 390 und 375 px. Dabei lange Wörter in Dokument, Dateinamen, Name der Person und Grund (auch 400 Zeichen ohne Leerzeichen). Nichts läuft seitlich über.
- Neuer Test: `test_long_words_wrap_everywhere`. Die Postgres-Tests liefen für diese reine CSS-Änderung nicht erneut.

## Screenshots
![Liste: offene Vorschläge](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-72/1798311266-proj20-list.png?raw=true)
![c01: Schritt, Felder neben Textstellen, Entwurf, Entscheidung](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-72/1798311269-proj20-c01.png?raw=true)
![c08 bei 390 px](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-72/1798311272-proj20-c08-mobil.png?raw=true)
![Liste nach einer Freigabe und einer Ablehnung](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-72/1798311276-proj20-entschieden.png?raw=true)
![375 px: URL als Ablehnungsgrund bricht um](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-72/1798312244-fix-langer-grund-375.png?raw=true)
![375 px: lange Namen in „Refused files“ brechen um](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-72/1798312246-fix-refused-files-375.png?raw=true)
