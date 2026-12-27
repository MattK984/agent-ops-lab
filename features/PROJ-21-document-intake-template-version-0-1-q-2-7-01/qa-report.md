# QA-Bericht: PROJ-21 Document intake template, version 0.1 (#75)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-26 · **Commit:** `6725f98`

## Ergebnis
**Produktionsreif:** Ja, sobald die CI den echten Docker-Lauf, Postgres 17 und bash 3.2 gezeigt hat
- Akzeptanzkriterien: 15 von 16 hier gezeigt, AK-1 braucht zusätzlich die CI
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Was hier nicht geprüft werden konnte
- **Kein Docker, kein bash 3.2, kein Postgres 17** im Factory-Container. `intake.sh` lief mit bash 5.2 und einem nachgemachten `docker`, die Datenbanktests mit einem lokalen Postgres 16.2. Images, Netze und `tests/check_demo.sh` zeigt nur die CI.
- **Kein Aufruf eines echten Modells und kein Versuch mit dem echten LangSmith.** Beides ist nur mit Nachbildungen geprüft.

## Akzeptanzkriterien
- ⏳ AK-1: `ruff`, `mypy` und `pytest` grün, 417 Tests mit 0 übersprungen gegen das lokale Postgres 16.2. Postgres 17, `intake-demo` und `intake-bash-3-2`: CI
- ✅ AK-2: kein Modellaufruf, "Results" sagt "Not measured yet."
- ✅ AK-3: alle 16 Dokumente Zeichen für Zeichen mit Anhang A verglichen, Labels und Bestehensgrenze unverändert
- ✅ AK-4: 16 Dokumente mit dem Schritt ihres Labels, c13 "By hand" mit Hinweis; ein Schlüssel in der Shell oder in `.env` ändert nichts
- ✅ AK-5: Zahl vor dem ersten Aufruf; ohne Schlüssel oder Namen eine Zeile, Exit 1, nichts gestartet
- ✅ AK-6: getrennte Projekte, Volumes und Passwörter; `reset --real` lehnt ab
- ✅ AK-7: Prompt und Schema aus dem Pack, auch beim zweiten; keine 5 Wörter in Folge gemeinsam mit einem Dokument
- ✅ AK-8: jeder Fehler einzeln mit den echten Fehlerklassen des SDK, `ConnectTimeout` und `ReadTimeout` getrennt
- ✅ AK-9: Freigabe eine Minute nach dem Beginn: echte Nutzung lehnt ab, die Demo erlaubt sie
- ✅ AK-10: nur der lesende Container bekommt den Schlüssel; er steht in keiner Ausgabe, Seite oder Fehlermeldung
- ✅ AK-11: genaue Zahlen mit fehlgeschlagenem, abgelehntem und offenem Dokument; sonst "unknown" mit Grund
- ✅ AK-12: `eval` ohne Schlüssel mit beiden Armen und ohne Urteil, `rules` 3 von 16; Bestehensgrenze und Aufzeichnung mit erfundenen Antworten
- ✅ AK-13: Wortliste von einem eigenen Agenten, sein Auftrag steht wörtlich im Pull Request
- ✅ AK-14: ganze Testsuite lief auch mit einer nachgemachten Aufzeichnung anstelle von `answers.jsonl` (in einer Kopie), mit den Postgres-Tests
- ✅ AK-15: alle genannten Dokumente angepasst; keine Änderung in `agents/`, `hive/`, `dashboard/`, `db/`, `compose.yaml` und an Workflows
- ✅ AK-16: Testliste der Spec und der Further Notes durchgegangen, alle vorhanden

## Im Browser
Echtes Chromium, beide Betriebsarten, 1440 und 375 px: anmelden, freigeben, ablehnen, übernehmen. Nichts läuft seitlich über, keine Fehler in der Konsole.

## Bugs
Keine offenen.

## Sicherheit
- `.env` wird nie als Shell-Code ausgeführt, nur bekannte Namen zählen, kein Wert steht in einer Befehlszeile.
- `inbox/`, `.env` und `.intake/` sind in `.gitignore` und `.dockerignore` des Ordners.
- Fehlertexte des Anbieters werden nie gespeichert oder gezeigt, nur feste Sätze.
- Bekannt und in der README genannt: Mit rootless Docker unter Linux kann `run` den Posteingang eventuell nicht lesen.

## Automatisierte Tests
- 417 mit Postgres, davon 37 nur mit Postgres; 103 Prüfungen für `intake.sh`

## Screenshots
![Demo: 16 Vorschläge, jede Antwort mit ihrer Herkunft](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-75/1798322270-p21-demo-liste.png?raw=true)
![c13: absichtlich falsche Antwort, vom Guard abgelehnt, mit Hinweis](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-75/1798322274-p21-c13.png?raw=true)
![c13 bei 375 px](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-75/1798322277-p21-c13-375.png?raw=true)
![Echte Nutzung (nachgemachte Antwort): eigene Kopfzeile, Modell und Tokens](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-75/1798322280-p21-real-c01.png?raw=true)
![Echte Nutzung: keine Antwort in der Zeit, eine Person hat übernommen](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-75/1798322283-p21-real-c05.png?raw=true)
