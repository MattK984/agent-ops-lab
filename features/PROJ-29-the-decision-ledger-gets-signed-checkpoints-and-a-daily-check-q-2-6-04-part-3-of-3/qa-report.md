# QA-Bericht: PROJ-29 The decision ledger gets signed checkpoints and a daily check (#107)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-30

## Ergebnis
**Produktionsreif:** Ja. Schlüssel, Einrichtung auf beiden Rechnern und die Abnahme am echten Server macht der Maintainer nach dem Merge
- Akzeptanzkriterien: 8 von 10 hier bestanden. Bei AK-8 (Bash 3.2, macOS) und AK-9 (CI) entscheidet die CI im Pull Request
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen

## Akzeptanzkriterien
- ✅ AK-1: Texte, stdout, stderr und Exit-Codes wörtlich verglichen, auch als echter Befehl. Falsche Eingabe endet vor der Datenbank. `verify` hat nur den neuen Satz zu den Grenzen.
- ✅ AK-2: Beide alten Lücken findet `checkpoint` als `cve_agent` auf Postgres, auch nach weiteren Entscheidungen. `verify` allein sagt nichts. Die bleibende Grenze hat einen Test.
- ✅ AK-3: Kaputt vor gut, ungeprüft vor gut und beides zusammen ergeben 1, 2 und 1. Docker-Fehler sind nie „kaputt". `--verify` schreibt nichts.
- ✅ AK-4: Bearbeitet, ohne oder mit fremder Signatur, aus anderer Datenbank oder unter anderer Nummer: jeweils ein Fehler, nichts signiert. Halbe Dateien blockieren den nächsten Lauf nicht.
- ✅ AK-5: Schlüssel und Pfad stehen weder in Umgebung noch Aufruf des Containers. Jeder Fehler am Schlüssel gibt eine Zeile ohne Pfad und Exit 2, auch mit `--verify`.
- ✅ AK-6: 05:30, ohne Schlüssel übersprungen, beide Telegram-Texte wörtlich verglichen, ohne Namen, Nummer, Hash oder Pfad. Watch und Timer passen zusammen.
- ✅ AK-7: Alle Fehler der Liste einzeln geprüft, auch mit dem echten Schlüssel neu signiert. Höchstens zwei Verbindungen, auch bei 20 neuen. Eine Meldung in 24 Stunden.
- ⏳ AK-8: Unter Linux mit Bash 5.2 laufen die Backups in jedem Fehlerfall wie vorher. Bash 3.2 und BSD-Werkzeuge gibt es hier nicht, das prüft der macOS-Job.
- ⏳ AK-9: Alle Tests hier grün, mit Datenbank 0 übersprungen (Postgres 16; 17 läuft in der CI). Bestehende Tests nur wie in C2, C3 und C4 geändert.
- ✅ AK-10: Die genannten Dokumente sind angepasst, die Meldungen mit den Skripten abgeglichen.

## Ende-zu-Ende-Probe
Echte Skripte, echter Befehl, echtes `ssh-keygen` und Postgres 16, nur `docker compose` war ersetzt: zwei Estates signiert,
zweiter Lauf ohne neue Datei, letzten Eintrag samt Ereignis gelöscht (gefunden, auch nach neuer Entscheidung), Datenbank
umbenannt (gemeldet), Postgres gestoppt (Exit 2).

## Bugs
Keine offen. Gegenproben mit 10 absichtlich verfälschten Regeln: 7 fielen sofort auf, für die anderen 3 kamen Tests dazu.

## Sicherheit
- Namen vom Server und die Antwort des Containers werden nur in genauem Format benutzt. Fremde Ordnernamen landen nie in einem Pfad.
- Ein Server, der falsche Prüfsummen nennt oder nicht erreichbar ist, fällt auf dem zweiten Rechner nicht auf. Steht unter den Grenzen in `ledger.md`.

## Automatisierte Tests
- `agents/cve_triage` mit Postgres: 986 Tests, 0 übersprungen. Shell: `test_ledger_check.sh` 102, `test_fetch_backups.sh` 91, die übrigen unverändert grün.
- Nicht geprüft: echter Container, Telegram, der Timer selbst.

## Screenshots
Keine, keine Seite ändert sich.
