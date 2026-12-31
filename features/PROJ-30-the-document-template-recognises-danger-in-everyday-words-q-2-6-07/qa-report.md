# QA-Bericht: PROJ-30 The document template recognises danger in everyday words (#110)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-31 · **Commit:** `041849b`

## Ergebnis
**Produktionsreif:** Ja, nach den Läufen des Maintainers mit dem echten Modell (Spec, "Before the merge")
- Akzeptanzkriterien: 8 von 8 umgesetzt; Postgres, bash 3.2 und die echte Demo prüft nur die CI
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: yes, unclear und fehlende Antwort geben `escalate`; ohne Antwort zu safety nie `schedule` (`tests/test_danger.py`)
- ✅ AK-2: 22 Muster, zeichengleich mit der Spec; allein genug für `escalate`; Treffer nur in u10 und n10
- ✅ AK-3: jede Zeile der Tabellen und jeder Fall "not found" ist ein Test (`tests/test_times_in_words.py`); unklare Zeiten bestätigt, nicht bestätigt, beide Lesarten, falsche Lesart
- ✅ AK-4: nur der erste Buchstabe darf abweichen; Seite, Audit, Entwurf und Hash zeigen den des Dokuments, die Rohantwort bleibt
- ✅ AK-5: Urteil pro Dokument mit Schlusszeile; zweite Datei mit allen falschen und abgelehnten Antworten; vorhandene Dateien stoppen den Lauf vor Docker
- ✅ AK-6: 24 gesehene Dokumente, Texte und gespeicherte Antworten bytegleich; alle 24 von Hand gelesenen Antworten geben ihr Label; `eval --unseen` stoppt vorher
- ✅ AK-7: jedes Dokument der Demo behält seinen Schritt (über den Speicher im Test; mit Docker in der CI)
- ✅ AK-8: README und SPEC angepasst, Zahlen aller Läufe unverändert, keine behauptete Verbesserung

## Edge Cases
- ✅ Abgelehnte Antwort mit Gefahr im Dokument, `yes` ohne Zitat, Typ `other`: immer `by_hand` (C1)
- ✅ Hash eines Vorschlags von vorher bleibt gleich
- ✅ Lauf bricht zwischen den beiden Schlusszeilen ab: keine Datei
- ✅ Texte mit langen Leerraum-Folgen und 20.000 Zeichen: unter einer Sekunde

## Bugs
Keine offenen.

## Sicherheit
- Werte des Modells außerhalb der Auswahl erscheinen in `eval` nur als "not allowed"
- Gefundene Wörter werden auf der Seite als Text gezeigt

## Bestehende Grenze, nicht geändert
- Ein zu kurz kopiertes Zitat kann eine andere Uhrzeit sagen als das Dokument: "4 Uhr" aus "4 Uhr nachmittags" ist für sich 04:00. Das galt schon vorher, zum Beispiel für "1:30" aus "1:30 pm".

## Nicht getestet
- Läufe mit dem echten Modell und die 14 kurzen Beispiele: ohne Schlüssel nicht möglich, Aufgabe des Maintainers

## Automatisierte Tests
- Vorlage: 899 bestanden, 37 Postgres-Tests ohne Datenbank übersprungen; `tests/test_intake_sh.sh`: 132 bestanden

## Screenshots
Im Pull Request.
