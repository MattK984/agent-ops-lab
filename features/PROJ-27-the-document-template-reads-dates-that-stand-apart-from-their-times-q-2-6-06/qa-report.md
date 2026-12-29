# QA-Bericht: PROJ-27 The document template reads dates that stand apart from their times (#98)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-29

## Ergebnis
**Produktionsreif:** Ja, sobald der Maintainer vor dem Merge `eval --model` und `eval --seen --model` ausgeführt hat
- Akzeptanzkriterien: 8 von 9 hier bestanden, AK-8 braucht zusätzlich die CI des Pull Requests
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen

## Akzeptanzkriterien
- ✅ AK-1: Jede Zeile der Guard-Tabelle ist ein eigener Fall, dazu die erfundenen Daten und Zeiten auf jedem Weg. Ohne `date_quote` wie bisher.
- ✅ AK-2: Seite und Audit zeigen `date:` und `time:`, bei Gleichheit eine Passage. Eine geänderte Datumspassage bricht den Hash. Der Hash von c01 ist als fester Wert der Version davor im Test, und der Vorschlag lässt sich freigeben.
- ✅ AK-3: Jede Form aus der Tabelle und jede Zeile aus „still not found", dazu C2 bis C4 und G7 bis G9.
- ✅ AK-4: ISO-Datum, 13:00 für 1 pm, 08:00 für 8 Uhr und beides zusammen gehen durch. Anderes Datum, andere Zeit, zusätzliche Zahl und halb bekannte Bereiche werden abgelehnt.
- ✅ AK-5: 10 und 5 Teile, `strict` bei 16, keines bei 17. Der echte Aufruf über LangChain enthält `strict` (ohne Netz). `eval` nennt den Typ, nie den Inhalt. Ob der Anbieter das Schema annimmt, zeigt erst der Lauf des Maintainers.
- ✅ AK-6: Eigene Organisation gibt `ask` mit A1, bei hoher Sicherheitswirkung bleibt `escalate` mit offenem Punkt. Musterwerkzeug AG ist eine andere Firma. Der Test auf Wörter des Packs in der Engine ist grün.
- ✅ AK-7: Git zeigt reine Umbenennungen, geändert ist nur der Kommentar in `cases.yaml`. `eval --seen` bewertet 12 Dokumente (9 richtig), `eval --unseen` endet mit der Meldung und Exit-Code 1, bevor ein Modell-Leser entsteht.
- ⏳ AK-8: Die 16 gespeicherten Antworten behalten ihre Schritte, alle 12 von Hand gelesenen geben ihr Label. Alle 37 Postgres-Tests liefen hier auf Postgres 16.15 grün, 0 übersprungen. Postgres 17, bash 3.2 und die echte Demo laufen in der CI.
- ✅ AK-9: README und SPEC.md angepasst, die Zahlen aller drei Läufe sind unverändert, keine Verbesserung behauptet.

## Edge Cases
- ✅ Leeres `date_quote` gilt als angegeben und wird abgelehnt.
- ✅ „14 Uhr 20.03.2027" ist 14:00 und nicht 14:20, auch bei „20. März" und „29./30. Mai".
- ✅ Die aufgezeichneten Antworten zu u01, u03 und u06 stimmen, sobald die Datumspassage von Hand ergänzt ist. Das sagt nichts über das Modell.
- ✅ 20.000 Zeichen mit ungünstigem Inhalt: höchstens 0,4 Sekunden.

## Bugs
Beim Testen gefunden und behoben:
- **B-1 (Medium):** „8 am 20.03." verlor 08:00, „20.03.08:00" wurde als Jahr 2008 gelesen. Gefunden im Vergleich alte gegen neue Suche auf 120.000 zufälligen Texten.
- **B-2 (Low):** Auf breiten Bildschirmen stand die Zeitpassage unter dem Feldnamen.

## Sicherheit
- Beide Passagen werden als Text gezeigt, HTML darin wird maskiert (Test).
- Kein neuer Weg nach außen, keine neue Rolle, kein neues Recht. `--unseen --model` stoppt vor dem ersten Aufruf.
- Der Name eines unbekannten Feldes kann wie bisher in der Zeile von `eval` stehen, ein Wert nie.

## Automatisierte Tests
- Paket komplett, `tests/test_intake_sh.sh` mit 124 Prüfungen, ruff und mypy: grün.
- Nicht geprüft: echtes Modell, Docker, `tests/check_demo.sh` (läuft in der CI).

## Screenshots
![Start and end with both passages, labelled date and time](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-98/1798562840-two-passages.png?raw=true)
![The same page at 390 px](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-98/1798562844-two-passages-390.png?raw=true)
![The own plant as the asking company counts as missing; value and passage stay visible](https://github.com/MattK984/agent-ops-lab/blob/factory-assets/screenshots/issue-98/1798562847-own-plant.png?raw=true)
