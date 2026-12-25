# QA-Bericht: PROJ-19 The document triage asks the shared memory before it proposes (#67)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-25 · **Commit:** `afcc028`

## Ergebnis
**Produktionsreif:** Ja, sobald die CI Postgres 17 gezeigt hat. **Der Eval mit einem echten Modell fehlt noch** (keine Schlüssel im Job), den Lauf macht der Maintainer.
- Akzeptanzkriterien: 13 von 13 bestanden, bei AK-2 und AK-11 mit Einschränkung
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen

## Akzeptanzkriterien
- ✅ AK-1: `ruff`, `mypy`, `pytest` in `hive` und `agents/doc_triage` und die Shell-Tests grün. Die übrigen Checks laufen mit `factory-verify`, Ergebnis im PR.
- ✅ AK-2: Alle Postgres-Tests beider Pakete liefen, 0 übersprungen (86 in `hive`, 70 in `agents/doc_triage`). **Einschränkung:** Es war ein lokales Postgres 16, die Produktion hat 17. In `factory-verify` sind sie übersprungen, die CI muss Postgres 17 zeigen.
- ✅ AK-3: Alle sechs alten Schritte gegen alle Kombinationen der Fakten und alle Ausfälle: nie weniger vorsichtig. Alles außer `grant` bleibt unverändert.
- ✅ AK-4: Text und JSON des Tools gleichen der Kommandozeile, auch aus Postgres. Zu langes JSON gibt einen Fehler. Antworten und Beschreibung der fünf alten Tools haben dieselben Hashes wie auf main `50e4f76`.
- ✅ AK-5: Aus, nicht erreichbar, zu langsam, falscher Token, unbrauchbar, zu lang: immer ein Vorschlag mit "shared memory not asked". Alter beidseits von Mitternacht und bei 26 Stunden getestet.
- ✅ AK-6: Antworten für `grant`, `ask` und `decline` sind mit und ohne Speicher gleich; bei R1 kommt nur der feste Satz dazu.
- ✅ AK-7: Der Name des Technikers wird nicht gesendet, der Token steht in keinem Log, Zustand oder Vorschlag.
- ✅ AK-8: Eine andere Antwort gibt einen anderen Hash. Ein Vorschlag ohne den neuen Schlüssel hat denselben Hash wie auf main und lässt sich genehmigen, ablehnen und prüfen.
- ✅ AK-9: Ganzer Weg über den echten MCP-Server, einmal im Arbeitsspeicher und einmal vollständig in Postgres.
- ✅ AK-10: Timer auf 07:05, vom Shell-Test geprüft.
- ✅ AK-11: Labels gegen Anhang A geprüft, alter Datensatz unberührt, drei Arme und Messlatte getestet. **Einschränkung:** Kein Lauf mit echtem Modell; `evals.md` sagt "not run yet".
- ✅ AK-12: Doku, `.env.example` und Glossar korrigiert, Grenzen aus S21 stehen in `docs/doc-triage/README.md`.
- ✅ AK-13: Alle genannten Tests vorhanden, die meisten in `test_memory.py`, `test_briefing.py`, `test_whole_way.py` und `test_evals.py`.

## Edge Cases
- ✅ Überschneidung um eine Minute, sich berührende Zeiten, über Mitternacht, Sommer- und Winterzeit, doppelte Stunde der Zeitumstellung, genau 90 und 91 Tage.
- ✅ Längste Meldung bleibt unter der Grenze von Telegram, der Block fällt nie weg.
- ✅ Mit einem sorgfältigen Test-Leser liefern alle 16 alten und 12 m-Fälle ihr Label; j01 und j02 sind falsch, wie in der Spec vorhergesagt.

## Sicherheit
- Anweisungen und Links in Dateinamen, Firmennamen und Empfehlungen ändern keinen Schritt und erscheinen als harmloser Text.
- Der Token geht nicht durch einen Proxy und folgt keiner Weiterleitung. Der Approver kennt ihn nicht.
- Der Judge wird von keinem Programm der Produktion geladen (getestet).

## Automatisierte Tests
- `agents/doc_triage`: 471 · `hive`: 490 · Shell: 61

## Nicht geprüft
- Eval mit echtem Modell, Telegram und LangSmith, Image-Build und Betrieb auf dem Server (keine Schlüssel, kein Docker im Job).

## Screenshots
Keine: Es gibt keine sichtbare Änderung im Dashboard.
