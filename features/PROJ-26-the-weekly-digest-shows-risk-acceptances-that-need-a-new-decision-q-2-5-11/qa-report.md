# QA-Bericht: PROJ-26 The weekly digest shows risk acceptances that need a new decision (#95)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-29

## Ergebnis
**Produktionsreif:** Ja, die Vorschau auf der Live-Datenbank macht der Maintainer nach dem Merge
- Akzeptanzkriterien: 7 von 8 hier bestanden, AK-7 braucht zusätzlich die CI des Pull Requests
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: Alle drei Zustände, auch für zurückgestellte Findings. 14 Tage gelistet, 15 nicht, „ends today" gilt noch. Nicht gelistet: widerrufen, erneuert, stillgelegt, nur Freigabe.
- ✅ AK-2: `acceptance_status` entscheidet allein. Für jeden gelisteten Fall liefert das explain-Tool mit demselben Datum den passenden Status und dieselben Änderungen. Seine Ausgabe war für sechs Paare, als Markdown und JSON, byte-gleich mit `main`.
- ✅ AK-3: Abschnitt als ganzer Text verglichen, Reihenfolge, Einzahl und Mehrzahl, Caption-Zeile und Stats-Schlüssel nach G1 bis G5.
- ✅ AK-4: Ohne Fall sind Markdown, Caption und Stats als ganze Texte gleich.
- ✅ AK-5: Name, Risiko, Option, Kontrolle und Notiz stehen weder im Markdown noch in der Caption.
- ✅ AK-6: Entscheidungen, Analysen und Ereignisse ab `week_end` zählen nicht. Der Digest schreibt kein Ereignis. Keine Migration, Rolle, Einstellung, kein Timer, kein Modellaufruf.
- ⏳ AK-7: Alle Fälle aus Brief und G6 laufen als `cve_agent`, Entscheidungen als `cve_risk_owner`, hier auf Postgres 16.2 grün und ohne übersprungene Tests. Auf Postgres 17 laufen sie in der CI.
- ✅ AK-8: Doku und Glossar angepasst, der Abschnitt mit erfundenen Fällen steht im Pull Request.

## Edge Cases
- ✅ Abgelaufen und verändert: eine Zeile mit beiden Angaben.
- ✅ Host nicht mehr im Inventar: drei Änderungen in der Reihenfolge des explain-Tools.
- ✅ Spätere Entscheidung verdeckt für einen früheren Digest nicht die damals gültige.
- ✅ „Heute" ist das UTC-Datum des Wochenendes, geprüft um Mitternacht.
- ✅ 120 Fälle: alle gelistet.

## Bugs
- Keine offenen.

## Sicherheit
- Die Fälle enthalten schon vor dem Rendern weder Name noch Freitext der Entscheidung.
- Alle Werte gehen als Parameter in die Abfragen. `cve_agent` braucht kein neues Recht.

## Automatisierte Tests
- CVE-Paket auf einer Wegwerf-Instanz mit Postgres 16.2 und allen Migrationen: alle Tests bestanden, 0 übersprungen.
- Gegenprobe: 14 absichtlich verfälschte Regeln machen je mindestens einen Test rot.
- Echter Lauf von `python -m cve_triage.weekly` mit eigenem Login `cve_agent`, ohne Versand, auf erfundenen Fällen.
- Nicht geprüft: Live-Datenbank, Telegram, Docker.

## Screenshots
Keine, keine Seite ändert sich. Der gerenderte Abschnitt steht im Pull Request.
