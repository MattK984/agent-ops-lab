# QA-Bericht: PROJ-23 Read-only status command for the news digest (#84)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-28 · **Commit:** `9ddc497`

## Ergebnis
**Produktionsreif:** Ja
- Akzeptanzkriterien: 7 von 7 bestanden
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: Aufruf mit echtem Login `news_agent`: Bericht auf stdout. Exit-Code 1 bei Auffälligkeiten, bei fehlenden Zugangsdaten und beim Superuser, 2 bei `--days 32`. Exit-Code 0 im Postgres-Test.
- ✅ AK-2: Das Beispiel der Spec stimmt Zeichen für Zeichen, einmal aus einfachen Daten und einmal aus Postgres gelesen.
- ✅ AK-3: S12 bis S17 auf beiden Seiten der Grenze getestet, dazu Woche 53, Jahreswechsel und die Nacht der Zeitumstellung.
- ✅ AK-4: `open_store(read_only=True)`. Im Postgres-Test sind die Zeilenzahlen aller sieben Tabellen vorher und nachher gleich, und Postgres lehnt einen Schreibversuch auf der Verbindung des Befehls ab.
- ✅ AK-5: Titel, Auszug, URL, Nachricht und Dokument tragen im Test ein Kennwort, das in der Ausgabe nicht vorkommt. Ein Fehlertext mit Zeilenumbruch und 500 Zeichen wird zu einer Zeile mit 200 Zeichen.
- ✅ AK-6: Zustandsabsatz wörtlich aus S18, Abschnitt „Check its state“ mit Befehl, Beispiel, Exit-Codes und Hinweis.
- ✅ AK-7: Der Diff enthält nur das neue Modul, zwei neue Testdateien, die README und den Feature-Ordner samt Index.

## Edge Cases
- ✅ Leere Datenbank: lesbarer Bericht mit `none` und `never read`.
- ✅ Lauf ohne Abrufe, Digest ohne Nachricht, ohne Preis, ohne Trace.
- ✅ `--days` mit `0`, `32`, `-1`, `1.5`, Text, leer, `1_0` und arabischer Ziffer: alle abgelehnt.

## Bugs
- Keine gefunden.

## Sicherheit
- Steuerzeichen in gespeicherten Fehlertexten erreichen das Terminal nicht (mit einer Farbsequenz geprüft).
- Alle Werte gehen als Parameter in die Abfragen.
- Hinweis: Gespeicherte Fehlertexte werden nach Spec S4 und S9 gezeigt und nicht inhaltlich gefiltert. Steht in einem Fehler selbst fremder Text, zeigt ihn der Befehl, höchstens 200 Zeichen.

## Automatisierte Tests
- Ganze Suite des News Digest mit PostgreSQL 16: 223 bestanden, keiner übersprungen. Die Datenbank war eine Wegwerf-Instanz außerhalb des Repos.
- Gegenprobe: Sechs absichtlich verschobene Regeln (26 Stunden, 60 Minuten, 8 Uhr, 200 Zeichen, Steuerzeichen, Zustellung) machen je mindestens einen Test rot.
- Nicht geprüft: der Aufruf über `docker compose`, hier gibt es kein Docker.

## Screenshots
Keine, der Befehl hat keine Oberfläche.
