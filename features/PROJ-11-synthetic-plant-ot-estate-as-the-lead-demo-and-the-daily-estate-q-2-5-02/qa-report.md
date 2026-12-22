# QA-Bericht: PROJ-11 Synthetic plant (OT) estate (#34)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-22 · **Commit:** `8fffe1f`

## Ergebnis
**Produktionsreif:** Ja
- Akzeptanzkriterien: 11 von 11 bestanden
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: Host-Hashes aller 8 Bank-Hosts, Prompt, Schema, ein eingefrorener Fall, Matcher-Ergebnisse, Routen sowie Lauf-, Backlog- und Wochendigest sind gleich den Werten, die vor der ersten Änderung auf `main` gemessen wurden. Die Bank-Dateien und der Regel-Test sind unverändert.
- ✅ AK-2: Anhänge A bis D per Skript mit der Spec verglichen, zeichengleich. Ein unbekannter oder leerer `sector` stoppt das Laden.
- ✅ AK-3: Gleiches Modell, anderes Modell, Präfix-Name und fehlende Hardware wie spezifiziert; Namen mit Sonderzeichen passieren den Vorfilter.
- ✅ AK-4: `assess-ot-v1`, OT-Fakten nur wo vorhanden, Wartungsfenster-Prüfung nur für OT und nur als Hinweis.
- ✅ AK-5: KEV, CVSS ab 9.0 und unbekannter CVSS werden nie gebündelt; kein Recall in beiden Speichern; Abschnitte in beiden Digests.
- ✅ AK-6: Abfragen je Produkt, Seitengrößen 100 und 500, eine Sitzung mit Pausen, Fehler nennt den CPE.
- ✅ AK-7: Vorgaben in Compose unverändert ohne neue Schlüssel; Skript zweimal gegen echtes Postgres gelaufen; Estate-Prüfung mit 0 NVD-Aufrufen.
- ✅ AK-8: Namen in Digests, Telegram und Trace-Metadaten.
- ✅ AK-9: `--set` auf allen drei Befehlen, `window_violation` nur für das Werk.
- ✅ AK-10: Doku laut Abschnitt 10, interne Links und Anker geprüft, keine erfundenen Zahlen.
- ✅ AK-11: Alle Tests vorhanden und grün, Postgres 0 übersprungen, keine Änderung an gesperrten Dateien.

## Durchlauf des echten Jobs
Als `cve_agent` gegen Postgres, NVD durch einen lokalen Ersatz mit 6.100 Windows-Datensätzen ersetzt, ohne Modell:
- Baseline: 438 Datensätze behalten, 872 Paare gebündelt, eine Zeile je Server. Danach setzt der Tageslauf beim Fensterende fort.
- Ein leeres Produkt beendet den Lauf und nennt den CPE; es bleibt keine Teil-Baseline.
- Bank-Inventar auf der Werk-Datenbank: Abbruch vor jedem NVD-Aufruf. `reconcile --dry-run` warnt und läuft weiter.

## Sicherheit
- Das Agent-Passwort geht nur über die Standardeingabe an die Datenbank, nie in Argumente oder Ausgabe (getestet).
- Der Datenbankname wird vor jedem Aufruf streng geprüft; Haupt- und Systemdatenbanken werden abgelehnt.

## Automatisierte Tests
- Offline: 483 bestanden, 37 übersprungen (Postgres-Tests ohne Datenbank)
- Mit Postgres: 520 bestanden, 0 übersprungen (Postgres 16 mit pgvector 0.6.2; die CI nutzt Postgres 17)
- Shell: 20 und 22 bestanden
- Bestehende Python-Tests unverändert

## Nicht geprüft
- Kein echter NVD-Aufruf, kein bezahlter Modell-Lauf, kein Docker im Container (Compose-Datei nur als Text geprüft).
- Der Speicherbedarf der Baseline im echten Container. Im Test blieb der Prozess bei 155 MiB, aber ohne Embedding-Modell und mit künstlichen Datensätzen.

## Screenshots
Keine: Es gibt keine Oberfläche.
