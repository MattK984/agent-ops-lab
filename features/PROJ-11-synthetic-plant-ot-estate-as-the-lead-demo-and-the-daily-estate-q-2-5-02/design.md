# Design: PROJ-11 Synthetic plant (OT) estate

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
Triage-Job (täglich oder Baseline)
+-- Inventar            neues Werk Musterwerk GmbH; optional: sector, organisation, patch_bundle
+-- Estate-Prüfung      stoppt vor NVD und Modell, wenn die Datenbank zu einem anderen Estate gehört
+-- Lesen aus NVD       normales Zeitfenster; mit TRIAGE_BASELINE=on zusätzlich alle CVEs der Produkte
+-- Matcher             kennt Hardware-Modelle, aber nur für "läuft auf"-Bedingungen
+-- Auswahl             neue Route "bundle" neben Modell, Regel und Cap
+-- Bewertung           Profil Bank (wie heute) oder OT (eigener Prompt, eigene Host-Fakten)
+-- Guard               eine zusätzliche Hinweis-Prüfung zum Wartungsfenster, nur OT
+-- Digest / Telegram   Name des Estates aus dem Inventar, Abschnitt "Patch bundles"
Wochendigest            gleicher Abschnitt, lädt dafür das Inventar
Evals                   --set bank|plant wählt Fälle, eingefrorene Datei, Datensatz und Profil
Betrieb                 Inventar und Datenbank per .env; Skript legt eine Estate-Datenbank an
```

## B) Datenmodell
- Keine Migration, keine neue Tabelle. Je Estate eine eigene Datenbank mit demselben Schema.
- Gebündelte Zeilen stehen wie Regel-Zeilen in den Analysen. Route und Bündelname stehen im vorhandenen Evidence-Feld.
- Das Wartungsfenster im Digest kommt aus dem Inventar.

## C) Technische Entscheidungen
- **Das Profil folgt nur aus `sector`.** Ohne Angabe gilt das Bank-Profil mit exakt den heutigen Texten. Ein unbekannter oder leerer Wert stoppt das Laden.
- **Baseline als eigener Seitenlieferant.** Der Ablauf-Graph bleibt gleich. Eine einzige NVD-Sitzung hält die Pause auch zwischen den Produktabfragen ein.
- **Seitenweises Aussortieren.** Nur relevante Datensätze bleiben im Speicher, damit der Lauf in 768 MiB passt.
- **Gebündelte Zeilen bekommen kein Embedding.** Sie werden nie abgerufen. Der Vektorindex prüft Filter erst nach der Kandidatensuche; Hunderte fast gleiche Einträge könnten dort brauchbare verdrängen. Der Filter in der Abfrage kommt trotzdem dazu.
- **Estate-Prüfung im Job, nicht im Graph.** Bei einer Verwechslung gibt es weder eine Laufzeile noch einen Aufruf nach außen.
- **Datenbank-Skript in einer Transaktion.** Eine neue Datenbank ist danach ganz oder gar nicht migriert. Ist sie schon vollständig migriert, ändert ein zweiter Aufruf nichts: Migration 006 würde sonst an vorhandenen Freigaben scheitern.
- **Das Passwort geht über die Standardeingabe** an die Datenbank, nie über eine Kommandozeile.

## D) Abhängigkeiten
- Keine neuen Pakete. Keine Änderung an `.github/`, `.factory/` oder Migrationen.

## E) Backend nötig?
Ja: Python-Agent und Shell-Skript. Keine Oberfläche.

## Decision Log
- **Entscheidung:** Überschriften-Zähler von P2 und P3/P4 ohne Bündel, Prioritäts-Summen mit Bündel | **Alternative:** überall mitzählen | **Abwägung:** Abschnitt und Zähler passen zusammen, die Summe bleibt vollständig (2026-12-22)
- **Entscheidung:** Baseline zählt bei Produktabfragen nur behaltene Datensätze als gelesen | **Alternative:** Graph ändern | **Abwägung:** Die Spec lässt den Graph unverändert (2026-12-22)
- **Entscheidung:** Skript überspringt eine fertig migrierte Datenbank | **Alternative:** alle Dateien erneut anwenden | **Abwägung:** Sicher auch mit echten Freigaben (2026-12-22)

## Umsetzung
- Gebaut wie geplant. Neu sind das Modul für die Baseline, das Datenbank-Skript mit Shell-Tests, das Werk-Inventar, die Fälle des Werks und eine eigene Doku-Seite.
- **Estate-Prüfung:** Sie steht am Anfang jedes Laufs, vor der Laufzeile, und nicht im Startcode des Jobs. So greift sie auch in Tests über den vollständigen Lauf.
- **CPE-Prüfwerkzeug:** Es behält jetzt Sonderzeichen in Produktnamen bei, sonst würde es beim Backup-Server und der Pressen-SPS nach falschen Namen suchen.
- **Datenbank-Skript:** Es lehnt zusätzlich die Systemdatenbanken von Postgres ab, ebenso Passwörter, die Compose anders lesen würde als das Skript.
