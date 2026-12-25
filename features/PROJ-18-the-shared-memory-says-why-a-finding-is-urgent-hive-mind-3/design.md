# Design: PROJ-18 The shared memory says why a finding is urgent (Hive Mind 3)

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
Sync (vorhanden, erweitert)
+-- CVE-Quelle                zwei weitere Schlüssel aus evidence, sonst nichts
+-- Säuberung                 kürzt Begründungen, die Text des Modells oder Parsers zitieren
+-- neuer Fakt                priority_reason, einer je Bewertung
Fragen (vorhanden, erweitert)
+-- asset, cve, supplier      Begründung an jeder Bewertung; "why"-Zeile bei gezeigten offenen P1 und P2
+-- changes                   Begründung unter ihrer Bewertung, nie als eigene Zeile
+-- overview                  Zeile mit den Zahlen oben, bekannt ausgenutzte P1 zuerst, CVSS und KEV-Datum je P1
MCP-Server                    gleicher Text; ein Satz mehr in den Hinweisen, neue Beschreibung von memory_overview
Doku                          README, docs/hive, Glossar
```

## B) Datenmodell
Neuer Fakt `priority_reason` (CVE → Asset), einer je Bewertung mit Begründung:
- die Begründung der Regel und die Liste der Guard-Begründungen
- Herkunft `code`, dieselbe Quellzeile und derselbe Zeitpunkt wie die Bewertung; die Vertrauensstufe ist damit immer `source`

Gespeichert in: der vorhandenen Faktentabelle. Kein SQL, keine neuen Rechte. Vorhandene Fakten bleiben unverändert.

Fehlt die Begründung oder ist sie unbrauchbar, entsteht kein Fakt, und der Sync läuft weiter.

In der JSON-Ausgabe:
- je Bewertung die Begründung oder nichts, dazu ein Kennzeichen, ob der Filter sie verbirgt
- je P1 in `overview` die Eigenschaften der CVE, ebenfalls mit Kennzeichen, dazu die Zahlen der oberen Zeile

## C) Technische Entscheidungen
- **Säubern vor dem Speichern:** Zitierter Modelltext kommt gar nicht erst in den Speicher. Beispieldaten und Postgres laufen durch denselben Code.
- **Typen bleiben in der Abfrage erhalten:** Sonst würde aus einer Zahl oder Liste unbemerkt ein Text und damit eine Begründung.
- **Zuordnung über die Quellzeile:** Eine ältere Begründung kann so nie eine neuere Priorität erklären.
- **Angehoben oder gesenkt aus den beiden Prioritäten,** nicht aus dem Wortlaut der Begründung.
- **"Verborgen" und "nicht gespeichert" sind zwei Zustände.** Nur der zweite steht als Satz in der Antwort; der erste zählt unter "Hidden".
- **Sortierung ohne verborgene Werte:** P1 ohne bekanntes KEV-Datum stehen am Ende, gleiche P1 nach CVE und Asset.

## D) Abhängigkeiten
- Keine neuen Pakete

## E) Backend nötig?
Ja, aber nur Änderungen am vorhandenen Python-Paket `hive`. Keine Änderung an Datenbanken, Rollen, Agenten oder Dashboard.

## Decision Log
- **Eigener Fakt:** neuer Fakt statt erweiterter Bewertung | **Alternative:** Begründung in die Bewertung schreiben | **Abwägung:** Sonst würden alle Bewertungen ein zweites Mal gespeichert (2026-12-24)
- **Kennzeichen "verborgen" im JSON:** eigenes Feld | **Alternative:** nur "nichts" | **Abwägung:** Ein Feld mehr, dafür verwechselt niemand einen Filter mit einer Lücke (2026-12-24)
- **Obere Zeile ohne bekanntes KEV-Datum:** Sie nennt die Zahl der unklaren P1 und behauptet nicht "0 in KEV", wenn alle unklar sind | **Alternative:** immer beide Zahlen | **Abwägung:** Der Satz sieht im Filterfall etwas anders aus (2026-12-24)

## Umsetzung
Gebaut wie geplant, ohne neue Pakete und ohne SQL. Ergänzungen:
- Im JSON steht neben `reason` das Kennzeichen `reason_hidden`. In `overview` hat jeder P1 `properties` und `properties_hidden` (wie die Assets), die Zahlen der oberen Zeile stehen unter `p1`.
- Die Kürzung der Guard-Begründungen richtet sich nach dem Anfang des Textes, unabhängig vom Ergebnis des Guards. Das ist strenger als die Regel des Dashboards und ändert an den Beispieldaten nur eine Zeile (`cited_fields`).
- Ist bei allen gezeigten P1 das KEV-Datum unbekannt oder verborgen, entfällt der Teil "… are in CISA KEV". Ohne offene P1 entfällt die Zeile.
