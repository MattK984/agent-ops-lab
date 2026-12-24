# Design: PROJ-16 One shared memory for all agents (Hive Mind 1)

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
Sync (täglich 08:00, ohne Modell)
+-- Quellen             Inventar, Dokumente, CVE, News; nur lesend, je Quelle ein eigener Schnappschuss
+-- Lader               je Quelle ein kleines Modul: aus Zeilen werden Fakten, nur die Felder aus der Spec
+-- Lieferanten         Namensliste von Hand, exakter Vergleich, Unbekannte bleiben als "unmatched" stehen
+-- Speichern           je Quelle ein Schritt, nur was neu ist
+-- Konsistenzprüfung   Priorität und offen/erledigt gegen die Findings des CVE-Agenten
Fragen (eigener Dienst, eigene Leserolle)
+-- Lesefunktionen      liefern Daten, auch für den späteren MCP-Zugang
+-- Kommandozeile       asset, cve, supplier, changes; Markdown oder JSON
Probelauf ohne Datenbank  gleiche Lader und Fragen auf den Beispieldaten im Repo
Betrieb                 Datenbank-Skript, drei Rollen, zwei Compose-Dienste, Job, Timer, CI-Entwurf
```

## B) Datenmodell
Eigene Datenbank `agent_ops_hive`, Schema `hive`:
- **Läufe**: Beginn, Ende, Status, je Quelle geladen ja/nein mit gelesenen und neuen Fakten, Ergebnis der Konsistenzprüfung
- **Dinge**: Art und Schlüssel (Asset, CVE, Lieferant, Dokument, News), Name, zuerst gesehen. Keine Personen
- **Fakten**: Aussage, Details, Herkunft (Code, Modell, Mensch), Gültigkeit, wann die Quelle es wusste, wann es geladen wurde, Verweis auf die Quellzeile, Prüfsumme

Fakten können nur ergänzt werden (Trigger und Rechte). Der neueste Fakt und die Vertrauensstufe werden beim Lesen berechnet, nie gespeichert.

## C) Technische Entscheidungen
- **Verweise statt Kopien.** Die drei Datenbanken bleiben maßgeblich. Volltexte, Zitate und Zusammenfassungen kommen nicht in den Speicher.
- **Drei Rollen.** Quellen lesen, Speicher schreiben, Fragen beantworten. Jedes Programm prüft seine Rolle beim Start.
- **Der Probelauf nutzt denselben Code.** Er rechnet auf einer Kopie im Arbeitsspeicher, also kann er nichts anderes zeigen als der echte Lauf.
- **Erst der neueste Fakt, dann der Filter nach Vertrauensstufe.** Sonst würde ein älterer bestätigter Stand als aktuell erscheinen.
- **Was von einem versteckten Fakt abhängt, verschwindet mit.** Ein unbestätigter Absender soll nicht indirekt in einer "bestätigten" Antwort stehen.

## D) Abhängigkeiten
`psycopg`, `pyyaml`, `tzdata`, alle schon im Repo. Nur für Tests und Beispiel: das Paket `doc_triage` über den Pfad.

## E) Backend nötig?
Ja, nur Backend: Python-Paket, Datenbank, Job, Skripte. Keine Oberfläche.

## Decision Log
- **Entscheidung:** Regel für "neuester Fakt" und Stufe steht in SQL und noch einmal für den Speicher im RAM | **Alternative:** nur Python | **Abwägung:** Die Spec verlangt die SQL-Funktion und ein Beispiel ohne Datenbank; ein Test vergleicht beide auf den ganzen Beispieldaten (2026-12-24)
- **Entscheidung:** Ein unbekannter Lieferant bekommt einen Schlüssel aus der Prüfsumme seines Namens | **Alternative:** der Name selbst | **Abwägung:** Fremder Text steht so nie in einem Schlüssel (2026-12-24)
- **Entscheidung:** Enthält der Firmenname einer Freigabe den Namen des Technikers, steht der Zugriff unter "withheld" | **Alternative:** Zugriff weglassen | **Abwägung:** Ein erteilter Zugriff darf nicht still fehlen (2026-12-24)
- **Entscheidung:** Links in fremdem Text werden zusätzlich entschärft | **Alternative:** nur die Regel aus `explain` | **Abwägung:** Markdown macht auch aus nackten Adressen Links (2026-12-24)
- **Entscheidung:** Die Reihenfolge der Asset-Eigenschaften steht in der Ausgabe | **Alternative:** Reihenfolge aus dem gespeicherten Wert | **Abwägung:** Postgres merkt sich bei `jsonb` keine Reihenfolge; echter Lauf und Probelauf sahen sonst verschieden aus. Ein Test vergleicht alle zehn Antworten (2026-12-24)
