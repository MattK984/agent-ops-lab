# QA-Bericht: PROJ-31 Evidence pack for one finding, with seven tests in code (#117)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2027-01-01

## Ergebnis
**Produktionsreif:** Ja. Image-Build und die Abnahme am echten Server macht der Maintainer nach dem Merge.
- Akzeptanzkriterien: 9 von 9 hier bestanden. „CI grün" (AK-9) entscheidet sich im Pull Request
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen

## Akzeptanzkriterien
- ✅ AK-1: `pack` liest als `cve_agent` in einer `REPEATABLE READ`-Transaktion, die nichts schreiben kann. `render` läuft ohne Datenbank. Keine Migration, keine Abhängigkeit.
- ✅ AK-2: Jedes mögliche Ergebnis aller sieben Tests kommt mindestens einmal vor. Jeder Grund zeigt auf vorhandene Belege, auch bei „nichts gefunden".
- ✅ AK-3: Abgelaufene Annahme: T-15-02 `failed`, T-15-03 `passed`. Gelöschte Annahme auf Postgres: T-07-01, T-03-02, T-03-01 `failed`, T-15-02 `missing`, T-07-02 `passed`. Trigger bleiben aus: T-07-02 und T-03-01 `failed`, das Pack wird geschrieben. Alle 28 Fälle laufen durch, ihre Datei ist unverändert.
- ✅ AK-4: Gleiche Bytes für JSON und Markdown, auch mit anderer Systemzeit, Zeitzone und Locale.
- ✅ AK-5: Zu viele Rechte sind im Pack ein Ergebnis. `triage`, `weekly`, `reconcile`, `watch`, `notify`, `explain` und `ledger` starten weiterhin nicht.
- ✅ AK-6: `--list` lässt alle Dateien, Rechte und Zeiten unverändert. Beide Dateien oder keine, auch wenn die zweite scheitert, der Lauf abgebrochen wird oder ein anderer schneller ist. Schlüssel und Pfad erreichen keinen Container.
- ✅ AK-7: Die zehn Texte per Skript mit den Antworten in der Spec verglichen: wörtlich gleich. Sonst nur `version: 2`.
- ✅ AK-8: Angriffstext mit einem echten GFM-Renderer geprüft: 0 Links, keine zusätzliche Überschrift, kein HTML. Kein `%` und keines der verbotenen Wörter.
- ✅ AK-9: Doku und Beispiel vorhanden, ein Test vergleicht das Beispiel. Mit Datenbank 0 übersprungen.

## Ende-zu-Ende-Probe
Echte Skripte, echter Befehl, echtes `ssh-keygen` und Postgres 16, nur `docker compose` war ersetzt: Ledger signiert, Pack
geschrieben (7 passed), dasselbe `--at` noch einmal (Exit 2), in einen anderen Ordner (beide Dateien identisch), offener Befund
ohne Entscheidung, unbekanntes Paar (Exit 1), Annahme vom Owner gelöscht (drei Tests `failed`).

## Bugs
Keine offen. Gegenproben mit 14 absichtlich verfälschten Regeln: 13 fielen sofort auf, für die letzte kam ein Test dazu.

## Sicherheit
- CVE- und Host-Id werden vor jedem Gebrauch gegen ein festes Muster geprüft, die Zeit aus dem fertigen Pack auch.
- Fehlermeldungen wiederholen keine Eingabe und nennen keinen Pfad des Schlüssels. Texte von Entscheidungen stehen in keiner Ausgabe der Skripte.
- Eine Mailadresse im Freitext wird auf GitHub weiterhin zum Link (Regel C7). Das steht unter den Grenzen in `evidence.md`.

## Automatisierte Tests
- `agents/cve_triage` mit Postgres 16: 1104 Tests, 0 übersprungen. Shell: `test_evidence_pack.sh` 66, alle übrigen unverändert grün.
- Nicht geprüft: echter Container, Postgres 17 (läuft in der CI).

## Screenshots
Keine, keine Seite ändert sich.
