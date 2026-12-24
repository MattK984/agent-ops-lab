# Design: PROJ-17 Read-only MCP server for the shared memory (Hive Mind 2)

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
Fragen (vorhanden, erweitert)
+-- fünfte Frage "overview"   offene Findings je Priorität, Assets, offene P1, Lieferanten
+-- Kommandozeile             ask overview, sonst wie bisher
MCP-Server (neues Programm im selben Image)
+-- Eingang                   Token je Client, kein Origin, erlaubte Hostnamen, höchstens 64 KB, /healthz
+-- fünf Werkzeuge            feste Fragen, eigene Prüfung der Argumente, Regelzeile + Text von ask
+-- Zugriff auf den Speicher  je Frage eine Verbindung als hive_reader, höchstens 4 gleichzeitig
+-- Protokoll                 eine Zeile je Frage, ohne Antwort und ohne Token
Beispiel ohne Datenbank       echter Server auf einem lokalen Port, Fragen aus Anhang A
Betrieb                       Compose-Dienst, ops/hive-mcp.sh, Not-Aus, CI-Entwurf in ci/hive.yml
```

## B) Datenmodell
Nichts Neues wird gespeichert. Der Server liest die Fakten aus PROJ-16. Der Lesezugriff bekommt eine Möglichkeit dazu:
"die neuesten Fakten einer Art zu einem Zeitpunkt", in Postgres und im Arbeitsspeicher mit gleichem Ergebnis.

Einstellungen in `.env`: `HIVE_MCP_TOKENS` (Name und Token je Client) und `HIVE_MCP_HOSTS` (weitere Hostnamen).

## C) Technische Entscheidungen
- **Ein Text für beide Wege.** Kommandozeile und Server benutzen dieselbe Ausgabe. So kann der Chat nichts anderes sagen als `ask`.
- **Eigene Prüfung der Argumente.** Das SDK meldet Fehler mehrzeilig. Eine klare Aussage hilft dem Modell mehr, und die Datenbank wird bei falschen Angaben nicht gefragt.
- **Das Token wird vor allem anderen geprüft.** Ohne gültiges Token liest der Server den Inhalt der Anfrage nicht einmal ein.
- **Eine Verbindung je Frage.** Fällt die Datenbank aus, scheitert nur diese Frage; die nächste versucht es neu. Die Rolle wird jedes Mal geprüft.
- **Abgebrochene Fragen räumen auf.** Geht der Client weg, läuft die Datenbankabfrage zu Ende (höchstens 5 Sekunden je Anweisung) und die Verbindung wird geschlossen. Erst dann wird der Platz frei.
- **Fehlermeldungen des SDK werden gekürzt.** Eine Zeile, ohne Stacktrace, weil darin Argumente oder Antworten stehen könnten.

## D) Abhängigkeiten
- `mcp` (offizielles Python-SDK, Version 2): Protokoll und HTTP. Webserver und ASGI-Teile bringt es selbst mit.

## E) Backend nötig?
Ja, nur Backend: ein Programm, ein Dienst, ein Skript. Keine Oberfläche; der Chat gehört nicht zu diesem Auftrag.

## Decision Log
- **Entscheidung:** Low-Level-Server des SDK | **Alternative:** die bequeme Variante, die Schema und Prüfung aus Funktionen ableitet | **Abwägung:** Nur so kommen Fehler als ein Satz und Antworten nur einmal, als Text (2026-12-24)
- **Entscheidung:** `tiers` ist eine Liste der drei Namen | **Alternative:** Text mit Kommas wie auf der Kommandozeile | **Abwägung:** Das Schema nennt dem Modell die erlaubten Werte (2026-12-24)
- **Entscheidung:** `overview` auf einem leeren Speicher sagt "not found in the memory" | **Alternative:** Nullen | **Abwägung:** Nullen sähen aus wie "nichts offen" (2026-12-24)
- **Entscheidung:** Eine als Argument geschickte Zugangskennung wird im Protokoll unkenntlich gemacht | **Alternative:** Argumente unverändert schreiben | **Abwägung:** Die Regel "nie ein Token im Protokoll" soll auch bei Fehlern des Clients gelten (2026-12-24)
- **Entscheidung:** Start des Images und Frage über HTTP laufen im bestehenden CI-Job mit Postgres | **Alternative:** eigener Job | **Abwägung:** Der Job hat alle Datenbanken schon angelegt (2026-12-24)

## Umsetzung
Gebaut wie geplant. Der Server besteht aus vier kleinen Modulen in `hive/src/hive/`: Programm (`mcp_server`), Werkzeuge (`mcp_tools`), Eingang (`mcp_http`) und Protokoll (`mcp_log`). Ergänzungen zum Plan:
- **Hostname und Origin werden doppelt geprüft:** im eigenen Eingang für alle Pfade und noch einmal im SDK. Ein leerer `Origin`-Kopf ginge sonst durch.
- **Ob eine Anfrage der Gesundheitscheck ist, entscheidet nur der Pfad.** Die vollständige Adresse wird aus dem Host-Kopf gebaut, und den bestimmt der Aufrufer.
- **`ops/schedule.sh off` stoppt erst den Approver, dann den MCP-Server.** Zwei Prüfungen in `ops/tests/test_doc_approver.sh` erwarten deshalb nicht mehr, dass die Meldung des Approvers am Ende steht.
