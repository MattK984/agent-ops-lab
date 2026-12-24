# QA-Bericht: PROJ-17 Read-only MCP server for the shared memory (#60)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-24 · **Commit:** `45e3382`

## Ergebnis
**Produktionsreif:** Ja, sobald die CI Postgres 17 und den Start des Images gezeigt hat
- Akzeptanzkriterien: 13 von 13 bestanden, bei AK-2 mit Einschränkung
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen

## Akzeptanzkriterien
- ✅ AK-1: `ruff`, `mypy`, `pytest` in `hive` grün, Shell-Tests grün (61, darin die neue Suite für `hive-mcp.sh` mit 22). Die übrigen Checks laufen mit `factory-verify`, Ergebnis im PR.
- ✅ AK-2: 343 Tests in `hive` gegen ein echtes Postgres, 0 übersprungen. **Einschränkung:** Es war ein lokal gestartetes Postgres 16, die Produktion hat 17, und Docker gibt es im Job nicht. In `factory-verify` sind die Postgres-Tests übersprungen. Postgres 17 muss die CI zeigen.
- ✅ AK-3: Keine Änderung unter `agents/`, `db/`, am Sync, an den Ladern und an den gespeicherten Fakten.
- ✅ AK-4: `uv run python tests/sample_mcp.py` startet den Server ohne Datenbank, fragt über HTTP und zeigt alle acht Antworten aus Anhang A. Ein Test vergleicht sie.
- ✅ AK-5: Genau fünf Werkzeuge, alle als nur lesend gekennzeichnet. Nach der Regelzeile ist der Text gleich dem von `ask`, geprüft mit den zehn Beispielfragen, `overview` und `changes`.
- ✅ AK-6: `overview` in `ask` und über MCP, Postgres und Arbeitsspeicher liefern dasselbe, auch mit `as_of`, `tiers` und als JSON.
- ✅ AK-7: Ohne oder mit falschem Token 401, mit `Origin` 403, mit falschem Hostnamen 421, über 64 KB 413. Der Speicher wird nicht gefragt.
- ✅ AK-8: Falsche Argumente ergeben einen Satz. Die Tests laufen mit einer Datenbank, die bei jedem Zugriff einen Fehler auslöst.
- ✅ AK-9: Eigentümer und Schreibrolle werden beim Start abgelehnt. Recht im Betrieb vergeben: schlichter Fehler; Recht entzogen: nächste Frage geht.
- ✅ AK-10: Weder Token noch Antwort im Protokoll, auch nicht, wenn ein Client sein Token als Argument schickt.
- ✅ AK-11: `up` verweigert bei ausgeschaltetem Not-Aus, `ops/schedule.sh off` stoppt beide Dienste. Lässt sich einer nicht stoppen, wird der andere trotzdem gestoppt, Exit 1.
- ✅ AK-12: Alle Tests aus "Testing Decisions" und aus den Punkten 1 bis 14 sind vorhanden.
- ✅ AK-13: Die vollständige CI-Datei liegt unter `ci/hive.yml`, unter `.github/` ist nichts geändert.

## Durchlauf von Hand
- Das echte Programm `python -m hive.mcp_server` als `hive_reader` gegen Postgres, mit den Befehlen aus dem neuen CI-Schritt, nur ohne Docker: Inventar geladen, Frage über HTTP beantwortet, 15 Assets.
- Postgres im Betrieb wirklich gestoppt: "the memory did not answer". Nach dem Neustart ging die nächste Frage, ohne den Server neu zu starten.
- Start ohne erreichbare Datenbank: Exit 1 mit einem Satz.
- Speicherbedarf nach mehreren Fragen auf dem kleinen Datenbestand: 88 MB, erlaubt sind 192 MB.
- Installation wie im Image (ohne Entwicklungspakete): der Server startet und nennt die fehlende Einstellung.
- Ausgabe der zehn Beispielfragen vor und nach der Änderung verglichen: nur der gewollte Wortlaut "not shown here" ist anders.

## Nicht geprüft
- Image-Build, Health-Check in Docker, `docker compose config`, Postgres 17.
- Open WebUI, Claude Code und die Tailscale-Weiterleitung. Die Anleitung dafür beruht auf öffentlichen Quellen und wurde nicht ausprobiert.

## Sicherheit
- Das Token wird geprüft, bevor der Inhalt der Anfrage gelesen wird. Der Vergleich läuft über alle Tokens und in konstanter Zeit.
- Ein gefälschter Host-Kopf wie `x/healthz?` umgeht die Token-Prüfung nicht (eigener Test).
- Eine Anweisung in Dateiname und Absender kommt entschärft und mit ihrer echten Vertrauensstufe zurück. Kein Werkzeug könnte sie ausführen.
- Nach 20 Fragen in Folge, auch fehlgeschlagenen, und nach Abbruch durch den Client bleibt keine Verbindung offen.
- Restrisiken, beide in der Doku: Fragen und Antworten gehen an das Modell des Clients. Wer ein Token hat, kann den ganzen Speicher lesen.

## Aufgefallen, nicht geändert
- Bei `--tier approved` ist der Fakt "erledigt" (Stufe `source`) versteckt. Eine bestätigte, inzwischen erledigte Bewertung zählt dann als offen "among the facts shown". Das war in `ask asset` schon so; `overview` folgt derselben Regel, damit beide gleich zählen.

## Screenshots
Keine, es gibt keine Oberfläche.
