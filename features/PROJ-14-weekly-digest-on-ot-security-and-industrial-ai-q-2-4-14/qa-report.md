# QA-Bericht: PROJ-14 Weekly digest on OT security and industrial AI (#48)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-23 · **Commit:** `06e800d`

## Ergebnis
**Produktionsreif:** Ja, sobald die CI Postgres 17 und den Image-Build gezeigt hat
- Akzeptanzkriterien: 8 von 8 bestanden, bei AK-2 mit Einschränkung
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: `ruff`, `mypy`, `pytest` in `agents/news_digest` grün, Shell-Tests grün (33, dazu 22 und 18). Die bestehenden Checks laufen mit `factory-verify`, Ergebnis im PR.
- ✅ AK-2: 175 Tests gegen ein echtes Postgres, 0 übersprungen. **Einschränkung:** Es war Postgres 16, die Produktion hat 17. Docker gibt es im Job nicht. Postgres 17 und den Image-Build muss die CI zeigen.
- ✅ AK-3: Keine Änderung unter `agents/cve_triage/`, `db/init/`, `db/migrations/`.
- ✅ AK-4: `uv run python tests/sample_week.py` gibt die erwartete Nachricht aus. Tests vergleichen sie Zeichen für Zeichen und prüfen, dass nichts gespeichert oder gesendet wird, auch auf Postgres mit nur lesender Verbindung.
- ✅ AK-5: Alle in "Testing Decisions" genannten Tests vorhanden, je Guard-Regel einer, dazu n21 und n22.
- ✅ AK-6: Fälle wortgleich mit Anhang A (ein Test vergleicht mit der Spec), ohne Auszüge. "Results" in `evals.md` ist leer.
- ✅ AK-7: CI-Jobs in `ci/news-digest.yml`, nichts unter `.github/` geändert.
- ✅ AK-8: Kein Aufruf an Feeds, Modell, Telegram oder LangSmith. Die echten Programme liefen nur mit einem toten Proxy.

## Durchlauf von Hand
- `ops/create-news-db.sh` zweimal gegen echtes Postgres (Docker durch lokales `psql` ersetzt): angelegt, dann ohne Fehler wiederholt.
- Echte Einstiegspunkte als `news_agent`, ohne Netz: Sammeln endet mit 1 (alle Quellen fehlgeschlagen), Probelauf mit 0, fehlende Telegram-Werte mit 1, Versand gescheitert mit 3, Modell nicht erreichbar mit 1 und ohne Digest, Eigentümer abgelehnt.
- LangSmith-Attrappe: Probelauf 0 Anfragen, normaler Lauf sendet den Trace.
- Speicher: Spitze 140 MB mit einem Feed von 5,7 MB (Grenze 384 MB), außerhalb des Containers gemessen.

## Nicht geprüft
- Echte Feeds, echtes Modell, echter Telegram-Versand (Spec: nicht im Job).
- Image-Build, `docker compose config`, systemd-Timer auf einem Server.

## Bugs
Im Test gefunden und behoben: Der Guard hielt "CERT@VDE" für einen @Namen und hätte solche Antworten abgelehnt.

## Sicherheit
- Links, erfundene Zahlen und CVE-Nummern werden im Code abgelehnt, auch mit unsichtbaren Zeichen, `evil[.]com`, nackten Domains und @Namen.
- XML-Bombe, 7-MB-Antwort, Weiterleitung auf `http` und langsame Antwort zählen je als eine fehlgeschlagene Quelle.
- Passwort und Bot-Token erscheinen weder in Argumenten noch in Ausgaben.
- Restrisiko: Eine Weiterleitung darf auf einen anderen `https`-Host zeigen (Spec), Zahlwörter wie "ten" prüft der Guard nicht. Beides steht in der Doku.

## Screenshots
Keine, es gibt keine Oberfläche.
