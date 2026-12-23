# QA-Bericht: PROJ-15 Document triage with human approval (#52)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-23 · **Commit:** `6bca0ca`

## Ergebnis
**Produktionsreif:** Ja, sobald die CI Postgres 17 und den Image-Build gezeigt hat
- Akzeptanzkriterien: 11 von 11 bestanden, bei AK-2 mit Einschränkung
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: `ruff`, `mypy`, `pytest` in `agents/doc_triage` grün, Shell-Tests grün (49, dazu 22, 18, 37 und 20). Die bestehenden Checks laufen mit `factory-verify`, Ergebnis im PR.
- ✅ AK-2: 310 Tests gegen ein echtes Postgres, 0 übersprungen. **Einschränkung:** Es war Postgres 16, die Produktion hat 17. Docker gibt es im Job nicht. Postgres 17 und den Image-Build muss die CI zeigen.
- ✅ AK-3: Keine Änderung unter `agents/cve_triage/src/`, `agents/news_digest/`, `db/init/`, `db/migrations/`.
- ✅ AK-4: `uv run python tests/sample_documents.py` zeigt für 16 von 16 Dokumenten den vorgegebenen nächsten Schritt, ohne Datenbank und Netz. Tests prüfen, dass nichts gespeichert oder gesendet wird.
- ✅ AK-5: Alle in "Testing Decisions" genannten Tests vorhanden.
- ✅ AK-6: Die drei Regeln aus dem Review sind umgesetzt. Die Tests liefen zuerst rot (13 Fehler) und stehen in einem eigenen Commit vor der Umsetzung.
- ✅ AK-7: Die Datenbank verweigert eine Freigabe ohne passende Entscheidung. `docs_agent` darf weder Entscheidung noch Freigabe schreiben.
- ✅ AK-8: `ops/schedule.sh off` stoppt den Approver, `ops/doc-approver.sh up` verweigert den Start, solange der Schalter aus ist (mit Docker-Attrappe getestet).
- ✅ AK-9: Fälle wortgleich mit Anhang A (ein Test vergleicht mit der Spec). "Results" in `evals.md` ist leer.
- ✅ AK-10: CI-Jobs in `ci/doc-triage.yml`, nichts unter `.github/` geändert.
- ✅ AK-11: Kein Aufruf an Modell, Telegram oder LangSmith.

## Durchlauf von Hand
- `ops/create-docs-db.sh` zweimal gegen echtes Postgres (Docker durch lokales `psql` ersetzt): angelegt, dann ohne Fehler wiederholt.
- Ganzer Weg mit den echten Rollen und Telegram-Attrappe: Vorschlag, fremde Person, fremder Chat, veränderter Knopf, Freigabe, doppelter Druck, wiederholtes Update, Ablehnung. Ergebnis: eine Freigabe, eine Datei, lesbare Historie mit `doc_triage.audit`.
- Echte Einstiegspunkte ohne Netz: Probelauf mit `DOCS_LLM=off` schreibt nichts, der Approver verweigert die Rolle des Jobs, die Historie einer unbekannten Nummer endet mit 1.

## Nicht geprüft
- Echtes Modell, echter Telegram-Bot, LangSmith (Spec: nicht im Job). Die Eval-Hürde ist also noch offen.
- Image-Build, `docker compose config`, systemd-Timer und das Stoppen eines echten Containers.

## Sicherheit
- Fremder Text wird in der Nachricht maskiert. Ein Dokument mit HTML und 1.200 CVE-Nummern ergibt eine Nachricht unter der Telegram-Grenze.
- Ändern und Löschen von Entscheidungen, Ereignissen und Vorschlägen scheitert mit beiden Rollen an fehlenden Rechten.
- Passwörter und Bot-Token erscheinen weder in Argumenten noch in Ausgaben.
- Restrisiken, alle in der Doku: "Ein Techniker" gilt wegen der Großschreibung als Name. Zeitzonen im Zitat werden nicht umgerechnet. Der Weg des Zugriffs wird nur neben seinem Zitat gezeigt, nicht damit verglichen. Niemand prüft, wer ein Dokument geschrieben hat.

## Screenshots
Keine, es gibt keine Oberfläche.
