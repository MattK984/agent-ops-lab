# QA-Bericht: PROJ-24 Weekly watch report (#87)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-28 · **Commit:** `5e90d04`

## Ergebnis
**Produktionsreif:** Ja, nach den Schritten des Maintainers (009, Image, Timer)
- Akzeptanzkriterien: 7 von 7 bestanden
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: Ein Modell, das immer P4 antwortet, läuft durch die echten eingefrorenen Fälle, den echten Guard und die echten Limits. Ergebnis: ein Bericht mit vier Problemen und genau einem Link. Dekodierter Text im PR.
- ✅ AK-2: Saubere Woche: `✅ Weekly watch · nothing to do`, keine Liste, kein Link. Der ganze Text wird verglichen.
- ✅ AK-3: Geplante Hosts, CVE-IDs, Assets, Fehlertexte und Links in jeder Eingabe kommen im Link nicht vor. Als Label ist nur `needs-triage` möglich.
- ✅ AK-4: Jede Zeile der Job-Tabelle, beide Seiten jeder Guard-Grenze und der zweite Eval-Lauf sind getestet, ohne Netz und Modell.
- ✅ AK-5: 009 ist Appendix A unter einem Kopfkommentar, läuft zweimal, und 004 danach behält `watch`. Ohne 009 lehnt der Watch mit einer Zeile ab, der tägliche Lauf samt Nachsenden geht.
- ✅ AK-6: Fehlgeschlagener Versand: Exit 3, `pending`. Der echte Befehl `--retry` mit eigenem Login `cve_agent` sendet und setzt `delivered_at`.
- ✅ AK-7: `ops/run-job.sh watch-weekly` mit Kill Switch, Sperre und Alarm. Das Dashboard zeigt trotz neuerem Watch-Bericht die letzte CVE-Nachricht.

## Edge Cases
- ✅ Beide Wochen der Zeitumstellung: 28 Slots. Joblog beginnt mitten in der Woche. Nachgeholter Lauf zählt für seinen Slot.
- ✅ Eingabe ohne `end`, mit unbekannten Zeilen, Steuerzeichen und HTML.
- ✅ 30 Probleme: Link höchstens 2.000 Zeichen, Nachricht unter 4.000.
- ✅ Signaldatei wird auch nach einem Fehler und nach SIGTERM gelöscht. Kein Platz dafür: Fehler mit Alarm.

## Bugs
- Keine offenen.

## Sicherheit
- Der Issue-Text entsteht nur aus festen Sätzen. Ein News-Punkt in unbekannter Form wird dort nur erwähnt.
- Kein GitHub-Token, kein Aufruf der GitHub-API. Der Container bekommt keinen Docker-Socket und keinen neuen Mount.
- `cve_agent` darf in `cve.watch_reports` nur einfügen und `delivered_at` setzen (gegen Postgres geprüft).
- Der Name des Proxy-Containers wird geprüft, bevor er an `docker exec` geht.

## Automatisierte Tests
- CVE-Paket mit PostgreSQL 16.2 (Wegwerf-Instanz außerhalb des Repos): alle Tests, auch die Postgres-Tests, bestanden. Die CI nutzt Postgres 17.
- Shell-Suite: 76 bestanden, dazu 19 für das Signal-Skript. Dashboard: Abfragen und Rolle auch gegen Postgres bestanden.
- Gegenprobe: 15 absichtlich verfälschte Regeln machen je mindestens einen Test rot.
- Durchlauf mit echtem Runner, echtem Signal-Skript und echtem Login, `docker` durch ein Skript ersetzt (`--dry-run --no-eval`).
- Nicht geprüft: `docker compose`, systemd, ein echter Squid, Telegram, LangSmith und das Modell. Das passiert nach dem Merge.

## Screenshots
Keine, die Seite des Dashboards sieht unverändert aus.
