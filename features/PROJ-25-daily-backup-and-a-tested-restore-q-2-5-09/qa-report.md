# QA-Bericht: PROJ-25 Daily backup and a tested restore (#90)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-29 · **Commit:** `dc61a1d` und Folge-Commit

## Ergebnis
**Produktionsreif:** Noch offen, bis der Workflow `ci/backup.yml` auf dem PR-Branch grün ist (Notiz C1)
- Akzeptanzkriterien: 5 von 7 vollständig gezeigt, AK-1 und AK-2 ohne Docker gezeigt
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen

## Akzeptanzkriterien
- ⏳ AK-1: Der Rundlauf `ops/tests/check_backup.sh` besteht hier gegen echtes Postgres 17.6 mit pgvector 0.8.1 und echtes `age` 1.2.1. **`docker` war dabei ein Ersatzskript.** Fünf Datenbanken, gleichzeitiges Schreiben während des Backups, geänderter Fingerprint (nennt `agent_ops_docs`), abgeschnittenes, zwischen zwei Teilen abgeschnittenes und leeres Archiv. Offen: das Image aus `compose.yaml` und echtes Docker Compose.
- ⏳ AK-2: Dieselbe Prüfung liest die Befehle aus `docs/backup.md` und führt sie auf einem Datenverzeichnis aus, das `db/init` schon gefüllt hat. Genau ein Fehler bei den Rollen, alle Fingerprints, Passwörter und Rechte gleich. Offen wie bei AK-1.
- ✅ AK-3: Jede Ablehnung ist eine Zeile und schreibt nichts. Nach jedem Fehler bleiben alle 15 alten Backups, keine neue Datei, keine temporären Dateien. 14 bleiben, fremde Dateien auch.
- ✅ AK-4: `backup-daily` mit Kill Switch, Sperre, Joblog und Alarm; ohne Schlüssel übersprungen; eigener Text für Exit 4. Timer und Wochenplan stimmen überein.
- ✅ AK-5: 48 Tests unter Bash 5.2 und unter **Bash 3.2.57 aus Apples Quellen**. Offen: die BSD-Werkzeuge; dafür ist der macOS-Job im Workflow.
- ✅ AK-6: Kein Aufruf von `docker compose`, nur der eigene Container ohne Netz. Leere und abgeschnittene Archive scheitern vor dem Start eines Containers.
- ✅ AK-7: Kein privater Schlüssel im Repo; Schlüssel entstehen im Rundlauf. Ein privater Schlüssel in `.env` wird abgelehnt und nicht angezeigt. `docs/backup.md` beschreibt Einrichtung, Test, echten Restore und Grenzen.

## Edge Cases
- ✅ Datenbank mit unerlaubtem Namen und eigene Tabellen in `postgres` stoppen das Backup (auch gegen echtes Postgres).
- ✅ Fehlender Schutz-Trigger: Restore-Test scheitert (gegen echtes Postgres).
- ✅ Tabelle mit einer Spalte namens `t`: Der ganze Datensatz zählt. Mit dem Text aus Appendix A hätte nur diese Spalte gezählt.
- ✅ Datenbank ohne Tabellen: wird genannt, nicht als "0 tables, same".
- ✅ SIGTERM während des Restores: Container, Volume und temporäre Dateien sind weg.
- ✅ Namen aus der Zukunft, feindliche Namen, Ordnernamen mit Anführungszeichen vom Server.

## Bugs
- Keine offenen.
- Behoben nach der Abnahme: `ops/tests/check_backup.sh` schlug zufällig fehl. `kill` beendete nur die Schleife des Schreibers, ein laufendes `INSERT` konnte nach dem `DELETE` noch eine Zeile schreiben. Jetzt endet die Schleife über eine Stopp-Datei, und `wait` wartet auf das letzte `INSERT`. Die Messung steht im PR.
- Behoben nach der zweiten Abnahme: Der CI-Job `shell` war rot, weil `numfmt` auf Ubuntu 26.04 (uutils) `11kB` statt `11KB` schreibt. `ops/backup.sh` rechnet die Größe jetzt selbst aus. Außerdem behalten alle drei Skripte Leerzeichen in Fehlertexten auch mit uutils 0.7.0, dessen `tr` sie löscht.

## Sicherheit
- Der Server kennt nur den öffentlichen Schlüssel. Unverschlüsselte Dumps liegen nur in einem Ordner mit Modus 700.
- Namen und Pfade vom Server werden geprüft, bevor sie in einen Befehl oder Dateinamen gehen.
- Restrisiken stehen in den Grenzen von `docs/backup.md`: 14 gefälschte neuere Dateien, hart beendeter Prozess.

## Automatisierte Tests
- `ops/tests/test_run_job.sh`: 80 bestanden, darin gestartet: Backup 65, Abholung 48, Restore-Test 37. Mit GNU Coreutils 9.4 und mit uutils 0.8.0 gleich; die drei neuen Tests auch mit uutils 0.7.0.
- Gegenprobe: Von 9 absichtlich verfälschten Regeln machen 8 einen Test rot. Die neunte verschiebt die Grenze von 7 Tagen um eine Sekunde.
- Pflicht-Checks: im ersten Lauf 3 rote Tests in `test_watch_eval.py` (alte Zahl 28 statt 35 Slots), behoben.
- shellcheck: keine Fehler in den neuen Skripten.
- Nicht geprüft: echtes Docker, systemd, launchd, macOS, eine echte ssh-Verbindung, Telegram.

## Screenshots
Keine, es gibt keine sichtbare Oberfläche.
