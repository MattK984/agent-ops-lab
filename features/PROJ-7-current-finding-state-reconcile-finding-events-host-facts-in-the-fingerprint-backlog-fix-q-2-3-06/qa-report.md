# QA-Bericht: PROJ-7 Current-finding state: reconcile, finding events, host facts in the fingerprint, backlog fix (#21)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-17 · **Commit:** Branch `factory/21` (siehe PR)

## Ergebnis
**Produktionsreif:** Ja (nach dem Merge Migration 005 vor dem ersten Lauf des neuen Images einspielen)
- Akzeptanzkriterien: 7 von 7 bestanden
- Bugs: Critical 0 · High 0 · Medium 0 offen (2 im Review gefunden und behoben) · Low 1 offen (dokumentierte Grenze)

## Akzeptanzkriterien
- ✅ **AK-1 Migration 005:** wird zweimal hintereinander fehlerfrei eingespielt (idempotent). `\dp cve.finding_events` zeigt für `cve_agent` nur `ar` (INSERT, SELECT). Als `cve_agent` werden UPDATE, DELETE und TRUNCATE mit „permission denied“ abgewiesen, als Owner durch die Trigger („cve.finding_events is append-only“). `require_least_privilege` akzeptiert `cve_agent`, weist den Owner ab und meldet einen deaktivierten Trigger `finding_events_append_only` (Postgres- und Offline-Tests). Die Statusregeln von `findings_as_of` sind getestet: `as_of`-Grenze; ein neueres retired-Event schließt; eine neuere Analyse öffnet wieder; die View liefert den aktuellen Stand.
- ✅ **AK-2 Host-Hash im Fingerprint:** Zone, Kritikalität oder Controls geändert → das Paar wird genau einmal neu bewertet, danach ist es unverändert. Alte Fingerprints ohne `host` lösen keine Neubewertung aus. `assessment.host_changed` wird gezählt.
- ✅ **AK-3 Reconcile im Tageslauf:** läuft als erster Knoten, auch ohne Modell und ohne Embedder. Es gibt keinen NVD-Aufruf (Reconcile liest nur den Store; schlägt der NVD-Abruf fehl, entstehen keine Events) und keinen Modellaufruf. Getestet: `host_removed`, `not_affected`, `needs_review`, `reopened` (über Reconcile, über das NVD-Fenster, über beide Wege mit genau einem Event), Events mit `run_id` vor `persist`/`select`. Die Digest-Zeile erscheint nur bei Zählern ungleich 0. Am P1-Alarm (notify.py) wurde nichts geändert.
- ✅ **AK-4 Dry Run:** In der Shell gegen Postgres als `cve_agent`: Mit unverändertem Inventar sind alle Zähler 0. Mit einem entfernten Host und einer geänderten Zone werden genau diese Paare als `host_removed` bzw. `reassess/host_changed` gemeldet. Die Zahl der Runs, Analysen und Events ist vorher und nachher gleich. Ohne `--dry-run` endet der Aufruf mit Exit 2, ohne Credentials mit „refusing to start“, als Owner mit „breaks least privilege“.
- ✅ **AK-5 Backlog-Pass:** liest nur offene, zurückgestellte Paare in derselben Reihenfolge. Das tote Paar oben wird retired, das Cap wird mit den nächsten Paaren gefüllt, und das retirte Paar kommt beim nächsten Pass nicht wieder. `backlog.retired` stimmt (offline und Postgres).
- ✅ **AK-6 Weekly:** „Open now“ ist der aktuelle Stand ohne Altersgrenze (retirte Paare fehlen, auch gegen Postgres). Die Stale-Spalte und die Stale-Angabe im Caption sind vorhanden, ebenso die Zeile „Pairs retired / reopened“. Backlog-Start und -Ende kommen aus derselben Funktion.
- ✅ **AK-7 Docs und Checks:** `current-state.md` ist neu; `checkpoint-b.md`, `scheduling.md`, README und GLOSSARY sind angepasst. ruff, ruff format, mypy grün; offline 237 passed / 12 skipped (nur Postgres-Tests); mit Postgres 16 + pgvector (001–005 eingespielt) 249 passed, 0 skipped. Rules-Arm-Regressionstest und Eval-Harness sind unverändert (kein Diff) und grün.

## Edge Cases
- ✅ Ein Paar steht im NVD-Fenster und kommt aus Reconcile: Es wird einmal behandelt, NVD gewinnt (`detail.source = nvd`).
- ✅ Neuere NVD-Daten zeigen „nicht mehr betroffen“: Das Paar wird im selben Lauf retired (Review-Befund, behoben).
- ✅ Ein Lauf fällt nach dem `reopened`-Event aus: Der nächste Lauf bewertet das Paar als neu und schreibt kein zweites Event (Review-Befund, behoben, auch gegen Postgres).
- ✅ Hostfakten ändern sich und die CVE steht zugleich im NVD-Fenster: Die Änderung wird gezählt und genau einmal neu bewertet.
- ✅ Am ersten Lauf nach dem Deploy gibt es mit alten Fingerprints keine Welle von Neubewertungen.

## Bugs
- **B-1 (Medium, behoben):** Fiel ein Lauf nach dem `reopened`-Event aus, wurde das Paar nie neu bewertet. Jetzt nimmt Reconcile offene Paare, deren Event neuer ist als die letzte Analyse, wieder auf.
- **B-2 (Medium, behoben):** Neuere NVD-Daten mit „nicht betroffen“ retirten das Paar erst einen Lauf später. Jetzt geschieht es im selben Lauf.
- **B-3 (Low, offen, dokumentiert):** Ein NVD-Update, das auf `Rejected` steht oder kein Inventarprodukt mehr nennt, wird vom bestehenden NVD-Vorfilter verworfen und nie gespeichert. Reconcile sieht weiter den alten Datensatz, das Paar bleibt offen. Das liegt außerhalb der Spec (Reconcile arbeitet auf dem gespeicherten Datensatz) und steht unter „Known limits“ in `docs/cve-triage/current-state.md`.

## Sicherheit
- `cve.finding_events` ist für den Agenten nur lesbar und anhängbar, Grant und Trigger sind geprüft. Der Least-Privilege-Check deckt Tabelle und Trigger ab.
- Der Dry Run verbindet sich mit denselben Credential- und Privilegienprüfungen wie triage und schreibt nichts. Ohne `--dry-run` verweigert er, bevor er irgendetwas liest.
- SQL nur mit gebundenen Parametern; keine Secrets in Code oder Logs.

## Automatisierte Tests
- Neu: `tests/test_reconcile.py` (32 Tests, davon 4 Postgres). Ergänzt: `test_guard_policy.py` (finding_events-Grants und -Trigger).
- Angepasst, wo die Form gewachsen ist: `test_checkpoint_b.py` (`host_changed`), `test_deferred.py` (`retired`), `test_postgres_store.py` (`host` im Fingerprint).
- Postgres lokal: pgvector 16 (pgserver-Wheel) mit 001–005 eingespielt, 249 passed, 0 skipped.

## Screenshots
Keine. Das Repo hat keine UI (CLI/Agent, siehe `docs/stack.md`); belegt wird über Shell-Ausgaben und Tests.
