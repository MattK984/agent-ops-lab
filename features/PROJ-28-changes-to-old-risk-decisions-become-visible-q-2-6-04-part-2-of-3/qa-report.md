# QA-Bericht: PROJ-28 Changes to old risk decisions become visible (#104)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-30

## Ergebnis
**Produktionsreif:** Ja, 010 auf den echten Datenbanken und den ersten `verify` dort macht der Maintainer nach dem Merge
- Akzeptanzkriterien: 9 von 9 hier bestanden, der CI-Teil von AK-8 zeigt sich im Pull Request
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0 offen, 1 behoben

## Akzeptanzkriterien
- ✅ AK-1: 010 ist Anhang A mit Kopfkommentar. Läuft einzeln, mit allen Migrationen in einer Transaktion und in PGlite. Zweimal angewendet kommt nichts hinzu, auch wenn hinten ein Eintrag fehlt. Alte Entscheidungen kommen in Reihenfolge der Ids hinein.
- ✅ AK-2: Mit der ersten Entscheidung eines Paars kommen die älteren Stilllegungen mit. Ist das Register nicht beschreibbar, wird auch die Entscheidung nicht gespeichert.
- ✅ AK-3: Texte und Exit-Codes wörtlich verglichen, als Text und JSON. Jede Ausgabe im Test ist auf Name und Freitext geprüft. Eine Entscheidung, die während des Lesens geschrieben wird, ist kein Fehler.
- ✅ AK-4: Alle Angriffe der Liste gefunden, auch nach weiteren Ereignissen desselben und eines anderen Paars. Die zwei noch nicht gefundenen haben je einen Test.
- ✅ AK-5: Paar mit gelöschter Entscheidung lässt sich neu akzeptieren, die gelöschte bleibt gemeldet, vorher nichts zur Stilllegung.
- ✅ AK-6: Beide Rollen scheitern an INSERT, UPDATE, DELETE, TRUNCATE und der Funktion. Der Triage-Lauf geht ohne 010 wie vorher.
- ✅ AK-7: explain-Tool und Wochenbericht sagen dasselbe, auf Postgres verglichen. `accept` lehnt fehlende, leere und null-Software ab, `revoke` geht.
- ✅ AK-8: Alle 28 Fälle wie erwartet, `KNOWN_GAPS` ist weg, `cases-decisions.yaml` unverändert.
- ✅ AK-9: `ledger.md` und die genannten Dokumente sind angepasst. Der Rechenweg mit `sha256sum` ergab denselben Hash wie die Datenbank.

## Bugs
- **B-1 (behoben):** Mit 010 schlugen 14 Tests von `hive/` fehl, weil ihre Aufräumhilfe das Register nicht leerte. Nur die Testhilfe wurde angepasst.

## Sicherheit
- **Lücke durch G9, wie in der Spec festgelegt:** Wird die einzige Entscheidung eines Paars in eine Freigabe umgeschrieben, meldet `verify` nichts. Test und `ledger.md` sagen das.
- Wer als Eigentümer die Sicht oder die Funktionen von 010 umschreibt, kann eine Änderung verstecken. Steht in `ledger.md`.
- Bei einem Verbindungsfehler erscheint nur die Art des Fehlers, nie ein Teil des Logins.

## Automatisierte Tests
- `agents/cve_triage` auf Wegwerf-Servern mit Postgres 16 und 18: alles bestanden, 0 übersprungen. Postgres 17 läuft in der CI.
- `dashboard/` (107), `hive/` (490) und `agents/doc_triage` (471) mit Datenbank und 010: bestanden. Shell-Tests bestanden.
- Gegenprobe: 16 absichtlich verfälschte Regeln im Prüfbefehl machen je mindestens einen Test rot.
- Nicht geprüft: echte Datenbanken, Docker-Container.

## Screenshots
Keine, keine Seite ändert sich.
