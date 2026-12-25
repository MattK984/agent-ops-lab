# Design: PROJ-19 The document triage asks the shared memory before it proposes (Hive Mind 4)

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
Gemeinsamer Speicher (hive, erweitert)
+-- sechste Frage "briefing"       Fakten zu Assets, Lieferant, Zeitraum und CVEs, ohne Rat
+-- Kommandozeile                  ask briefing, als Markdown oder JSON
+-- MCP-Tool before_you_decide     dieselbe Frage; format text oder json, JSON wird nie gekürzt
Dokumenten-Triage (erweitert)
+-- load → extract → guard → facts → memory → decide → render → store → deliver
+-- Client                         fragt den MCP-Server einmal je Dokument, höchstens 5 Sekunden
+-- Prüfung der Antwort            Schema, und ob sie zur gestellten Frage gehört
+-- Regeln R1 bis R3               nur von grant zu ask oder manual
+-- Block "What we already know"   in Nachricht, internen Entwürfen und Audit
Eval (erweitert)
+-- 15 neue Fälle                  eigene Datei, eigener Datensatz
+-- Antworten des Speichers        eine je Fall, mit der echten Frage erzeugt
+-- Arme                           model, model-memory, model-judge
Betrieb                            Sync um 07:05, zwei Einstellungen, Doku, Glossar
```

## B) Datenmodell
Ein neuer Schlüssel `memory` in den gespeicherten Fakten eines Vorschlags:
- Status (beantwortet, oder nicht gefragt mit Grund), Zeit des letzten Syncs, Warnungen zum Alter
- die geprüfte Antwort des Speichers
- der Schritt vor den Regeln, und jede Regel, die gegriffen hat, mit Quellzeilen

Gespeichert in: der vorhandenen Spalte `facts` von `docs.proposals`. Damit gehört alles ohne Änderung an Datenbank, Hash-Funktion oder Approver zum Hash. Wird bei einem Dokument nichts gefragt, fehlt der Schlüssel. Alte Vorschläge behalten ihren Hash.

## C) Technische Entscheidungen
- **Der Speicher kommt als eine Funktion von außen** (Frage hinein, Antwort oder "nicht gefragt" heraus), wie Leser und Findings. Produktion, Tests und Eval nutzen dieselbe Stelle, und die Prüfung der Antwort läuft immer.
- **Die Regeln stehen in der Triage, nicht im Speicher.** Der Speicher nennt Daten, Zustände, Quellen und Stufen; ob etwas greift, entscheidet nur die Triage.
- **Gespeichert wird nur, was das Schema kennt.** Unbekannte Schlüssel sind erlaubt, landen aber weder in Datenbank noch Trace. Was angezeigt wird, stammt aus genau diesem gespeicherten Teil.
- **Harte Zeitgrenze:** Die Anfrage läuft in einem eigenen Thread. Auch eine hängende Namensauflösung hält die Triage nicht länger auf.
- **Kein Proxy, keine Weiterleitung:** Der Token geht nur an die eingestellte Adresse.
- **Antworten an Lieferanten bekommen den Block nie zu sehen,** nur den festen Satz von R1.
- **Text mit Webadresse aus dem Speicher wird nicht gezeigt,** weil Telegram ihn sonst verlinkt.
- **Der Judge liegt nur im Eval-Ordner** und wird von keinem Programm des Jobs geladen.

## D) Abhängigkeiten
- `mcp` (offizielles MCP-SDK, dieselbe Version wie in `hive`) jetzt auch in der Dokumenten-Triage

## E) Backend nötig?
Ja, Python in `hive` und `agents/doc_triage`. Keine neue Datenbank, keine neue Rolle, kein SQL.

## Decision Log
- **Regeln mit Quellzeilen speichern** | **Alternative:** nur die Namen | **Abwägung:** etwas mehr Daten, dafür zeigt das Audit genau, welche Zeile den Schritt geändert hat (2026-12-25)
- **Eval-Antworten als eine Zeile je Fall** | **Alternative:** eingerücktes JSON | **Abwägung:** schlechter von Hand lesbar, aber klein, und ein Test erzeugt sie neu (2026-12-25)
- **Speicher-Arme laufen über beide Datensätze in einem Aufruf** | **Alternative:** zwei Aufrufe | **Abwägung:** Die Messlatte braucht alte und neue Fälle zusammen (2026-12-25)

## Umsetzung
- Die sechste Frage liegt in `hive/src/hive/questions.py`, ihre Ausgabe in `ask.py`, das Tool in `mcp_tools.py`.
- In der Triage: `memory.py` stellt die Frage, `briefing.py` prüft die Antwort, wendet R1 bis R3 an und liefert die Zeilen für Meldung, internen Entwurf und Audit.
- Eval: `cases-memory.yaml`, `memory-answers.jsonl` (erzeugt von `hive/tests/make_case_memory.py`), `evals/judge.py`.
- **Abweichung:** Das JSON des Briefings hat keine Einrückung, weil zehn Assets sonst über 40.000 Zeichen kämen. Die anderen fünf Fragen sind unverändert.
- **Fund beim Bauen:** Zeilen mit einer Anzahl nennen als Beispiel oft denselben Befund, auf dem R2 beruht. Sie rücken deshalb nicht mit nach oben; oben steht nur der Befund selbst.
