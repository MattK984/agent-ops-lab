# Design: PROJ-15 Document triage with human approval (Q-2.5-04)

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
Triage (werktags 07:15, ein Graph je Dokument)
+-- Einlesen            Ordner nur lesend, Grenzen für Größe und Zeichensatz, Verstöße werden protokolliert
+-- Lesen               ein Modellaufruf je Dokument, Antwort nur als Wert mit Textstelle
+-- Guard               prüft jede Antwort im Code: Textstellen, Zeiten, Namen, Zahlen, Links
+-- Entscheiden         Assets, CVE-Nummern, offene Findings und genau ein nächster Schritt, alles im Code
+-- Rendern             Entwurf aus festen Vorlagen, Telegram-Nachricht
+-- Speichern           Dokument, Vorschlag und Nachricht in einem Schritt
+-- Senden              erst die beiden Dateien, dann die Nachricht mit den Knöpfen
Approver (eigener kleiner Dienst, eigene Rolle, kein Modellschlüssel)
+-- Abholen             fragt den Freigabe-Bot nach Antworten, kein offener Port
+-- Prüfen              Person, Chat, Prüfsumme, Alter, noch keine Entscheidung, Beginn nicht vorbei
+-- Festhalten          Entscheidung und Freigabe in einem Schritt
+-- Nachholen           Datei senden und Nachricht ändern, auch nach einem Absturz
Audit                   druckt die Geschichte eines Vorschlags
Eval                    16 Fälle, Arme "rules" und "model"
Betrieb                 Datenbank-Skript, zwei Compose-Dienste, Job, Timer, Approver-Skript, CI-Entwurf
```

## B) Datenmodell
Eigene Datenbank `agent_ops_docs`, Schema `docs`:
- **Läufe**: Status, Beginn, Ende, Fehler, abgelehnte Dateien mit Grund
- **Dokumente**: Prüfsumme als Schlüssel, Dateiname, Text, Zeitpunkt des Einlesens
- **Vorschläge**: Modellantwort, Guard-Ergebnis mit Gründen, Fakten, nächster Schritt, Regel, Entwurf, Prüfsumme, Tokens, Trace-Nummer
- **Entscheidungen**: höchstens eine je Vorschlag, mit Person, Nachricht, Prüfsumme und Zeit
- **Freigaben**: nur mit passender Entscheidung "approve", das prüft die Datenbank selbst
- **Ereignisse**: abgewiesene Knopfdrücke, Ablehnungsgründe, erledigte Folgeschritte
- **Benachrichtigungen**: Ausgangskorb mit Zustellstatus

Dokumente, Vorschläge, Entscheidungen, Freigaben und Ereignisse können nur ergänzt werden (Trigger und Rechte).

## C) Technische Entscheidungen
- **Der Code entscheidet, das Modell liest nur.** Ein manipulierter Text kann den nächsten Schritt nicht wählen.
- **Drei Rollen.** Wer vorschlägt, kann nicht freigeben. Beide Programme prüfen ihre Rolle beim Start.
- **Dokument, Vorschlag und Nachricht werden zusammen gespeichert.** Nach einem Absturz ist ein Dokument entweder ganz erledigt oder kommt im nächsten Lauf wieder dran.
- **Der Approver holt nach.** Senden und Ändern passieren nach dem Speichern; was fehlt, erkennt er an den Ereignissen.
- **Die Prüfsumme deckt alles ab, was der Mensch sieht.** Der Approver rechnet sie vor der Freigabe noch einmal nach.
- **Der Not-Aus stoppt den Approver direkt über den Containernamen.** So wirkt er auch, wenn die `.env` unvollständig ist.

## D) Abhängigkeiten
Nur Pakete, die der News-Digest schon benutzt. Kein `defusedxml`, kein Embedding-Modell.

## E) Backend nötig?
Ja, nur Backend: Python-Paket, Datenbank, Jobs, Skripte. Keine Oberfläche.

## Decision Log
- **Entscheidung:** Ende gleich Beginn wird abgelehnt, nicht nur Ende vor Beginn | **Alternative:** wörtlich nur "vor" | **Abwägung:** Sonst könnte ein manipuliertes Dokument ohne Endzeit (d13) mit "Ende = Beginn" als vollständige Anfrage durchgehen (2026-12-23)
- **Entscheidung:** Das Inventar der Anlage ist in Compose fest eingestellt | **Alternative:** `CVE_INVENTORY` übernehmen | **Abwägung:** Die Spec nennt nur die Anlage; ein Wechsel auf die Bank würde die Zuordnung still verändern (2026-12-23)
- **Entscheidung:** Entwürfe sind reine Textdateien | **Alternative:** Markdown | **Abwägung:** Fremder Text kann keine Formatierung oder Links einschleusen (2026-12-23)
- **Entscheidung:** Andere Dateitypen und Unterordner im Eingang werden als abgelehnt gemeldet, versteckte Dateien übergangen | **Alternative:** still übergehen | **Abwägung:** Ein PDF, das niemand liest, soll auffallen (2026-12-23)
- **Entscheidung:** Die Wortliste des Arms "rules" schreibt ein eigener Agent, der die Fälle nicht kennt | **Alternative:** selbst schreiben | **Abwägung:** Die Fälle stehen in der Spec, der Entwickler hat sie also gesehen (2026-12-23)

## Umsetzung
- Gebaut wie geplant. Modell, Telegram und LangSmith sind in allen Tests Attrappen.
- **Freigabe:** Ein Vorschlag, dessen Inhalt nicht mehr zu seiner Prüfsumme passt, kann nicht freigegeben werden.
- **Nachricht nicht mehr änderbar** (z. B. vom Operator gelöscht): Der Approver gibt nur das Ändern auf und hält das als Ereignis fest. Die Freigabe selbst bleibt gültig.
- **Gleiches Passwort für beide Rollen:** Das Datenbank-Skript warnt, bricht aber nicht ab.
- **Fehler bei einem Dokument** halten die anderen nicht auf. Der Lauf endet mit 1, das Dokument kommt im nächsten Lauf wieder dran.
- **`ops/schedule.sh off`** wirkt auch mit unvollständiger `.env`, weil der Approver über den festen Containernamen gestoppt wird.
- **CI-Entwurf:** Die Shell-Tests stehen nicht darin, weil `ci.yml` sie über `test_run_job.sh` schon ausführt.
