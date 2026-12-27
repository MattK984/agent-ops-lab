# Design: PROJ-21 Document intake template, version 0.1 (Q-2.7-01)

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
intake.sh                    der eine Befehl
+-- demo, reset              nur die Demo
+-- run                      echte Nutzung: Einstellungen -> Port -> Posteingang lesen -> Seite starten
+-- review, audit, report, down   Demo, mit --real die echte Nutzung
+-- eval                     Bewertung, eigener Container, hinterlässt nichts
Compose
+-- compose.yaml             die Demo, wie bisher, plus Dienst "history" (audit und report) und die Bewertung
+-- compose.real.yaml        kommt bei echter Nutzung dazu: eigenes Projekt, echte Zeit, Posteingang, Schlüssel
Engine (src/intake)
+-- Betriebsart              Demo oder echte Nutzung: Uhr, Befehle in Meldungen, Kopfzeile
+-- Leser                    gespeicherte Antworten oder das Modell, hinter derselben Schnittstelle
+-- Prompt und Antwortform   aus den Feldern des Packs gebaut
+-- Auswertung (report)      Zahlen und Kosten
+-- Bewertung (eval)         zwei Arme, Bestehensgrenze, Aufzeichnung, LangSmith
Pack (packs/change_request)
+-- 16 Dokumente, Labels, Antworten; die Antwort zu c13 in einer eigenen Datei
+-- Wortliste der Grundlinie und die Angaben, die nur das Pack kennen darf
Seite
+-- Kopfzeile je Betriebsart, Herkunft jeder Antwort, Hinweis zu c13
```

## B) Datenmodell
Keine Tabelle ändert sich, eine Datenbank aus dem Skelett läuft weiter. Die Spalten für Modell, Prompt-Version, Tokens und Trace gibt es schon, sie werden jetzt gefüllt. Der Hinweis zu c13 steht bei den Fakten und damit unter der Prüfsumme.

Auf dem Computer des Nutzers, alles von git ausgenommen: `.env` (Einstellungen), `inbox/` (eigene Dokumente), `.intake/demo.env` und `.intake/real.env` (Passwörter), `.intake/recorded-answers.jsonl` (Aufzeichnung).

## C) Technische Entscheidungen
- **Die Betriebsart ist immer ausdrücklich gesetzt.** Fehlt sie, startet kein Programm. So kann die Demo nie versehentlich ein Modell rufen und die echte Nutzung nie gespeicherte Antworten zeigen.
- **Nur der Container, der Dokumente liest, bekommt Schlüssel und Weg nach draußen.** Audit und Auswertung laufen in einem eigenen Dienst mit derselben Datenbankrolle, aber ohne beides.
- **Einstellungen liest das Skript selbst,** nur aus `.env` und nur bekannte Namen. Die Datei wird nie ausgeführt, die Umgebung des Terminals zählt nicht.
- **Fehler werden nach ihrer Ursache unterschieden.** Alles, was jedes Dokument treffen würde, hält den Lauf an und verbraucht kein Dokument. Nur ein Zeitablauf beim Warten auf die Antwort führt zu "von Hand".
- **Der Container liest den Posteingang mit der Benutzernummer des Aufrufers.** So müssen die Dateien für niemanden sonst lesbar sein, und nichts läuft als root.
- **Bewertung und Betrieb nutzen denselben Ablauf** bis zum Entwurf, nur ohne Speichern. Bewertet wird also, was wirklich läuft.
- **Das Pack liefert, was die Bewertung über Dokumentarten wissen muss.** Die Engine kann nur zählen.
- **Tests bekommen eigene feste Antworten.** Eine spätere Aufzeichnung kann damit keinen Test zu Guard, Seite oder Datenbank brechen.

## D) Abhängigkeiten
- `langchain-anthropic`: ruft das Modell, wie in der Dokumenten-Triage
- `anthropic`: Fehlerarten des Anbieters unterscheiden (kommt mit dem Paket oben, jetzt ausdrücklich genannt)
- `langsmith`: Ergebnisse der Bewertung ablegen, nur mit eigenem Schlüssel (war schon über LangGraph dabei)

## E) Backend nötig?
Ja, aber ohne neue Tabellen: Worker, Seite und Datenbank des Skeletts werden erweitert.

## Decision Log
- **Entscheidung:** eine zweite Compose-Datei für die echte Nutzung | **Alternative:** Profile in einer Datei | **Abwägung:** `compose.yaml` allein bleibt nachweislich die Demo ohne Weg nach draußen (2026-12-26)
- **Entscheidung:** Benutzernummer des Aufrufers für den Leser | **Alternative:** Ordner für alle öffnen | **Abwägung:** Dokumente bleiben privat; dafür lehnt `run` den Aufruf als root ab (2026-12-26)
- **Entscheidung:** Aufzeichnung über die Ausgabe des Containers, das Skript schreibt die Datei | **Alternative:** beschreibbarer Ordner im Container | **Abwägung:** Der Container kann auf dem Computer nichts schreiben (2026-12-26)
- **Entscheidung:** Weicht der Datensatz in LangSmith ab, wird der Lauf dort nicht abgelegt | **Alternative:** trotzdem ablegen | **Abwägung:** Werte gegen andere Labels wären irreführend; lokal steht alles (2026-12-26)
- **Entscheidung:** Bricht `eval --model` ab, gibt es keine Aufzeichnung | **Alternative:** erste Wiederholung trotzdem behalten | **Abwägung:** Aufgezeichnet wird nur eine vollständige Messung (2026-12-26)

## Umsetzung
Gebaut wie entworfen, mit diesen Ergänzungen (2026-12-26):

- **Wortliste der Grundlinie:** Ein eigener Agent ohne Werkzeuge und ohne die Dokumente hat sie geschrieben, sie ist unverändert übernommen. Sie ist schwach: 3 von 16 richtigen Schritten. Bedingung 4 der Bestehensgrenze ("mehr als `rules`") ist damit leicht zu erfüllen, die anderen drei nicht.
- **Beispiel im Prompt:** "somebody from our service team" ersetzt "one of our technicians", weil das alte Beispiel in c07 steht.
- **Keine Änderung an einem Workflow:** Die vorhandenen CI-Jobs rufen dieselben Skripte auf, deshalb gibt es keine Datei unter `ci/`.
- **Nicht gemessen:** Kein Modell wurde gerufen. Aufzeichnung und Ergebnisse kommen nach dem Merge vom Menschen.
