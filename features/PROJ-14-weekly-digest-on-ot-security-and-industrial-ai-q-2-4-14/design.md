# Design: PROJ-14 Weekly digest on OT security and industrial AI (Q-2.4-14)

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
Tägliches Sammeln (06:45, ohne Modell)
+-- Abruf               feste https-Adressen, Grenzen für Größe, Zeit und Weiterleitungen
+-- Feed lesen          geschütztes XML, Text ohne HTML, CVE-Nummern, Datum
+-- Speichern           bekannte Artikel nie doppelt, ein Protokolleintrag je Quelle
+-- Nachsenden          offene Nachrichten aus dem Ausgangskorb
Wochen-Digest (Montag 07:30, ein Graph)
+-- Sammeln, Laden      Zeitfenster seit dem letzten Digest, gleiche Meldung nur einmal
+-- Advisories          Abgleich mit CISA KEV, Rest als Zählzeile, ohne Modell
+-- Bewerten            ein Modellaufruf je Meldung
+-- Guard               prüft jede Antwort im Code
+-- Auswahl             höchstens 8 insgesamt, 3 je Quelle
+-- Nachricht + Datei   Telegram-Text und vollständige Markdown-Datei
+-- Speichern, Senden   erst speichern, dann senden
Probelauf               derselbe Weg, endet nach der Nachricht
Eval                    22 Fälle, Arme "keywords" und "model"
Betrieb                 Datenbank-Skript, Compose-Dienst, zwei Jobs, zwei Timer, CI-Entwurf
```

## B) Datenmodell
Eigene Datenbank `agent_ops_news`, Schema `news`:
- **Läufe**: Job, Status, Beginn, Ende, Trace-Nummer
- **Abrufe**: je Quelle und Lauf HTTP-Status, gelesen, neu, Fehlerart
- **Artikel**: Quelle, Titel, Link, eindeutiger Link-Schlüssel, Datum, Auszug, CVE-Nummern, erstmals gesehen
- **Bewertungen**: Modellantwort, Guard-Ergebnis, Gründe, Tokens, Trace-Nummer. Nur anhängen (Trigger und Rechte)
- **Digests**: einer je ISO-Jahr und ISO-Woche, Zeitfenster, Zahlen, Markdown, Kosten, Trace-Nummer, zugestellt am
- **Digest-Artikel**: was in Nachricht oder Datei steht und warum
- **Benachrichtigungen**: wie im CVE-Agenten, zwei Sendeversuche

## C) Technische Entscheidungen
- **Der Code entscheidet, das Modell urteilt nur.** KEV, Zählung, Auswahl und Grenzen brauchen kein Modell. Eine abgelehnte Antwort erscheint nirgends, der Artikel steht mit Originaltitel unter "Not rated".
- **Digest, seine Artikel und die Nachricht werden in einem Schritt gespeichert.** Ein Absturz dazwischen kann keinen Digest hinterlassen, der nie gesendet wird.
- **Ein Zeitpunkt pro Lauf.** Sammeln und Fensterende benutzen dieselbe Uhrzeit, so geht am Rand nichts verloren und nichts doppelt.
- **Probelauf:** Die Datenbankverbindung ist dabei nur lesend, neue Artikel bleiben im Speicher, kein LangSmith-Trace.
- **Link-Prüfung strenger als im CVE-Agenten:** Telegram macht auch aus nackten Domains und @Namen Links. Beides gilt als Link.
- **Länge wie Telegram sie zählt:** sichtbarer Text in UTF-16-Einheiten. Es wird nie mitten im HTML gekürzt.

## D) Abhängigkeiten
- `defusedxml`: Schutz vor XML-Angriffen (von der Spec verlangt)
- `tzdata`: Zeitzone Europe/Berlin auch im schlanken Image
- Sonst nur Pakete, die der CVE-Agent schon benutzt. Kein Embedding-Modell.

## E) Backend nötig?
Ja, nur Backend: Python-Paket, Datenbank, Jobs. Keine Oberfläche.

## Decision Log
- **Entscheidung:** Die Grenzen 8 und 3 je Quelle gelten auch für KEV-Advisories | **Alternative:** KEV ohne Grenze | **Abwägung:** Die Nachricht bleibt kurz, der Rest steht in Datei und Fußzeile (2026-12-23)
- **Entscheidung:** Ohne Modell zusammen höchstens 8 Punkte (KEV zuerst, dann neueste Meldungen), ohne Grenze je Quelle für die Meldungen | **Alternative:** 3 je Quelle | **Abwägung:** Die Spec verlangt "die 8 neuesten" (2026-12-23)
- **Entscheidung:** Das Datenbank-Skript wendet beide Dateien bei jedem Lauf an | **Alternative:** beim zweiten Mal nichts tun | **Abwägung:** Die Dateien sind wiederholbar, so kommt auch ein neues Passwort an (2026-12-23)
- **Entscheidung:** Die Stichwortliste schreibt ein eigener Agent, der die Eval-Fälle nicht kennt | **Alternative:** selbst schreiben | **Abwägung:** Die Fälle stehen in der Spec, der Entwickler hat sie also gesehen (2026-12-23)

## Umsetzung
- Gebaut wie geplant. Feeds, Modell, Telegram und LangSmith sind in allen Tests Attrappen.
- **Titel sind auf 300 Zeichen begrenzt, Links auf 2.000.** Ein einzelner Artikel kann so weder die Nachricht füllen noch das Speichern stören.
- **Artikel ohne Datum** werden im ersten Lauf einer Quelle übersprungen und im nächsten gespeichert, wenn der Feed sie noch enthält. So steht es wörtlich in der Spec; die sieben Feeds haben Datumsangaben.
- **Guard:** "CERT@VDE" gilt nicht als Link, @Namen und E-Mail-Adressen schon.
- **CI-Entwurf:** Die Shell-Tests stehen nicht darin, weil `ci.yml` sie über `test_run_job.sh` schon ausführt.
