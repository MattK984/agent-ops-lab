# Design: PROJ-20 Skeleton of the document intake template (Q-2.6-03)

**Spec:** [spec.md](spec.md)

## A) Komponenten
```
intake.sh                 der eine Befehl: demo, review, audit, down, reset
Compose-Projekt document-intake-demo
+-- database              Postgres 17, kein offener Port
+-- setup                 legt bei jedem Start Schema, Rollen und Rechte an, danach beendet
+-- worker                liest die Dokumente und schlägt vor, nur im internen Netz
+-- review                die Prüfseite auf 127.0.0.1:4030
Engine (src/intake)       kennt Arten von Feldern, keine Dokumentart
+-- Einlesen -> Lesen -> Guard -> Fakten -> Regeln -> Entwurf -> Speichern
+-- Entscheiden           eine Funktion, die von der Seite nichts weiß
+-- Audit                 druckt die Geschichte eines Vorschlags
Pack (packs/change_request)
+-- Felder, Regeln, Schritte, Entwürfe, Stammdaten, drei Dokumente, von Hand geschriebene Antworten
Seite
+-- Code-Eingabe          die einzige Seite ohne Sitzung
+-- Liste                 offene zuerst, dann entschiedene, dann abgelehnte Dateien
+-- Vorschlag             Schritt, Gründe, Felder neben Textstellen, Entwurf, Original, Knöpfe
+-- Download              nur nach Freigabe
```

## B) Datenmodell
Eigene Datenbank, Schema `intake`, sechs Tabellen, alle nur ergänzbar:
- **Dokumente:** Prüfsumme der Rohdaten, Name, Text, Zeit
- **Abgelehnte Dateien:** Name und Grund, dieselbe Kombination nur einmal
- **Vorschläge:** Antwort und ihre Quelle, Guard-Ergebnis, Fakten, Uhr, Schritt, Entwurf, Prüfsumme, Tokens (dürfen leer sein)
- **Entscheidungen:** höchstens eine je Vorschlag, mit Name, Grund und Prüfsumme
- **Freigaben:** nur mit passender Freigabe-Entscheidung, nie für "von Hand"
- **Ereignisse:** abgewiesene Entscheidungen mit Grund

Sitzungen, Zugangscode und Einmal-Token liegen nur im Speicher der Seite. Ein Neustart macht sie ungültig.

## C) Technische Entscheidungen
- **Das Pack ist ein Ordner, die Engine lädt ihn über seinen Pfad.** Wer ein eigenes Pack will, kopiert den Ordner und ändert eine Zeile in `compose.yaml`.
- **Regeln stehen in Gruppen.** Die Engine probiert die Gruppen der Reihe nach, das Pack liefert nur die Bedingungen. So listet jedes Pack automatisch alle Gründe auf.
- **Entwürfe sind Textdateien mit Platzhaltern.** Die Engine setzt jeden Wert genau einmal ein, als eine Zeile ohne Steuerzeichen. Texte aus dem Dokument stehen im Entwurf wörtlich, nie in den Worten des Modells.
- **Die Prüfsumme deckt ab, was der Mensch sieht,** und wird vor jeder Entscheidung nachgerechnet.
- **Zwei Rollen, zwei Programme.** Der Worker kann keine Entscheidung speichern, die Seite keinen Vorschlag. Beide prüfen das beim Start selbst.
- **Alle Schutzprüfungen der Seite liegen vor der eigentlichen Anwendung,** in der Reihenfolge Host, Herkunft, Sitzung. So kann keine neue Unterseite sie vergessen.
- **Das Skript entfernt fremde Compose-Einstellungen aus seiner Umgebung** und gibt Projekt, Datei und Einstellungen ausdrücklich an. So trifft `reset` nie ein anderes Projekt.

## D) Abhängigkeiten
- LangGraph, psycopg, pydantic, PyYAML, tzdata: wie in der Dokumenten-Triage
- Starlette, Jinja2, uvicorn: die Prüfseite, von der Spec vorgegeben
- httpx (nur Entwicklung): Testclient der Seite

## E) Backend nötig?
Ja: eigene Datenbank mit Rollen und Triggern, ein Worker und eine auf dem Server gerenderte Seite.

## Decision Log
- **Entscheidung:** Pack über den Ordnerpfad laden | **Alternative:** Python-Paketname | **Abwägung:** Ein Pfad braucht beim Kopieren keine Änderung an Paketdateien (2026-12-26)
- **Entscheidung:** Uhr der Demo steht in `compose.yaml` | **Alternative:** im Pack | **Abwägung:** Version 0.1 braucht für echte Dokumente die echte Zeit, das ist eine Frage des Betriebs, nicht der Dokumentart (2026-12-26)
- **Entscheidung:** Unsichtbare und Steuerzeichen zeigt die Seite als Code, z. B. `[U+202E]` | **Alternative:** weglassen | **Abwägung:** Sie können Text umdrehen oder verstecken; wer prüft, soll das sehen (2026-12-26)
- **Entscheidung:** Einmal-Token gilt nur für einen Vorschlag | **Alternative:** für die ganze Sitzung | **Abwägung:** Ein Formular kann nie einen anderen Vorschlag entscheiden (2026-12-26)
- **Entscheidung:** `audit` startet nach `down` die Datenbank und stoppt sie wieder | **Alternative:** Fehlermeldung | **Abwägung:** Nichts läuft weiter, ohne dass man es weiß (2026-12-26)

## Umsetzung
- Gebaut wie geplant. Ein Modellaufruf kommt im Code nicht vor.
- **Zusätzlich:** `tests/sample_pages.py --serve` startet die arbeitende Seite im Speicher auf Port 4030, damit man sie ohne Docker im Browser prüfen kann. `tests/check_demo.sh` ist der Demo-Ablauf aus der CI als Skript, das auch der Maintainer lokal starten kann.
- **Entwürfe zitieren** Änderung, Rückfallplan und Herstellerfreigabe wörtlich aus dem Dokument statt aus der Zusammenfassung der Antwort.
- **Das Formular liest die Seite selbst** und höchstens 20.000 Bytes. Das spart ein Paket.
- **Namensprüfung:** aus der Dokumenten-Triage übernommen. Ein deutsches „Ein Techniker" gilt damit als Name, weil beide Wörter groß beginnen. Für Version 0.1 ansehen.
