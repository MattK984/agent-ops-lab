# QA-Bericht: PROJ-4 Ollama provider for local eval runs (#11)

**Spec:** [spec.md](spec.md) · **Design:** [design.md](design.md)
**Getestet am:** 2026-12-12 · **Commit:** `6e6651b`

## Ergebnis
**Produktionsreif:** Ja
- Akzeptanzkriterien: 6 von 6 bestanden
- Bugs: Critical 0 · High 0 · Medium 0 · Low 0

## Akzeptanzkriterien
- ✅ AK-1: ruff check, ruff format --check, mypy grün; pytest 196 passed, 8 skipped (main: 182 passed, 8 skipped; dieselben 8 DB-Tests ohne `TEST_DATABASE_URL`).
- ✅ AK-2: `build_assessor({"TRIAGE_LLM_PROVIDER": "ollama"})` ohne jeden Key liefert `ollama:qwen3.5:9b`; `TRIAGE_LLM_MODEL` überschreibt. `llamafile` wird abgelehnt, die Meldung nennt `['anthropic', 'ollama', 'openai']`. `TRIAGE_LLM=off` stoppt auch mit `ollama`.
- ✅ AK-3: `python -m cve_triage.triage` mit `TRIAGE_LLM_PROVIDER=ollama` (Platzhalter-PGUSER/PGPASSWORD, committetes Inventar) endet mit genau der Meldung aus der Spec, auch mit `TRIAGE_LLM=off`; der Test stellt sicher, dass vorher keine DB-Verbindung aufgebaut wird. Unbekannter Provider: Meldung nennt nur `['anthropic', 'openai']`. Die bestehenden anthropic/openai-Tests sind unverändert (im Testdiff wurde nur der frühere `ollama`-als-unbekannt-Fall durch `llamafile` ersetzt, wie die Spec verlangt).
- ✅ AK-4: Recorder für `ChatOllama` prüft Defaults (`http://localhost:11434`, `reasoning=False`, `num_ctx=8192`, `num_predict=1024`, `client_kwargs={"timeout": 300.0}`), Overrides über alle vier `OLLAMA_*`-Variablen (als int/float) und leere Variablen = Default. Zusätzlich mit echtem `ChatOllama` (ohne Netzwerk) gegengeprüft.
- ✅ AK-5: `git diff main -- docs/cve-triage/evals.md` ist leer.
- ✅ AK-6: Diff: `pyproject.toml`, `uv.lock` (nur `langchain-ollama 1.2.0` und `ollama 0.6.5` neu), `assess.py`, `evals/run.py`, `triage.py`, drei Testdateien, `checkpoint-b.md`, `.env.example`, Feature-Dateien (`INDEX.md`, `design.md`, `qa-report.md`).

## Edge Cases
- ✅ Leere `OLLAMA_*`-Variablen zählen als nicht gesetzt.
- ✅ `TRIAGE_LLM_REASONING_EFFORT` hat für `ollama` keine Wirkung.
- ✅ Parse-Fehler und Token-Zählung laufen über den unveränderten Batch-Pfad (`include_raw=True`).

## Bugs
- Keine

## Sicherheit
- Kein neuer Secret-Bedarf; `ollama` braucht keinen Key. Der Triage-Job lehnt `ollama` im Code ab (getestet), bevor DB oder NVD erreicht werden. Neue Abhängigkeiten aus PyPI: `langchain-ollama`, `ollama` (offizielle Pakete).
