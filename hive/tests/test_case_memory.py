"""The committed answers for the eval of the document triage are what the memory really says."""

import json
from datetime import datetime

from doc_triage.evals.cases import MEMORY_ANSWERS_FILE
from make_case_memory import CASES, lines


def test_the_committed_answers_have_not_drifted():
    made = lines()
    assert made == MEMORY_ANSWERS_FILE.read_text(encoding="utf-8")
    rows = {r["case_id"]: r for r in map(json.loads, made.splitlines())}
    # every case whose document names an asset, and no other
    assert list(rows) == [
        i
        for i, c in CASES.items()
        if c.label["assets"] and c.label["doc_type"] != "other"
    ]
    for case_id, row in rows.items():
        text = json.dumps(row)
        assert f'"{case_id}.txt"' not in text  # no document finds itself
        synced = datetime.fromisoformat(row["answer"]["synced"]["docs"]["last_success"])
        assert (synced.hour, synced.minute) in ((6, 5), (7, 5))  # UTC or Berlin
