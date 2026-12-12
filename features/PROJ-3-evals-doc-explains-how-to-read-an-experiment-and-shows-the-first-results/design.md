# PROJ-3 Design: Evals doc explains how to read an experiment and shows the first results

**Spec:** [spec.md](spec.md)

Docs-only. Nothing runs differently; two Markdown files gain text. Every name in the new text is
taken from the harness as it is today (`agents/cve_triage/src/cve_triage/evals/`).

## A) Component structure

```
docs/cve-triage/evals.md
├── The eval set / Arms / Metrics / Freeze / Sync   (unchanged)
├── Run                                             (unchanged)
├── Reading an experiment in LangSmith              (NEW)
│   ├── Where          dataset → Experiments, naming cve-triage-<arm>-<suffix>, summary columns, metadata
│   ├── Compare        compare view, seven per-case keys, four filters (raw_downgrade explained)
│   ├── Drill down     run output fields and the trace
│   ├── Reading order  missed_p1_count → unjustified_downgrade_count → agreement_rate → cost_per_correct_usd
│   ├── Schema failures   check `error` first
│   └── Same dataset tag only   `--dataset-tag` defaults to `latest`
├── Results                                         (NEW, heading exactly "Results" → anchor #results)
│   └── v1 baseline, 2026-12-12   header line, table (2 arms), five findings, next step
├── What leaves the host / Adding an eval case      (unchanged)

README.md
└── CVE triage section, "Evals:" line   (+ "first results: [evals → Results](docs/cve-triage/evals.md#results)")
```

## B) Data model

None. The numbers in the Results table are copied verbatim from the spec; nothing is recomputed.

## C) Tech decisions

- **New sections refer to the Metrics section instead of redefining keys:** one definition per key,
  as the spec asks.
- **UI described by place, not by button:** LangSmith menus change; the text names the dataset and
  the views, not exact clicks.
- **Results as a log with `###` subsections, newest first:** the next arm or model is added as a new
  subsection on top, in the same format.
- **Freeze link as an in-page anchor (`#freeze`):** finding 5 points to the existing explanation of
  the (CVE, host) exclusion.
- **Rules arm, column "Model" = none; metadata `model` = `rules`:** both as in the spec and in the
  harness (`run.py` sets `model` to `rules` when no assessor is built).

## D) Dependencies

- No new packages.

## E) Backend needed?

No. Text only.

## Decision Log

- **Place both sections directly after "Run":** | **Alternative:** at the end of the file | **Trade-off:** the spec fixes the place; reading follows running naturally. (2026-12-12)
- **Findings as a numbered list below the table:** | **Alternative:** prose paragraph | **Trade-off:** numbered list maps one-to-one onto the spec's five findings and is easier to check. (2026-12-12)
