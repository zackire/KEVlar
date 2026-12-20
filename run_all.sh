#!/usr/bin/env bash
# Reproduces every number, table and figure in the paper from the files in data/.
set -e
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
"$PY" rq1/portal_narratives.py   # Section IV.A, Fig. 1 counts
"$PY" rq1/pilot_build.py         # Table II, HHS-first delays
"$PY" rq1/kevfirst_build.py      # KEV-first clocks and delays
"$PY" rq1/table3_clocks.py       # Table III
"$PY" rq1/fig_clocks.py          # Fig. 2
"$PY" rq1/case_sources.py        # CASE_SOURCES.md (per-case sources)
"$PY" rq2/build_series.py        # monthly series
"$PY" rq2/rq2_analysis.py        # Section IV.B, Fig. 3
cp rq2/out/fig2_ccf.png figures/fig_ccf.png
cp rq2/out/fig1_series.png figures/fig_series.png
echo "Done: outputs in rq1/out, rq2/out and figures/"
