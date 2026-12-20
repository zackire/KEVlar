# KEVlar

**When did the warning come?** Linking U.S. health-sector breach reports to CISA's Known Exploited Vulnerabilities catalog.

[![Code: MIT](https://img.shields.io/badge/code-MIT-blue.svg)](LICENSE)
[![Data: CC BY 4.0](https://img.shields.io/badge/data-CC%20BY%204.0-lightgrey.svg)](LICENSE)
[![Python 3](https://img.shields.io/badge/python-3-3776AB.svg)](requirements.txt)

Replication materials for the paper — case sources, coding sheet and analysis code:

> Z. Çukur and T. Döner, **"Known Exploited Vulnerabilities and Disclosed Data Breaches: A Case- and Sector-Level Analysis of the U.S. Health Sector,"**.

Organizations are told to patch what is known to be exploited. But did that warning arrive *before* real breaches? KEVlar answers the question at two levels:

| | Question | Data | Method |
|---|---|---|---|
| **RQ1 — case level** | For breaches traced to a CVE, how many days before the intrusion was the flaw publicly *known*, *fixable* and *listed in KEV*? | 30 largest HHS OCR hacking reports (2022–2026) + 7 cases selected from KEV | Official-source tracing, evidence levels A–D, three clocks |
| **RQ2 — sector level** | Do increases in monthly KEV additions precede increases in hacking breach reports? | 2,987 Hacking/IT reports, KEV v2026.11.25, 57 months | Cross-correlation, negative binomial regression, exploratory Granger tests |

The study reports timing and lagged association only. It makes no causal claims and builds no forecasting model.

---

## Three clocks

For every case with a known intrusion date, each clock counts the days from a public signal (advisory, patch, KEV listing) to the start of the intrusion. **Positive means the signal came first.**

![Days from each public signal to the intrusion start](figures/fig_clocks.png)

- **Zero-days (MOVEit, GoAnywhere):** the intrusion began *before* every public signal, 3–13 days before the KEV listing. No warning could have arrived in time.
- **n-days (Citrix):** the patch and the KEV listing came *weeks earlier*, 66 days at HealthAlliance and 40 days at Fred Hutchinson (if the flaw was Citrix Bleed), yet the systems were still exposed.

## Main findings

- **The portal names no CVE.** Of 2,987 Hacking/IT reports, 804 have no narrative, and none of the other 2,183 names a CVE or a KEV-listed product.
- **Few large breaches are traceable.** Of the 30 largest reports, **4 trace to a CVE**, all to CVE-2023-34362 (MOVEit). In 19 the entry point was never disclosed. In 7 it was disclosed but was not a software vulnerability (stolen credentials, social engineering, a malicious download, a partner account).
- **Reporting is slow.** From intrusion to HHS report took a median of **111.5 days**, most of it after discovery (median 85.5 days).
- **The sector-level signal is weak.** Ten more KEV additions of recent CVEs are followed three months later by about 15% more breach reports (IRR 1.15, 95% CI 1.03–1.28). The association disappears under first differences, does not appear for the other KEV series, and Granger tests do not reject the null.

**Takeaway:** KEV works better as **tactical** threat intelligence (which flaw to fix now) than as an **aggregate** indicator of breach activity. Breach disclosures would be far more useful with a field for the entry point.

---

## Quick start

```bash
git clone https://github.com/zackire/KEVlar.git
cd KEVlar
pip install -r requirements.txt
bash run_all.sh            # uses python3; set PYTHON=python to change
```

One run reproduces every number, table and figure in the paper. Outputs go to `rq1/out/`, `rq2/out/` and `figures/`. Scripts can also be run one at a time, from any directory.

| Script | Produces |
|---|---|
| `rq1/portal_narratives.py` | What the portal narratives contain (Section IV.A, Fig. 1) |
| `rq1/pilot_build.py` | Traceability of the 30 largest reports and reporting delays (Table II) |
| `rq1/kevfirst_build.py` | Clocks and delays for the KEV-first cases |
| `rq1/table3_clocks.py` | Three clocks for every case with a known intrusion date (Table III) |
| `rq1/fig_clocks.py` | `figures/fig_clocks.png` (Fig. 2) |
| `rq1/case_sources.py` | `CASE_SOURCES.md`, the per-case source list |
| `rq2/build_series.py` | Monthly series, January 2022 – September 2026 |
| `rq2/rq2_analysis.py` | Cross-correlation, regression, Granger tests (Section IV.B), `figures/fig_ccf.png` (Fig. 3) |

## Repository layout

```
CASE_SOURCES.md                 sources for every case (the paper's source appendix)
data/
  raw/                          public source data, unchanged
    hhs_ocr_breaches_2026-11-24.csv     HHS OCR breach portal export, 24 Nov 2026
    kev_2026.11.25.json                 CISA KEV catalog, version 2026.11.25
  cases/                        the coding sheet
    hhs_first_cases.csv         30 HHS-first cases: dates, evidence level, sources, notes
    kev_first_cases.csv         KEV-first cases
    kev_first_candidates.csv    KEV entries screened for the KEV-first sample
protocol/
  coding_protocol.csv           evidence levels, date definitions, campaign-date rule, coding procedure
rq1/                            case-level scripts
rq2/                            sector-level scripts
figures/                        figures produced by the scripts
```

**[CASE_SOURCES.md](CASE_SOURCES.md)** lists the sources for every case, with the evidence level and CVE: official sources first (state attorney general filings, SEC filings, court and settlement documents, the entities' own notices), then news reports that were used only as leads. It serves as the per-case source appendix of the paper and is generated from the coding sheet by `rq1/case_sources.py`.

## Method in brief

**Samples.**
- *HHS-first:* the six largest Hacking/IT reports by individuals affected in each submission year, 2022–2026 (30 reports). The unit of analysis is the HHS report.
- *KEV-first:* KEV entries added January 2022 – September 2026, flagged for known ransomware use, affecting an internet-facing product, with health-sector victims whose official notice names the product or the CVE (at most five per CVE). This gives seven cases. They were chosen for being traceable, so they measure timing, not frequency.

**Evidence levels.**

| Level | Meaning |
|---|---|
| **A** | An official source names the CVE; or it names the product and the vendor advisory and intrusion dates leave only one KEV entry that fits (*A, mapped*) |
| **B** | A credible incident-response report or major news outlet names the CVE; no official confirmation |
| **C** | Only the product or campaign is named, and more than one CVE fits |
| **D** | No technical entry point is published, or the entry point is not a software vulnerability |

**Dates.** The intrusion start is the earliest unauthorized access stated in an official notice. When a KEV-first victim's notice gives no date, the window stated in another victim's official notice for the same vendor campaign is used (*campaign-date rule*). Non-official sources are never used for dates.

**Coding.** Each author coded half of the cases; the other checked every case against its sources. This is not independent double coding, so no agreement statistic is reported.

**Note on `kev_first_cases.csv`.** Row K-7 (Ascension Health, level D) was screened and excluded, because its notice names no KEV-listed product; Ascension is analysed as HHS-first case 2024-2. The seven KEV-first cases in the paper are K-1 to K-6 and K-8. Case IDs are kept as coded.

## Limitations

Entities decide what to disclose, so a level-D case may still have involved an unnamed CVE. A mapped CVE can be wrong when several flaws in one product were disclosed close together. Some intrusion dates are approximate. The HHS-first sample covers only the largest breaches. HHS records report submission dates, not intrusion dates, and the sector series covers only 57 months of a single sector in one country. See the paper for details.

## Data sources and licences

- **HHS OCR breach portal** — https://ocrportal.hhs.gov/ocr/breach/
- **CISA KEV catalog** — https://www.cisa.gov/known-exploited-vulnerabilities-catalog (data from https://github.com/cisagov/kev-data)
- **National Vulnerability Database** — https://nvd.nist.gov

Both source datasets are U.S. government works; the files in `data/raw/` are unchanged copies of the versions used. Official breach notices are linked, not copied.

- **Code:** MIT License (see [`LICENSE`](LICENSE))
- **Coded cases and protocol** (`data/cases/`, `protocol/`): CC BY 4.0

## Citation

If you use these materials, please cite the repository (GitHub's **Cite this repository** button reads [`CITATION.cff`](CITATION.cff)):

```bibtex
@misc{cukur2026kevlar,
  author       = {{\c{C}}ukur, Zakire and D{\"o}ner, Tu{\u{g}}ba},
  title        = {Replication materials for ``Known Exploited Vulnerabilities and Disclosed Data Breaches''},
  year         = {2026},
  howpublished = {\url{https://github.com/zackire/KEVlar}},
  note         = {Case sources, coding sheet and analysis code}
}
```

## Authors

**Zakire Çukur** and **Tuğba Döner** — Department of Management Information Systems, Boğaziçi University, Istanbul
