"""Builds CASE_SOURCES.md (the per-case source list, formerly Appendix B of the paper) from the coding sheet.
Official sources are listed first. News and other secondary sources were used only as leads; they are listed
separately and never set an evidence level or a date. Input: data/cases/*.csv. Output: CASE_SOURCES.md."""
import csv, os, re
from common import read, HERE

LEADS = ("hipaajournal.com", "bleepingcomputer.com", "techcrunch.com", "securityweek.com", "darkreading.com",
         "bankinfosecurity.com", "beckershospitalreview.com", "infosecurity-magazine.com", "techtarget.com",
         "finviz.com", "settlementinsight.com", "cpmlegal.com", "hcahealthcaresettlement.com")
EXCLUDED = {"K-7": "screened and excluded: the notice names no KEV-listed product; analysed as HHS-first case 2024-2"}

def items(text):
    out = []
    for part in re.split(r"\n|\s;\s", text or ""):
        part = part.strip(" ;")
        if not part:
            continue
        m = re.search(r"https?://\S+", part)
        if m:
            url = m.group(0).rstrip(".,;)")
            label = part[:m.start()].strip(" :–-") or url
            out.append(("lead" if any(d in url for d in LEADS) else "official", label, url))
        else:
            out.append(("note", part, None))
    return out

def block(r):
    its = items(r["Sources"])
    lines = [f"### {r['Case']} · {r['Entity']}", "", f"**Evidence level:** {r['Evidence level'] or '—'}"
             + (f" · **CVE:** {r['CVE']}" if r.get("CVE") else ""), ""]
    off = [i for i in its if i[0] == "official"]
    lead = [i for i in its if i[0] == "lead"]
    note = [i for i in its if i[0] == "note"]
    if off:
        lines += ["Official sources:", ""] + [f"- [{l}]({u})" for _, l, u in off] + [""]
    if note:
        lines += ["Other references:", ""] + [f"- {l}" for _, l, _ in note] + [""]
    if lead:
        lines += ["Leads only (not used for evidence or dates):", ""] + [f"- [{l}]({u})" for _, l, u in lead] + [""]
    return lines

md = ["# Case sources", "",
      "Sources for every case in the paper, generated from the coding sheet (`data/cases/`) by `rq1/case_sources.py`.",
      "", "Evidence levels and intrusion dates rest on **official sources** only: the entity's own notices, filings with "
      "state attorneys general, SEC filings, settlement documents and congressional testimony. News reports were used "
      "only as leads and are listed separately. Advisory, patch and KEV dates for each CVE come from the vendor "
      "advisories, the NVD and the KEV catalog. All links were accessed between November and December 2026.", "",
      "## HHS-first sample (30 largest Hacking/IT reports, 2022–2026)", ""]
for r in read("hhs_first_cases.csv"):
    md += block(r)
md += ["## KEV-first sample (7 cases)", ""]
skipped = []
for r in read("kev_first_cases.csv"):
    if r["Case"] in EXCLUDED:
        skipped.append(f"- {r['Case']} ({r['Entity']}): {EXCLUDED[r['Case']]}.")
        continue
    md += block(r)
if skipped:
    md += ["## Screened but excluded", ""] + skipped + [""]
open(os.path.join(HERE, "..", "CASE_SOURCES.md"), "w").write("\n".join(md))
print("wrote CASE_SOURCES.md")
