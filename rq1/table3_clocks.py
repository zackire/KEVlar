"""Table III and Fig. 2: days from each public signal to the intrusion start, for every traced case
with a known intrusion date (positive = the signal came first).
Inputs: data/cases/hhs_first_cases.csv, data/cases/kev_first_cases.csv. Output: rq1/out/table3_clocks.csv."""
import csv, os
from common import read, date, days, HERE

def product(cve):
    if "3519" in cve or "4966" in cve: return "Citrix"
    if "34362" in cve: return "MOVEit"
    if "0669" in cve: return "GoAnywhere"
    return ""

rows = []
for sample, tag in (("kev_first_cases.csv", " (K)"), ("hhs_first_cases.csv", "")):
    for r in read(sample):
        I = date(r["Intrusion start"])
        p = product(r["CVE"])
        if not I or not p:
            continue
        adv, pat, kev = (days(I, date(r[c])) for c in ("Known (first public advisory)", "Fixable (patch released)", "KEV added"))
        rows.append(dict(case=r["Case"], entity=r["Entity"] + tag, product=p, advisory=adv, patch=pat, kev=kev,
                         type="n-day" if pat > 0 else "zero-day",
                         campaign_date="yes" if "CAMPAIGN DATE" in r["Notes"] else ""))
order = {"Citrix": 0, "GoAnywhere": 1, "MOVEit": 2}
rows.sort(key=lambda x: (order[x["product"]], -x["patch"], x["case"]))
out = os.path.join(HERE, "out"); os.makedirs(out, exist_ok=True)
with open(os.path.join(out, "table3_clocks.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
for x in rows:
    print(f"{x['entity'][:40]:40s} {x['product']:10s} {x['advisory']:>4} {x['patch']:>4} {x['kev']:>4}  {x['type']}{'  *' if x['campaign_date'] else ''}")
