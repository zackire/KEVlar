"""RQ1, KEV-first complement (8 cases): the three clocks and delays.
Input: data/cases/kev_first_cases.csv. Output: rq1/out/kevfirst_clocks.csv."""
import csv, os
from common import read, date, days, HERE

out = os.path.join(HERE, "out"); os.makedirs(out, exist_ok=True)
rows = []
for r in read("kev_first_cases.csv"):
    I = date(r["Intrusion start"])
    rows.append(dict(case=r["Case"], entity=r["Entity"], level=r["Evidence level"], cve=r["CVE"],
                     intrusion=r["Intrusion start"], discovered=r["Discovered"], known=r["Known (first public advisory)"],
                     fixable=r["Fixable (patch released)"], kev_added=r["KEV added"], hhs_submitted=r["HHS submitted"],
                     intr_minus_known=days(I, date(r["Known (first public advisory)"])),
                     intr_minus_fixable=days(I, date(r["Fixable (patch released)"])),
                     intr_minus_kev=days(I, date(r["KEV added"])),
                     dwell=days(date(r["Discovered"]), I), intr_to_hhs=days(date(r["HHS submitted"]), I),
                     disc_to_hhs=days(date(r["HHS submitted"]), date(r["Discovered"]))))
with open(os.path.join(out, "kevfirst_clocks.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
for r in rows:
    print(r["case"], r["entity"][:30], r["level"], r["intr_minus_known"], r["intr_minus_fixable"], r["intr_minus_kev"], r["dwell"], r["intr_to_hhs"], r["disc_to_hhs"])
