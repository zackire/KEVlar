"""RQ1, HHS-first sample (30 largest Hacking/IT reports, 6 per year): traceability counts and delays.
Input: data/cases/hhs_first_cases.csv. Output: rq1/out/pilot_summary.txt, rq1/out/pilot_cases.csv."""
import csv, os, statistics as st
from common import read, date, num, days, group, HERE

rows = []
for r in read("hhs_first_cases.csv"):
    I, D, H = date(r["Intrusion start"]), date(r["Discovered"]), date(r["HHS submitted"])
    rows.append(dict(case=r["Case"], year=int(r["Year"]), entity=r["Entity"], individuals=num(r["Individuals affected"]),
                     ba=r["Business associate"], group=group(r), intrusion=r["Intrusion start"], discovered=r["Discovered"],
                     hhs=r["HHS submitted"], intr_to_hhs=days(H, I), dwell=days(D, I), disc_to_hhs=days(H, D)))

out = os.path.join(HERE, "out"); os.makedirs(out, exist_ok=True)
with open(os.path.join(out, "pilot_cases.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

def describe(vals):
    v = sorted(x for x in vals if x is not None); q = st.quantiles(v, n=4)
    return f"n={len(v)}, median={st.median(v)}, IQR={q[0]:.0f}-{q[2]:.0f}, range={v[0]}-{v[-1]}"

lines = ["Year  A  D-known-vector  D-undisclosed  total"]
for y in sorted({r["year"] for r in rows}):
    ry = [r for r in rows if r["year"] == y]
    lines.append(f"{y}  {sum(r['group']=='A' for r in ry)}  {sum(r['group']=='DK' for r in ry)}  {sum(r['group']=='DU' for r in ry)}  {len(ry)}")
a, k, u = (sum(r["group"] == g for r in rows) for g in ("A", "DK", "DU"))
lines += [f"Total  {a}  {k}  {u}  {len(rows)}  (traced {a/len(rows):.1%})",
          f"Business associates: {sum(r['ba']=='Yes' for r in rows)} of {len(rows)}",
          "Intrusion -> HHS report: " + describe(r["intr_to_hhs"] for r in rows),
          "  without Apria (2022-6): " + describe(r["intr_to_hhs"] for r in rows if r["case"] != "2022-6"),
          "Discovery -> HHS report: " + describe(r["disc_to_hhs"] for r in rows),
          f"  over 60 days: {sum(1 for r in rows if r['disc_to_hhs'] and r['disc_to_hhs'] > 60)} of {sum(1 for r in rows if r['disc_to_hhs'] is not None)}",
          "Intrusion -> discovery (dwell): " + describe(r["dwell"] for r in rows)]
open(os.path.join(out, "pilot_summary.txt"), "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
