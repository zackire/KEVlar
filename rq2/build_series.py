"""RQ2 step 1: build monthly series and run sanity checks (MIS 513, Cukur & Doner)."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import pandas as pd

HHS = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "data", "raw", "hhs_ocr_breaches_2026-11-24.csv")
KEV = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..", "data", "raw", "kev_2026.11.25.json")
OUT = sys.argv[3] if len(sys.argv) > 3 else os.path.join(HERE, "out", "monthly_series.csv")

months = pd.period_range("2022-01", "2026-09", freq="M")

# Breaches
b = pd.read_csv(HHS)
b["date"] = pd.to_datetime(b["breach_submission_date"], format="%m/%d/%Y")
hk = b[b["type_of_breach"] == "Hacking/IT Incident"].copy()
print("records:", len(b), "hacking:", len(hk))
print("hacking per year:", hk["date"].dt.year.value_counts().sort_index().to_dict())
hk["m"] = hk["date"].dt.to_period("M")
breaches = hk.groupby("m").size().reindex(months, fill_value=0)

# KEV
d = json.load(open(KEV))
k = pd.DataFrame(d["vulnerabilities"])
k["dateAdded"] = pd.to_datetime(k["dateAdded"])
k = k[k["dateAdded"] <= "2026-11-25"]
k["cve_year"] = k["cveID"].str.extract(r"CVE-(\d{4})-").astype(int)
k["recent"] = k["cve_year"] >= k["dateAdded"].dt.year - 1
k["ransom"] = k["knownRansomwareCampaignUse"] == "Known"
k["m"] = k["dateAdded"].dt.to_period("M")
print("KEV version", d["catalogVersion"], "entries kept:", len(k))
yr = k[k.dateAdded >= "2022-01-01"].groupby(k.dateAdded.dt.year).agg(
    all=("cveID", "size"), recent=("recent", "sum"), ransomware=("ransom", "sum"))
print("KEV per year (all/recent/ransomware):\n", yr)
print("Nov-Dec 2021 additions:", int((k.dateAdded < "2022-01-01").sum()))

g = k.groupby("m")
s = pd.DataFrame({
    "month": months.astype(str),
    "breaches_hacking": breaches.values,
    "kev_all": g.size().reindex(months, fill_value=0).values,
    "kev_recent": g["recent"].sum().reindex(months, fill_value=0).astype(int).values,
    "kev_ransomware": g["ransom"].sum().reindex(months, fill_value=0).astype(int).values,
})
os.makedirs(os.path.dirname(OUT), exist_ok=True)
s.to_csv(OUT, index=False)
print("rows:", len(s))
print("breaches median %.1f range %d-%d" % (s.breaches_hacking.median(), s.breaches_hacking.min(), s.breaches_hacking.max()))
pk = s.loc[s.kev_all.idxmax()]
print("kev_all median %.1f, peak %d in %s" % (s.kev_all.median(), pk.kev_all, pk.month))
print(s.tail(8).to_string(index=False))
