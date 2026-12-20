"""Section IV.A and Fig. 1: what the HHS OCR portal narratives say about Hacking/IT reports.
Input: data/raw/hhs_ocr_breaches_2026-11-24.csv. Output: rq1/out/portal_narratives.txt."""
import os, re
import pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__))
df = pd.read_csv(os.path.join(HERE, "..", "data", "raw", "hhs_ocr_breaches_2026-11-24.csv"))
h = df[df.type_of_breach.str.contains("Hacking", na=False)].copy()
h["d"] = pd.to_datetime(h.breach_submission_date, format="%m/%d/%Y")
h["text"] = h.web_description.fillna("").str.strip()
has = h.text != ""
t = h.loc[has, "text"].str.lower()
kev_products = (r"moveit|goanywhere|citrix|netscaler|screenconnect|cleo|fortinet|fortigate|ivanti|pulse secure|"
                r"sonicwall|palo alto|accellion|papercut|barracuda|crushftp")
months = "january|february|march|april|may|june|july|august|september|october|november|december"
full_date = t.str.contains(rf"\b(?:{months})\s+\d{{1,2}},?\s+\d{{4}}") | t.str.contains(r"\b\d{1,2}/\d{1,2}/\d{2,4}\b")
lines = [
    f"Hacking/IT reports: {len(h)} (submitted {h.d.min():%d %b %Y} to {h.d.max():%d %b %Y})",
    f"No narrative: {(~has).sum()}  (under investigation: {((~has) & (h.hhs_list == 'under_investigation')).sum()}, "
    f"archived: {((~has) & (h.hhs_list == 'archive')).sum()})",
    f"With narrative: {has.sum()}",
    f"  names a CVE: {t.str.contains(r'cve-\d{4}').sum()}",
    f"  names a KEV-listed product: {t.str.contains(kev_products).sum()}",
    f"  mentions a vulnerability: {t.str.contains('vulnerab').sum()}",
    f"  mentions ransomware: {t.str.contains('ransomware').sum()}",
    f"  gives a full calendar date: {full_date.sum()}",
]
out = os.path.join(HERE, "out"); os.makedirs(out, exist_ok=True)
open(os.path.join(out, "portal_narratives.txt"), "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
