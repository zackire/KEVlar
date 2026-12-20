"""Shared helpers: read the coded case files (exported from the coding sheet)."""
import csv, datetime as dt, os
HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "..", "data", "cases")

def date(s):
    s = (s or "").strip()
    return dt.date.fromisoformat(s) if s else None

def num(s):
    s = (s or "").replace(",", "").strip()
    return int(s) if s else None

def days(a, b):
    return (a - b).days if a and b else None

def read(name):
    with open(os.path.join(CASES, name), newline="") as f:
        return list(csv.DictReader(f))

def group(row):
    """A = traced to a CVE; DK = D with a known non-CVE vector; DU = D, entry point not disclosed."""
    lvl = row["Evidence level"].strip()
    if lvl.startswith("A"):
        return "A"
    who = row["Coded by"].lower()
    if "non-cve" in who or "social engineering" in who:
        return "DK"
    return "DU"
