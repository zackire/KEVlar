"""RQ2 analysis (MIS 513, Cukur & Doner).
Do increases in KEV additions precede increases in reported hacking breaches, and at what lag?
Input: monthly_series.csv from build_series.py. Steps: CCF (lags 0-12, detrended),
negative binomial regression with linear trend, exploratory Granger tests.
Usage: python rq2_analysis.py monthly_series.csv outdir
"""
import sys, os, warnings
HERE = os.path.dirname(os.path.abspath(__file__))
import numpy as np, pandas as pd
import statsmodels.api as sm
from statsmodels.tsa.stattools import grangercausalitytests, acf
from statsmodels.tsa.api import VAR
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
warnings.filterwarnings("ignore")

SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "out", "monthly_series.csv")
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "out")
os.makedirs(OUT, exist_ok=True)
s = pd.read_csv(SRC)
s["t"] = np.arange(len(s))
Y = "breaches_hacking"
SERIES = {"kev_recent": "KEV additions, recent CVEs (main)",
          "kev_all": "KEV additions, all (robustness a)",
          "kev_ransomware": "KEV additions, ransomware-linked (robustness b)"}
LAGS = range(0, 13)
BLUE, ORANGE, INK, MUTED = "#257de0", "#f47230", "#1f1f1f", "#6b6b6b"


def detrend(v):
    t = np.arange(len(v)); X = sm.add_constant(t)
    return np.asarray(v, float) - sm.OLS(v, X).fit().fittedvalues


def ccf(x, y, how):
    """corr(x_{t-k}, y_t) for k in LAGS; x leads y. how = 'linear' or 'diff'."""
    if how == "linear":
        xr, yr = detrend(x), detrend(y)
    else:
        xr, yr = np.diff(x), np.diff(y)
    rows = []
    for k in LAGS:
        a, b = xr[:len(xr) - k], yr[k:]
        n = len(a)
        r = np.corrcoef(a, b)[0, 1]
        rows.append((k, n, r, 1.96 / np.sqrt(n)))
    return pd.DataFrame(rows, columns=["lag", "n", "r", "band95"])


def nb_fit(df, x, k, scale=10):
    d = df.copy()
    d["xl"] = d[x].shift(k) / scale  # per 10 additions
    d = d.dropna()
    X = sm.add_constant(d[["xl", "t"]])
    nb = sm.NegativeBinomial(d[Y], X).fit(disp=0, maxiter=500)
    po = sm.GLM(d[Y], X, family=sm.families.Poisson()).fit()
    b, se = nb.params["xl"], nb.bse["xl"]
    ci = nb.conf_int().loc["xl"]
    alpha = nb.params["alpha"]
    return dict(series=x, lag=k, n=len(d), coef=b, se=se, irr=np.exp(b),
                irr_lo=np.exp(ci[0]), irr_hi=np.exp(ci[1]), p=nb.pvalues["xl"],
                alpha=alpha, alpha_p=nb.pvalues["alpha"],
                pearson_disp_poisson=po.pearson_chi2 / po.df_resid,
                poisson_irr=np.exp(po.params["xl"]), poisson_p=po.pvalues["xl"],
                aic_nb=nb.aic, aic_poisson=po.aic)


# ---------- 1. Posting-delay check ----------
print("== Recent months vs. same calendar month, 2022-2025 mean ==")
s["mon"] = s.month.str[5:7]
base = s[s.month < "2026-01"].groupby("mon")[Y].mean()
for _, r in s.tail(6).iterrows():
    print(f"{r.month}: {r[Y]:3d}  (2022-25 mean for month {base[r.mon]:.1f})")

# ---------- 2. CCF ----------
ccf_tables = {}
for how in ["linear", "diff"]:
    for x in SERIES:
        c = ccf(s[x].values, s[Y].values, how)
        c.insert(0, "series", x); c.insert(1, "detrend", how)
        ccf_tables[(x, how)] = c
ccf_all = pd.concat(ccf_tables.values())
ccf_all.to_csv(f"{OUT}/ccf_results.csv", index=False)
print("\n== CCF (linear detrend) ==")
print(pd.concat([ccf_tables[(x, 'linear')].set_index('lag')['r'].rename(x) for x in SERIES], axis=1)
      .assign(band95=ccf_tables[('kev_recent', 'linear')].set_index('lag')['band95']).round(3))
print("\n== CCF (first differences) ==")
print(pd.concat([ccf_tables[(x, 'diff')].set_index('lag')['r'].rename(x) for x in SERIES], axis=1)
      .assign(band95=ccf_tables[('kev_recent', 'diff')].set_index('lag')['band95']).round(3))
print("\nAutocorrelation of detrended breaches, lags 1-3:", acf(detrend(s[Y]), nlags=3)[1:].round(3))
print("Autocorrelation of detrended kev_recent, lags 1-3:", acf(detrend(s.kev_recent), nlags=3)[1:].round(3))

# Lag choice rule (written down): the lag with the largest positive linear-detrended r for
# the main series; flagged as outside / inside the approximate 95% band.
cm = ccf_tables[("kev_recent", "linear")]
k_star = int(cm.loc[cm.r.idxmax(), "lag"])
outside = cm[(cm.r > cm.band95)].lag.tolist()
print(f"\nMain series: largest positive r at lag {k_star}; lags with r above +band: {outside}")

# ---------- 3. Negative binomial ----------
lags_to_fit = sorted(set([k_star] + outside))
nb_rows = [nb_fit(s, x, k) for x in SERIES for k in lags_to_fit]
nb = pd.DataFrame(nb_rows)
nb.to_csv(f"{OUT}/nb_results.csv", index=False)
print("\n== Negative binomial (per 10 KEV additions, + linear trend) ==")
print(nb[["series", "lag", "n", "coef", "irr", "irr_lo", "irr_hi", "p", "alpha", "alpha_p",
          "pearson_disp_poisson", "poisson_irr", "poisson_p"]].round(4).to_string(index=False))

# Sensitivity: end window at June 2026 (drop Jul-Sep 2026)
s_short = s[s.month <= "2026-06"].copy()
nb_s = pd.DataFrame([nb_fit(s_short, x, k) for x in SERIES for k in lags_to_fit])
nb_s.to_csv(f"{OUT}/nb_results_to_2026-06.csv", index=False)
print("\n== Sensitivity: window ending 2026-06 ==")
print(nb_s[["series", "lag", "n", "irr", "irr_lo", "irr_hi", "p"]].round(4).to_string(index=False))

# ---------- 4. Granger (exploratory) ----------
print("\n== Granger, exploratory (linear-detrended series) ==")
g_rows = []
for x in SERIES:
    data = pd.DataFrame({"y": detrend(s[Y]), "x": detrend(s[x])})
    sel = VAR(data).select_order(maxlags=6)
    p_aic = max(1, int(sel.aic))
    for p in range(1, 7):
        res = grangercausalitytests(data[["y", "x"]], maxlag=[p])[p][0]
        F, pv = res["ssr_ftest"][0], res["ssr_ftest"][1]
        g_rows.append(dict(series=x, order=p, aic_choice=p_aic, F=F, p=pv))
    print(f"{x}: AIC-selected order = {p_aic}")
g = pd.DataFrame(g_rows)
g.to_csv(f"{OUT}/granger_results.csv", index=False)
print(g.pivot(index="order", columns="series", values="p").round(3))

# ---------- 5. Figures ----------
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": "#c8c8c8",
                     "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED})
dates = pd.to_datetime(s.month)
fig, axes = plt.subplots(2, 1, figsize=(8, 5.2), sharex=True)
ax = axes[0]
ax.plot(dates, s[Y], color=BLUE, lw=2)
ax.set_title("Hacking/IT breach reports to HHS OCR, by submission month", loc="left", fontsize=10, color=INK)
ax.set_ylabel("Reports")
ax = axes[1]
ax.plot(dates, s.kev_recent, color=ORANGE, lw=2, label="Recent CVEs (main series)")
ax.plot(dates, s.kev_all, color=MUTED, lw=1.2, ls="--", label="All additions")
ax.set_title("CISA KEV catalog additions, by month added", loc="left", fontsize=10, color=INK)
ax.set_ylabel("Additions")
ax.annotate("March 2022: 226 additions\n(backfill of older CVEs)", xy=(dates[2], 226),
            xytext=(dates[10], 180), fontsize=8, color=MUTED,
            arrowprops=dict(arrowstyle="-", color=MUTED, lw=0.8))
ax.legend(frameon=False, fontsize=8, loc="upper right")
for a in axes:
    a.grid(axis="y", color="#ececec", lw=0.8); a.set_axisbelow(True)
    a.spines[["top", "right"]].set_visible(False)
fig.text(0.01, 0.005, "January 2022 – September 2026 (57 months). Sources: HHS OCR breach portal export (24 Nov 2026); "
         "CISA KEV catalog v2026.11.25.", fontsize=7, color=MUTED)
fig.tight_layout(rect=(0, 0.02, 1, 1))
fig.savefig(f"{OUT}/fig1_series.png", dpi=200)

fig, axes = plt.subplots(1, 3, figsize=(10, 3.3), sharey=True)
for a, x in zip(axes, SERIES):
    c = ccf_tables[(x, "linear")]
    a.fill_between(c.lag, -c.band95, c.band95, color="#ececec", step=None, lw=0)
    a.vlines(c.lag, 0, c.r, color=ORANGE if x == "kev_recent" else BLUE, lw=2)
    a.plot(c.lag, c.r, "o", ms=4, color=ORANGE if x == "kev_recent" else BLUE)
    a.axhline(0, color="#9c9c9c", lw=0.8)
    a.set_title(SERIES[x], fontsize=8.5, loc="left", color=INK)
    a.set_xticks(range(0, 13, 2)); a.set_xlabel("Lag k (months KEV leads breaches)")
    a.spines[["top", "right"]].set_visible(False)
axes[0].set_ylabel("Correlation r")
fig.text(0.01, 0.005, "Linear-detrended series. Grey band: approximate 95% bounds (±1.96/√n).", fontsize=7, color=MUTED)
fig.tight_layout(rect=(0, 0.04, 1, 1))
fig.savefig(f"{OUT}/fig2_ccf.png", dpi=200)
print("\nfigures saved")
