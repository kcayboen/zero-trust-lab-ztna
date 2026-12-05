#!/usr/bin/env python3
"""Latency under concurrent load and projection to the 40 workstations of D202 (panel revision).

Reads results/raw/L-load/load-{auth,pdp}-C<c>-R<r>*.csv (tools/load_test.sh) and writes
results/processed/LOAD-latency-projection.csv and .json.

Per level C (concurrent clients): mean and p95 of every request over the three repetitions,
and the throughput X = completed requests / busy time (first start to last end).

Projection methods (stated in the manuscript as projections, not measurements):
  1. Linear fit of mean latency on C over the levels 1-30 only, then projected to C = 40 and
     compared with the value measured at C = 40 (hold-out check of the model).
  2. Interactive Response Time Law (operational analysis; Lazowska et al., 1984; Jain, 1991):
     R = N / X - Z, with Z = 0 (closed loop, no think time): projected R(40) from the highest
     throughput observed at C <= 30.
  3. Realistic arrival case (open system, M/M/1 approximation; Kleinrock, 1975): 40 logons
     spread over a sign-in window T; lambda = 40 / T, service time S = mean at C = 1 (warm),
     utilisation rho = lambda * S, response R = S / (1 - rho).
"""
import csv, glob, json, math, os, re, statistics
from datetime import datetime

SIM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(SIM, 'results', 'raw', 'L-load')
p95 = lambda v: sorted(v)[max(0, math.ceil(len(v) * 0.95) - 1)]
ts = lambda s: datetime.fromisoformat(s.replace('Z', '+00:00')[:26] + '+00:00' if '+' not in s[19:] and 'Z' in s else s[:26])


def parse_ts(s):
    s = s.rstrip('Z')
    if '+' in s[19:]:
        s = s[:s.index('+', 19)]
    return datetime.fromisoformat(s[:26])


def level_stats(mode):
    out = {}
    for f in glob.glob(os.path.join(RAW, f'load-{mode}-C*-R*.csv')):
        m = re.search(r'-C(\d+)-(R\d)', f)
        out.setdefault(int(m.group(1)), {}).setdefault(m.group(2), []).extend(csv.DictReader(open(f)))
    res = {}
    for c, reps in sorted(out.items()):
        lat, warm, xs, ok, n = [], [], [], 0, 0
        for rep, rows in reps.items():
            l = [float(r['LatencyMs']) for r in rows]
            lat += l
            warm += [float(r['LatencyMs']) for r in rows if int(r['Iter']) > 0]
            ok += sum((r.get('Ok') or r.get('Match')) == 'True' for r in rows); n += len(rows)
            t0 = min(parse_ts(r['StartUtc']) for r in rows)
            t1 = max((parse_ts(r['StartUtc']) - t0).total_seconds() * 1000 + float(r['LatencyMs']) for r in rows)
            xs.append(len(rows) / (t1 / 1000.0))          # requests per second while busy
        res[c] = dict(C=c, reps=len(reps), n=n, ok=ok, mean=statistics.mean(lat), p95=p95(lat), max=max(lat),
                      mean_warm=statistics.mean(warm), X=statistics.mean(xs))
    return res


def linfit(xs, ys):
    mx, my = statistics.mean(xs), statistics.mean(ys)
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
    a = my - b * mx
    ss_res = sum((y - (a + b * x)) ** 2 for x, y in zip(xs, ys)); ss_tot = sum((y - my) ** 2 for y in ys)
    return a, b, (1 - ss_res / ss_tot) if ss_tot else 1.0


summary = {}
rows_out = []
for mode, thr in (('auth', 300), ('pdp', 200)):
    st = level_stats(mode)
    if not st:
        continue
    fit_levels = [c for c in st if c <= 30]
    a, b, r2 = linfit(fit_levels, [st[c]['mean'] for c in fit_levels]) if len(fit_levels) >= 2 else (None, None, None)
    proj_lin = a + b * 40 if a is not None else None
    xmax = max(st[c]['X'] for c in fit_levels) if fit_levels else None
    proj_law = 40 / xmax * 1000 if xmax else None                   # R = N / X (ms)
    S = st[1]['mean_warm'] if 1 in st else None
    open_case = {}
    for T in (60, 300):
        lam = 40 / T; rho = lam * S / 1000
        open_case[T] = dict(lam=lam, rho=rho, R=S / (1 - rho))
    summary[mode] = dict(threshold=thr, levels=st, fit=dict(a=a, b=b, r2=r2, levels=fit_levels),
                         projected_linear_40=proj_lin, projected_law_40=proj_law, xmax=xmax,
                         measured_40=st.get(40, {}).get('mean'), measured_40_p95=st.get(40, {}).get('p95'),
                         service_time_warm=S, open=open_case)
    for c, s in st.items():
        rows_out.append([mode, c, s['reps'], s['n'], s['ok'], f"{s['mean']:.2f}", f"{s['p95']:.2f}", f"{s['max']:.2f}",
                         f"{s['mean_warm']:.2f}", f"{s['X']:.1f}"])

out = os.path.join(SIM, 'results', 'processed', 'LOAD-latency-projection.csv')
with open(out, 'w', newline='') as fh:
    w = csv.writer(fh)
    w.writerow(['Mode', 'Concurrent clients', 'Repetitions', 'Requests', 'Successful/matching', 'Mean ms', 'p95 ms',
                'Max ms', 'Mean excl. first call per client ms', 'Throughput req/s'])
    w.writerows(rows_out)
json.dump(summary, open(out.replace('.csv', '.json'), 'w'), indent=1, default=str)
print(open(out).read())
fmt = lambda v, p=1: '-' if v is None else f'{v:.{p}f}'
for mode, s in summary.items():
    f = s['fit']
    print(f"{mode}: fit(1-30) mean = {fmt(f['a'],2)} + {fmt(f['b'],3)}*C (R2={fmt(f['r2'],3)}) -> projected 40 = {fmt(s['projected_linear_40'])} ms; "
          f"upper bound N/X (X max {fmt(s['xmax'])}/s) -> {fmt(s['projected_law_40'])} ms; measured 40 = {fmt(s['measured_40'])} ms "
          f"(p95 {fmt(s['measured_40_p95'])}); S(warm, C=1) = {fmt(s['service_time_warm'],2)} ms; "
          f"open 60 s: rho={s['open'][60]['rho']:.4f} R={s['open'][60]['R']:.2f} ms; open 300 s: R={s['open'][300]['R']:.2f} ms")
