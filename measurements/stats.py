import sys, re, glob, statistics as st
files = sorted(glob.glob(sys.argv[1]))
per = {k: [] for k in ("AUTH0", "LOADCERT", "AUTH1", "TOTAL")}
raw = {k: [] for k in per}
for f in files:
    d = {k: [] for k in per}
    for line in open(f, encoding="utf-8", errors="replace"):
        m = re.match(r"^(AUTH0|LOADCERT|AUTH1|TOTAL),(\d+),(\d+)\s*$", line)
        if m: d[m.group(1)].append(int(m.group(3)))
    assert all(len(v) == 5 for v in d.values()), f
    for k in per:
        per[k].append(st.mean(d[k])); raw[k] += d[k]
print("invocations:", len(files))
for k in per:
    print(f"{k:9s} mean of invocation means {st.mean(per[k]):7.1f}  sd {st.stdev(per[k]):6.1f}   raw n={len(raw[k])} min {min(raw[k])} max {max(raw[k])} raw sd {st.stdev(raw[k]):.1f}")
ps = [a + b + c for a, b, c in zip(per['AUTH0'], per['LOADCERT'], per['AUTH1'])]
print("phase sum mean", round(st.mean(ps), 1), "sd", round(st.stdev(ps), 1), " total-minus-phases", round(st.mean(per['TOTAL']) - st.mean(ps), 1))
for k in ("AUTH0", "LOADCERT", "AUTH1"):
    print(k, "share of phase sum %.1f%%" % (100 * st.mean(per[k]) / st.mean(ps)))
print("per-invocation TOTAL means:", [round(x) for x in per['TOTAL']])
