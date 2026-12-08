"""Per-exchange time as a function of the bytes carried, and the time budget of a transaction.

Usage: python3 fit.py logs/phone-pq-v3-decomp-20261208-135952-main.csv

An interval runs from the moment the User Device receives one command to the moment it
receives the next one. It therefore covers the response to the first command and the
transfer of the second command; "bytes" is the sum of these two APDUs (link bytes).
"""
import sys, collections, statistics as st

ev = [l.strip().split(',') for l in open(sys.argv[1])]
ev = [p for p in ev if len(p) >= 2]
starts = [i for i, p in enumerate(ev)
          if p[1] == 'APDU' and p[2] == 'A4' and i + 1 < len(ev) and ev[i + 1][1] == 'APDU' and ev[i + 1][2] == '80']
S = lambda p: int(p[0]) - int(p[7])          # time at which the command arrived, in microseconds
groups = collections.defaultdict(list)
budget = collections.defaultdict(list)
for a, b in zip(starts, starts[1:] + [len(ev)]):
    t = ev[a:b]
    ap = [p for p in t if p[1] == 'APDU']
    ap = ap[:max(i for i, p in enumerate(ap) if p[2] == 'C0' and p[6] == '9000') + 1]
    val = lambda name: next(int(p[2]) for p in t if p[1] == name)
    tm = lambda name: next(int(p[0]) for p in t if p[1] == name)
    d = collections.Counter()
    for x, y in zip(ap, ap[1:]):
        iv = (S(y) - S(x)) / 1000
        if x[2] == 'A4':
            d['select'] += iv
        elif x[6] == '6100' and x[2] == 'C0':
            d['auth1_wait'] += iv                       # the poll held by the User Device
        else:
            d['fragments'] += iv
            if int(x[7]) < 5000 and y[2] != 'A4':       # handler returned at once and no Reader computation between phases: pure transfer
                groups[int(x[5]) + int(y[4])].append(iv)
    i81 = max(i for i, p in enumerate(ap) if p[2] == '81')
    first = next(p for p in ap[i81 + 1:] if p[2] == 'C0' and p[6] != '6100')
    wait = (int(first[0]) - int(ap[i81][0])) / 1000     # last AUTH1 fragment answered -> first response fragment sent
    proc01 = (val('UD_AUTH0') + val('UD_LOADCERT'))     # milliseconds
    span = (int(ap[-1][0]) - S(ap[0])) / 1000
    bind = (tm('SIGNER_CONNECTED') - tm('SIGNER_BIND_CALL')) / 1000
    unwrap = (tm('KEY_UNWRAPPED') - tm('SIGNER_CONNECTED')) / 1000
    budget['span'].append(span)
    budget['select'].append(d['select'])
    budget['auth1_wait'].append(wait)
    budget['auth0_loadcert_processing'].append(proc01)
    budget['fragment_transfer'].append(span - d['select'] - wait - proc01)
    budget['signer_connect'].append(bind)
    budget['key_unwrap'].append(unwrap)
    budget['sign_call'].append(val('SIGN_IPC'))
    budget['auth1_other'].append(val('UD_AUTH1') - bind - unwrap - val('SIGN_IPC'))
    budget['exchanges'].append(len(ap))

print("transactions:", len(budget['span']))
for k, v in budget.items():
    print(f"  {k:28s} mean {st.mean(v):8.1f} ms" if k != 'exchanges' else f"  {k:28s} {st.mean(v):.0f}")
phone = [a + b + c + e for a, b, c, e in zip(budget['auth0_loadcert_processing'], budget['key_unwrap'], budget['sign_call'], budget['auth1_other'])]
print(f"  {'phone_processing_total':28s} mean {st.mean(phone):8.1f} ms")

print("\nbytes per interval -> median interval")
xs, ys = [], []
for nbytes, v in sorted(groups.items()):
    if len(v) >= 40:
        print(f"  {nbytes:4d} B  n={len(v):5d}  median {st.median(v):5.1f} ms")
        xs.append(nbytes); ys.append(st.median(v))
n = len(xs); mx = sum(xs) / n; my = sum(ys) / n
slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
icpt = my - slope * mx
print(f"\nleast-squares line through the medians: {icpt:.1f} ms + {slope:.4f} ms/B  ({1000 / slope:.0f} B/s)")
