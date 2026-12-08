import sys, statistics as st
main, signer = sys.argv[1], sys.argv[2]
ev = []
for l in open(main):
    p = l.strip().split(',')
    if len(p) >= 2: ev.append(p)
comp = [int(l.strip().split(',')[2]) for l in open(signer) if 'SIGN_COMP' in l]
# split into transactions: a transaction starts at a SELECT (A4) that is followed by an INS 80 command
starts = [i for i, p in enumerate(ev) if p[1] == 'APDU' and p[2] == 'A4' and i + 1 < len(ev) and ev[i+1][1] == 'APDU' and ev[i+1][2] == '80']
tx = [ev[a:b] for a, b in zip(starts, starts[1:] + [len(ev)])]
rows = []
for t in tx:
    ap = [p for p in t if p[1] == 'APDU']
    last = max(i for i, p in enumerate(t) if p[1] == 'APDU' and p[6] == '9000' and p[2] == 'C0')
    t = t[:last+1]; ap = [p for p in t if p[1] == 'APDU']
    d = {}
    d['exchanges'] = len(ap)
    for ins in ('A4', '80', 'D1', '81', 'C0'): d['n_' + ins] = sum(1 for p in ap if p[2] == ins)
    polls = [p for p in ap if p[2] == 'C0' and p[6] == '6100']
    d['polls'] = len(polls); d['poll_hold_ms'] = sum(int(p[7]) for p in polls) / 1000
    t_start = int(ap[0][0]) - int(ap[0][7]); t_end = int(ap[-1][0])
    d['span_ms'] = (t_end - t_start) / 1000
    d['handler_ms'] = sum(int(p[7]) for p in ap) / 1000
    def tm(name): return next(int(p[0]) for p in t if p[1] == name)
    def val(name): return next(int(p[2]) for p in t if p[1] == name)
    d['ud_auth0'] = val('UD_AUTH0'); d['ud_loadcert'] = val('UD_LOADCERT'); d['ud_auth1'] = val('UD_AUTH1'); d['kem'] = val('KEM_ENCAP'); d['sign_ipc'] = val('SIGN_IPC')
    d['bind_wait_ms'] = (tm('SIGNER_CONNECTED') - tm('SIGNER_BIND_CALL')) / 1000
    d['key_unwrap_ms'] = (tm('KEY_UNWRAPPED') - tm('SIGNER_CONNECTED')) / 1000
    # last AUTH1 command (returns 6100) end -> first response chunk delivered
    i81 = max(i for i, p in enumerate(t) if p[1] == 'APDU' and p[2] == '81')
    first_chunk = next(p for p in t[i81+1:] if p[1] == 'APDU' and p[2] == 'C0' and p[6] != '6100')
    d['auth1_wait_ms'] = (int(first_chunk[0]) - int(t[i81][0])) / 1000
    # typical round trip: start-to-start interval of consecutive intermediate command chunks (P1=10)
    iv = []
    for a, b in zip(ap, ap[1:]):
        if a[2] in ('80', 'D1', '81') and a[3] == '10' and b[2] == a[2]:
            iv.append(((int(b[0]) - int(b[7])) - (int(a[0]) - int(a[7]))) / 1000)
    d['cmd_rt_ms'] = st.median(iv)
    iv = []
    for a, b in zip(ap, ap[1:]):
        if a[2] == 'C0' and b[2] == 'C0' and a[6] != '6100' and b[6] != '6100' and int(a[7]) < 5000 and int(b[7]) < 5000:
            iv.append(((int(b[0]) - int(b[7])) - (int(a[0]) - int(a[7]))) / 1000)
    d['rsp_rt_ms'] = st.median(iv)
    rows.append(d)
print("transactions:", len(rows), " signer samples:", len(comp))
for k in rows[0]:
    v = [r[k] for r in rows]
    print(f"{k:14s} mean {st.mean(v):8.1f}  median {st.median(v):8.1f}  min {min(v):8.1f}  max {max(v):8.1f}")
print(f"{'sign_comp':14s} mean {st.mean(comp):8.1f}  median {st.median(comp):8.1f}  min {min(comp):8.1f}  max {max(comp):8.1f}")
