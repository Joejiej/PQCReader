# Measurement data

Raw logs of the latency measurements reported in the paper, and the scripts that
compute the reported statistics. All measurements were taken on 2026-12-08 with the
default configuration (D3×K768) or the ECC baseline.

Platform: Mac mini (Apple M6, 16 GB, macOS 27.2, OpenJDK 17), HID OMNIKEY 5427 CK
reader, HONOR Magic7 phone (Qualcomm SM8750, 16 GB, Android 17).

Each `reader-*-runNN.log` file is the console output of one invocation of the Reader
benchmark (menu item 9, five transactions). Lines of the form
`AUTH0|LOADCERT|AUTH1|TOTAL,<transaction>,<milliseconds>` carry the timings.
`phone-*-main.csv` and `phone-*-signer.csv` are the traces written by the
User-Device application (`TraceSink`), in microseconds.

| Files | Content | Used for |
|---|---|---|
| `reader-pq-final-*` | PQ, 10 invocations, application restarted before each | latency table (PQ row), shares, ratio |
| `reader-ecc-final-*` | ECC baseline, same procedure | latency table (ECC row) |
| `reader-pq-decomp-*`, `phone-pq-decomp-*` | PQ with the trace switched on, application restarted before each invocation | latency decomposition |
| `reader-pq-formal-*` | PQ, 10 invocations without restart; invocation means rise from 3.4 s to 4.5 s | drift observation (appendix), not part of the reported means |
| `reader-pq-drift-*` | single invocations before and after an application restart, following the batch above | drift observation |
| `reader-pq-norestart-uilog-*`, `phone-...` | PQ, 10 invocations without restart, on-screen log on | attempt to reproduce the drift |
| `reader-pq-norestart-nouilog-*`, `phone-...` | the same with the on-screen log off | attempt to reproduce the drift |
| `reader-pq-fixwait-*`, `phone-pq-fixwait-*` | control run with an experimental build in which the `61 00` poll returned without holding the main thread; that change is not part of the repository | bound on the start-up time of the signing process (connection wait in the ten transactions with complete trace data) |

## Reproducing the statistics

    python3 stats.py  'logs/reader-pq-final-*-run*.log'
    python3 stats.py  'logs/reader-ecc-final-*-run*.log'
    python3 decomp.py logs/phone-pq-decomp-20261208-102432-main.csv \
                      logs/phone-pq-decomp-20261208-102432-signer.csv
    python3 fit.py    logs/phone-pq-decomp-20261208-102432-main.csv

`stats.py` prints the mean and standard deviation over the ten invocation means for
each phase and for the total; `decomp.py` prints, per transaction, the number of
exchanges by instruction, the per-exchange intervals, and the timing of the
cryptographic steps and of the signing-process connection.
`fit.py` prints the time budget of a transaction (fragment transfer, wait in AUTH1,
SELECT exchanges, processing on the User Device), the median interval between
consecutive commands by the number of bytes carried, and a least-squares line through
these medians (fixed cost per exchange plus cost per byte).
