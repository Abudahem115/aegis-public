# AEGis demonstration catalog

725 samples, one folder each, with the ground truth and the result AEGis is recorded to give.
This is a demonstration aid, not an evaluation dataset: every result here was already measured.

| Family | Source | Vulnerable | Safe | Recorded: vulnerable reported | Recorded: safe reported |
|---|---|---:|---:|---:|---:|
| CWE-22 | OWASP BenchmarkPython | 65 | 103 | 34 | 0 |
| CWE-78 | OWASP BenchmarkPython | 13 | 7 | 8 | 0 |
| CWE-79 | OWASP BenchmarkPython | 31 | 58 | 17 | 0 |
| CWE-89 | OWASP BenchmarkPython | 5 | 11 | 2 | 0 |
| CWE-94 | OWASP BenchmarkPython | 20 | 33 | 11 | 0 |
| CWE-125 | AEGis regression case | 3 | 4 | 3 | 0 |
| CWE-259 | AEGis regression case | 6 | 6 | 6 | 0 |
| CWE-330 | OWASP BenchmarkPython | 99 | 227 | 95 | 0 |
| CWE-427 | AEGis regression case | 6 | 7 | 6 | 0 |
| CWE-457 | AEGis regression case | 5 | 6 | 5 | 0 |
| CWE-772 | AEGis regression case | 5 | 5 | 4 | 0 |

## Pick a sample at random

    pick.cmd              any family
    pick.cmd CWE-89       one family

The picker shows the sample, scans it live, then reveals the ground truth and the recorded
result, and says whether the live scan matched. Misses are included on purpose.

## Full repair walk

The samples above have no unit tests, so `--fix` stops before functional tests. The projects
under `repair/` carry tests and go through every step:

    aegis scan repair\repair-cwe78 --rule-policy development --fix

CWE-78, CWE-457 and CWE-427 end VERIFIED. CWE-330, CWE-79, CWE-89 and CWE-772 end on the
labelled partial-coverage route. CWE-94 stops at functional tests on purpose: the only repair
removes the finding and breaks the program.

`repair-variants/` holds five tested projects for each of CWE-78, 330, 79, 89, 772, 457 and 427:
four that reach the end and one the tool refuses honestly. Each `app.py` states its expected end.

    fix.cmd                 copy a random project to work\ and walk it through --fix
    fix.cmd cwe772          a random project from one family
