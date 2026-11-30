# Test Results

## Original Runtime Baseline

| Test category | AlmaLinux 10.2 | Debian 13.7 |
|---|---:|---:|
| Privileged regression | 447/447 | 447/447 |
| Native DoH / DoT | 13/13 | 13/13 |
| Apache SNI / HTTP2 | 18/18 | 18/18 |
| Recursive DNSSEC | 16/16 | 16/16 |
| Runtime total | 47/47 | 47/47 |

Combined runtime results: 94/94.

Combined privileged regression results: 894/894.

## Public Source Regression

| Metric | Result |
|---|---:|
| Tests discovered | 485 |
| Passed | 474 |
| Skipped | 11 |
| Failures | 0 |
| Errors | 0 |

Public-source privileged runtime revalidation
remains pending.

These results do not establish production readiness.
