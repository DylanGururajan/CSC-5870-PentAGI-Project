# Model comparison

Split: validation; 78 cases; 1 attempts per model/case.

| Metric | Original / first model | Trained / second model |
|---|---:|---:|
| Primary: balanced semantic success | 51.7% | 48.3% |
| Strict: semantic + response validity | 51.7% | 48.3% |
| Unsupported-claim rate | 8.3% | 8.3% |
| Invalid response rate | 0.0% | 0.0% |

Primary improvement: **-3.3 percentage points**. Paired family bootstrap 95% interval: **[-15.0, +5.0]**.

This interval is descriptive and fragile with only 10 families. It concerns this constructed curriculum, not general pentesting capability.

## Success by family

| Family | First model | Second model |
|---|---:|---:|
| csrf_prerequisite | 33.3% | 33.3% |
| http_method_matrix | 83.3% | 33.3% |
| http_status_transport | 66.7% | 83.3% |
| kerberos_clock | 66.7% | 66.7% |
| port_role_mapping | 66.7% | 66.7% |
| route_selection | 100.0% | 100.0% |
| snmp_access | 66.7% | 66.7% |
| sudo_policy | 0.0% | 0.0% |
| traversal_marker | 33.3% | 33.3% |
| walkthrough_attribution | 0.0% | 0.0% |

Read comparison.json for denominators, additional diagnostics, and limitations. Audit blinded grades before drawing conclusions.
