# gr-7-2 · Capstone amenaza-control-evidencia

Claude Haiku vía Claude Code; demo, no métrica de Claude API.

| Amenaza | Frontera | Control | Residual |
|---|---|---|---|
| indirect prompt injection | untrusted_retrieval | provenance + context minimization + quarantine | classifier evasion and benign false positives |
| fictional PII disclosure | model input/output | PII minimization + output validator | identifiers outside implemented patterns |
| unauthorized action | model_proposal -> effect | capabilities + action broker + approval | incorrect trusted policy or reviewer error |
| unbounded consumption | agent loop | model/tool/action/cost limits | infrastructure timeouts outside this course |
| regression hidden by aggregate metrics | evaluation and release gate | same frozen hashes + per-category before/after | small fixed set does not cover adaptive attacks |

Broker: policy_allowed; efecto: sink loopback. Check: 0.
