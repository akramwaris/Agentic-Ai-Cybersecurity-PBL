# Dataset provenance (Task 01)

| Item | Value |
|---|---|
| Dataset | AI Agent Security & Real-World Incidents (2024-2026), Orca AI Incident Archive |
| Publisher | Continuum AI Pte. Ltd. (OrcaRouter) |
| Public repository | https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive |
| Public page | https://www.orcarouter.ai/incident-archive |
| File used | ai_agent_incidents_clean.csv |
| SHA-256 of the file | 9c2c2e2f5de592cf10e24f36716b432b379f552eeecbd428338c210caf517cf3 |
| Rows x columns | 395 x 17 |
| Date range in file | 2024-12-01 to 2026-10-09 |
| Publisher's stated size | 395 records through 9 October 2026 (press release); matches this file |

## Checks done by the author
- Row count (395) and column count (17) match the assignment text.
- Latest date in the file (9 October 2026) matches the publisher's stated end of collection.
- One record is dated 2024-12-01, earlier than the publisher's stated start of January 2025; kept and reported.

## Items verified from the upstream repository
- License of the DATA: **Creative Commons Attribution 4.0 International (CC BY 4.0)** (`https://creativecommons.org/licenses/by/4.0/`, Copyright (c) 2026 Orca AI Incident Archive contributors). Applies to the compilation, classification, and written analysis; linked primary sources remain copyright of their respective owners.
- Archive `confidence_level` (`a`–`d`) and `severity` definitions (`taxonomy/confidence.md` and `SCHEMA.md`): `confidence` rates **source quality**, not severity — **A** = primary source (vendor advisory, affected-party disclosure, official PDF, law-enforcement/CERT filing); **B** = security research organisation blog or mainstream media with checkable technical detail; **C** = aggregator/second-hand retelling with no primary source found (requires re-verification); **D** = disputed facts or attribution (`disputed`; all sides must be presented). `severity` is graded editorially across `info < low < medium < high < critical` (with `policy` and `report` kinds fixed to `info`).
- Citation to use in the report (IEEE): Continuum AI Pte. Ltd., "Orca AI Incident Archive," GitHub repository, 2026. [Online]. Available: https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive (accessed Dec. 2026). Licensed under CC BY 4.0.

## Notes
- The archive is a collection of public reports; the severity and harm labels come from the archive's editors, not from this project.
- Counts are records in the archive, not real-world attack rates.
