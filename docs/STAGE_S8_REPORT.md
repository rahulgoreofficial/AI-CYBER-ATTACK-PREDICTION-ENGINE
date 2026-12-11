# Stage S8 Report — Dashboard & Endpoint UI Enhancements

**Branch**: `roadmap-v2`  
**Stage Tag**: `stage-s8-done`

## Summary of Changes

1. **Campaign Progression View ([frontend/src/components/CampaignPanel.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/CampaignPanel.jsx))**:
   - Displays active/latest multi-hop campaign ID, status pill, origin source, current focus node, observed hop chain with per-node MITRE stage labels, and capped timeline (last 15 events).

2. **Attack Behavioral Properties & Offline Charts ([frontend/src/components/AttackPropertiesPanel.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/AttackPropertiesPanel.jsx))**:
   - Displays extracted S5 properties (`distinct_ports`, `port_entropy`, `sequentiality`, `burstiness`, `rate_rps`, `tempo_class`, `stealth_score`, `severity_score`, ATT&CK suggested mapping) alongside a 4-stage ladder (`Reconnaissance TA0043` → `Discovery TA0007` → `Lateral / Access TA0008` → `Impact / Exfil TA0040`) and 3 compact offline Recharts visualizations (Port-Order Scatter, Inter-Arrival Histogram, Flow Rate Over Time).

3. **Forecast, Explanation & Evaluation Panels ([frontend/src/components/PredictionPanel.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/PredictionPanel.jsx), [frontend/src/components/ExplanationPanel.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/ExplanationPanel.jsx), [frontend/src/components/LiveIncidentPage.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/LiveIncidentPage.jsx))**:
   - Added 3 s `recently changed` highlights alongside delta arrows (`▲`/`▼`) on `PredictionPanel` matching `RiskTable`.
   - Explicitly labeled `"Estimate, not a guarantee"`, model version, and strict `"SHAP (TreeExplainer)"` vs `"rule-based"` attribution badges.
   - Enhanced the Live Evaluation Ledger card with per-hop Hit@1 / Hit@3 / Miss table, rank, lead time (`lead_time_s`), `"demo statistics (small n)"`, and `"Export Eval JSON"` (`"provenance": "lab_generated"`).

4. **Graph Lateral Animation & Responsive Accessibility ([frontend/src/components/NetworkGraph.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/NetworkGraph.jsx), [frontend/src/pages/Dashboard.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/pages/Dashboard.jsx), [frontend/src/index.css](file:///c:/EDI/Sem%203/antitry1/frontend/src/index.css))**:
   - Added `lateral_hop` animated dashed edges connecting `compromised_set` hops (honoring `prefers-reduced-motion: reduce`, cleaned up on unmount with `cancelAnimationFrame`).
   - Upgraded `--text-muted` (`#8d8dab`) and `--text-secondary` (`#b4b4c6`) for WCAG >= 4.5:1 contrast, plus keyboard `:focus-visible` outlines.

5. **Runtime Responsiveness Fixes Caught During Live Playwright Verification**:
   - [backend/app/services/lan_service.py](file:///c:/EDI/Sem%203/antitry1/backend/app/services/lan_service.py): prevented initial empty-registry ARP scans from synchronously blocking Uvicorn's asyncio loop (`lan-initial-scan` background daemon thread).
   - [cybershield_sim/attacker_app/attacker.py](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/attacker_app/attacker.py) & [cybershield_sim/attacker_app/static/index.html](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/attacker_app/static/index.html): fixed multi-target roster pool hydration race (`userCustomizedPool`) and dispatched `/sim/hit` before `/sim/ingest` in campaign ticks for `< 50 ms` endpoint reaction.

6. **Playwright Verification & Screenshots ([tools/s8_playwright_runner.py](file:///c:/EDI/Sem%203/antitry1/tools/s8_playwright_runner.py), [tests/test_s8_ui_and_sync.py](file:///c:/EDI/Sem%203/antitry1/tests/test_s8_ui_and_sync.py))**:
   - Verified zero console/page errors, contrast ratio >= 4.5:1, `prefers-reduced-motion`, zero external CDN URLs, mocked-WS state-to-UI mapping, and live 3-screen sync within 1.0 s across `1920x1080`, `1366x768`, and `390x844` mobile viewports.

## Verification Output Summary
- `python tools\s8_playwright_runner.py --mode mocked` -> `MOCKED_SOCKET_UI_OK` (`exit 0`, saved in `tests/logs/s8/mocked_runner.log`).
- `python tools\s8_playwright_runner.py --mode live` -> `LIVE_3SCREEN_SYNC_OK` (`exit 0`, saved in `tests/logs/s8/live_runner.log`).
- `npm run lint`, `npm run lint:no-leak`, `npm run build` in `frontend/` -> `0 warnings, 0 errors`, clean production bundle.

## Evidence Paths
- `tests/logs/s8/mocked_runner.log`
- `tests/logs/s8/live_runner.log`
- `tests/screenshots/s8_dashboard_1920x1080.png`
- `tests/screenshots/s8_live_incident_1366x768.png`
- `tests/screenshots/s8_endpoint_mobile_390x844.png`
- `tests/screenshots/s8_generator_1366x768.png`

## Limitations
- Playwright verification ran headless Chromium against local HTTP servers on one Windows workstation (`127.0.0.1`), rather than across separate physical LAN monitors.
