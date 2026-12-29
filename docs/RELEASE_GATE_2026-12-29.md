# Main release gate - 2026-12-29

This gate checks the role-path work on `dev` against pinned application sources and real offline browser exports. Generated maps, query receipts, and download hashes are retained locally under ignored `out/release-gate/2026-12-29/`; the earlier [regression QA](QA_REGRESSIONS_2026-12-29.md) remains the original baseline. Application code and dependencies were not executed. A static path result does not establish a deployed user's effective permissions.

**Decision:** passed for promotion to `main` within the static-analysis bounds below. The 14 partial framework results remain documented limits, not verified authorization outcomes.

## Source-backed corrections

| Source | Original result | Corrected bounded result |
| --- | --- | --- |
| Joomla 6.2.2 `com_associations.checkin` | Registered and root Administrator could appear allowed at an administrator task. | The entry includes backend `core.login.admin` and an unresolved effective component `core.manage` check. Registered and Administrator are unknown; anonymous is denied in both search directions. |
| phpBB 3.3.17 registration | Anonymous was denied and authenticated was allowed. | `ucp.php?mode=register` requires a guest and runtime registration configuration: anonymous unknown, authenticated denied in both directions. |
| phpBB activate, resend, confirm | Guest-facing global modes were labelled login-only. | The source dispatches them before the logged-in UCP module branch. Both builtin profiles remain unknown, rather than receiving a false denial or allowance. |
| Symfony / wallabag 2.6.17 `/users/new` | A guessed action had no registered route; 130 entry requirements were unknown. | The retained bundle and annotation import establish the route. The declared super admin profile is allowed, anonymous denied, and the incomplete user profile unknown in bounded forward and backward searches. Method-specific access rules and ambiguous bundle names have conservative controls. |
| FastAPI / Prefect 3.4.0 | The map had 38 entries and omitted real API router handlers. | The source-backed factory mount recovers all 177 literal path-operation handlers, with unresolved outer mount prefix and dynamic dependency conditions retained as unknown. An unused factory does not expose a route. |
| Django / Saleor 3.23.56 | Role evidence paired a handler file with the URL registration line. | The rebuilt map cites each URL registration and handler declaration at their actual source locations. |

The saved local receipts `out/release-gate/2026-12-29/{cms,php,other}.json` include exact source lines, before/after map hashes, selected entry IDs, edge provenance, and per-direction role statuses. These generated receipts are ignored by Git; the claims above are reproducible from the pinned sources in the regression QA record.

## Tests and browser checks

- `.venv/bin/python tests/run_tests.py`: 392 regression tests and 10 fixture maps passed.
- `python3 -S tests/run_tests.py`: 392 tests and nine fixture maps passed, with 67 expected skips where optional C parsing packages are unavailable.
- Python 3.8 grammar parsing passed for 80 Python source and test files; `git diff --check` passed.
- Offline Chromium rendered the final Joomla, phpBB, wallabag, and Prefect maps' initial and Roles views on the matching map hashes. It also rendered both views on all 17 exact final matrix maps. Hash-bound local receipts are `out/release-gate/2026-12-29/browser_final_maps.json` and `out/release-gate/2026-12-29/matrix-final/chromium.json`.
- A real Chromium Export click downloaded WordPress nodes CSV: 2,488,194 bytes, 14,270 parsed rows, matching the map's 14,270 functions. A separate Export click downloaded full Moodle graph JSON: 122,397,545 bytes, 357,614 parsed nodes and 209,331 edges; the node count matches the map. The download SHA-256 values are in the local `out/release-gate/2026-12-29/browser_exports.json` receipt. Viewer/export code did not change during this gate.
- Download SHA-256: WordPress CSV `1c581792c19e3aeb927b6311a711db6ae926d1dd3a60f1c6a49090a38af789da`; Moodle JSON `262833821cef26bf7bf70daf96ed0b17f78d2ca930038f3a39027dc373f762f2`.
- The final pinned 17-project matrix completed: 17/17 maps, 17/17 bounded role-search checks and 17/17 Node viewer checks. Three role results were `checked`; 14 were `partial` with explicit limitations. The scanner SHA-256 matched at start and end: `34821948f5782a58dca76dccfeb6788faea5bb0ebdc35d12ae79b8f63323ec8c`. Scans used at most two concurrent processes, 3 GiB address space, 300 seconds, a 128 MiB HTML cap, and a 1 GiB Node heap with a 120-second check limit. The machine-readable local summary is `out/release-gate/2026-12-29/matrix-final/summary.json`.

| Browser-checked map | SHA-256 |
| --- | --- |
| Joomla corrected | `6855abcd96dd18681ddd14dab2b95202cb09e81fddaf4d8728d2cdb93fe7f76a` |
| phpBB corrected | `844f210ea398ad72bb1fd376c486851d4063d3d2de9363d96a040bf73c80ddd7` |
| wallabag corrected | `e34ba41520f661203b91be958685f71b7045d68e926bbf96326cefac0c597d1c` |
| Prefect corrected | `cbb0217bfbeb554c68e564a5e704f6dea859566bbfc028c4abd829c259ee2b42` |
| WordPress export | `88175d15793c81e16c8c13114801b6f59ab5321371ed15af2bd07a52d82f1b63` |
| full Moodle export | `38c4ac12559020103c795769bc7c5fb3fed349e3983a5475028ad96ce94e629f` |

## Interpretation limits

These are selected, entry-scoped static controls. Unknown remains unknown for deployed role assignments, PHP runtime configuration, dynamic dependencies, middleware, asset-specific permissions, and source paths outside the modeled graph. Full Moodle reached the 120,000-body guard-analysis budget and 200,000-edge graph cap, so its sampled course capability path remains unknown. The [authorization guide](AUTHORIZATION.md) describes the search semantics and framework coverage.
