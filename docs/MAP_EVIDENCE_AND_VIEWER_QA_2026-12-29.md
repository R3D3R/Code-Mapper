# Map evidence and viewer QA - 2026-12-29

This check covers the role-path and viewer changes on `dev`, using generated maps from local fixtures and pinned application source. The project applications were read as source data and were not started. Saved receipts and generated HTML remain under ignored `out/ux-qa/2026-12-29/`.
The final hash-bound receipt check passed; see `release-summary.json` in that directory.

## Behavior checked

- Guard placement is reported per returned path as **on this path**, **on another branch**, or **unknown**. A guard's location alone is not an authorization verdict. Exact and guessed edges retain their provenance.
- Manual **reviewed** and **blocked** markers stay separate from computed access results. Review JSON version 2 and local storage require matching source, analyzer, and generated-map SHA-256 fingerprints plus the path identity. The generated-map fingerprint covers the stable packed analysis data, including the effects of external role snapshots and extra profiles; it excludes the calendar generation date. Older maps without it allow in-page triage but cannot import or persist review state.
- SQL and output results show linked input/filter witnesses when present, and explicitly say when none is linked. Numbered local source excerpts and same-key, same-class, or form-declaration references are labeled **unlinked candidates**. They do not prove a sanitizer, allowlist, or guard applies on a path. Excerpts are bounded to 3,000,000 serialized bytes, 10,000 eligible sites, 64 MiB total source reads, 1 MiB per file, and 160 displayed characters per source line; omissions are counted in the map.
- The header stays visible, the bottom-right arrow returns to the top, and a detail drawer closes on an outside click. Exports have their own tab. Code-Mapper-authored UI, code, and documentation use ASCII `-` in place of the em dash; extracted source content is preserved.
- Embedded JSON is streamed across short lines without loading a second full serialized copy for report writing. The self-contained HTML remains usable offline.

## Tests and browser evidence

- `.venv/bin/python tests/run_tests.py`: **407 regression tests and 10 fixture maps passed**.
- `python3 -S tests/run_tests.py`: **407 tests and nine fixture maps passed**, with 67 expected skips for optional C dependencies.
- Python 3.8 grammar parsing passed for **85** Python source and test files. `git diff --check` and an em-dash search across tracked source, viewer, tests, profiles, and documentation passed.
- Offline Chromium rendered the final Flask fixture map's initial, Roles, and Exports views; all **21** UI interaction checks passed, including review persistence, export/import, and rejection of a mismatched map fingerprint. All **seven** real export downloads parsed and their counts matched the map. The map SHA-256 was `52a5a05ca7be213e86a9516f51325c1ee76552557e7d8ccfa700401ac70d1a9f` in all three receipts: `flask-browser-final.json`, `flask-ui-v2/report.json`, and `flask-exports-v2/report.json`.
- An additional pinned Joomla 6.2.2 full-source map, including test directories, contained **7,289 local excerpts with zero omissions** and 709 sites with unlinked related references. The separately recorded framework-matrix scan excludes test directories. The Banner contact output at `administrator/components/com_banners/tmpl/clients/default.php:134` has its exact echo and an unlinked `forms/client.xml:21` declaration. The `ClientsModel.php:191` ordering sink has its exact `->order` lines and unlinked candidates at `ClientsModel.php:40` and `ListModel.php:556,573`. This is source context, not a proven filter or guard chain.
- The Joomla map was **27,024,264 bytes** (SHA-256 `8d3bc6ae23692607e2dc2326e82d561734374bf55878858ca5c04f6f964c86a7`). Its embedded JSON spans **3,268 lines**, with a maximum line length of **8,631 bytes** and no line above 16 KiB. Offline Chromium rendered all three views and downloaded all seven export formats on this exact map. The exported CSV, JSON, and GraphML agreed on **13,485 nodes and 39,515 edges**; the flows CSV parsed **1,404** rows. See `joomla-browser-context.json` and `joomla-exports-context/report.json`.
- A separate offline Chromium check opened the actual Banner row in Bug classes and the ordering row in Inputs, expanded both excerpt panels, and verified the source lines and unlinked labels are visible. Both rows say no input/filter flow witness is linked and leave guards unknown. The hash-bound receipt is `joomla-sink-ui.json`.

## Pinned framework matrix

The 17-project matrix completed **17/17 maps, 17/17 bounded forward/backward role checks, and 17/17 Node viewer checks**. Three harness results were `checked`; 14 were `partial` with their existing source and runtime limitations retained. The slowest scan was Django at **157.818 seconds**; the largest map was Magento at **84,967,389 bytes**. Scans used at most two concurrent processes, a 3 GiB address-space cap, a 300-second timeout, a 128 MiB HTML cap, and a 1 GiB/120-second Node check. The mapper code SHA-256 matched at start and end: `1ced7a0a12ff38f72e1f48163363705423b1560472899da0df0f074fc013fae0`. Exact source commits, requested exclusions, per-project statuses, map hashes, and logs are in `matrix-final/summary.json`, tied to [the pinned source matrix](qa/2026-12-28-frameworks.json). The matrix's Joomla run excludes test directories, unlike the additional full-source map above.

Offline Chromium rendered the **initial, Roles, and Exports views on all 17 exact final matrix maps**. The hash-bound result is `matrix-final/chromium.json`; every browser map hash matches the matrix summary.
The largest matrix map, Magento, has **10,325 embedded JSON lines** with a maximum line length of **8,494 bytes**.

## WordPress and full Moodle

WordPress 7.2 was scanned from `/home/r3d/projects/vuln/targets/wordpress-core/src/wordpress-7.2` **without `-p`**. Automatic framework detection selected WordPress and the bounded scan and role check were `checked` in **60.282 seconds**. The map is **35,714,433 bytes**, SHA-256 `79a9093d9640b69c547b0a194cf7c046d22ba96dcda6b6deed66e5cfdd2fa008`, with **2,674 source excerpts and zero omissions**. Its embedded JSON has **4,328 lines**, maximum **8,530 bytes** per line. Chromium rendered all three views on this exact hash. Real exports produced a parsed **14,270-row nodes CSV** and **22,096-row flows CSV**, matching the loaded map. Receipts are under `large/wordpress/`.

Moodle v5.2.3 was scanned at pinned commit `344232c15336c71b80f9aca8359ce0e0a9f3d116` with the recorded test-directory exclusions. The **47,283 PHP inputs** completed the scan in **237.726 seconds**; the role result remains `partial` because two authorization source/graph limits were reached. The map is **132,130,262 bytes** (SHA-256 `a2f6be86b6ddf55d352bd7bd5e8405f31ee518c37e0832394a4f31f3d3565537`), **2,087,466 bytes below** the 128 MiB cap. It has **9,042 local excerpts and zero omissions**. Its embedded JSON spans **16,071 lines**, maximum **8,370 bytes** per line. Chromium rendered all three views on this exact hash. Real exports produced a parsed **357,614-row nodes CSV** and a **122,397,545-byte graph JSON** with **357,614 nodes and 209,331 edges**. Receipts are under `large/moodle/`. The large-run code hash matched the framework matrix's start/end hash.

## Interpretation limits

The map is a static index and path-search aid. Unknown guard placement or role access stays unknown. Same-name source candidates are search hints, and a filter shown on a flow may not suit its sink. Browser checks cover the listed maps and interactions, not every possible query or deployment configuration.
