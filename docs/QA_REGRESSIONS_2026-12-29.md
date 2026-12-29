# Regression QA — 2026-12-29

This record covers the fixes on `dev` after the 2026-12-28 framework review. It separates successful map generation and viewer checks from authorization coverage. The prior [pinned framework review](LARGE_PROJECT_QA.md) remains a historical record of its original results.

## Fixes exercised

- Route discovery now excludes comments, unreachable registrations and unmounted routers in the affected ASP.NET, Django, Flask, FastAPI and Laravel cases. ASP.NET verb and template pairing and inline handler uncertainty have explicit regressions.
- PHP include resolution retains physical absolute paths, skips false `define` calls in comments and methods, and recognizes mixed-case `define()`, lowercase constant names and scoped global `const` paths. Call-site data flows and case-sensitive Python/C# imports have separate exact and false-edge controls.
- C switch flow, non-finite profile values, regular-file selection, CLI failure status and streamed report writes have regressions. Large reports preserve normal file permissions and can update an existing writable report in a directory that disallows new files.
- Role search retains longer permitted paths when shorter denied candidates exist, compares supplied array facts by value, and keeps unknown ASP.NET policy requirements unknown. The viewer avoids executing project-supplied route regexes and streams graph exports in bounded chunks.
- Projects above 120,000 function and file bodies skip source guard analysis. Entry, edge and direct sink requirements remain **unknown** under that limit. The map names the limit; it does not mark unexamined paths as allowed.

## Bounds and interpretation

Pinned source archives were analyzed as data. Application code and dependencies were not executed. The framework matrix uses a 3 GiB scanner address-space limit, 300-second scan timeout, 128 MiB HTML limit, at most two concurrent scans, and a 1 GiB Node old-space heap with a 120-second viewer/search timeout. Offline Chromium checks open the initial page and Roles panel of each exact map hash. Neither a passing browser check nor a static role path verifies deployed permissions or control of a sink argument.

The machine-readable [regression record](qa/2026-12-29-regression.json) lists source commits, archive hashes, requested exclusions, map hashes, check outcomes and bounded limits. Generated source copies, maps and full logs remain in the local ignored `out/regression-qa/2026-12-29/` directory.

## Regression gates

- `.venv/bin/python tests/run_tests.py`: **379 tests and 10 fixture maps passed**, including C extraction, authorization searches, export parity and viewer smoke checks.
- `python3 -S tests/run_tests.py`: **379 tests and 9 fixture maps passed**, with 67 expected skips where optional C parsing dependencies are absent.
- Python 3.8 syntax parsing passed for 78 Python source and test files. `git diff --check` passed.
- Local tools: Python 3.14.10, PHP 8.4.28, Node 22.22.2 and Chromium 158.0.8127.88. Python 3.8 syntax compatibility is not a Python 3.8 runtime test.

## Pinned framework matrix

All 17 selected samples outside WordPress and Moodle completed map generation, forward/backward role-search checks and Node viewer checks. Offline Chromium rendered the initial page and Roles panel on each matching map hash. `partial` records a specific static-analysis or deployment gap; it is not a failed scan or a verified authorization result.

| Framework / pinned project | Scan seconds | Map MiB | Harness | Chromium |
| --- | ---: | ---: | --- | --- |
| aspnet / nopCommerce release-5.00.2 | 30.1 | 18.4 | partial | pass |
| cakephp / MISP v3.0.2 | 64.8 | 40.2 | partial | pass |
| codeigniter / Open Source Point of Sale 3.4.1 | 5.4 | 2.3 | partial | pass |
| django / Saleor 3.23.56 | 156.5 | 32.2 | partial | pass |
| drupal / Drupal 11.4.4 | 48.8 | 27.1 | partial | pass |
| fastapi / Prefect server 3.4.0 | 8.1 | 1.7 | partial | pass |
| flask / pgAdmin 4 REL-9_11 | 33.5 | 8.7 | partial | pass |
| joomla / Joomla 6.2.2 | 34.5 | 22.1 | checked | pass |
| laravel / Bagisto v2.5.3 | 24.3 | 7.1 | partial | pass |
| magento / Magento Open Source 2.4.8 | 145.0 | 79.7 | partial | pass |
| mediawiki / MediaWiki 1.45.0 | 71.0 | 35.7 | partial | pass |
| opencart / OpenCart 4.1.0.3 | 62.1 | 11.8 | partial | pass |
| phpbb / phpBB release-3.3.17 | 18.2 | 7.7 | checked | pass |
| prestashop / PrestaShop 9.0.0 | 37.7 | 22.4 | partial | pass |
| symfony / wallabag 2.6.17 | 1.6 | 1.0 | checked | pass |
| symfony / Sylius v2.1.0 | 6.6 | 3.4 | partial | pass |
| yii / HumHub v1.19.6 | 20.9 | 9.6 | partial | pass |

## WordPress, full Moodle and C

| Source | Selected inputs | Scan seconds | Map MiB | Harness | Chromium |
| --- | ---: | ---: | ---: | --- | --- |
| WordPress 7.2 local source, auto-detected without `-p` | 1,684 PHP | 61.3 | 33.1 | checked | pass |
| Moodle v5.2.3, full selected source | 47,283 PHP | 236.8 | 123.1 | partial | pass |
| Fedora kernel 7.2.13 scripts | 123 C/header, 98 Python | 9.9 | 1.2 | partial | pass |

The WordPress scan used the parent `wordpress-7.2` extraction directory and detected `wordpress` automatically. It found 798 entry points. The Moodle scan used the pinned full archive with only the recorded test-directory exclusions. It produced 41,638 entry points and completed viewer checks under the same 3 GiB/300-second scan and 1 GiB Node bounds. Before the guard budget was added, full Moodle ran out of memory during authorization even with a separate 4 GiB limit; those failed attempts remain in the local QA output.

Moodle has 357,614 function and file bodies, above the 120,000-body source-guard budget, and its authorization graph reached the 200,000-edge limit. Forward and backward searches run, but guard-dependent path status is explicitly **unknown**. Its role declaration scan also reaches a retained-source budget; archetype grants do not establish live assignments or context-specific rights. The kernel scripts sample has no declared application roles, so its role result is `partial` despite a successful C/Python map. These results do not close authorization coverage for either source.

The local WordPress and kernel source trees are identified by deterministic SHA-256 values in the JSON record. Each tree hash covers sorted regular-file relative names, sizes and bytes; symlinks and special entries are skipped. The archive-backed framework samples use pinned source commits and verified archive SHA-256 values.
