# Pinned framework QA - 2026-12-28

This record covers 17 supported frameworks outside WordPress, plus a supplemental Symfony sample. It records bounded source analysis, generated-map checks and selected source controls. It does **not** establish deployed authorization, complete path coverage or readiness to promote `dev` to `main`.

**17 maps** completed generation, forward/backward search smoke checks and viewer checks, with **17 matching Chromium passes**. Moodle did not complete under the fixed budget; its separately reduced scope also timed out. No runtime authorization verification is claimed.

The work stayed on `dev`, above base `7e509d09`; `main` remained at `91d2cfd`. Corrections were made during the campaign. Browser and repeated source checks are tied to the exact final map SHA-256; a result from an earlier map is not carried forward as verified.

Full commits, archive SHA-256 values, source subdirectories, requested exclusions, selected inputs, map hashes, query bounds and saved check details are in [the machine-readable record](qa/2026-12-28-frameworks.json). Source archives, generated maps and complete logs are not bundled in the repository.

## Scope and limits

- Official pinned source archives were read as data. Application code was not run and project dependencies were not installed. Archives were hashed before removal; skipped archive links/special entries are recorded in the JSON.
- Each scan used a **3 GiB address-space limit**, **300-second timeout** and **128 MiB map limit**, with at most **two concurrent scans**. Each Node check had a **1 GiB old-space heap limit** and **120-second timeout**. Address space, Node heap and resident memory are different measurements.
- Tools: Python **3.14.10**, PHP **8.4.28**, Node **22.22.2**, Chromium **158.0.8127.88**. Python 3.8 syntax compatibility was checked; this was not a Python 3.8 runtime campaign.
- Regression validation reported **321 tests and 10 fixtures passed** with C support; the standard-library environment reported **321 tests, 64 skips and 9 fixtures passed**.
- Counts below are inputs actually selected by the mapper, after the chosen subdirectory, requested exclusions and normal scanner rules. They differ from archive inventory counts. Exact requested exclusions are preserved per sample in the JSON; no unrecorded runtime-library exclusion is assumed.

## Results

`checked` means the bounded harness checks completed. `partial` means they completed with recorded gaps or limits. Neither label verifies runtime permissions. A browser pass covers the initial page and Roles panel on the matching map, not every UI interaction. Independent source checks cover only their listed declarations or destinations.

| Framework / pinned project | Selected source inputs | Map MiB | Scan seconds | Harness | Chromium |
| --- | ---: | ---: | ---: | --- | --- |
| [joomla - Joomla 6.2.2](https://github.com/joomla/joomla-cms/tree/c4e28fad1c78313343759b8af2d656706f8ed026) | 3,205 PHP | 22.105 | 39.898 | checked | hash-bound pass |
| [drupal - Drupal 11.4.4](https://github.com/drupal/drupal/tree/1eabaf9ecfc3d2308a12e9146d84bb51bcf0d48b) | 5,347 PHP | 27.049 | 54.822 | partial | hash-bound pass |
| [phpbb - phpBB release-3.3.17](https://github.com/phpbb/phpbb/tree/3508484fdc18cd97eeab229da830055c79fcc59e) | 1,128 PHP, 1 Python | 7.645 | 18.953 | checked | hash-bound pass |
| [moodle - Moodle v5.2.3](https://github.com/moodle/moodle/tree/344232c15336c71b80f9aca8359ce0e0a9f3d116) | 47,283 PHP | - | 300.192 | failed | not verified |
| [mediawiki - MediaWiki 1.45.0](https://github.com/wikimedia/mediawiki/tree/99b4a221a98c0ac1531c3f4e31248562833dbc82) | 3,769 PHP, 1 Python | 35.674 | 86.286 | partial | hash-bound pass |
| [magento - Magento Open Source 2.4.8](https://github.com/magento/magento2/tree/94b8544e82fd84d1443060cddb5481b7fd462de2) | 20,045 PHP | 79.724 | 164.154 | partial | hash-bound pass |
| [prestashop - PrestaShop 9.0.0](https://github.com/PrestaShop/PrestaShop/tree/f9a73d1b8567ba5b921a095b1be62c9a6b872ea8) | 5,929 PHP | 22.397 | 39.998 | partial | hash-bound pass |
| [opencart - OpenCart 4.1.0.3](https://github.com/opencart/opencart/tree/2c4efa4d95d29a510f59037b2a302f8e2a229e4a) | 4,328 PHP, 1 Python | 11.843 | 68.205 | partial | hash-bound pass |
| [laravel - Bagisto v2.5.3](https://github.com/bagisto/bagisto/tree/6e21ae466be86e2517c55890804c9f1608e5a8a2) | 3,227 PHP | 7.067 | 23.464 | partial | hash-bound pass |
| [symfony - wallabag 2.6.17](https://github.com/wallabag/wallabag/tree/c6f3d81c1641331f9c580ffa55edfc6224e521e3) | 249 PHP | 0.975 | 1.719 | checked | hash-bound pass |
| [yii - HumHub v1.19.6](https://github.com/humhub/humhub/tree/52e49dbab8b0bffd2c32f33b68967f446381e1ee) | 6,273 PHP | 9.627 | 22.661 | partial | hash-bound pass |
| [cakephp - MISP v3.0.2](https://github.com/MISP/MISP/tree/316ebb14cc6af5c1dff134f94196f765f4d83c21) | 2,875 PHP, 19 Python | 40.156 | 118.517 | partial | hash-bound pass |
| [codeigniter - Open Source Point of Sale 3.4.1](https://github.com/opensourcepos/opensourcepos/tree/5f395d987b02562092b838073cb2e23a22d2bca4) | 1,339 PHP | 2.307 | 6.780 | partial | hash-bound pass |
| [django - Saleor 3.23.56](https://github.com/saleor/saleor/tree/db84d73a152c7e6f6a38af9ca80217ed0d3b63a4) | 4,432 Python | 32.744 | 165.642 | partial | hash-bound pass |
| [flask - pgAdmin 4 REL-9_11](https://github.com/pgadmin-org/pgadmin4/tree/dc801e362ebde7fe59ecf77eaaab740fe7452cc5) | 1,012 Python | 9.083 | 37.043 | partial | hash-bound pass |
| [aspnet - nopCommerce release-5.00.2](https://github.com/nopSolutions/nopCommerce/tree/733689f62f43d743f73774bcc804962c2535d835) | 4,491 C#/.NET | 18.421 | 39.147 | partial | hash-bound pass |
| [fastapi - Prefect server 3.4.0](https://github.com/PrefectHQ/prefect/tree/c80e444246c8805f1dfb684267e0d88dbfcc8d38) | 347 Python | 1.849 | 8.132 | partial | hash-bound pass |
| [symfony - Sylius v2.1.0](https://github.com/Sylius/Sylius/tree/a5a816f9f1fcb5abd2d42b27801656aa2ae9bf0d) | 2,360 PHP | 3.385 | 6.479 | partial | hash-bound pass |

## Selected semantic checks and remaining gaps

- **joomla / Joomla:** 4/4 embedded known-answer controls matched. Root asset defaults and four embedded known-answer controls were checked; component/item assets, viewing levels and Super User exceptions still require resource and deployment facts.
- **drupal / Drupal:** 2 hash-bound source checks. 5/5 embedded known-answer controls matched. Six installation/profile/recipe role candidates retain names without merged grants or completeness. Selected login/logout/hook controls do not establish active site roles. The absent external KernelEvents constant remains symbolic.
- **phpbb / phpBB:** 1 hash-bound source check. 24 ACL template names are retained; missing explicit SQL IDs do not create grants. User/group assignment, NEVER settings, founder status and forum scope remain unresolved.
- **moodle / Moodle:** No independent source check is claimed for a final map. No completed map under the fixed budget. Full source timed out during linking; the separately reduced scope also timed out later. Neither attempt verifies role paths.
- **mediawiki / MediaWiki:** 1 hash-bound source check. Eight core schema groups are incomplete defaults. Local configuration, hooks, automatic groups and page restrictions can change effective rights; shared * membership is not anonymous-only.
- **magento / Magento Open Source:** 1 hash-bound source check. ACL resource declarations do not establish deployed role grants. Controller dispatch, customer ownership, tokens and custom authorization remain conditional. The initial final-write MemoryError is retained as a failed attempt.
- **prestashop / PrestaShop:** 1 hash-bound source check. Base installer SuperAdmin has 452 literal grants with incomplete default provenance. Alternative fixture datasets are not merged; live employee/shop/module rights are unknown and the role-source budget was reached.
- **opencart / OpenCart:** 2 hash-bound source checks. Literal administrator access/modify seed grants and a mutation guard were checked. Seed data does not establish live group assignment, modified permissions or branch reachability.
- **laravel / Bagisto:** No independent source check is claimed for a final map. Bagisto custom database ACL and middleware/policy aliases do not establish a source-declared role inventory. Generic actors and bounded path searches are not deployed-role verification.
- **symfony / wallabag:** 1 hash-bound source check. Wallabag is a smaller reference application (249 PHP inputs). Four hierarchy roles were checked, but legacy controller/action labels leave /login unmapped; ordered URI access-rule coverage is partial.
- **yii / HumHub:** 2 hash-bound source checks. HumHub custom getAccessRules and ManageUsers/ManageGroups permissions require framework dispatch and deployed group state. The selected anonymous path remains unknown.
- **cakephp / MISP:** Selected source observations were re-queried against the final map. MISP custom role flags and database rights are unresolved. The selected user-view path remains unknown, and the 200,000 authorization-edge limit truncates graph coverage.
- **codeigniter / Open Source Point of Sale:** 2 hash-bound source checks. OSPOS login and per-employee module grants depend on database state and base-controller dispatch. No Shield role catalog is invented from those custom rules.
- **django / Saleor:** Selected source observations were re-queried against the final map. Saleor GraphQLView is mapped, but custom per-resolver GraphQL dispatch is not equivalent to Django URL routing. A bounded no-path result for staff users does not establish inaccessibility or deployed MANAGE_STAFF grants.
- **flask / pgAdmin 4:** 2 hash-bound source checks. pgAdmin user-management routes no longer borrow an unrelated MFA prefix. The custom PgAdminModule default prefix remains unresolved; administrator membership and login/MFA execution are not established.
- **aspnet / nopCommerce:** 1 hash-bound source check. nopCommerce custom CheckPermission/AuthorizeAdmin filters remain unknown for both generic actors. ASP.NET package references alone do not identify a web host; database roles and custom handlers remain unresolved.
- **fastapi / Prefect server:** 3 hash-bound source checks. Only Prefect src/prefect/server is in scope (347 Python inputs). Literal flows routing is checked; optional Basic-auth middleware, dynamic app mounts and runtime dependency enforcement remain unresolved.
- **symfony / Sylius:** 3 hash-bound source checks. 2,360 PHP inputs from reusable bundles and a MicroKernel after 30 explicit test/spec/Behat exclusions. No deployed security configuration or named role inventory is established. Service-controller routing, container-injected role arguments and API Platform XML security remain unresolved.

The Drupal legacy default-role control for “access content” is distinct from the authorization catalog: installation/profile/recipe candidates in that catalog deliberately carry no assumed deployed grants or completeness.

## Retained failures and scope changes

- **Moodle full selected source:** 47,283 PHP inputs; extraction completed after streaming was added, then linking exceeded the fixed timeout at **300.192 seconds**. No HTML map or role-search success is claimed.
- **Moodle separately reduced scope:** excluding `public/lib/google2-service` (31,628 PHP files) and `public/lib/aws-sdk` (2,867) left **12,788 PHP inputs**. It completed extraction, linking, entries and data flow, then timed out during roles/authorization at **300.228 seconds**. No map was produced. Other bundled runtime libraries stayed in scope; this does not replace the full-scope failure.
- **Magento initial attempt:** **20,045 PHP-family inputs**, with **5,754 inputs in singular `Test` directories retained**. It failed with `MemoryError` during the final HTML write after **170.464 seconds**, under the same 3 GiB limit, leaving no successful map. Its record is retained separately from the rerun after chunked report output was added.
- **Sylius scope correction:** the earlier supplemental scan included nested test code because bare exclusion names did not match those directories. The final scan explicitly excludes 30 test/spec/Behat directories and selects **2,360 PHP inputs**. The earlier 3,423-input run is retained separately; its browser result does not verify the final map.
- **Wallabag and Prefect:** wallabag is a smaller reference application, not a large-project benchmark; Prefect is the selected server subtree, not the whole engine repository. Sylius is a separate supplemental Symfony scale sample, with its own scope and result.

## Reading the coverage panel

The **Framework coverage and limitations** panel separates framework detection from role-profile provenance. It groups runtime assumptions, scan gaps, analysis limits, shortened evidence and interpretation notes, while retaining the original messages and locations. A parser gap is not proof of invalid project source. Shortened evidence does not discard extracted conditions; a budget limit does mean incomplete coverage. These notice counts are not vulnerability counts. See [authorization behavior and provenance](AUTHORIZATION.md).

## Reproduction

Use the exact commit archive and verify its SHA-256 from the JSON record. Scan only its recorded subdirectory and pass the recorded exclusions. Then run:

```sh
python3 tests/large_project_check.py path/to/selected/source -p framework --output-dir out/large-check --timeout 300 --check-timeout 120 --memory-mib 3072 --node-heap-mib 1024 --max-map-mib 128
python3 tests/browser_map_check.py out/large-check/map.html --name framework.html
```

The first command must also include that sample’s recorded `-e`, `--exclude-folder` and `--exclude-file` values. Expected bounded failures, absent dependencies, custom policy code and unresolved GraphQL dispatch remain part of the result, rather than reasons to claim complete access coverage.
