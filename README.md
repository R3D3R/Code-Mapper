# Code-Mapper

**Open source · [GNU GPLv3](LICENSE) (`GPL-3.0-only`)**

Code-Mapper turns a source tree into **one self-contained HTML file** that helps a security reviewer find
connections fast: entry points and the access gate in front of each, call paths from an entry point to a
dangerous call, data flows from request data to sinks, and lists of common bug-class candidates.

It **parses** code; it never runs, imports or installs anything from the analysed project. The map uses
paths relative to the analysed folder, so it can be shared and opened with any copy of the same release.

> Use it on code you are allowed to assess. Every result is a lead to verify by reading the code, not a
> finding: the analysis is static and approximate (see [Accuracy and limits](#accuracy-and-limits)).

## What it supports

| Language | Parser | Frameworks with dedicated support |
|---|---|---|
| C | `pycparser` AST + in-process `pcpp` preprocessing | Portable C projects: process/library entry points, project headers and macros, direct calls, known function-pointer targets and approximate input-to-sink flows |
| PHP | PHP's own tokenizer (`PhpToken`) | WordPress (core, plugins, themes), Drupal 8–11, Joomla 4–6, Laravel, Symfony, phpBB, plus profiles for CodeIgniter, CakePHP, Yii, Moodle, MediaWiki, PrestaShop, OpenCart, Magento; generic PHP for anything else |
| Python | Python's `ast` module | Flask / Quart, Django and Django REST framework, FastAPI / Starlette; generic Python |
| C# / .NET | built-in lexer and structural parser | ASP.NET Core (MVC, Web API, Razor Pages, minimal APIs, SignalR, gRPC) and ASP.NET Framework (MVC 5, Web API 2, Web Forms, `.ashx`, `.asmx`, WCF); Razor / Web Forms views |
| Classic ASP | built-in VBScript lexer | `.asp` pages and `#include` files |
| JavaScript / TypeScript | pattern scan | DOM sinks, `postMessage`, endpoint paths matched to server routes |

Supported languages are detected independently and combined into one map, including mixed C, PHP,
Python and JavaScript trees. Framework profiles add specialized rules when detected; a profile is
not needed to recognize a language.

Source folders are scanned recursively by default. No extra flag is needed to read their subfolders;
excluded folders and built-in skips such as `.git/` and `node_modules/` are omitted.

## Quick start

```sh
python3 codemap.py path/to/source                      # writes <folder>-code-map.html in the current folder
python3 codemap.py path/to/source -o map.html -n "My app" -V 2.4.1
python3 codemap.py path/to/source -p PROFILE           # choose a profile shown by --list-profiles
python3 codemap.py path/to/source -e tests -e "*/fixtures/*"   # leave paths out
python3 codemap.py path/to/source -eF tests cache -ef config.php "*.min.js"
python3 codemap.py --list-profiles
```

Open the HTML file in a browser. It works offline and needs no server.

The Code-Mapper folder and the source folder being analysed are separate. Run the commands above
from the Code-Mapper folder, or use the full path to `codemap.py` from any working directory:

```sh
python3 /path/to/Code-Mapper/codemap.py /path/to/unpacked-release/source -o map.html
```

The selected folder and its subfolders are read recursively. File paths and exclusion patterns start
at the selected folder (for example, `source/cache` when the application is inside `source/`). Relative
source and output arguments are resolved from your current working directory; profiles, extractors,
and the viewer are loaded from the Code-Mapper installation.

Applications nested inside wrapper folders are detected using the same profile rules as applications
at the selected root. Entry-point URLs remain relative to the application, while source links keep
the full path relative to the selected folder.

**Requirements:** Python 3.8 or later. C analysis needs the optional packages in `requirements-c.txt`;
the other Python-based extractors use the standard library. For PHP code, `php` 8.0 or later on the
PATH with the tokenizer extension (enabled by default). Node.js is only needed to run the viewer tests.

### C projects

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-c.txt
.venv/bin/python codemap.py path/to/c-project -o c-map.html
```

C files (`.c`, `.h`) are detected automatically; `-p c` selects the same base profile explicitly.
The parser uses [pycparser](https://github.com/eliben/pycparser) and the
[pcpp preprocessor](https://ned14.github.io/pcpp/preprocessor.html). It reads retained project headers
and expands macros without running compilers, build scripts or the project itself. Standard-library
headers use minimal parser shims. Large C scans use two worker processes by default; `--c-workers 1`
runs sequentially, and `--c-workers 2` through `4` process C translation units in parallel.
Remaining standalone headers are parsed sequentially. The C stage shows separate phase progress
bars and a rough ETA; it marks pauses when the bounded result spool delays new submissions.
No C file is skipped for taking too long by default. If you explicitly set `c_parse_timeout_seconds`
in an extra profile (1-300 seconds), timed-out files are marked unparsed in the map. Unsupported
syntax and missing headers are also reported there.

For a build whose values you know, repeat `-D NAME[=VALUE]` for compiler defines and `-I DIR` for
header directories inside the selected source root. Bare `-D NAME` sets the value to `1`; `-D NAME=`
sets an empty replacement:

```sh
.venv/bin/python codemap.py path/to/c-project -I include -I src -D FEATURE_HTTP=1 -o c-map.html
```

For reusable build settings, the same values can be supplied through an extra profile:

```json
{
  "language": "c",
  "c_defines": {"FEATURE_HTTP": "1"},
  "c_include_dirs": ["include", "src"]
}
```

```sh
.venv/bin/python codemap.py path/to/c-project -x c-build.json -o c-map.html
```

Only the selected preprocessor configuration is mapped. `main` and common native startup functions
are process entries; a library with no startup function lists externally visible functions as API
candidates. Their caller privileges are not inferred. Function pointers are followed when their
targets can be resolved statically; unresolved indirect calls remain visible for review.
If several C definitions match a call, Connections shows the alternatives, but automatic data-flow
chains omit that call and its return value until the intended build sources are selected.
Header functions expanded differently by source-file macros keep separate definitions and translation-unit
labels in the viewer and exports.

In a mixed-language map, calls that cross a language boundary are not linked unless their bridge can
be established from source.

An unconfigured C checkout can lack generated headers and the compiler's defines. The generic scan
still creates a map and lists C parse gaps in **Accuracy & limits**. For a particular build, pass its
known defines and header directories with `-D` and `-I`; use `-x` when you want to reuse those
settings. The analyzer does not silently choose the host machine's ABI for the source being mapped.

In a terminal, Code-Mapper redraws a live progress bar for C translation units and standalone
headers. Other stages show an activity indicator. Redirected output uses brief milestones instead.
The percentage tracks completed parse attempts; the separate coverage count shows files whose C
facts were extracted. The opening lines show the supplied flags, with `-D` values hidden.

### Options

| Option | Meaning |
|---|---|
| `-p NAME`, `--profile NAME` | Use a framework profile (repeatable). Default: detected from the source. |
| `--also-detect` | With `-p`, also add profiles that are detected. |
| `-x FILE.json`, `--extra-profile FILE.json` | Merge your own profile on top (extra sinks, sanitisers, checks, include constants …). |
| `--roles FILE.json` | Load a reviewed permission snapshot for role-aware searches; replaces matching roles within their application scope. |
| `--c-workers N` | C translation-unit parser processes (1-4); large scans default to 2, small scans to 1. Remaining headers are sequential. |
| `-D NAME[=VALUE]`, `-I DIR` | Repeatable C defines and source-root-relative header directories for the intended build. Bare `-D NAME` sets `1`. |
| `-e PATH`, `--exclude PATH` | Leave out a path or glob, relative to the source folder (repeatable). |
| `-eF FOLDER [FOLDER ...]`, `--exclude-folder` | Leave out matching folders and their contents. Accepts multiple paths or globs; repeatable. |
| `-ef FILE [FILE ...]`, `--exclude-file` | Leave out matching files. Accepts multiple paths or globs; repeatable. |
| `-o FILE.html` | Output file. |
| `-n NAME`, `-V LABEL` | Project name and release label shown in the map (the release is read from the source where the framework allows). |
| `-q` | Quiet. |
| `-v`, `--verbose` | Print all accuracy checks after the scan; the default terminal summary is compact. |

The tool refuses to write a map if an absolute path of the machine it runs on would end up inside it,
and tells you which source files contain it (use `-e` to leave them out).

### Excluding folders and files

The original `-e` accepts either folders or files, one path per flag. Repeat it for multiple exclusions:

```sh
python3 codemap.py path/to/source -e tests -e cache -e config.php
```

Use `-eF` for folders and `-ef` for files when you want to distinguish them. Each accepts several
paths after one flag, and you can repeat or combine all three flags:

```sh
python3 codemap.py path/to/source -eF tests cache -eF "*/fixtures" -ef config.php "*.min.js"
```

Put the source folder before these multi-value flags. Paths and glob patterns are relative to that
source folder, not the Code-Mapper folder. Quote globs so your shell passes them to Code-Mapper.
The new flags also accept absolute paths inside the source folder; paths outside it are rejected.
Folder exclusions skip the whole subtree; file exclusions never exclude a directory with the same name.

## The map

* **Flowcharts** – request lifecycles for frameworks that define them (WordPress).
* **Entry points** – routes and candidate handlers found statically, with access and dispatch confidence
  shown separately. Dynamic action names and missing handlers carry an unresolved marker. The
  **potential unauthenticated surface** ranks mapped reach from public and uncertain entry candidates;
  an unresolved dispatch is not confirmed anonymous reachability.
* **Connections** – weighted shortest paths between any two functions, following calls, includes, hooks,
  events, dispatchers (routers calling handlers), callbacks and subclass overrides. Paths mark unresolved
  call sites in their functions, while the gate box shows entry access and checks seen along the path.
* **Roles & paths** – select roles to search forward to functions or security-relevant calls, or select a
  destination and search backward to entry points and roles. Paths show enforced requirements, source
  evidence, role provenance, guard placement, and unresolved conditions. Multiple roles can be combined
  within one application. Manual reviewed/blocked markers are separate from access results and can be
  exported or imported. See [role-aware analysis](docs/AUTHORIZATION.md) for framework coverage and snapshots.
* **Inputs, checks & sinks** – every request read, check and security-relevant call.
* **Data flows** – inter-procedural flows from request data (and second-order stored data such as session,
  options, cache) to sinks: SQL, commands, code evaluation, deserialisation, files, outbound HTTP, redirects,
  templates, output, headers, LDAP/XPath and more, with the sanitisers seen on the way and the call chain.
  Registered WordPress filter returns can carry values into later sinks; configured query mutation hooks
  are labeled as mutation sites, not SQL execution.
* **Bug classes** – object-injection candidates (deserialisation calls and magic methods), SQL built from
  values, output without escaping (with HTML context), loose token comparisons, weak randomness, redirects.
  Flagged SQL/output sites show linked flow witnesses when found, nearby numbered source lines, and
  explicitly unlinked related source candidates to help inspect filters and allowlists.
* **Hooks & events**, **Subsystems**, **JavaScript**, and **Search** – navigate and search the extracted
  facts. Search includes include/require expressions and unresolved call observations by expression,
  reason and source location. Candidate lists add no traversable edges; some targets may have separate
  static edges with their own confidence labels.
* **Accuracy & limits** – counts cross-checked against an independent text search, known-answer checks,
  and explicit coverage limits.
* **Exports** – role profiles, nodes, edges, flows, JSON graph, GraphML, and manual path reviews. Export
  files can be inspected with other tools; the HTML map remains self-contained.

The menu stays visible while scrolling, and the bottom-right arrow returns to the top. The address bar
holds a link to the open panel.

## How it works

1. **Extract** – one extractor per language reads each file into the same fact format: classes, functions,
   calls, includes/imports, request sources, checks, sinks, hooks, and a per-function data-flow summary
   (argument taint at each call, taint of returned values, sinks reached).
2. **Link** – calls are resolved to definitions (namespaces and imports, `$this`/`self`, parent classes and
   traits, inferred receiver types); includes are resolved by evaluating their path expressions; hooks and
   events link the code that fires them to the callbacks registered on them.
3. **Frameworks** – a framework module reads the framework's own registrations and configuration
   (routing YAML, `urls.py`, route files, attributes, plugin manifests …) to list entry points and their gates,
   and adds dispatcher edges from the framework's router to the handlers.
4. **Flows** – parameter summaries are combined across calls and hooks to follow each source to its sinks.
5. **Authorization** – framework adapters collect scoped roles and entry requirements; branch analysis
   attaches conditions to individual call sites. Bounded searches retain alternate paths and explicit unknowns.
6. **View** – the data and search engine are embedded in one offline HTML file. JSON records are split
   across searchable lines while the report is written in bounded chunks.

### Profiles

A profile (`profiles/*.json`) names what matters for a language or framework: request sources, sinks,
sanitisers, checks, hooks, include constants, subsystems and help texts. Framework profiles extend a
language profile (`c`, `php`, `python`, `csharp`, `asp`). You can add your own with `-x my-profile.json` – for
example the helper functions of an in-house framework:

```json
{
  "language": "php",
  "sinks": {"legacy_db_query": "Raw SQL call"},
  "sanitizers": ["legacy_escape"],
  "guards": ["require_admin_session"],
  "include_constants": {"APP_ROOT": ""}
}
```

See [docs/PROFILES.md](docs/PROFILES.md) for every key, and
[codemapper/frameworks/__init__.py](codemapper/frameworks/__init__.py) for writing a framework module.

## Accuracy and limits

* Role results describe static paths under the selected facts. Defaults, application declarations and
  supplied deployment snapshots are labelled separately. Custom policies, ownership, tenant state,
  dynamic middleware and uncertain call targets can leave paths conditional or unknown. A missing
  path does not prove inaccessibility, and a call path does not prove control of a sink argument.

* If multiple independent applications use the same language in the selected tree, Code-Mapper stops
  and lists their roots. Scan each application separately or exclude the others; their route settings
  and symbols cannot safely be combined in one analysis. Supporting libraries remain part of the scan.
* The analysis is static. Unresolved or ambiguous calls are recorded by source line across C, PHP, Python,
  C# and classic ASP, with a bounded list of possible targets where available. JavaScript and TypeScript
  have sink scanning, not function-level call observations. Known C function-pointer targets can be followed.
  Routes, listeners and services added at runtime by extensions, dependency
  injection containers or configuration stored in a database are not known.
* PHP include paths use literals, known constants, configured helpers and simple local assignments.
  Conditional or partially known paths can have several guessed targets; unknown alternatives stay
  visible without a graph edge. Data flows track input used as the include path. Execution effects and
  return values of included files are not inferred.
* Data flow is approximate: array keys and object properties are not tracked separately, a value assigned
  in a branch is assumed to reach later code, and each function keeps at most 400 flows.
  WordPress query mutations through `pre_get_posts` and `$query->set()` are reported as mutation sites;
  direct `query_vars` property writes are not yet extracted. A mutation site does not prove a later SQL call.
  Filter-return analysis keeps the original argument as a possible path when runtime callback registration
  is uncertain, so inspect the registered callback before concluding that a value is unsanitised.
* A sanitiser seen on a flow may not suit the sink (HTML escaping does not make SQL safe).
* Gates are not proof of access: a check may be on another branch; middleware, firewalls, global filters
  and server configuration are applied only where a framework module reads them, and "no access rule found"
  means none was found on the handler itself.
* The C#, classic ASP and JavaScript support is lexer- and pattern-based, not a compiler front end.
* C support targets portable C, not C++. Compiler extensions, unavailable platform types and missing
  build configuration can leave translation units unparsed; inspect **Accuracy & limits**. Pointer
  aliases and writes, heap objects, buffer bounds and object lifetimes are approximate or unmodeled.
  A memory-copy call or an input-to-sink chain is a review candidate, not proof of memory corruption.

The **Accuracy & limits** tab of each map shows the counts behind these numbers for the code you mapped.

## Tests

Development and testing take place on `dev`; `main` holds the stable release. Before promoting
an analyzer or viewer change, run the regression suite and generate and open a map of a representative
large project. Small fixtures alone do not catch output-size or browser-memory regressions.

```sh
python3 tests/run_tests.py          # known-answer tests on the fixtures in tests/fixtures (+ viewer smoke tests if node is installed)
.venv/bin/python tests/run_tests.py  # also runs the C fixtures with requirements-c.txt installed
node tests/viewer_smoke.cjs map.html   # load any generated map headlessly and exercise every tab and panel
python3 tests/large_project_check.py path/to/source -p framework --output-dir out/large-check --timeout 300
python3 tests/browser_map_check.py out/large-check/map.html  # optional installed Chromium check
python3 tests/browser_export_check.py out/large-check/map.html --output-dir out/export-check  # optional Chromium + Python websockets
python3 tests/browser_table_layout_check.py out/large-check/map.html --report out/table-layout.json  # optional Chromium table geometry check
```

The fixtures are small synthetic applications that contain deliberately unsafe code. They are never run.
See [map evidence and viewer QA](docs/MAP_EVIDENCE_AND_VIEWER_QA_2026-12-29.md) for the bounded pinned-project checks and export receipts.
The large-project harness limits scanner memory, elapsed time and map size; it exercises both role-search
directions and saves separate scan, search and viewer reports. Its exit codes are `0` for completed
checks, `2` for partial coverage, and `1` for failure. Passing smoke checks does not verify application
authorization semantics. See [the release gate](docs/RELEASE_GATE_2026-12-29.md),
[the regression QA](docs/QA_REGRESSIONS_2026-12-29.md), and
[the pinned framework test matrix](docs/LARGE_PROJECT_QA.md) for source versions, observations
and remaining gaps. Development work is tested on `dev` before promotion to `main`.

## Project layout

```
codemap.py                  command line
codemapper/core.py          pipeline: files, extractors, linking, frameworks, flows, checks, output
codemapper/model.py         language-independent graph and type inference
codemapper/flows.py         inter-procedural data flow
codemapper/authorization.py scoped roles, snapshots and authorization graph assembly
codemapper/authorization_wire.py shared authorization records for compact HTML output
codemapper/role_adapters.py framework role declarations and entry requirements
codemapper/auth_guards.py   branch-aware authorization conditions
codemapper/includes.py      include/require path evaluation
codemapper/extractors/      C, Python (ast), C#, classic ASP extractors
codemapper/frameworks/      framework modules (entry points, gates, dispatchers, roles, checks)
engine/php/extract.php      PHP extractor (PHP tokenizer)
profiles/                   language and framework profiles
viewer/template.html        the map viewer
viewer/authorization.js      offline role evaluation and forward/backward search
tests/                      fixtures, known-answer tests, viewer smoke test
```

## License

Copyright (c) 2026 R3D3R.

Code-Mapper is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License, version 3 only, as published by the Free Software Foundation
(`GPL-3.0-only`). See [LICENSE](LICENSE) for the full terms.

Anyone may use, study, modify, and share the tool, including for commercial work. Selling copies
is permitted. When distributing Code-Mapper or modified versions, preserve the required notices,
license the covered work under GPLv3, and provide the corresponding source as required by the license.
Private modifications do not have to be published.

Code-Mapper is distributed without any warranty, including the implied warranties of
merchantability or fitness for a particular purpose. See [LICENSE](LICENSE) for details.
