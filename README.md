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
| PHP | PHP's own tokenizer (`PhpToken`) | WordPress (core, plugins, themes), Drupal 8–11, Joomla 4–6, Laravel, Symfony, phpBB, plus profiles for CodeIgniter, CakePHP, Yii, Moodle, MediaWiki, PrestaShop, OpenCart, Magento; generic PHP for anything else |
| Python | Python's `ast` module | Flask / Quart, Django and Django REST framework, FastAPI / Starlette; generic Python |
| C# / .NET | built-in lexer and structural parser | ASP.NET Core (MVC, Web API, Razor Pages, minimal APIs, SignalR, gRPC) and ASP.NET Framework (MVC 5, Web API 2, Web Forms, `.ashx`, `.asmx`, WCF); Razor / Web Forms views |
| Classic ASP | built-in VBScript lexer | `.asp` pages and `#include` files |
| JavaScript / TypeScript | pattern scan | DOM sinks, `postMessage`, endpoint paths matched to server routes |

Frameworks are detected automatically; mixed repositories (for example a Django back end with a
JavaScript front end) are mapped together.

## Quick start

```sh
python3 codemap.py path/to/source                      # writes <folder>-code-map.html in the current folder
python3 codemap.py path/to/source -o map.html -n "My app" -V 2.4.1
python3 codemap.py path/to/source -p drupal            # force a profile instead of detecting
python3 codemap.py path/to/source -e tests -e "*/fixtures/*"   # leave paths out
python3 codemap.py --list-profiles
```

Open the HTML file in a browser. It works offline and needs no server.

**Requirements:** Python 3.8 or later (standard library only). For PHP code, `php` 8.0 or later on the
PATH with the tokenizer extension (enabled by default). Node.js is only needed to run the viewer tests.

### Options

| Option | Meaning |
|---|---|
| `-p NAME`, `--profile NAME` | Use a framework profile (repeatable). Default: detected from the source. |
| `--also-detect` | With `-p`, also add profiles that are detected. |
| `-x FILE.json`, `--extra-profile FILE.json` | Merge your own profile on top (extra sinks, sanitisers, checks, include constants …). |
| `-e PATH`, `--exclude PATH` | Leave out a path or glob, relative to the source folder (repeatable). |
| `-o FILE.html` | Output file. |
| `-n NAME`, `-V LABEL` | Project name and release label shown in the map (the release is read from the source where the framework allows). |
| `-q` | Quiet. |

The tool refuses to write a map if an absolute path of the machine it runs on would end up inside it,
and tells you which source files contain it (use `-e` to leave them out).

## The map

* **Flowcharts** – request lifecycles for frameworks that define them (WordPress).
* **Entry points** – every route, controller action, AJAX action, page, handler, hub method, API route …
  found statically, with its handler and its gate: *no login*, *login required*, *permission check*,
  *API token*, *internal*, *direct request*, or *no access rule found* / *guessed* where the tool could not
  tell. An **unauthenticated surface** ranks anonymous entry points by the riskiest call they can reach.
* **Connections** – weighted shortest paths between any two functions, following calls, includes, hooks,
  events, dispatchers (routers calling handlers), callbacks and subclass overrides. Under each path a gate
  box lists the permission, login and request-forgery checks before and after each call.
* **Inputs, checks & sinks** – every request read, check and security-relevant call.
* **Data flows** – inter-procedural flows from request data (and second-order stored data such as session,
  options, cache) to sinks: SQL, commands, code evaluation, deserialisation, files, outbound HTTP, redirects,
  templates, output, headers, LDAP/XPath and more, with the sanitisers seen on the way and the call chain.
* **Bug classes** – object-injection candidates (deserialisation calls and magic methods), SQL built from
  values, output without escaping (with HTML context), loose token comparisons, weak randomness, redirects.
* **Hooks & events**, **Subsystems**, **JavaScript**, **Search**, and **Accuracy & limits** – counts
  cross-checked against an independent text search, known-answer checks for the framework, and exports
  (CSV, JSON, GraphML for Gephi / yEd / Neo4j). The address bar holds a link to whatever panel is open.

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
5. **View** – everything is embedded as JSON in `viewer/template.html`.

### Profiles

A profile (`profiles/*.json`) names what matters for a language or framework: request sources, sinks,
sanitisers, checks, hooks, include constants, subsystems and help texts. Framework profiles extend a
language profile (`php`, `python`, `csharp`, `asp`). You can add your own with `-x my-profile.json` – for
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

* The analysis is static. Calls through variables, reflection and runtime-built names are listed as
  dynamic calls, not followed. Routes, listeners and services added at runtime by extensions, dependency
  injection containers or configuration stored in a database are not known.
* Data flow is approximate: array keys and object properties are not tracked separately, a value assigned
  in a branch is assumed to reach later code, and each function keeps at most 400 flows.
* A sanitiser seen on a flow may not suit the sink (HTML escaping does not make SQL safe).
* Gates are not proof of access: a check may be on another branch; middleware, firewalls, global filters
  and server configuration are applied only where a framework module reads them, and "no access rule found"
  means none was found on the handler itself.
* The C#, classic ASP and JavaScript support is lexer- and pattern-based, not a compiler front end.

The **Accuracy & limits** tab of each map shows the counts behind these numbers for the code you mapped.

## Tests

```sh
python3 tests/run_tests.py          # known-answer tests on the fixtures in tests/fixtures (+ viewer smoke tests if node is installed)
node tests/viewer_smoke.cjs map.html   # load any generated map headlessly and exercise every tab and panel
```

The fixtures are small synthetic applications that contain deliberately unsafe code. They are never run.

## Project layout

```
codemap.py                  command line
codemapper/core.py          pipeline: files, extractors, linking, frameworks, flows, checks, output
codemapper/model.py         language-independent graph and type inference
codemapper/flows.py         inter-procedural data flow
codemapper/includes.py      include/require path evaluation
codemapper/extractors/      Python (ast), C#, classic ASP extractors
codemapper/frameworks/      framework modules (entry points, gates, dispatchers, roles, checks)
engine/php/extract.php      PHP extractor (PHP tokenizer)
profiles/                   language and framework profiles
viewer/template.html        the map viewer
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
