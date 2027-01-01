# Profile reference

A profile is a JSON file in `profiles/` (or passed with `-x`). Language profiles (`c`, `php`, `python`, `csharp`,
`asp`) hold the defaults; framework profiles name a parent in `extends` and add to it.

**Merging.** Parents are applied first. Lists are joined, objects are updated (a value of `null` removes a
key), other values are replaced. Keys listed in `"_replace"` replace the parent's value instead of merging.

**Names.** Function names are lower-case except for case-sensitive C symbols. Static calls are written `class::method` with the short class
name (PHP) or as dotted module paths (Python: `subprocess.check_output`). Method rules match the method
name plus a regular expression on the receiver as written (`$this->db`, `cursor`, `Request.Query`).

## Common keys

| Key | Type | Meaning |
|---|---|---|
| `name`, `description` | string | Shown in `--list-profiles` and in the map. |
| `language` | `c` / `php` / `py` / `cs` / `asp` | Language the profile applies to. |
| `extends` | string | Parent profile. |
| `detect` | object | `files` (all must exist), `any` (globs, one must match a path), `content` (`[[glob, regex], …]`, a matching file must contain the regex). |
| `sinks` | object | Function (or `class::method`) → sink category. |
| `sink_methods` | object | Method → `[category, receiver regex]` (classic ASP: a list of such pairs). |
| `new_sinks` | object | Class (short name) → category, for `new X(…)` / `CreateObject("ProgID")`. |
| `sink_args` | object | Category → argument indexes that matter for data flow (others are ignored). |
| `sanitizers` | list | Functions whose result is treated as sanitised (the name is recorded on the flow). |
| `sanitizer_methods` | list | Methods whose result is a sanitised copy of their first argument (`->quote`, `->escape`). |
| `output_escapers` | list | Sanitiser names that make output safe (used for "output without escaping"). |
| `sql_safe` | list | Sanitiser names that make a value safe in SQL text. |
| `sql_ignore_var_regex` | regex | Variables of unknown origin to ignore in SQL text (table names, prefixes). |
| `kill_funcs` | list | Functions whose result carries no data (`isset`, `count`, `hash_equals` …). |
| `guards` | list | Functions that are permission / login / request-forgery checks. |
| `guard_methods` | list | Methods that are checks. |
| `guard_regex` | regex | Names that look like checks (heuristic; empty to switch off). |
| `cap_guards` | object | Check → index of its capability argument (for role labels). |
| `authorization_guards` | object | Custom guard name → `{op, arg, enforce}`. `op` identifies a permission, role, authentication or context test; `arg` is the zero-based name argument. Set `enforce: true` only for helpers known to terminate/throw on denial. |
| `authorization_roles` | list | Explicit role profiles: label, memberships, grants, denies and completeness. An omitted scope uses the application's scope. These are labelled user-supplied profile assumptions. |
| `authorization_entries` | list | Explicit entry requirements selected by exact `file`, `label`, `function`, and optionally `method`. At least one of the first three is required. See [authorization expressions](AUTHORIZATION.md). |
| `cap_prefix_labels` | object | Capability prefix → label (`"a_": "administrator permission"`). |
| `nonce_guard_regex`, `login_guard_regex` | regex | Classify checks as request-forgery checks or login checks. |
| `hook_fire` | object | Function → `action`/`filter` (hook name in argument 0). |
| `hook_fire_methods` | object | Method → `[kind, name argument index, name suffix, receiver regex]`. |
| `hook_add` | object | Function → kind (hook name in argument 0, callback in argument 1). |
| `flow_return_hooks` | list | Hook fire functions whose return value comes from registered filter callbacks, such as WordPress `apply_filters`. Callback return flows are added only for these functions. |
| `flow_mutation_hooks` | object | Hook name → `{receiver_param, methods, category}`. A method name maps to its value argument index; matching calls on the hook callback's receiver parameter are reported as mutation sites, not downstream execution. |
| `store_read`, `store_write` | object | Function → `[kind, key arg]` / `[kind, key arg, value arg]` for stored data (second-order flows). |
| `url_funcs` | list | Functions that build URLs (a sink category of their own). |
| `global_objects` | object | Global variable → class, for type inference (`"$wpdb": "wpdb"`). |
| `subsystems` | list | `[[name, path regex], …]`, first match wins; otherwise the top folder is used. |
| `entry_path_regex` | regex | Files a web server runs directly (if set, only these). |
| `entry_exclude_regex` | regex | Paths never treated as entry points (tests, vendor …). |
| `exit_guard_regex` | regex | Text near the top of a file that stops direct requests (`defined('X') or die`). |
| `controller_class_regex`, `controller_path_regex` | regex | Guessed controllers when no framework module read the routes. |
| `key_functions`, `key_function_regex` | list / regex | Functions listed under tokens and randomness. |
| `key_hooks`, `redirect_hooks` | list | Hooks listed in the bug-class tab. |
| `lanes` | list | Flowcharts: `[[title, description, [[label, anchor], …]], …]`; an anchor is `Class::method`, `function` or `file:path[:line]`. |
| `ref` | object | Links to online API docs: `name`, `function`, `method`, `class`, `hook` URL templates with `{fn}`, `{class}`, `{hook}`; `exclude_regex` for paths that are not documented. |
| `texts` | object | Help texts in the viewer: `sql_hint`, `output_hint`, `redirect_hint`, `magic_hint`, `lanes_hint`, `roles_note`, `sanitiser_caveat`. |
| `hooks_label` | string | Name of the hooks tab ("Hooks", "Events", "Plugin events" …). |
| `notes` | list | Extra lines for "How it was built". |
| `js_endpoint_regex` | regex | Endpoint paths to collect from JavaScript (group 1 is the path). |

## PHP

| Key | Meaning |
|---|---|
| `superglobals`, `store_superglobals` | Request superglobals; superglobals that hold stored data (`$_SESSION`). |
| `request_functions` | Function → label, or `{label, filter_arg, filter_safe, filter_partial, default_arg}` for typed getters (`required_param($n, PARAM_INT)`, `request_var('x', 0)`). |
| `request_methods` | Rules `{label, recv, methods, san, filter_arg, filter_default, filter_methods, filter_safe, filter_partial, default_arg}` for request objects (`$request->input()`, `$this->input->get('x', '', 'int')`). |
| `request_property_regex` | Receiver text for request data read as arrays (`$this->request->get['id']`). |
| `request_param_attr_regex` | Parameter attributes that bind request data (`#[MapQueryParameter]`). |
| `sql_format_methods` | Method → receiver regex for `prepare(format, args…)`-style APIs whose arguments are escaped. |
| `not_callback_arg` | Functions whose string argument is a name check, not a callback (`function_exists`). |
| `include_constants`, `include_vars`, `include_functions` | Values used to evaluate include paths: constant → path, variable → path, function → `arg` / `dir_of_arg` / `trailing` / literal. |
| `include_root_values` | Names in `constants`, `vars`, and `functions` whose literal values start at the application root. These receive its scan-relative prefix for nested applications. Omit string fragments (such as `WPINC`), extensions and function behavior tokens. |
| `php_extensions`, `skip_dirs_regex` | Files to read. |
| `wordpress_api` | Enables WordPress-specific extraction (REST routes, shortcodes, cron, Interactivity API). |
| `loose_compare_regex` | Names near `==` / `!=` that look like tokens. |

## Python

| Key | Meaning |
|---|---|
| `request_attr_regex` | Attribute chains that are request data (`request.args`, `self.request.GET`). |
| `request_getters` | Methods on request data that return it (`get`, `getlist`, `get_json` …). |
| `request_casts` | Getter → sanitiser label. |
| `route_decorator_regex` | Decorators that make a function a route handler (its parameters become request data). |
| `view_param_regex` | First-parameter name that marks a view function (`request`). |
| `untainted_params` | Parameter names never treated as request data. |
| `guard_attr_regex`, `guard_decorator_regex` | Attributes (`is_authenticated`) and decorators (`login_required`) that are checks. |
| `store_subscript_regex` | Objects whose items are stored data (`session`, `cache`). |

## C

C settings use case-sensitive function names and zero-based argument indexes. For one scan, repeat
`-D NAME[=VALUE]` and `-I DIR`; for reusable settings, use `-x c-build.json` with `"language": "c"`.
Include directories are relative to the selected source root. Only retained project files can be
included, so exclusions also apply to headers. `-I` must name a directory inside that root. Bare
`-D NAME` sets `1`; `-D NAME=` sets an empty replacement.
Without `-I`, repeated unambiguous quoted includes can suggest a project header for an angle
include. These links are marked as guesses; weak or ambiguous evidence remains unresolved.

| Key | Meaning |
|---|---|
| `c_defines` | Object-like preprocessor macro → value, for example `{"FEATURE_HTTP": "1"}`. Only the selected configuration is analysed. |
| `c_parse_timeout_seconds` | Optional per-file preprocessing and syntax-parse limit, 1-300 seconds. No time limit applies by default. A timed-out C file is reported as unparsed; function fact extraction runs after this limit. |
| `c_include_dirs` | Ordered project-relative header search directories, for example `["include", "src"]`. |
| `c_entry_functions` | Native startup function names. With none present, non-static functions become library API candidates. |
| `request_functions` | Function → label for returned input, such as `getenv` → `environment`. |
| `c_buffer_sources` | Input function → `{label, buffer_args}` or `{label, variadic_from}` for buffers filled by the call. |
| `c_buffer_transfers` | Copy/format function → `{dest, sources}` or `{dest, variadic_from}` for approximate buffer taint transfer. |
| `c_format_args` | Formatting function → format-string argument index. Only that argument drives the format-string flow. |
| `sinks`, `c_sink_args` | Function → sink category, and function → relevant argument indexes. Unconfigured sinks use all arguments. |

These are source-analysis rules, not ABI declarations or memory-safety proofs. Unknown function-pointer
targets, missing headers and parse failures remain visible in the report's limitations.

C is recognized automatically; no project-specific profile is needed. A checkout without generated
build headers or defines may produce a partial C map; use build-matched `-D` and `-I` values and review
the reported parse gaps. Use `-x` only when reusable advanced settings are helpful. Source trees
with several supported languages produce one map, with each language parsed independently.

## C# / .NET

| Key | Meaning |
|---|---|
| `request_member_regex` | Member chains that are request data (`Request.Query`, `HttpContext.Request.Form`, `Request["x"]`). |
| `request_param_attr_regex` | Parameter attributes that bind request data (`[FromQuery]`, `[FromBody]` …). |
| `store_member_regex` | Members that hold stored data (`Session`, `TempData`, `ViewState`). |
| `controller_base_regex` | Base classes whose public methods receive model-bound request data. |
