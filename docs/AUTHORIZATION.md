# Role-aware paths

The **Roles & paths** tab evaluates source paths under selected role facts. Choose the application
scope, select one or more compatible roles, and search forward. Select a function or security-call
location to search backward to its entry points and matching role profiles. The ordinary Connections
tab remains available for navigating the unfiltered code graph.

A function destination means reaching its entry. Select a specific operation line to also evaluate
checks inside that function. Backward comparison evaluates each listed profile individually; select
multiple roles and disable individual comparison to evaluate a combined actor.

Roles are permission sets, not a privilege ranking. Applications are namespaced so an `editor` role
from one framework cannot authorize an entry in another. Anonymous and authenticated identities
cannot be combined into the same actor. A combined actor keeps explicit permission denials.

## Reading a result

* **Supported under supplied facts** means the extracted conditions evaluated true for this path. It
  is a static candidate, not runtime verification or a vulnerability finding.
* **Denied on this path** identifies an extracted condition that evaluates false. Other paths can
  still exist.
* **Conditional** means a resource or environment fact, such as ownership, remains unspecified.
* **Unknown** means an authorization rule, role grant or graph target cannot be established.

Each result retains its specific entry registration, individual call sites and evidence locations.
Checks before a call are not automatically enforced checks: discarded Boolean results and later
checks do not protect earlier operations. Recognized branch and early-denial patterns contribute
conditions; ambiguous same-line ordering and unsupported control flow remain unknown.

The path drawer labels a recorded guard as **on this path**, **on another branch**, or **unknown**.
Another branch is shown only when the extracted branch relationship proves it; an absent guard alone
does not prove that relationship. A guard on a path is evidence of its location, not proof that it
enforces authorization. The result also labels exact and guessed edges and places the mapped input,
filters, and guards beside relevant sink details. A listed filter is not a safety verdict.
Flagged SQL and output rows may include bounded, numbered source lines and related declarations.
Related references are unlinked search candidates, not proven filtering or authorization on that path.

**Reviewed** and **blocked** are manual triage markers, separate from the computed access status.
They persist locally when browser storage is available and can be exported or imported from the
Exports tab. Saved records are tied to source, analyzer, and generated-map fingerprints plus the path's
entry, destination, and ordered edge/call-site identity. A changed map cannot silently inherit an
older review. If storage is unavailable, the in-page markers and explicit export still work.

Role paths and input-flow witnesses are separate. Reaching a file-write function does not establish
control of its filename or contents. The existing Data flows tab shows the extracted input-to-sink
evidence. Multi-request state transitions are not inferred merely from role reachability.

## Framework adapters

Graph exports label entry registrations as `entry_registrations` (formerly the misleading
`entry_roles` column). Actual user-role profiles are exported separately in `roles.json`.

Every named framework profile has an authorization adapter. Coverage is static and version-sensitive;
the map lists the declarations found and the unresolved parts for the selected application.

| Framework | Sources and requirements inspected |
|---|---|
| WordPress | Shipped/default and custom roles, capability declarations, AJAX/REST registrations and permission callbacks. Plugin-only Core comment ingress and dynamic action/tag names are marked as unresolved dispatch candidates. |
| Joomla | Installation groups/rules, group inheritance and explicit grants/denials; resource-specific checks remain contextual. |
| Drupal | Role configuration and permissions, route permission/role requirements and access handlers. |
| Laravel | Role/permission declarations, middleware, abilities and policy requirements. |
| Symfony | Security configuration, role hierarchy, ordered access rules and authorization attributes. |
| phpBB | ACL permission families, role/group declarations and contextual forum requirements. |
| Moodle | Capability declarations/archetypes and context-specific permission checks. |
| MediaWiki | Group permissions, revocations and right checks. |
| Magento | ACL resource configuration, administrator requirements and API authorization rules. |
| PrestaShop | Employee profiles and permission declarations. |
| OpenCart | User-group access/modify permissions and route-specific checks. |
| Yii | Declared RBAC roles, permissions and access-control rules. |
| CakePHP | Configured role declarations and authorization-policy requirements. |
| CodeIgniter | Configured groups and permissions, including recognized Shield declarations. |
| Django / DRF | Group/permission declarations, fixtures, decorators and permission classes. |
| Flask / Quart | Application/extension role declarations and authorization decorators. |
| FastAPI / Starlette | Role declarations, security dependencies and OAuth scopes. |
| ASP.NET | Roles, claims/policy declarations, authorization attributes and endpoint requirements. |

Generic PHP, Python, C#, classic ASP and C can use profile-supplied roles, guard definitions and entry
requirements. Native C process/library access is represented as context, not as a web login role.
JavaScript endpoint hints do not establish server-side authorization.

## Role provenance and snapshots

The **Framework coverage and limitations** panel separates detected framework support from the
provenance of available role profiles. Notices are grouped into runtime assumptions, scan gaps,
analysis limits, shortened evidence, and interpretation notes. Expand a group to see the original
messages and source locations; repeated notices are paginated.

A parser gap means the analyzer could not establish a condition, not necessarily that the project's
source is invalid. Shortened evidence notices mean repeated explanations were abbreviated while
the extracted conditions were retained. Analysis limits and missing declarations still mean incomplete
coverage. None of these counts is a count of vulnerabilities or verified access paths.

Shipped defaults, application declarations, referenced-but-unresolved roles and supplied snapshots are
labelled separately. The scanner never executes application code, runs migrations, imports modules
or connects to a database to discover roles. A capability named by a check does not by itself prove
that any role has it.

Export **roles.json** from the viewer, review it against your deployment, and provide it on a later scan:

```sh
python3 codemap.py path/to/project --roles roles.json -o map.html
```

A minimal snapshot for a WordPress application scanned at the root:

```json
{
  "version": 1,
  "roles": [{
    "id": "wordpress::review-editor",
    "label": "Review editor",
    "scope": "wordpress:",
    "roles": ["editor"],
    "permissions": ["edit_posts"],
    "denied": ["install_plugins"],
    "authenticated": true,
    "complete": false
  }]
}
```

Copy the exact scope and ID from the map when replacing a discovered role. A nested application has
a different scope, for example `wordpress:release/source`. Snapshots replace roles with the same
scoped ID; they do not union old grants into the replacement. Other role profiles remain available.
Snapshot evidence is labelled supplied, not independently verified. Snapshot filenames and absolute
local paths are not embedded.

Set `complete: true` only when the permission list is complete for the chosen assumptions. Otherwise
an absent grant is unknown. Explicit denies take precedence. Permission lists can contain explicit
`*` patterns; role labels never imply wildcard grants. Optional `scopes`, `claims` and `context`
provide token and resource facts. No credentials or user records are needed.

## Custom application profiles

Use `-x` for explicit application rules. These declarations are labelled assumptions in the map.

```json
{
  "language": "php",
  "authorization_roles": [{
    "label": "Document editor",
    "roles": ["editor"],
    "permissions": ["documents.edit"],
    "authenticated": true,
    "complete": true
  }],
  "authorization_guards": {
    "require_permission": {"op": "permission", "arg": 0, "enforce": true}
  },
  "authorization_entries": [{
    "file": "api/save.php",
    "requirement": {"op": "authenticated"}
  }]
}
```

Entry selectors use scan-relative paths and exact labels/function names. `function` also accepts
`Class::method`; `method` can distinguish HTTP registrations of the same handler.

Expressions support `true`, `false`, `authenticated`, named `permission`, `role`, token `scope`,
`claim`, resource `context`, and `unknown`. Combine them with `all`, `any`, or `not`:

```json
{"op":"all","args":[
  {"op":"authenticated"},
  {"op":"any","args":[
    {"op":"permission","value":"edit_any"},
    {"op":"all","args":[
      {"op":"permission","value":"edit_own"},
      {"op":"context","value":"owns_resource"}
    ]}
  ]}
]}
```

Claims and context can require a scalar value, for example
`{"op":"claim","value":"department","equals":"IT"}`. An unspecified fact remains unresolved.

## Bounds and unresolved behavior

Searches retain alternate call-site paths, stop cycles, and enforce depth/state/result limits. A
truncation notice means coverage is incomplete. Dynamic dispatch, guessed includes, callbacks and
hooks preserve uncertainty. Complex policies, middleware ordering, external identity providers,
database overrides and changes to identity during a request may require additional facts or manual
review. Opaque policy code is never converted into a public-access claim.

The authorization graph is capped at 200,000 edges and role imports at 10,000 rows/4 MiB. Source
adapters and branch analysis also bound their inputs. Missing entries, failed parsing, excluded
files and analysis limits prevent whole-application negative conclusions.

Repeated conditions and evidence are stored once in the HTML and shared in the viewer. Long guard
chains retain at most 16 evidence entries, including an explicit omission marker; their access conditions
remain intact unless the separately reported expression limit is reached.
