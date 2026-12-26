"""Framework modules. Each is optional and may define:

  version(B)      -> release string read from the source tree, or ''
  prepare(B)      -> before calls are linked: add hook listeners (B.add_listener), include constants, global objects
  entries(B)      -> add entry points (B.add_entry), dispatcher edges (B.add_dispatch), roles (B.roles / B.metacaps)
  after_flows(B)  -> known-answer checks (B.kat) and extra viewer data (B.extra / B.client)

B is codemapper.core.Build; B.m is the linked codemapper.model.Model. A module is chosen when its profile
(profiles/<name>.json, same name) is detected or named with --profile.
"""
