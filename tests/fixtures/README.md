# Test fixtures

Small, synthetic applications used by `tests/run_tests.py`. They contain deliberately unsafe code
(SQL built from request data, shell commands, open redirects …) so the tests can check that Code-Mapper
finds the paths. They are never run. Do not deploy them.
