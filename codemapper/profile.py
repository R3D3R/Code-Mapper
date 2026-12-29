"""Profiles: JSON files that describe a language or framework (sources, sinks, sanitisers, checks, hooks...).

A profile may name another in "extends". Merging rules, applied parent first:
  * lists are joined (duplicates dropped), dicts are updated, other values are replaced;
  * a key listed in "_replace" is replaced instead of merged;
  * a dict value of null deletes that key.
"""
import json
import math
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE_DIR = os.path.join(os.path.dirname(HERE), 'profiles')
META_KEYS = {'name', 'description', 'detect', 'extends', '_replace', 'language'}


def _reject_nonfinite(value):
    """Reject JSON values that cannot be represented in a portable map."""
    raise ValueError('non-finite JSON value is not supported: ' + value)


def _finite_json(value):
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError('non-finite JSON value is not supported')
    if isinstance(value, dict):
        for item in value.values():
            _finite_json(item)
    elif isinstance(value, list):
        for item in value:
            _finite_json(item)
    return value


def available():
    """name -> parsed profile (without merging)."""
    out = {}
    for f in sorted(os.listdir(PROFILE_DIR)):
        if f.endswith('.json'):
            with open(os.path.join(PROFILE_DIR, f), encoding='utf-8') as h:
                out[f[:-5]] = _finite_json(json.load(h, parse_constant=_reject_nonfinite))
    return out


def merge_into(base, over):
    """Apply profile overrides in place, preserving list order and deletion markers."""
    rep = set(over.get('_replace', []))
    for k, v in over.items():
        if k in ('_replace', 'extends', 'detect'):
            continue
        if k in rep or k not in base:
            base[k] = _clean(v) if isinstance(v, dict) else v
        elif isinstance(v, list) and isinstance(base[k], list):
            seen = [json.dumps(x, sort_keys=True) for x in base[k]]
            for x in v:
                if json.dumps(x, sort_keys=True) not in seen:
                    base[k].append(x)
        elif isinstance(v, dict) and isinstance(base[k], dict):
            for kk, vv in v.items():
                if vv is None:
                    base[k].pop(kk, None)
                else:
                    base[k][kk] = vv
        else:
            base[k] = v
    return base


def _clean(d):
    """Drop null deletion markers when a profile introduces a new dictionary."""
    return {k: v for k, v in d.items() if v is not None}


def resolve(name, profiles, seen=None):
    """Fully merged profile `name` (follows "extends")."""
    seen = seen or []
    if name in seen:
        raise ValueError('profile loop: ' + ' -> '.join(seen + [name]))
    p = profiles[name]
    base = resolve(p['extends'], profiles, seen + [name]) if p.get('extends') else {}
    out = merge_into(json.loads(json.dumps(base)), p)
    out['name'] = p.get('name', name)
    out['language'] = p.get('language', base.get('language', ''))
    return out


def load_extra(path):
    """Load a user-supplied profile overlay without applying inheritance."""
    with open(path, encoding='utf-8') as h:
        return _finite_json(json.load(h, parse_constant=_reject_nonfinite))


def discover(root, profiles, file_list, selected=()):
    """Detected profile names mapped to their application prefixes within the scan root.

    Prefixes are empty for the selected folder itself, otherwise end in '/'.
    Only retained files participate, including when locating explicitly selected profiles.
    """
    from .roots import discover as discover_roots
    return discover_roots(root, profiles, file_list, selected)


def detect(root, profiles, file_list):
    """Detected framework profiles, most specific first (compatibility API)."""
    return list(discover(root, profiles, file_list))


def infer_language_root(root, profiles, file_list, language):
    """Locate unmarked generic code without treating a language base as a framework."""
    from .roots import infer_language_root as infer_root
    return infer_root(root, profiles, file_list, language)
