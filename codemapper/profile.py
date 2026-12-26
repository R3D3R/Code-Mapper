"""Profiles: JSON files that describe a language or framework (sources, sinks, sanitisers, checks, hooks...).

A profile may name another in "extends". Merging rules, applied parent first:
  * lists are joined (duplicates dropped), dicts are updated, other values are replaced;
  * a key listed in "_replace" is replaced instead of merged;
  * a dict value of null deletes that key.
"""
import fnmatch
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE_DIR = os.path.join(os.path.dirname(HERE), 'profiles')
META_KEYS = {'name', 'description', 'detect', 'extends', '_replace', 'language'}


def available():
    """name -> parsed profile (without merging)."""
    out = {}
    for f in sorted(os.listdir(PROFILE_DIR)):
        if f.endswith('.json'):
            with open(os.path.join(PROFILE_DIR, f), encoding='utf-8') as h:
                out[f[:-5]] = json.load(h)
    return out


def merge_into(base, over):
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
    with open(path, encoding='utf-8') as h:
        return json.load(h)


def detect(root, profiles, file_list):
    """Framework profiles whose "detect" rules match the source tree, most specific first.

    detect = {"files": [paths that must all exist], "any": [glob patterns, one must match a path],
              "content": [[glob, regex], ...] (one file matching glob must contain regex; first 400 files checked)}
    """
    import re
    hits = []
    paths = set(file_list)
    dirs = set()
    for p in file_list:
        parts = p.split('/')
        for i in range(1, len(parts)):
            dirs.add('/'.join(parts[:i]))
    for name, p in profiles.items():
        d = p.get('detect')
        if not d:
            continue
        score = 0
        if d.get('files'):
            if all(f in paths or f in dirs for f in d['files']):
                score += 10 * len(d['files'])
        if d.get('any'):
            for pat in d['any']:
                if any(fnmatch.fnmatch(x, pat) for x in paths) or any(fnmatch.fnmatch(x, pat) for x in dirs):
                    score += 3
                    break
        if not score and d.get('content'):
            for glob, rx in d['content']:
                r = re.compile(rx, re.M)
                cand = [x for x in file_list if fnmatch.fnmatch(x, glob)][:400]
                for x in cand:
                    try:
                        with open(os.path.join(root, x), encoding='utf-8', errors='replace') as h:
                            if r.search(h.read(200000)):
                                score += 2
                                break
                    except OSError:
                        pass
                if score:
                    break
        if score:
            hits.append((score, name))
    hits.sort(reverse=True)
    return [n for _, n in hits]
