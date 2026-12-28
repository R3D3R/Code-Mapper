"""Share repeated authorization records in the offline map's JSON payload."""
import json


def pack(auth):
    """Intern conditions and evidence without changing the analysis result in memory."""
    conditions, evidence_items, evidence_sets = [], [], []
    condition_ids, evidence_ids, set_ids = {}, {}, {}
    condition_cache, evidence_cache = {}, {}

    def key(value):
        return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)

    def condition(expr):
        identity = id(expr)
        if identity in condition_cache:
            return condition_cache[identity]
        row = dict(expr)
        if 'args' in row:
            row['args'] = [condition(child) for child in row['args']]
        if 'arg' in row:
            row['arg'] = condition(row['arg'])
        signature = key(row)
        if signature not in condition_ids:
            condition_ids[signature] = len(conditions)
            conditions.append(row)
        ident = condition_ids[signature]
        condition_cache[identity] = ident
        return ident

    def evidence(rows):
        identity = id(rows)
        if identity in evidence_cache:
            return evidence_cache[identity]
        items = []
        for row in rows:
            signature = key(row)
            if signature not in evidence_ids:
                evidence_ids[signature] = len(evidence_items)
                evidence_items.append(row)
            items.append(evidence_ids[signature])
        signature = tuple(items)
        if signature not in set_ids:
            set_ids[signature] = len(evidence_sets)
            evidence_sets.append(items)
        ident = set_ids[signature]
        evidence_cache[identity] = ident
        return ident

    def record(original):
        row = dict(original)
        for name in ('requirement', 'condition'):
            if name in row:
                row[name] = condition(row[name])
        if 'evidence' in row:
            row['evidence'] = evidence(row['evidence'])
        return row

    packed = dict(auth)
    for name in ('roles', 'entries', 'edges'):
        packed[name] = [record(row) for row in auth.get(name, [])]
    packed['regions'] = {fid: [record(row) for row in rows] for fid, rows in auth.get('regions', {}).items()}
    packed.update(encoding='interned-v1', conditions=conditions,
                  evidenceItems=evidence_items, evidenceSets=evidence_sets)
    return packed
