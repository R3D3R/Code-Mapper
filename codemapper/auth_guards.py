"""Conservative authorization conditions at source lines; project code is never run.

Conditions describe enforced branches, not merely calls whose names sound like checks.
``authorization_guards`` profile rules can declare a predicate's op/argument and, with
``enforce: true``, explicitly state that a standalone call fails closed.
"""
import ast
from bisect import bisect_left, bisect_right
import hashlib
import json
import os
import re

from .extractors import asp, csharp


MAX_SOURCE = 4 * 1024 * 1024
MAX_TOKENS = 250000
MAX_STEPS = 30000
MAX_EXPRESSION = 96
MAX_EXPRESSION_TEXT = 4096
MAX_EVIDENCE = 16
MAX_GUARD_BODIES = 120000
TRUE = {'op': 'true'}
FALSE = {'op': 'false'}


def unknown(reason):
    return {'op': 'unknown', 'value': reason, 'reason': reason}


def _bounded_expression(value):
    """Keep summaries small, including a single unusually long permission name."""
    pending, count, text_size = [value], 0, 0
    while pending:
        item = pending.pop()
        count += 1
        text_size += sum(len(v) for v in item.values() if isinstance(v, str))
        if count > MAX_EXPRESSION or text_size > MAX_EXPRESSION_TEXT:
            # Different truncated conditions must not become apparent complements.
            digest = hashlib.sha256()
            for chunk in json.JSONEncoder(sort_keys=True, separators=(',', ':')).iterencode(value):
                digest.update(chunk.encode('utf-8'))
            result = unknown('Authorization condition expansion limit reached')
            result['value'] += ': ' + digest.hexdigest()
            return result
        pending.extend(item.get('args', ()))
        if 'arg' in item:
            pending.append(item['arg'])
    return value


def negate(value):
    if value['op'] in ('true', 'false'):
        return FALSE if value['op'] == 'true' else TRUE
    return _bounded_expression(value['arg'] if value['op'] == 'not' else {'op': 'not', 'arg': value})


def combine(op, *values):
    """Normalize common branch joins without expanding a Boolean expression tree."""
    neutral, absorbing = ('true', 'false') if op == 'all' else ('false', 'true')
    terms = []
    for value in values:
        if value['op'] == absorbing:
            return {'op': absorbing}
        if value['op'] == neutral:
            continue
        for term in value.get('args', []) if value['op'] == op else [value]:
            if negate(term) in terms:
                return {'op': absorbing}
            if term not in terms:
                terms.append(term)
    if not terms:
        return {'op': neutral}
    if len(terms) == 1:
        return _bounded_expression(terms[0])
    if op == 'any' and len(terms) == 2:
        left, right = [x.get('args', []) if x['op'] == 'all' else [x] for x in terms]
        common = [x for x in left if x in right]
        a, b = [x for x in left if x not in common], [x for x in right if x not in common]
        if len(a) == len(b) == 1 and a[0] == negate(b[0]):
            return combine('all', *common)
    result = {'op': op, 'args': terms}
    return _bounded_expression(result)


def _text(tokens):
    return csharp.text(tokens, 0, len(tokens), 300)


def _split(tokens, separators):
    groups, start, depth = [], 0, 0
    for i, token in enumerate(tokens):
        if token.k in ('str', 'chr'):
            continue
        if token.v in ('(', '[', '{'):
            depth += 1
        elif token.v in (')', ']', '}'):
            depth -= 1
        elif depth == 0 and token.v.lower() in separators:
            groups.append(tokens[start:i])
            start = i + 1
    return groups + [tokens[start:]]


def _literal(tokens):
    if len(tokens) == 1 and tokens[0].k in ('str', 'chr'):
        return tokens[0].v
    return None


def _strip(tokens):
    while len(tokens) >= 2 and tokens[0].v == '(':
        matches = csharp.match_brackets(tokens)
        if matches.get(0) != len(tokens) - 1:
            break
        tokens = tokens[1:-1]
    return tokens


def _call(tokens):
    tokens = _strip(tokens)
    if tokens and tokens[0].v.lower() == 'await':
        tokens = tokens[1:]
    matches = csharp.match_brackets(tokens)
    for i, token in enumerate(tokens):
        if token.v == '(' and matches.get(i) == len(tokens) - 1:
            name = ''.join(t.v for t in tokens[:i])
            if not name or any(t.v in ('=', ';', '!', '?') for t in tokens[:i]):
                return None
            args = _split(tokens[i + 1:-1], {','}) if i + 1 < len(tokens) - 1 else []
            return name, args
    return None


def _current_subject(receiver):
    receiver = receiver.replace('->', '.').replace('$', '').lower()
    if receiver.endswith('.identity'):
        receiver = receiver[:-9]
    return receiver in ('user', 'current_user', 'request.user', 'self.request.user', 'this.request.user',
                        'self.user', 'this.user', 'httpcontext.user', 'this.httpcontext.user', 'context.user',
                        'identity', 'request.identity', 'this', 'self', 'auth::user()', 'auth().user()',
                        'factory::getuser()', 'this.app.getidentity()')


class Predicates:
    def __init__(self, profile, language, helpers=None, enforced_helpers=None, include_rules=None, call_effects=None):
        self.profile, self.language = profile, language
        self.helpers = helpers or {}
        self.enforced_helpers = enforced_helpers or {}
        self.include_rules = include_rules or {}
        self.call_effects = call_effects or {}
        self.capabilities = {k.lower().lstrip('->'): int(v) for k, v in (profile.get('cap_guards') or {}).items()}
        self.config = profile.get('authorization_guards') or {}
        self.known_enforced = {re.split(r'->|::|\.', name)[-1] for name in self.enforced_helpers}
        self.known_enforced.update(re.split(r'->|::|\.', name)[-1]
                                   for name, spec in self.config.items() if spec.get('enforce'))
        if self.language != 'c':
            self.known_enforced.update(('require_login', 'requirelogin', 'auth_redirect', 'require_authenticated',
                                        'require_capability', 'denyaccessunlessgranted', 'authorize', 'abort_if', 'abort_unless'))

    @staticmethod
    def bind_helper(helper, args, name):
        """A helper's formal user parameter does not identify its actual caller subject."""
        if 'op' in helper:
            return helper
        condition = helper['condition']
        if condition['op'] in ('true', 'false'):
            return condition
        for index, kind in helper.get('subjects', []):
            if index >= len(args):
                return unknown('Authorization helper subject argument is unavailable: ' + name)
            actual = _text(args[index])
            current = _current_subject(actual) if kind == 'principal' else actual.replace('$', '').lower() in (
                'request', 'self.request', 'this.request', 'httpcontext', 'this.httpcontext', 'context')
            if not current:
                return unknown('Authorization helper subject is not bound to the current principal: ' + name)
        return condition

    def expression(self, tokens):
        tokens = _strip(tokens)
        if not tokens:
            return unknown('Empty authorization expression')
        if len(tokens) == 1 and tokens[0].k in ('str', 'chr'):
            return unknown('Non-Boolean literal used as a condition')
        for separators, op in (({'||', 'or'}, 'any'), ({'&&', 'and'}, 'all')):
            parts = _split(tokens, separators)
            if len(parts) > 1:
                return combine(op, *(self.expression(p) for p in parts))
        if tokens[0].v.lower() in ('!', 'not'):
            return negate(self.expression(tokens[1:]))
        for operators in ({'==', '===', '=', '!=', '!==', '<>'},):
            # The C# lexer represents PHP === as == followed by =.
            normalized = list(tokens)
            for i in range(len(normalized) - 2, -1, -1):
                if normalized[i].v in ('==', '!=') and normalized[i + 1].v == '=':
                    normalized[i:i + 2] = [csharp.T('op', normalized[i].v + '=', normalized[i].line)]
            parts = _split(normalized, operators)
            if len(parts) == 2:
                equality = next(t.v for t in normalized if t.v in operators)
                for value, side in ((parts[1], parts[0]), (parts[0], parts[1])):
                    if len(value) == 1 and value[0].v.lower() in ('true', 'false'):
                        positive = value[0].v.lower() == 'true'
                        positive ^= equality in ('!=', '!==', '<>')
                        pred = self.expression(side)
                        return pred if positive else negate(pred)
                return unknown('Runtime comparison: ' + _text(tokens))
        name = ''.join(t.v for t in tokens).lower()
        if name in ('true', '1'):
            return TRUE
        if name in ('false', '0'):
            return FALSE
        if name.endswith(('.is_authenticated', '.isauthenticated')):
            if not _current_subject(name.rsplit('.', 1)[0]):
                return {'op': 'context', 'value': 'Authentication of another or unresolved principal: ' + name}
            return {'op': 'authenticated'}
        if name.endswith(('.is_anonymous', '.isanonymous', '->guest')):
            receiver = re.split(r'->|\.', name)[:-1]
            if not _current_subject('.'.join(receiver)):
                return {'op': 'context', 'value': 'Authentication of another or unresolved principal: ' + name}
            return negate({'op': 'authenticated'})
        if name.endswith(('.is_staff', '.is_superuser')):
            if not _current_subject(name.rsplit('.', 1)[0]):
                return {'op': 'context', 'value': 'Authorization of another or unresolved principal: ' + name}
            return {'op': 'context', 'value': name.split('.')[-1]}
        called = _call(tokens)
        return self.call(*called) if called else unknown('Runtime condition: ' + _text(tokens))

    def call(self, full_name, args):
        name = re.split(r'->|::|\.', full_name)[-1]
        lower, full = name.lower(), full_name.lower()
        spec = self.config.get(full_name) or self.config.get(name)
        if spec is None and self.language != 'c':
            spec = self.config.get(full) or self.config.get(lower)
        if spec:
            op = spec.get('op', 'unknown')
            if op == 'authenticated':
                return {'op': op}
            index = spec.get('arg', 0)
            value = _literal(args[index]) if isinstance(index, int) and 0 <= index < len(args) else spec.get('value')
            return {'op': op, 'value': value} if value is not None else unknown('Dynamic custom authorization argument: ' + full_name)
        helper_key = full_name if self.language == 'c' else full
        if helper_key in self.helpers:
            return self.bind_helper(self.helpers[helper_key], args, full_name)
        if self.language == 'c':
            return unknown('Unconfigured C authorization predicate: ' + full_name)
        if lower == 'user_can':
            return {'op': 'context', 'value': 'Permission check for a specified user: ' + full_name}
        parts = re.split(r'->|\.', full_name)
        if len(parts) > 1 and not _current_subject('.'.join(parts[:-1])):
            return {'op': 'context', 'value': 'Authorization for another or unresolved principal: ' + full_name}
        if lower in ('is_user_logged_in', 'isloggedin', 'is_authenticated', 'isauthenticated',
                     'require_login', 'requirelogin', 'auth_redirect', 'require_authenticated'):
            return {'op': 'authenticated'}
        if lower in ('isanonymous', 'is_anonymous', 'isguest'):
            return negate({'op': 'authenticated'})
        if lower in ('hasrole', 'has_role', 'isinrole', 'inrole', 'in_group'):
            value = _literal(args[0]) if args else None
            return {'op': 'role', 'value': value} if value is not None else unknown('Dynamic role check: ' + full_name)
        if lower in ('hasanyrole', 'hasallroles', 'has_any_role', 'has_all_roles'):
            values = [_literal(arg) for arg in args]
            if values and all(value is not None for value in values):
                return combine('all' if 'all' in lower else 'any', *({'op': 'role', 'value': v} for v in values))
            return unknown('Dynamic role collection: ' + full_name)
        if lower in ('isgranted', 'denyaccessunlessgranted'):
            value = _literal(args[0]) if args else None
            if value and value.startswith('ROLE_'):
                return {'op': 'role', 'value': value}
            return {'op': 'context', 'value': 'Voter decision: ' + (value or full_name)}
        if lower == 'haspermission' and len(args) >= 2 and _literal(args[0]) in ('access', 'modify'):
            route = _literal(args[1])
            return {'op': 'permission', 'value': _literal(args[0]) + ':' + route} if route else unknown('Dynamic OpenCart route permission')
        index = self.capabilities.get(full, self.capabilities.get(lower))
        if index is None and lower in ('current_user_can', 'has_perm', 'haspermission', 'has_permission',
                                       'haspermissionto', 'isallowed', 'has_capability', 'require_capability',
                                       'can', 'cannot', 'allows', 'denies', 'authorize', 'acl_get', 'acl_gets'):
            index = 0
        if index is not None:
            value = _literal(args[index]) if 0 <= index < len(args) else None
            if value is None:
                return unknown('Dynamic permission check: ' + full_name)
            extra = len(args) > index + 1
            if lower in ('can', 'cannot', 'allows', 'denies', 'authorize') or extra:
                result = {'op': 'context', 'value': 'Policy/resource permission: ' + value}
            else:
                result = {'op': 'permission', 'value': value}
            return negate(result) if lower in ('cannot', 'denies') else result
        return unknown('Unresolved predicate: ' + full_name)

    def enforcement(self, tokens):
        if self.language == 'php' and tokens and tokens[0].v.lower() in ('include', 'include_once', 'require', 'require_once'):
            rule = self.include_rules.get(tokens[0].line, unknown('Included code has unresolved authorization side effects'))
            if tokens[0].v.lower().endswith('_once') and rule['op'] != 'true':
                return unknown('Authorization include_once may already have executed')
            return rule
        called = _call(tokens)
        if not called:
            for index, token in enumerate(tokens[:-1]):
                name = token.v if self.language == 'c' else token.v.lower()
                if token.k == 'id' and tokens[index + 1].v == '(' and (name in self.known_enforced or (token.line, name) in self.call_effects):
                    return unknown('Conditional or embedded authorization helper: ' + token.v)
            return None
        full_name, args = called
        name = re.split(r'->|::|\.', full_name)[-1]
        lower = name.lower()
        helper_key = full_name if self.language == 'c' else full_name.lower()
        if helper_key in self.enforced_helpers:
            return self.bind_helper(self.enforced_helpers[helper_key], args, full_name)
        side_effect = self.call_effects.get((tokens[0].line, name if self.language == 'c' else lower))
        if side_effect:
            return side_effect
        spec = self.config.get(full_name) or self.config.get(name) or (self.config.get(lower) if self.language != 'c' else None)
        if spec and spec.get('enforce'):
            return self.call(full_name, args)
        if self.language != 'c' and lower in ('require_login', 'requirelogin', 'auth_redirect', 'require_authenticated',
                                              'require_capability', 'denyaccessunlessgranted', 'authorize'):
            return self.call(full_name, args)
        if self.language == 'php' and lower in ('abort_unless', 'abort_if') and args:
            result = self.expression(args[0])
            return negate(result) if lower == 'abort_if' else result
        if lower not in ('sizeof', 'nameof', 'typeof', 'alignof', '_alignof'):
            if any(self.enforcement(arg) is not None for arg in args):
                return unknown('Authorization helper inside call arguments: ' + full_name)
        return None


def _node(kind, start, end, **kwargs):
    return dict(kind=kind, start=start, end=end, **kwargs)


class CParser:
    """Only structural branches and terminating statements are interpreted."""
    def __init__(self, tokens):
        self.tokens = tokens
        self.matches = csharp.match_brackets(tokens)
        self.steps = 0

    def sequence(self, start, end):
        out = []
        while start < end:
            self.steps += 1
            if self.steps > MAX_STEPS:
                raise ValueError('Authorization statement limit reached')
            node, after = self.statement(start, end)
            if node:
                out.append(node)
            start = max(start + 1, after)
        return out

    def statement(self, start, end):
        ts = self.tokens
        word = ts[start].v.lower()
        if word in (';', '}'):
            return None, start + 1
        if word == '{':
            stop = self.matches.get(start, end)
            return _node('block', ts[start].line, ts[min(stop, end - 1)].line,
                         body=self.sequence(start + 1, min(stop, end))), stop + 1
        if word in ('if', 'elseif') and start + 1 < end and ts[start + 1].v == '(':
            close = self.matches.get(start + 1)
            if close is None:
                raise ValueError('Unbalanced authorization branch')
            if close + 1 >= end or ts[close + 1].v == ':':
                raise ValueError('Unsupported alternative authorization branch syntax')
            yes, after = self.statement(close + 1, end)
            no = None
            if after < end and ts[after].v.lower() in ('else', 'elseif'):
                no, after = self.statement(after + (ts[after].v.lower() == 'else'), end)
            return _node('if', ts[start].line, ts[min(after - 1, end - 1)].line,
                         header_end=ts[close].line, condition=list(ts[start + 2:close]),
                         yes=[yes] if yes else [], no=[no] if no else []), after
        if word in ('while', 'for', 'foreach', 'switch', 'try', 'catch', 'finally', 'do'):
            body_start = start + 1
            if body_start < end and ts[body_start].v == '(':
                body_start = self.matches.get(body_start, end - 1) + 1
            child, after = self.statement(body_start, end) if body_start < end else (None, end)
            return _node('opaque', ts[start].line, ts[min(after - 1, end - 1)].line,
                         body=[child] if child else [], reason=word + ' control flow'), after
        stop = start
        while stop < end and ts[stop].v not in (';', '}'):
            if ts[stop].v in ('(', '[', '{') and stop in self.matches:
                stop = self.matches[stop] + 1
            else:
                stop += 1
        parts = list(ts[start:stop])
        kind = 'return' if word == 'return' else 'stop' if word in ('throw', 'exit', 'die') else 'expr'
        called = _call(parts)
        if called and re.split(r'->|::|\.', called[0])[-1].lower() in ('wp_die', 'abort', 'exit', 'die'):
            kind = 'stop'
        if not parts:
            return None, stop + 1
        if word == 'goto':
            return _node('opaque', ts[start].line, ts[max(start, stop - 1)].line,
                         body=[], reason='goto control flow'), stop + (stop < end and ts[stop].v == ';')
        return _node(kind, ts[start].line, ts[max(start, stop - 1)].line,
                     tokens=parts[1:] if kind == 'return' else parts), stop + (stop < end and ts[stop].v == ';')


def _python_nodes(statements, source):
    result = []
    for node in statements:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        start, end = node.lineno, getattr(node, 'end_lineno', node.lineno)
        def tokens(expr):
            result = csharp.lex(ast.get_source_segment(source, expr) or '')
            for token in result:
                token.line += expr.lineno - 1
            return result
        if isinstance(node, ast.If):
            result.append(_node('if', start, end, header_end=getattr(node.test, 'end_lineno', start),
                                condition=tokens(node.test), yes=_python_nodes(node.body, source),
                                no=_python_nodes(node.orelse, source)))
        elif isinstance(node, (ast.Return, ast.Raise)):
            result.append(_node('return' if isinstance(node, ast.Return) else 'stop', start, end,
                                tokens=tokens(node.value) if isinstance(node, ast.Return) and node.value else []))
        elif isinstance(node, ast.Expr):
            result.append(_node('expr', start, end, tokens=tokens(node.value)))
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            result.append(_node('expr', start, end, tokens=tokens(node.value) if node.value is not None else []))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)):
            body = list(getattr(node, 'body', [])) + list(getattr(node, 'orelse', [])) + list(getattr(node, 'finalbody', []))
            for handler in getattr(node, 'handlers', []):
                body += handler.body
            result.append(_node('opaque', start, end, body=_python_nodes(body, source), reason=type(node).__name__ + ' control flow'))
        elif isinstance(node, ast.Assert):
            result.append(_node('opaque', start, end, body=[], reason='assert can be disabled'))
        else:
            result.append(_node('expr', start, end, tokens=[]))
    return result


def _vb_nodes(source):
    rows = []
    for match in asp.RX_BLOCK.finditer(source):
        code = match.group(2) if match.group(2) is not None else match.group(3)
        offset = source[:match.start(2) if match.group(2) is not None else match.start(3)].count('\n') + 1
        rows.extend((ln, [csharp.T(k, v, ln) for k, v in tokens]) for ln, tokens in asp.logical_lines(code, offset))
    if not rows:
        rows = [(ln, [csharp.T(k, v, ln) for k, v in tokens]) for ln, tokens in asp.logical_lines(source, 1)]
    def sequence(i, stop_at_branch=False):
        result = []
        while i < len(rows):
            ln, tokens = rows[i]
            words = [t.v.lower() for t in tokens]
            if stop_at_branch and (words[:2] == ['end', 'if'] or words[0] in ('else', 'elseif')):
                break
            if words[0] in ('if', 'elseif') and 'then' in words:
                split = words.index('then')
                tail = tokens[split + 1:]
                condition = tokens[1:split]
                if tail:
                    yes = [_vb_statement(ln, tail)]
                    no, after = [], i + 1
                else:
                    yes, after = sequence(i + 1, True)
                    no = []
                    if after < len(rows) and rows[after][1][0].v.lower() == 'else':
                        no, after = sequence(after + 1, True)
                    elif after < len(rows) and rows[after][1][0].v.lower() == 'elseif':
                        # Preserve uncertainty rather than flattening an ElseIf ladder.
                        no = [_node('opaque', rows[after][0], rows[-1][0], body=[], reason='VBScript ElseIf ladder')]
                        while after < len(rows) and [t.v.lower() for t in rows[after][1]][:2] != ['end', 'if']:
                            after += 1
                    if after < len(rows):
                        after += 1
                result.append(_node('if', ln, rows[min(after - 1, len(rows) - 1)][0], header_end=ln,
                                    condition=condition, yes=yes, no=no))
                i = after
            else:
                result.append(_vb_statement(ln, tokens))
                i += 1
        return result, i
    return sequence(0)[0]


def _vb_statement(line, tokens):
    text = ''.join(t.v for t in tokens).lower()
    if text.startswith(('goto', 'onerrorgoto')):
        return _node('opaque', line, line, body=[], reason='goto control flow')
    stop = text.startswith(('exitsub', 'exitfunction', 'response.end', 'err.raise'))
    return _node('stop' if stop else 'expr', line, line, tokens=tokens)


def _branch_span(nodes):
    """Use statement lines, excluding braces shared by sibling branches."""
    statements = [child for node in nodes for child in (node['body'] if node['kind'] == 'block' else [node])]
    return [min(node['start'] for node in statements), max(node['end'] for node in statements)] if statements else None


def _single_guard_condition(condition):
    """A single Boolean check must run before either branch is selected."""
    if condition['op'] == 'not':
        condition = condition['arg']
    return condition['op'] in ('authenticated', 'permission', 'role', 'scope', 'claim', 'context')


def _has_unstructured_jump(nodes):
    pending = list(nodes)
    while pending:
        node = pending.pop()
        if node['kind'] == 'opaque' and node.get('reason') == 'goto control flow':
            return True
        pending.extend(node.get('body', ()))
        pending.extend(node.get('yes', ()))
        pending.extend(node.get('no', ()))
    return False


class Walker:
    def __init__(self, predicates, path, start, end):
        self.predicates, self.path, self.start, self.end = predicates, path, start, end
        self.lines, self.evidence, self.returns = {}, {}, []
        self.normal_returns, self.enforces = [], False
        self.evidence_limited = False
        self.branches = []
        self.guard_proofs = []

    def provenance(self, *groups):
        """Bound explanatory citations without dropping any access condition."""
        result = []
        for group in groups:
            for item in group:
                if item in result:
                    continue
                if len(result) == MAX_EVIDENCE - 1:
                    result.append({'path': self.path, 'line': self.start,
                                   'detail': 'Additional authorization evidence omitted; conditions retained.'})
                    self.evidence_limited = True
                    return result
                result.append(item)
        return result

    def mark(self, start, end, condition, evidence):
        evidence = self.provenance(evidence)
        for line in range(max(start, self.start), min(end, self.end) + 1):
            previous = self.lines.get(line)
            value = condition
            if previous is not None and previous != condition:
                value = unknown('Several execution positions share this source line')
            self.lines[line] = value
            if value['op'] != 'true':
                self.evidence[line] = self.provenance(self.evidence[line], evidence) if line in self.evidence else evidence

    def walk(self, nodes, condition=TRUE, evidence=(), structural=True):
        for node in nodes:
            kind = node['kind']
            if kind == 'block':
                condition = self.walk(node['body'], condition, evidence, structural)
                continue
            if kind == 'if':
                before = condition
                self.mark(node['start'], node['header_end'], condition, evidence)
                yes_span, no_span = _branch_span(node['yes']), _branch_span(node['no'])
                if structural and yes_span and no_span and (yes_span[1] < no_span[0] or no_span[1] < yes_span[0]):
                    self.branches.append({'line': node['start'], 'yes': yes_span, 'no': no_span})
                enforced = self.predicates.enforcement(node['condition'])
                if enforced:
                    condition = combine('all', condition, enforced)
                    self.enforces = True
                predicate = self.predicates.expression(node['condition'])
                if structural and _single_guard_condition(predicate):
                    self.guard_proofs.append({'start': node['start'], 'end': node['header_end'], 'kind': 'branch'})
                item = {'path': self.path, 'line': node['start'], 'detail': 'Branch: ' + _text(node['condition'])}
                branch_evidence = self.provenance(evidence, [item])
                yes = self.walk(node['yes'], combine('all', condition, predicate), branch_evidence, structural)
                no = self.walk(node['no'], combine('all', condition, negate(predicate)), branch_evidence, structural)
                condition = combine('any', yes, no)
                # A rejoining branch adds no requirement to later statements.
                if condition != before:
                    evidence = branch_evidence
                continue
            if kind == 'opaque':
                item = {'path': self.path, 'line': node['start'], 'detail': node['reason']}
                condition = combine('all', condition, unknown('Unresolved ' + node['reason']))
                evidence = self.provenance(evidence, [item])
                self.mark(node['start'], node['end'], condition, evidence)
                self.walk(node['body'], condition, evidence, False)
                continue
            self.mark(node['start'], node['end'], condition, evidence)
            if kind in ('return', 'stop'):
                if kind == 'return':
                    enforced = self.predicates.enforcement(node['tokens'])
                    if enforced:
                        condition = combine('all', condition, enforced)
                        self.enforces = True
                    self.normal_returns.append(condition)
                    returned = self.predicates.expression(node['tokens']) if node['tokens'] else unknown('No boolean return value')
                    self.returns.append(combine('all', condition, returned))
                else:
                    self.enforces = True
                condition = FALSE
            else:
                enforced = self.predicates.enforcement(node.get('tokens', []))
                if enforced:
                    self.enforces = True
                    condition = combine('all', condition, enforced)
                    if structural and enforced['op'] != 'unknown':
                        self.guard_proofs.append({'start': node['start'], 'end': node['end'], 'kind': 'enforced'})
                    evidence = self.provenance(evidence, [{'path': self.path, 'line': node['start'],
                                                           'detail': 'Enforced check: ' + _text(node['tokens'])}])
        return condition

    def regions(self):
        result = []
        for line in sorted(self.lines):
            condition, evidence = self.lines[line], self.evidence.get(line, [])
            if condition['op'] == 'true':
                continue
            if result and result[-1]['end'] + 1 == line and result[-1]['condition'] == condition and result[-1]['evidence'] == evidence:
                result[-1]['end'] = line
            else:
                result.append({'start': line, 'end': line, 'condition': condition, 'evidence': evidence})
        return result


def _lex(source, language):
    if language == 'php':
        # Ignore markup and PHP delimiters, keeping expressions inside code blocks.
        if '<?' in source:
            blocks, cursor = [], 0
            while cursor < len(source):
                opening = re.search(r'<\?(?:php\b|=)?', source[cursor:], re.I)
                if opening is None:
                    blocks.append('\n' * source[cursor:].count('\n'))
                    break
                start = cursor + opening.start()
                body = cursor + opening.end()
                blocks.append('\n' * source[cursor:body].count('\n'))
                # Tokenization later ignores strings; close delimiters in quoted text
                # require a lexical scan rather than a raw search.
                pos, quote = body, None
                while pos < len(source):
                    if quote:
                        if source[pos] == '\\':
                            pos += 2
                            continue
                        if source[pos] == quote:
                            quote = None
                    elif source[pos] in ('\'', '"'):
                        quote = source[pos]
                    elif source.startswith('/*', pos):
                        ending = source.find('*/', pos + 2)
                        pos = len(source) if ending < 0 else ending + 2
                        continue
                    elif source.startswith('//', pos) or source[pos] == '#':
                        ending = source.find('\n', pos)
                        pos = len(source) if ending < 0 else ending
                        continue
                    elif source.startswith('?>', pos):
                        break
                    pos += 1
                blocks.append(source[body:pos])
                cursor = pos + 2 if pos < len(source) else pos
            source = ''.join(blocks)
        # Mask heredocs while keeping physical line positions intact.
        pattern = re.compile(r'<<<[ \t]*[\'"]?([A-Za-z_]\w*)[\'"]?[^\n]*\n')
        pieces, offset = [], 0
        for match in pattern.finditer(source):
            if match.start() < offset:
                continue
            end = re.search(r'(?m)^\s*' + re.escape(match.group(1)) + r'\b', source[match.end():])
            if not end:
                raise ValueError('Unterminated PHP heredoc')
            stop = match.end() + end.end()
            pieces += [source[offset:match.start()], "''" + '\n' * source[match.start():stop].count('\n')]
            offset = stop
        source = ''.join(pieces) + source[offset:]
    tokens = csharp.lex(source)
    if language == 'php':
        comment_lines = set()
        retained = []
        for token in tokens:
            if token.k == 'op' and token.v == '#':
                comment_lines.add(token.line)
            if token.line not in comment_lines:
                retained.append(token)
        tokens = retained
    if len(tokens) > MAX_TOKENS:
        raise ValueError('Authorization token limit reached')
    return tokens


def _read_source(B, rel):
    """Bound reads to retained regular files; tests may supply an in-memory reader."""
    reader = getattr(B, 'authorization_source_reader', None)
    if reader is not None:
        source = reader(rel, MAX_SOURCE + 1)
    else:
        root = os.path.realpath(B.root)
        path = os.path.join(root, rel)
        if os.path.isabs(rel) or os.path.normpath(rel) != rel or rel.startswith('..' + os.sep) or os.path.realpath(path) != path or not os.path.isfile(path):
            raise ValueError('Authorization source is outside the retained regular files')
        with open(path, encoding='utf-8', errors='replace') as handle:
            source = handle.read(MAX_SOURCE + 1)
    if len(source) > MAX_SOURCE:
        raise ValueError('Authorization source size limit reached')
    return source


def _bodyless_declaration(B, fid, tokens, source_tokens, source_matches):
    """Recognize declaration-only methods, without treating a missing body as empty."""
    fn = B.m.F[fid]
    language = B.files[fn[1]][3]
    classes = getattr(B.m, 'classes', [])
    if language not in ('php', 'cs') or not 0 <= fn[4] < len(classes):
        return False
    owner = classes[fn[4]]
    visibility = getattr(B.m, 'VIS', [])
    modifiers = visibility[fid].lower().split() if fid < len(visibility) else []
    if owner[0] != 'interface' and 'abstract' not in modifiers:
        return False
    # Confirm the containing type is complete and permits bodyless declarations.
    positions = [i for i, t in enumerate(source_tokens)
                 if i + 1 < len(source_tokens) and t.line == owner[3] and
                 t.v.lower() in ('interface', 'class', 'trait', 'record')
                 and source_tokens[i + 1].v == owner[1]]
    if len(positions) != 1:
        return False
    type_start = positions[0]
    opening = next((i for i in range(type_start + 2, len(source_tokens))
                    if source_tokens[i].v in ('{', ';')), None)
    if opening is None or source_tokens[opening].v != '{' or opening not in source_matches:
        return False
    type_modifiers, cursor = [], type_start - 1
    while cursor >= 0 and source_tokens[cursor].k == 'id' and source_tokens[cursor].v.lower() in csharp.MODIFIERS | {'readonly'}:
        type_modifiers.append(source_tokens[cursor].v.lower())
        cursor -= 1
    if owner[0] != 'interface' and not (language == 'php' and owner[0] == 'trait') and 'abstract' not in type_modifiers:
        return False
    if not source_tokens[opening].line <= fn[2] <= fn[3] <= source_tokens[source_matches[opening]].line:
        return False
    matches = csharp.match_brackets(tokens)
    candidates = []
    for index, token in enumerate(tokens[:-1]):
        name_matches = token.v.lower() == fn[0].lower() if language == 'php' else token.v == fn[0]
        if token.k != 'id' or not name_matches:
            continue
        if language == 'php':
            previous = index - 1
            if previous >= 0 and tokens[previous].v == '&':
                previous -= 1
            if previous < 0 or tokens[previous].v.lower() != 'function':
                continue
        param = index + 1
        if language == 'cs' and tokens[param].v == '<':
            param = csharp.gen_close(tokens, param)
        if param >= len(tokens) or tokens[param].v != '(' or param not in matches:
            continue
        tail = tokens[matches[param] + 1:]
        if not tail or tail[0].v not in ((';', ':') if language == 'php' else (';', 'where')):
            continue
        terminal = next((t for t in tail if t.k not in ('str', 'chr') and t.v in (';', '{', '}', '=>')), None)
        if terminal is not None and terminal.v == ';' and terminal.line == fn[3]:
            candidates.append(index)
    return len(candidates) == 1


class _TokenWindow:
    """Index a function's tokens without copying the containing file's token list."""

    def __init__(self, tokens, start, end):
        self.tokens, self.start, self.end = tokens, start, end

    def __len__(self):
        return self.end - self.start

    def __iter__(self):
        for index in range(self.start, self.end):
            yield self.tokens[index]

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, end, step = index.indices(len(self))
            if step != 1:
                return [self[i] for i in range(start, end, step)]
            return _TokenWindow(self.tokens, self.start + start, self.start + end)
        if index < 0:
            index += len(self)
        if index < 0 or index >= len(self):
            raise IndexError(index)
        return self.tokens[self.start + index]


class _TokenLines:
    """Let bisect search token lines without a second per-file list."""

    def __init__(self, tokens):
        self.tokens = tokens

    def __len__(self):
        return len(self.tokens)

    def __getitem__(self, index):
        return self.tokens[index].line


def _outside_nested(tokens, intervals):
    """Remove child-function lines in one pass, including overlapping child ranges."""
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    kept, index = [], 0
    for token in tokens:
        while index < len(merged) and token.line > merged[index][1]:
            index += 1
        if index == len(merged) or token.line < merged[index][0]:
            kept.append(token)
    return kept


def analyze(B):
    """Return source-line requirements and conservative Boolean-return summaries."""
    if len(B.m.F) > MAX_GUARD_BODIES:
        reason = ('Authorization guard analysis skipped: ' + str(len(B.m.F)) +
                  ' function and file bodies exceed the ' + str(MAX_GUARD_BODIES) + '-body budget.')
        return {'regions': {}, 'branches': {}, 'guard_proofs': {}, 'returns': {}, 'continuations': {}, 'limitations': [reason],
                'guard_coverage': {'status': 'skipped', 'reason': reason}}
    result = {'regions': {}, 'branches': {}, 'guard_proofs': {}, 'returns': {}, 'limitations': []}
    nodes_by_fid, declarations = {}, {}
    functions_by_file = {}
    for fid, fn in enumerate(B.m.F):
        functions_by_file.setdefault(fn[1], []).append(fid)
    for fi, fids in functions_by_file.items():
        rel, _, _, language = B.files[fi]
        if rel not in B.source_paths or language not in ('php', 'py', 'cs', 'asp', 'c'):
            continue
        try:
            source = _read_source(B, rel)
            tree = ast.parse(source, filename=rel) if language == 'py' else None
            definitions = {node.lineno: node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))} if tree else {}
            token_cache = _lex(source, language) if language not in ('py', 'asp') else None
            token_lines = _TokenLines(token_cache) if token_cache is not None else ()
            token_matches = csharp.match_brackets(token_cache) if token_cache is not None else {}
            children = sorted((B.m.F[i][2], B.m.F[i][3], i) for i in fids
                              if B.m.F[i][0] != '(top-level)')
            child_starts = [row[0] for row in children]
            for fid in fids:
                fn = B.m.F[fid]
                start, end = fn[2], fn[3]
                if tree is not None:
                    node = definitions.get(start)
                    body = tree.body if fn[0] == '(top-level)' else node.body if node is not None else None
                    if body is None:
                        raise ValueError('Python function body could not be matched')
                    nodes = _python_nodes(body, source)
                elif language == 'asp':
                    lines = source.splitlines(keepends=True)
                    for other in fids:
                        child = B.m.F[other]
                        if other != fid and child[0] != '(top-level)' and start <= child[2] and child[3] <= end:
                            for line in range(child[2] - 1, min(child[3], len(lines))):
                                lines[line] = '\n'
                    text = '\n' * (start - 1) + ''.join(lines[start - 1:end])
                    nodes = _vb_nodes(text)
                else:
                    tokens = _TokenWindow(token_cache, bisect_left(token_lines, start),
                                          bisect_right(token_lines, end))
                    if fn[0] != '(top-level)' and _bodyless_declaration(B, fid, tokens, token_cache, token_matches):
                        declarations[fid] = {'predicate': unknown('Authorization implementation is not present: ' + fn[0]),
                                             'normal': unknown('Authorization implementation is not present: ' + fn[0]),
                                             'enforces': True, 'subjects': []}
                        continue
                    nested = [(child_start, child_end) for child_start, child_end, i in
                              children[bisect_left(child_starts, start):bisect_right(child_starts, end)]
                              if i != fid and child_end <= end and
                              not (fn[0] != '(top-level)' and child_start == start and child_end == end and
                                   B.m.F[i][0] == fn[0])]
                    if nested:
                        tokens = _outside_nested(tokens, nested)
                    if fn[0] != '(top-level)':
                        opening = next((i for i, t in enumerate(tokens) if t.v == '{'), None)
                        if opening is None:
                            raise ValueError('Function body has no supported block')
                        parser = CParser(tokens)
                        close = parser.matches.get(opening)
                        if close is None:
                            raise ValueError('Function braces are incomplete')
                        nodes = parser.sequence(opening + 1, close)
                    else:
                        nodes = CParser(tokens).sequence(0, len(tokens))
                    if language in ('c', 'cs') and re.search(r'^\s*#\s*(if|ifdef|ifndef|elif|else)\b', '\n'.join(source.splitlines()[start - 1:end]), re.M):
                        nodes = [_node('opaque', start, end, body=nodes, reason='preprocessor-dependent authorization')]
                nodes_by_fid[fid] = nodes
        except (ValueError, SyntaxError, RecursionError, OSError, IndexError) as exc:
            message = 'Authorization coverage incomplete in ' + rel + ': ' + str(exc).replace(B.root, '(source root)')
            result['limitations'].append(message)
            for fid in fids:
                fn = B.m.F[fid]
                result['regions'][str(fid)] = [{'start': fn[2], 'end': fn[3], 'condition': unknown(message),
                                               'evidence': [{'path': rel, 'line': fn[2], 'detail': message}]}]
    # Start local helper effects as unknown; a bounded fixed point can remove that
    # uncertainty only after proving how the helper returns to its caller.
    subject_args = {}
    for fid in nodes_by_fid:
        params = getattr(B.m, 'PN', [])
        names = list(params[fid]) if fid < len(params) else []
        if names and names[0] in ('self', 'cls') and B.m.F[fid][4] >= 0:
            names = names[1:]
        subjects = []
        for index, name in enumerate(names):
            normalized = name.lstrip('$').lower()
            if normalized in ('user', 'current_user', 'principal', 'identity', 'actor', 'account'):
                subjects.append((index, 'principal'))
            elif normalized in ('request', 'httpcontext', 'context'):
                subjects.append((index, 'request'))
        subject_args[fid] = subjects
    summaries = {fid: {'predicate': None, 'normal': unknown('Local helper authorization effects are unresolved'),
                       'enforces': True, 'subjects': subject_args[fid]} for fid in nodes_by_fid}
    summaries.update(declarations)
    tops = {fn[1]: fid for fid, fn in enumerate(B.m.F) if fn[0] == '(top-level)'}
    include_sites = {}
    for row in getattr(B, 'INCLUDES', []):
        include_sites.setdefault(row[0], {}).setdefault(row[1], []).append(row)
    for pass_number in range(4):
        next_summaries = dict(declarations)
        summary_files, helper_cache = {}, {}
        for other, summary in summaries.items():
            summary_files.setdefault(B.m.F[other][1], []).append((other, summary))
        active_file = None
        for fid, nodes in nodes_by_fid.items():
            fn = B.m.F[fid]
            if fn[1] != active_file:
                helper_cache.clear()  # Helpers are resolved only within the current lexical file.
                active_file = fn[1]
            rel, _, _, language = B.files[fn[1]]
            profile = B.profiles.get(language, {})
            # Only unambiguous definitions in the caller's lexical file/class supply
            # predicate semantics. Cross-file imports and arbitrary receivers stay unknown.
            scope = (fn[1], fn[4])
            if scope not in helper_cache:
                names = {}
                for other, summary in summary_files.get(fn[1], []):
                    candidate = B.m.F[other]
                    if candidate[4] not in (-1, fn[4]):
                        continue
                    name = candidate[0] if language == 'c' else candidate[0].lower()
                    keys = [name] if candidate[4] == -1 or language in ('cs', 'asp') else []
                    if candidate[4] >= 0 and candidate[4] == fn[4]:
                        keys += [prefix + name for prefix in ('$this->', 'this.', 'self.', 'self::', 'static::')]
                    for key in keys:
                        names.setdefault(key, []).append(summary)
                unique = {name: values[0] for name, values in names.items() if len(values) == 1}
                helper_cache[scope] = ({name: {'condition': value['predicate'], 'subjects': value['subjects']}
                                       for name, value in unique.items() if value['predicate'] is not None},
                                      {name: {'condition': value['normal'], 'subjects': value['subjects']}
                                       for name, value in unique.items() if value['enforces']})
            helpers, enforcers = helper_cache[scope]
            include_rules = {}
            for line, rows in include_sites.get(fid, {}).items():
                if len(rows) == 1 and rows[0][2] in tops and not rows[0][5]:
                    target = summaries.get(tops[rows[0][2]])
                    include_rules[line] = target['normal'] if target else unknown('Included authorization body is unavailable')
                else:
                    include_rules[line] = unknown('Included authorization target is unresolved or ambiguous')
            call_effects = {}
            sites = getattr(B.m, 'CALL_SITES', [])
            for target, line, kind in sites[fid] if fid < len(sites) else []:
                summary = summaries.get(target)
                if summary and (not summary['enforces'] or summary['normal']['op'] == 'true'):
                    continue
                name = B.m.F[target][0]
                key = (line, name if language == 'c' else name.lower())
                call_effects[key] = unknown('Called helper may deny authorization: ' + name)
            walker = Walker(Predicates(profile, language, helpers, enforcers, include_rules, call_effects), rel, fn[2], fn[3])
            try:
                continuation = walker.walk(nodes, structural=not _has_unstructured_jump(nodes))
                regions = walker.regions()
                if walker.evidence_limited:
                    result['limitations'].append('Authorization evidence abbreviated in ' + rel + ':' + str(fn[2]) +
                                                 '; access conditions are retained.')
                if regions:
                    result['regions'][str(fid)] = regions
                else:
                    result['regions'].pop(str(fid), None)
                if walker.branches:
                    result['branches'][str(fid)] = walker.branches
                else:
                    result['branches'].pop(str(fid), None)
                if walker.guard_proofs:
                    result['guard_proofs'][str(fid)] = walker.guard_proofs
                else:
                    result['guard_proofs'].pop(str(fid), None)
                predicate = None
                if walker.returns:
                    summary = combine('any', *walker.returns)
                    if continuation['op'] != 'false':
                        summary = combine('any', summary, unknown('Boolean helper may fall through'))
                    result['returns'][str(fid)] = summary
                    predicate = summary
                next_summaries[fid] = {'predicate': predicate,
                                       'normal': combine('any', continuation, *walker.normal_returns),
                                       'enforces': walker.enforces, 'subjects': subject_args[fid]}
            except (RecursionError, ValueError) as exc:
                message = 'Authorization analysis limit in ' + rel + ':' + str(fn[2])
                result['limitations'].append(message)
                result['regions'][str(fid)] = [{'start': fn[2], 'end': fn[3], 'condition': unknown(message), 'evidence': []}]
        if next_summaries == summaries:
            break
        summaries = next_summaries
    result['continuations'] = {str(fid): value['normal'] for fid, value in summaries.items() if value['enforces']}
    result['limitations'] = list(dict.fromkeys(result['limitations']))
    return result
