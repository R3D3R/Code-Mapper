"""Bounded C call and taint analysis over pycparser nodes; no project code is run."""
import copy
import re

from pycparser import c_ast, c_generator


MAX_TARGETS = 16
MAX_ORIGINS = 128
MAX_VISITS = 100000
_GEN = c_generator.CGenerator()


def text(node, limit=180):
    return re.sub(r'\s+', ' ', _GEN.visit(node)).strip()[:limit] if node is not None else ''


def line(node):
    return getattr(getattr(node, 'coord', None), 'line', 1) or 1


def merge(left, right):
    """An origin is sanitized only if every merged path applied the sanitizer."""
    for origin, sanitizers in right.items():
        left[origin] = [s for s in left[origin] if s in sanitizers] if origin in left else list(sanitizers)


def encoded(taint):
    return [[origin, sanitizers] for origin, sanitizers in sorted(taint.items())
            if not origin.startswith('V|')]


def key(node):
    """Use field names but collapse array offsets into one conservative storage key."""
    if isinstance(node, c_ast.ID):
        return node.name
    if isinstance(node, c_ast.ArrayRef):
        return key(node.name)
    if isinstance(node, c_ast.StructRef):
        base = key(node.name)
        return base + '.' + node.field.name if base and isinstance(node.field, c_ast.ID) else None
    if isinstance(node, c_ast.UnaryOp) and node.op in ('&', '*'):
        return key(node.expr)
    if isinstance(node, c_ast.Cast):
        return key(node.expr)
    return None


def function_decl(node):
    return isinstance(getattr(node, 'type', None), c_ast.FuncDecl)


class Analyzer:
    """Track local values and bounded function-pointer candidates within one function."""

    def __init__(self, fn, profile, source_rel, global_decls):
        self.fn, self.profile, self.source_rel = fn, profile, source_rel
        self.facts, self.env, self.ptrs, self.aliases = {}, {}, {}, {}
        # Pointer entries hold (candidate names, additional targets may be unknown).
        self.variables, self.pointer_vars, self.typedefs = set(), set(), {}
        self.function_names = set()
        self.returned, self.occurrences, self.visits = {}, {}, 0
        self.break_targets = []  # Innermost loop or switch exit collector.
        self.sinks = profile.get('sinks') or {}
        self.sink_args = profile.get('sink_args') or {}
        self.call_sink_args = profile.get('c_sink_args') or {}
        self.sources = profile.get('request_functions') or profile.get('c_return_sources') or {}
        self.buffer_sources = profile.get('c_buffer_sources') or {}
        self.transfers = profile.get('c_buffer_transfers') or {}
        self.formats = profile.get('c_format_args') or {}
        self.guards = set(profile.get('guards') or [])
        self.sanitizers = set(profile.get('sanitizers') or [])
        self.kill = set(profile.get('kill_funcs') or [])
        self.function_names.update(self.sinks)
        self.function_names.update(self.sources)
        self.function_names.update(self.buffer_sources)
        self.function_names.update(self.transfers)
        self.function_names.update(self.formats)
        self.function_names.update(self.guards | self.sanitizers | self.kill)
        for node in global_decls:
            if isinstance(node, c_ast.Typedef):
                self.typedefs[node.name] = node.type
            elif isinstance(node, c_ast.FuncDef):
                self.function_names.add(node.decl.name)
            elif isinstance(node, c_ast.Decl) and function_decl(node):
                self.function_names.add(node.name)
        for node in global_decls:
            if isinstance(node, c_ast.Decl) and not function_decl(node) and node.name:
                self.declare(node, global_init=True)
        params = getattr(fn.decl.type.args, 'params', None) or []
        legacy_params = {decl.name: decl for decl in fn.param_decls or []}
        for index, param in enumerate(params):
            name = getattr(param, 'name', None)
            if not name:
                continue
            param = legacy_params.get(name, param)
            self.variables.add(name)
            self.env[name] = {'P|' + str(index): []}
            self.ptrs[name] = (set(), True)
            if self.is_pointer(getattr(param, 'type', None)):
                self.pointer_vars.add(name)
            self.aliases.pop(name, None)
            label = None
            entry = (profile.get('c_entry_params') or {}).get(fn.decl.name, {})
            if entry:
                label = entry.get(name) or entry.get(str(index))
            elif fn.decl.name in ('main', 'wmain') and index in (1, 2):
                label = 'argv' if index == 1 else 'environment'
            if label:
                self.env[name]['Q|' + label] = []
                self.add('src', [label, name, line(param)])

    def add(self, kind, value):
        rows = self.facts.setdefault(kind, [])
        if kind in ('c', 'refs', 'src', 'k', 'g') and value in rows:
            return
        rows.append(value)

    def limit(self, message):
        if message not in self.facts.setdefault('limits', []):
            self.facts['limits'].append(message)

    def bounded(self, taint):
        if len(taint) > MAX_ORIGINS:
            self.limit('C expression taint exceeded 128 origins; the retained flows are incomplete.')
            return dict(list(taint.items())[:MAX_ORIGINS])
        return taint

    def tick(self):
        self.visits += 1
        if self.visits > MAX_VISITS:
            self.limit('C function analysis stopped after 100,000 AST visits; its facts are partial.')
            return False
        return True

    def is_pointer(self, node, seen=None):
        seen = seen or set()
        if isinstance(node, (c_ast.PtrDecl, c_ast.ArrayDecl)):
            return True
        if isinstance(node, c_ast.TypeDecl):
            return self.is_pointer(node.type, seen)
        if isinstance(node, c_ast.IdentifierType) and len(node.names) == 1:
            name = node.names[0]
            if name in self.typedefs and name not in seen:
                return self.is_pointer(self.typedefs[name], seen | {name})
        return False

    def pointer_targets(self, node):
        if isinstance(node, (c_ast.Cast, c_ast.UnaryOp)):
            if isinstance(node, c_ast.Cast) or node.op in ('&', '*'):
                return self.pointer_targets(node.expr)
        if isinstance(node, c_ast.TernaryOp):
            a, ua = self.pointer_targets(node.iftrue)
            b, ub = self.pointer_targets(node.iffalse)
            return self.cap_targets(a | b, ua or ub)
        if isinstance(node, c_ast.InitList):
            targets, unknown = set(), False
            for item in node.exprs:
                names, unresolved = self.pointer_targets(item.expr if isinstance(item, c_ast.NamedInitializer) else item)
                targets.update(names)
                unknown = unknown or unresolved
            return self.cap_targets(targets, unknown)
        name = key(node)
        if name in self.ptrs:
            targets, unknown = self.ptrs[name]
            return set(targets), unknown
        if isinstance(node, c_ast.ID) and node.name not in self.variables and node.name in self.function_names:
            return {node.name}, False
        return set(), True

    def cap_targets(self, targets, unknown=False):
        if len(targets) > MAX_TARGETS:
            self.limit('C function-pointer target expansion exceeded 16 candidates; additional targets remain unknown.')
            return set(sorted(targets)[:MAX_TARGETS]), True
        return set(targets), unknown

    def declare(self, node, global_init=False):
        if not node.name:
            return
        if function_decl(node):
            self.function_names.add(node.name)
            return
        name = node.name
        self.variables.add(name)
        if self.is_pointer(node.type):
            self.pointer_vars.add(name)
        self.env[name] = {} if global_init or node.init is not None else {'V|' + name: []}
        self.ptrs[name] = (set(), True)
        if node.init is not None:
            if global_init:
                self.env[name] = {}  # Global initializers are constant expressions in supported C.
                targets, unknown = self.pointer_targets(node.init)
                self.ptrs[name] = self.cap_targets(targets, unknown)
            else:
                self.assign(node, node.init, self.tx(node.init))
            self.aggregate_pointers(name, node.init)

    def aggregate_pointers(self, prefix, node):
        if not isinstance(node, c_ast.InitList):
            return
        for item in node.exprs:
            if isinstance(item, c_ast.NamedInitializer):
                suffix = '.'.join(n.name if isinstance(n, c_ast.ID) else '*' for n in item.name)
                target_key = prefix + '.' + suffix
                self.ptrs[target_key] = self.pointer_targets(item.expr)
                self.aggregate_pointers(target_key, item.expr)

    def assign(self, target, rhs, taint, weak=False):
        name = target.name if isinstance(target, c_ast.Decl) else key(target)
        if not name:
            self.limit('C writes through complex pointer expressions are not fully modeled.')
            return
        partial = isinstance(target, (c_ast.ArrayRef, c_ast.UnaryOp))
        if weak or partial:
            out = copy.deepcopy(self.env.get(name, {}))
            merge(out, taint)
            self.env[name] = self.bounded(out)
        else:
            self.env[name] = copy.deepcopy(self.bounded(taint))
        pointers = self.pointer_targets(rhs)
        if weak or partial:
            old, unknown = self.ptrs.get(name, (set(), True))
            pointers = self.cap_targets(old | pointers[0], unknown or pointers[1])
        self.ptrs[name] = pointers
        if partial:
            self.write_buffer(target, taint)
        elif name in self.pointer_vars:
            alias = key(rhs)
            if alias and alias != name and not isinstance(rhs, c_ast.FuncCall):
                self.aliases[name] = set(self.aliases.get(alias, {alias}))
            else:
                self.aliases.pop(name, None)

    def write_buffer(self, node, taint):
        """Input/copy APIs modify caller storage, including simple local aliases."""
        name = key(node)
        if name is None:
            self.limit('C input written through a complex buffer expression may be absent from later flows.')
            return
        names = {name}
        if not (isinstance(node, c_ast.UnaryOp) and node.op == '&'):
            names.update(self.aliases.get(name, ()))
        for dest in names:
            out = copy.deepcopy(self.env.get(dest, {}))
            merge(out, taint)
            self.env[dest] = self.bounded(out)

    def tx(self, node):
        if node is None or not self.tick():
            return {}
        if isinstance(node, c_ast.Constant):
            return {}
        if isinstance(node, c_ast.ID):
            out = copy.deepcopy(self.env.get(node.name, {} if node.name in self.function_names else {'V|' + node.name: []}))
            for alias in self.aliases.get(node.name, ()):
                merge(out, self.env.get(alias, {}))
            return self.bounded(out)
        if isinstance(node, c_ast.ArrayRef):
            out = self.tx(node.name)
            self.tx(node.subscript)
            if isinstance(node.subscript, c_ast.Constant):
                out = {(origin + '[' + node.subscript.value + ']' if origin in ('Q|argv', 'Q|environment') else origin): sans
                       for origin, sans in out.items()}
            return out
        if isinstance(node, c_ast.StructRef):
            base = self.tx(node.name)
            merge(base, self.env.get(key(node), {}))
            return self.bounded(base)
        if isinstance(node, c_ast.FuncCall):
            return self.call(node)
        if isinstance(node, c_ast.Assignment):
            taint = self.tx(node.rvalue)
            if node.op != '=':
                merge(taint, self.tx(node.lvalue))
            self.assign(node.lvalue, node.rvalue, taint, weak=node.op != '=')
            return taint
        if isinstance(node, c_ast.Cast):
            return self.tx(node.expr)
        if isinstance(node, c_ast.UnaryOp):
            if node.op in ('sizeof', '_Alignof'):
                return {}
            out = self.tx(node.expr)
            if node.op in ('p++', 'p--', '++', '--'):
                name = key(node.expr)
                if name:
                    self.ptrs[name] = (set(), True)
            return {} if node.op == '!' else out
        if isinstance(node, c_ast.BinaryOp):
            left, right = self.tx(node.left), self.tx(node.right)
            if node.op in ('==', '!=', '<', '>', '<=', '>=', '&&', '||'):
                return {}
            merge(left, right)
            return self.bounded(left)
        if isinstance(node, c_ast.TernaryOp):
            self.tx(node.cond)
            baseline = self.state()
            left = self.tx(node.iftrue)
            after_left = self.state()
            self.restore(baseline)
            right = self.tx(node.iffalse)
            self.join_states(after_left, self.state())
            merge(left, right)
            return self.bounded(left)
        if isinstance(node, c_ast.ExprList):
            out = {}
            for expr in node.exprs:
                out = self.tx(expr)
            return out
        if isinstance(node, c_ast.InitList):
            out = {}
            for expr in node.exprs:
                merge(out, self.tx(expr.expr if isinstance(expr, c_ast.NamedInitializer) else expr))
            return self.bounded(out)
        if isinstance(node, c_ast.CompoundLiteral):
            return self.tx(node.init)
        return {}

    def source(self, label, name, at, suffix=''):
        self.add('src', [label, suffix, at])
        return {'Q|' + label + ('[' + suffix + ']' if suffix else ''): []}

    def sink(self, category, name, at, args, extra=''):
        allowed = self.call_sink_args.get(name, self.sink_args.get(category))
        encoded_args = [[i, encoded(taint)] for i, taint in enumerate(args)
                        if encoded(taint) and (allowed is None or i in allowed)]
        if encoded_args:
            self.add('fl', [category, name, at, encoded_args, extra])

    def callsite(self, name, at, args):
        occurrence = self.occurrences.get((name, at), 0) + 1
        self.occurrences[(name, at)] = occurrence
        self.add('ca', [name, at, occurrence, [[i, encoded(value)] for i, value in enumerate(args) if encoded(value)]])
        return 'R|' + name + '|' + str(at) + '|' + str(occurrence)

    def call(self, node):
        at = line(node)
        arg_nodes = node.args.exprs if isinstance(node.args, c_ast.ExprList) else []
        args = [self.tx(arg) for arg in arg_nodes]
        direct = isinstance(node.name, c_ast.ID) and node.name.name not in self.variables
        if direct:
            targets, unknown = {node.name.name}, False
        else:
            targets, unknown = self.pointer_targets(node.name)
            self.tx(node.name)
            self.add('k', ['Dynamic call', 'function pointer', at, text(node)])
            if unknown:
                self.limit('Some C function-pointer targets are unresolved; local initializers and assignments provide only bounded candidates.')
        for arg in arg_nodes:
            refs, _ = self.pointer_targets(arg)
            for name in sorted(refs):
                self.add('refs', [name, at])
        result = {}
        for name in sorted(targets):
            self.add('c', [name, at])
            result_origin = self.callsite(name, at, args)
            if name in self.guards:
                self.add('g', [name, ', '.join(text(arg, 60) for arg in arg_nodes), at])
            if name in self.sinks:
                category = self.sinks[name]
                self.add('k', [category, name, at, text(node)])
                self.sink(category, name, at, args)
            if name in self.formats:
                index = int(self.formats[name])
                if index < len(arg_nodes) and not self.string_literal(arg_nodes[index]):
                    self.add('k', ['Format string', name, at, text(node)])
                    taint = encoded(args[index])
                    if taint:
                        self.add('fl', ['Format string', name, at, [[index, taint]], ''])
            source_result = None
            if name in self.sources:
                spec = self.sources[name]
                label = spec.get('label', name) if isinstance(spec, dict) else spec
                arg_index = spec.get('key_arg', 0) if isinstance(spec, dict) else 0
                suffix = ''
                if arg_index < len(arg_nodes) and self.string_literal(arg_nodes[arg_index]):
                    suffix = text(arg_nodes[arg_index]).strip('"')
                source_result = self.source(str(label), name, at, suffix)
            buffer = self.buffer_sources.get(name)
            if buffer:
                indexes = list(buffer.get('buffer_args', buffer.get('args', [])))
                if 'variadic_from' in buffer:
                    indexes += list(range(int(buffer['variadic_from']), len(arg_nodes)))
                for index in sorted(set(indexes)):
                    if index < len(arg_nodes):
                        read = self.source(buffer.get('label', name), name, at, key(arg_nodes[index]) or '*')
                        self.write_buffer(arg_nodes[index], read)
                        if buffer.get('returns_buffer') or name in ('fgets', 'gets'):
                            source_result = source_result or {}
                            merge(source_result, read)
            transfer = self.transfers.get(name)
            if transfer:
                indexes = list(transfer.get('sources', []))
                if 'variadic_from' in transfer:
                    indexes += list(range(int(transfer['variadic_from']), len(args)))
                copied = {}
                for index in sorted(set(indexes)):
                    if index < len(args):
                        merge(copied, args[index])
                destinations = [int(transfer.get('dest', 0))]
                if 'dests_from' in transfer:
                    destinations = list(range(int(transfer['dests_from']), len(arg_nodes)))
                for index in destinations:
                    if index < len(arg_nodes):
                        self.write_buffer(arg_nodes[index], copied)
                if transfer.get('returns_dest'):
                    source_result = copied
            if source_result is not None:
                merge(result, source_result)
            elif name in self.sanitizers:
                combined = {}
                for value in args:
                    merge(combined, value)
                merge(result, {origin: sans + ([] if name in sans else [name]) for origin, sans in combined.items()})
            elif name not in self.kill and not buffer:
                result[result_origin] = []
        return self.bounded(result)

    @staticmethod
    def string_literal(node):
        while isinstance(node, c_ast.Cast):
            node = node.expr
        return isinstance(node, c_ast.Constant) and node.type == 'string'

    def state(self):
        # Value maps are replaced on writes, so branch snapshots only need new containers.
        return (self.env.copy(), self.ptrs.copy(), self.aliases.copy(),
                self.variables.copy(), self.pointer_vars.copy())

    def restore(self, state):
        self.env, self.ptrs, self.aliases = (state[0].copy(), state[1].copy(), state[2].copy())
        self.variables, self.pointer_vars = state[3].copy(), state[4].copy()

    def restore_scope(self, before, declared):
        for name in declared:
            for current, original in ((self.env, before[0]), (self.ptrs, before[1]), (self.aliases, before[2])):
                for member in set(current) | set(original):
                    if member == name or member.startswith(name + '.'):
                        if member in original:
                            current[member] = original[member]
                        else:
                            current.pop(member, None)
            for current, original in ((self.variables, before[3]), (self.pointer_vars, before[4])):
                if name in original:
                    current.add(name)
                else:
                    current.discard(name)

    def join_states(self, left, right):
        self.restore(left)
        for name, value in right[0].items():
            merged = copy.deepcopy(self.env.get(name, {}))
            merge(merged, value)
            self.env[name] = self.bounded(merged)
        for name in set(left[1]) | set(right[1]):
            a, ua = left[1].get(name, (set(), True))
            b, ub = right[1].get(name, (set(), True))
            self.ptrs[name] = self.cap_targets(a | b, ua or ub)
        for name, aliases in right[2].items():
            self.aliases[name] = self.aliases.get(name, set()) | aliases
        self.variables.update(right[3])
        self.pointer_vars.update(right[4])

    def statement(self, node):
        if node is None or not self.tick():
            return True
        if isinstance(node, c_ast.Compound):
            # Only block-local declarations are restored; writes to outer variables survive.
            before, declared = self.state(), set()
            typedefs = self.typedefs.copy()
            falls_through = True
            for item in node.block_items or []:
                if isinstance(item, c_ast.Decl) and item.name and not function_decl(item):
                    declared.add(item.name)
                if not self.statement(item):
                    falls_through = False
                    break
            self.restore_scope(before, declared)
            self.typedefs = typedefs
            return falls_through
        if isinstance(node, c_ast.Decl):
            self.declare(node)
        elif isinstance(node, c_ast.DeclList):
            for decl in node.decls:
                self.declare(decl)
        elif isinstance(node, c_ast.Typedef):
            self.typedefs[node.name] = node.type
        elif isinstance(node, c_ast.Return):
            merge(self.returned, self.tx(node.expr))
            return False
        elif isinstance(node, c_ast.If):
            self.tx(node.cond)
            baseline = self.state()
            left_falls = self.statement(node.iftrue)
            left = self.state()
            self.restore(baseline)
            right_falls = self.statement(node.iffalse)
            right = self.state()
            if left_falls and right_falls:
                self.join_states(left, right)
            elif left_falls:
                self.restore(left)
            else:
                self.restore(right)
            return left_falls or right_falls
        elif isinstance(node, (c_ast.For, c_ast.While, c_ast.DoWhile)):
            # Retain both zero-iteration and one-iteration values; this is not a loop proof.
            before = self.state()
            declared = []
            if isinstance(node, c_ast.For):
                if isinstance(node.init, c_ast.DeclList):
                    declared = [decl.name for decl in node.init.decls if decl.name]
                self.statement(node.init)
            self.tx(node.cond)
            baseline = self.state()
            self.break_targets.append(None)
            try:
                self.statement(node.stmt)
            finally:
                self.break_targets.pop()
            if isinstance(node, c_ast.For):
                self.tx(node.next)
            self.join_states(baseline, self.state())
            self.restore_scope(before, declared)
        elif isinstance(node, c_ast.Switch):
            self.tx(node.cond)
            baseline = self.state()
            branches = getattr(node.stmt, 'block_items', None) or [node.stmt]
            # A case can be entered directly or by falling through from the previous case.
            exits = [] if any(isinstance(branch, c_ast.Default) for branch in branches) else [baseline]
            preceding = None
            self.break_targets.append(exits)
            try:
                for branch in branches:
                    self.restore(baseline)
                    if preceding is not None:
                        self.join_states(baseline, preceding)
                    falls = self.statement(branch)
                    preceding = self.state() if falls else None
            finally:
                self.break_targets.pop()
            if preceding is not None:
                exits.append(preceding)
            if exits:
                self.restore(exits[0])
                for state in exits[1:]:
                    self.join_states(self.state(), state)
            else:
                return False
        elif isinstance(node, (c_ast.Case, c_ast.Default)):
            for statement in node.stmts or []:
                if not self.statement(statement):
                    return False
        elif isinstance(node, c_ast.Label):
            return self.statement(node.stmt)
        elif isinstance(node, c_ast.Break):
            if self.break_targets and self.break_targets[-1] is not None:
                self.break_targets[-1].append(self.state())
            return False
        elif isinstance(node, c_ast.Continue):
            return False
        elif isinstance(node, c_ast.Goto):
            self.limit('C goto control flow is approximated in source order.')
        else:
            self.tx(node)
        return True

    def run(self):
        try:
            self.statement(self.fn.body)
        except RecursionError:
            self.limit('C function analysis reached the Python recursion limit; its retained facts are partial.')
        if encoded(self.returned):
            self.facts['ret'] = encoded(self.bounded(self.returned))
        return self.facts


def analyze(fn_ast, profile, source_rel, global_decls=()):
    """Return shared call/source/sink facts for one preprocessed C function."""
    return Analyzer(fn_ast, profile, source_rel, global_decls).run()
