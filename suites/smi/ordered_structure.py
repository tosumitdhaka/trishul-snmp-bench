"""Reconstruct *necessary* emitted-IR screens; not ASN.1 semantic validation.

Adapted from structural projections in Trishul SMI's v0.6.4 correctness
public_proof.py (ac7fbbb4, Copyright (c) 2026 GhaatakJi, MIT).  No engine
imports, source text, free-form descriptions or diagnostics are exported.
Replay verifies the projection and its arithmetic, not hidden raw bytes.
"""
import json
import re
from collections import Counter, defaultdict
from hashlib import sha256

from suites.smi.coverage import _absolute_oid, _safe_component, _safe_path, _sha

VERSION = 2
MAX_MODULES = 10_000
MAX_ROWS = 1_000_000
MAX_ITEMS = 1_000_000
MAX_BYTES = 256 << 20
SECTIONS = ('objects', 'notifications')
REF_FIELDS = ('index', 'augments', 'members', 'enterprise')
OBJECT_FIELDS = ('class', 'object_type', 'nodetype', 'syntax', 'max_access', 'maxaccess',
                 'access', 'status', 'constraints', 'enums', 'units', 'trap_number')
TYPE_FIELDS = ('class', 'base_type', 'constraints', 'enums', 'status')
TOKENS = frozenset(('OCTET STRING', 'OBJECT IDENTIFIER', 'SEQUENCE OF', 'BIT STRING'))
BUILTINS = frozenset(('INTEGER', 'Integer32', 'Unsigned32', 'OCTET STRING', 'OBJECT IDENTIFIER',
                      'BIT STRING', 'BITS', 'SEQUENCE', 'Counter32', 'Counter64', 'Gauge32',
                      'TimeTicks', 'IpAddress', 'Opaque', 'NULL'))
SEQUENCE = re.compile(r'SEQUENCE OF ([A-Z](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,62})\Z', re.ASCII)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'),
                      allow_nan=False).encode()


def commitment(label, value):
    return sha256(b'TSMI-ORDERED-STRUCTURE-V1\0'+label.encode('ascii')+b'\0'+canonical(value)).hexdigest()


def legacy_hash(label, value):
    return sha256(b'TSMI-ORDERED-CORRECTNESS-V1\0'+label.encode('ascii')+b'\0'+canonical(value)).hexdigest()


def opaque(value):
    return {'opaque_sha256': commitment('opaque', value)}


def ident(value):
    # Preserve the existing ordered_coverage.safe_id wire identity.
    if _safe_component(value):
        return value
    return {'opaque_sha256': legacy_hash('identifier', value)}


def is_opaque(value):
    return isinstance(value, dict) and set(value) == {'opaque_sha256'} and _sha(value['opaque_sha256'])


def opaque_count(value):
    if is_opaque(value):
        return 1
    if isinstance(value, dict):
        return sum(opaque_count(v) for v in value.values())
    if isinstance(value, list):
        return sum(opaque_count(v) for v in value)
    return 0


def token(value):
    need(_safe_component(value) or is_opaque(value), 'invalid structural identifier')
    return canonical(value)


def integer(value):
    return type(value) is int and -(2**63) <= value <= 2**64-1


def valid_constraints(value):
    if not isinstance(value, dict) or set(value) != {'kind', 'data'}:
        return False
    kind, data = value['kind'], value['data']
    if kind not in ('enum', 'bits', 'range', 'size') or not isinstance(data, list) or len(data) > MAX_ITEMS:
        return False
    for pair in data:
        if not isinstance(pair, list) or len(pair) != 2:
            return False
        if kind in ('enum', 'bits'):
            if not (_safe_component(pair[0]) or is_opaque(pair[0])) or not integer(pair[1]):
                return False
        elif not all(integer(v) or isinstance(v, str) and v in ('MIN', 'MAX') for v in pair):
            return False
    return True


def valid_enums(value):
    return isinstance(value, dict) and 'opaque_sha256' not in value and len(value) <= MAX_ITEMS and all(
        _safe_component(k) and integer(n) for k, n in value.items())


def selected(entry, keys):
    """Closed structural fields only; opaque unsupported shapes and all UNITS text."""
    out = {}
    for k in keys:
        if k not in entry:
            continue
        v = entry[k]
        m = SEQUENCE.fullmatch(v) if k in ('syntax', 'base_type') and isinstance(v, str) else None
        if m:
            out[k] = {'sequence_of_entry': m[1], 'scalar_sha256': commitment('syntax', v)}
        elif k == 'constraints' and isinstance(v, dict) and set(v) == {'kind', 'data'} and isinstance(v['data'], list):
            # Closed enum/BITS context: preserve original order and numeric values.
            candidate = {**v}
            if v['kind'] in ('enum', 'bits'):
                if not (len(v['data']) <= MAX_ITEMS and all(isinstance(pair, list) and len(pair) == 2
                        and isinstance(pair[0], str) for pair in v['data'])):
                    out[k] = opaque(v)
                    continue
                candidate['data'] = [[ident(label), number] for label, number in v['data']]
            out[k] = candidate if valid_constraints(candidate) else opaque(v)
        elif k == 'enums' and valid_enums(v) or v is None or (k not in ('units', 'constraints', 'enums') and
                            (integer(v) or isinstance(v, str) and (_safe_component(v) or v in TOKENS))):
            out[k] = v
        else:
            out[k] = opaque(v)
    return out


def check_selected(fields, keys):
    need(isinstance(fields, dict) and set(fields) <= set(keys), 'unknown selected field')
    for k, v in fields.items():
        if v is None or is_opaque(v):
            continue
        if k in ('syntax', 'base_type') and isinstance(v, dict) and set(v) == {'sequence_of_entry', 'scalar_sha256'}:
            name = v['sequence_of_entry']
            need(isinstance(name, str) and SEQUENCE.fullmatch('SEQUENCE OF '+name)
                 and v['scalar_sha256'] == commitment('syntax', 'SEQUENCE OF '+name), 'invalid sequence type witness')
        elif k == 'constraints':
            need(valid_constraints(v), 'invalid selected constraint shape')
        elif k == 'enums':
            need(valid_enums(v), 'invalid selected enum shape')
        elif k == 'units':
            need(False, 'raw units text')
        else:
            need(integer(v) or isinstance(v, str) and (_safe_component(v) or v in TOKENS), 'invalid selected scalar')


def ref_item(item):
    h = commitment('reference_item', item)
    if isinstance(item, str):
        return ['symbol', ident(item), None, h]
    if isinstance(item, dict):
        target, provider = item.get('object'), item.get('module')
        exact = set(item) == {'object', 'module'} and _safe_component(target) and _safe_component(provider)
        # Preserve the old name-only screen for opaque shapes, but never use
        # their partially visible identity as an exact candidate witness.
        return ['qualified' if exact else 'qualified_opaque',
                ident(target) if isinstance(target, str) else None,
                ident(provider) if isinstance(provider, str) else None, h]
    return ['unknown', None, None, h]


def ref_value(value):
    # An absent field is not a null field, nor an empty list. Include outer shape.
    form = 'list' if isinstance(value, list) else 'null' if value is None else 'single'
    items = value if form == 'list' else [] if form == 'null' else [value]
    need(len(items) <= MAX_ITEMS, 'reference item cap')
    return [form, [ref_item(v) for v in items], legacy_hash('reference', value)]


def check_refs(refs):
    need(isinstance(refs, dict) and set(refs) <= set(REF_FIELDS), 'bad reference fields')
    for form, items, h in refs.values():
        need(form in ('list', 'null', 'single') and isinstance(items, list) and len(items) <= MAX_ITEMS
             and (form == 'list' or len(items) == int(form == 'single')) and _sha(h), 'bad reference shape')
        reconstructed = []
        complete = True
        for kind, target, provider, item_hash in items:
            need(kind in ('symbol', 'qualified', 'qualified_opaque', 'unknown') and _sha(item_hash),
                 'bad reference item')
            need((kind != 'symbol' or target is not None and provider is None)
                 and (kind != 'unknown' or target is None and provider is None), 'bad reference identity')
            for item in (target, provider):
                if item is not None:
                    token(item)
            if kind == 'symbol' and isinstance(target, str):
                need(item_hash == commitment('reference_item', target), 'changed reference item commitment')
                reconstructed.append(target)
            elif kind == 'qualified':
                need(_safe_component(target) and _safe_component(provider), 'unreconstructible qualified reference')
                raw = {'module': provider, 'object': target}
                need(item_hash == commitment('reference_item', raw), 'changed qualified reference item commitment')
                reconstructed.append(raw)
            else:
                complete = False
        if complete:
            raw = reconstructed if form == 'list' else None if form == 'null' else reconstructed[0]
            need(h == legacy_hash('reference', raw), 'changed reference field commitment')


def oid_value(v):
    if v is None:
        return None
    return v if isinstance(v, str) and 1 <= len(v) <= 1536 and v.isascii() and all(
        c in '0123456789.' for c in v) else opaque(v)


def path_value(v):
    if v is None:
        return None
    return v if isinstance(v, list) and len(v) <= 128 and all(type(a) is int and 0 <= a < 2**32
                                                            for a in v) else opaque(v)


def project_structural(modules):
    """Called on actual raw modules already read by the trusted collector."""
    need(isinstance(modules, dict) and len(modules) <= MAX_MODULES, 'module cap')
    rows = []
    count = 0
    for n, m in sorted(modules.items()):
        need(_safe_component(n) and isinstance(m, dict) and m.get('module') == n, 'module identity')
        need(all(k in m and isinstance(m[k], dict) for k in ('imports', *SECTIONS, 'types')),
             'missing or invalid required emitted map')
        imports = m['imports']
        need(isinstance(imports, dict) and all(isinstance(v, list) and all(isinstance(s, str) for s in v)
                                             for v in imports.values()), 'bad emitted imports')
        ir = sorted([[ident(p), [ident(s) for s in syms]] for p, syms in imports.items()], key=canonical)
        nodes, types = [], []
        for sec in SECTIONS:
            entries = m[sec]
            need(isinstance(entries, dict), 'bad object inventory')
            for symbol, e in entries.items():
                need(isinstance(e, dict), 'bad emitted object')
                nodes.append([sec, ident(symbol), 'oid' in e, oid_value(e.get('oid')),
                              'oid_path' in e, path_value(e.get('oid_path')), selected(e, OBJECT_FIELDS),
                              {k: ref_value(e[k]) for k in REF_FIELDS if k in e}])
        entries = m['types']
        need(isinstance(entries, dict), 'bad type inventory')
        for name, e in entries.items():
            need(isinstance(e, dict), 'bad emitted type')
            types.append([ident(name), selected(e, TYPE_FIELDS)])
        count += len(ir)+len(nodes)+len(types)+sum(len(s) for _, s in ir)
        count += sum(len(v[1]) for row in nodes for v in row[7].values())
        need(count <= MAX_ROWS, 'structural row cap')
        rows.append([n, ir, sorted(nodes, key=canonical), sorted(types, key=canonical)])
    proof = {'version': VERSION, 'modules': rows}
    need(len(canonical(proof)) <= MAX_BYTES, 'structural document cap')
    return proof


def inventory(proof):
    """Strict egress/replay shape with no unverifiable counter or provider annotations."""
    need(isinstance(proof, dict) and set(proof) == {'version', 'modules'}
         and type(proof['version']) is int and proof['version'] == VERSION, 'bad structural protocol')
    rows = proof['modules']
    need(isinstance(rows, list) and len(rows) <= MAX_MODULES, 'structural module cap')
    mods, count = {}, 0
    for n, ir, nodes, types in rows:
        need(_safe_component(n) and n not in mods and (not mods or n > next(reversed(mods))), 'duplicate/unsorted module')
        need(all(isinstance(v, list) and v == sorted(v, key=canonical) for v in (ir, nodes, types)),
             'unsorted structural rows')
        imp, own, ty = {}, {}, {}
        for provider, syms in ir:
            p = token(provider)
            need(p not in imp and isinstance(syms, list), 'duplicate provider')
            imp[p] = (provider, [token(s) for s in syms])
        for sec, symbol, has_oid, oid, has_path, path, fields, refs in nodes:
            key = (sec, token(symbol))
            need(sec in SECTIONS and key not in own and type(has_oid) is bool and type(has_path) is bool
                 and (has_oid or oid is None) and (has_path or path is None), 'duplicate/bad object identity')
            need(is_opaque(oid) or oid == oid_value(oid), 'unsafe dotted OID')
            need(is_opaque(path) or path == path_value(path), 'unsafe OID path')
            check_selected(fields, OBJECT_FIELDS)
            check_refs(refs)
            own[key] = (symbol, has_oid, oid, has_path, path, fields, refs)
        for name, fields in types:
            k = token(name)
            need(k not in ty, 'duplicate type identity')
            check_selected(fields, TYPE_FIELDS)
            ty[k] = fields
        count += len(ir)+len(nodes)+len(types)+sum(len(s) for _, s in ir)
        count += sum(len(v[1]) for row in nodes for v in row[7].values())
        need(count <= MAX_ROWS, 'structural row cap')
        mods[n] = (imp, own, ty)
    need(len(canonical(proof)) <= MAX_BYTES, 'structural document cap')
    return mods


def emitted(node):
    _, present, oid, has_path, path, _, _ = node
    return oid if present and has_path and isinstance(oid, str) and isinstance(path, list) and path and (
        oid == '.'.join(map(str, path))) else None


def replay_structural(proof, results, providers, anchors=None, *, expected_screens=None,
                      expected_modules=None, expected_owners=None, expected_refs=None, expected_legacy_screens=None):
    """Rebuild exact emitted owners and candidate bindings from public typed rows.

    `results`/`providers` have passed the ordered source/cache identity verifier.
    An exact path match is a *candidate artifact*, not proof of ASN.1 resolution.
    A source anchor additionally needs explicit raw SHA proof in the oracle.
    """
    mods = inventory(proof)
    anchors = anchors or {}
    # Cross-check the old public projection independently: exact identities,
    # emitted OID and type counts, not an unprovable raw hidden-field hash.
    if expected_modules is not None:
        module_rows = [[n, sorted((p for p, _ in imp.values()), key=canonical), len(types)]
                       for n, (imp, _, types) in mods.items()]
        need(canonical(module_rows) == canonical(expected_modules), 'structural module projection drift')
    if expected_owners is not None:
        owner_rows = sorted([[n, sec, node[0], emitted(node)] for n, (_, own, _) in mods.items()
                             for (sec, _), node in own.items()], key=canonical)
        old = sorted([row[:4] for row in expected_owners], key=canonical)
        need(canonical(owner_rows) == canonical(old), 'structural owner projection drift')
        for row in expected_owners:
            if len(row) != 7:
                continue  # Optional identity-only projection in small controls.
            n, sec, symbol, _, path_hash, _, entry_hash = row
            node = mods[n][1][sec, token(symbol)]
            if not is_opaque(node[4]):
                need(path_hash == legacy_hash('oid_path', node[4]), 'structural path commitment drift')
            fields = node[5]
            entry = {'module': n, 'object': symbol, 'class': fields.get('class'),
                     'object_type': fields.get('object_type')}
            if entry['object_type'] == 'OBJECT-TYPE':
                entry['nodetype'] = fields.get('nodetype', 'scalar')
            if not any(is_opaque(v) for v in entry.values()):
                need(entry_hash == legacy_hash('typed_index_entry', entry), 'structural owner field commitment drift')
    if expected_refs is not None:
        raw_refs = sorted([[n, sec, node[0], field, h] for n, (_, own, _) in mods.items()
                           for (sec, _), node in own.items() for field, (form, items, h) in node[6].items()
                           if items], key=canonical)
        need(canonical(raw_refs) == canonical(expected_refs), 'structural reference commitment drift')
    src, bypath = {}, defaultdict(set)
    result_names = set()
    for r in results:
        n = r['name']
        need(n not in result_names, 'duplicate result module')
        result_names.add(n)
        if r['status'] not in ('compiled', 'cached'):
            continue
        s = r.get('source')
        if n in mods and isinstance(s, dict) and _safe_path(s.get('relative_path')) and _sha(s.get('sha256')):
            src[n] = s
            bypath[s['relative_path']].add(n)
    need(set(mods) == {r['name'] for r in results if r['status'] in ('compiled', 'cached')}, 'structural/result inventory mismatch')
    groups, screen, legacy = defaultdict(list), {}, {}
    for n, (_, own, _) in mods.items():
        for (sec, _), node in own.items():
            oid = emitted(node)
            if oid is not None:
                groups[oid].append((n, sec, node[0]))

    def artifact_candidates(provider):
        rel = providers.get(provider) if isinstance(provider, str) else None
        return sorted(bypath.get(rel, ())) if rel is not None else []

    def ref_candidates(imp, own, n, kind, target, provider):
        if not isinstance(target, str):
            return [], 0
        t = token(target)
        if kind == 'qualified':
            return (([n] if provider == n else artifact_candidates(provider)), 1) if provider is not None else ([], 0)
        if kind == 'symbol':
            # Preserve local precedence as in the source-visible screen.
            if any((sec, t) in own for sec in SECTIONS):
                return [n], 1
            claimed = [p for p, syms in imp.values() if t in syms]
            return sorted({a for p in claimed for a in artifact_candidates(p)}), len(claimed)
        return [], 0

    for n, (imp, own, types) in mods.items():
        s = Counter(dict.fromkeys(('providers', 'missing_or_unwitnessed_provider', 'provider_source_absent_or_implicit_unknown',
                                  'selected_provider_not_emitted', 'multi_provider_artifacts',
                                  'reference_items', 'missing_reference_witnesses', 'multiple_reference_witnesses',
                                  'reference_without_absolute_syntax', 'type_rows', 'type_references',
                                  'unwitnessed_type_references', 'multiple_type_candidates', 'oid_nodes',
                                  'emitted_numeric_nodes', 'unresolved_oid_nodes', 'unknown_anchor_nodes',
                                  'verified_anchor_nodes', 'suffix_only_nodes', 'inconsistent_explicit_oid', 'ambiguous_owned_keys',
                                  'opaque_selected_fields', 'opaque_selected_values', 'hashed_units_fields',
                                  'opaque_owner_identifiers', 'opaque_type_identifiers', 'opaque_import_identifiers',
                                  'opaque_reference_identifiers', 'unknown_reference_items'), 0))
        closure = set()
        old = {"missing_provider_artifacts": sorted([p for p, _ in imp.values()
                    if not isinstance(p, str) or p not in mods], key=canonical),
               "reference_items": 0, "missing_reference_witnesses": 0, "oid_nodes": len(own),
               "unresolved_oid_nodes": 0, "unknown_anchor_nodes": 0, "ambiguous_owned_keys": 0}
        s['type_rows'] = len(types)
        # token() canonicalizes either a JSON string or an opaque digest map.
        s['opaque_type_identifiers'] = sum(k.startswith(b'{') for k in types)
        for p, imported in imp.values():
            s['opaque_import_identifiers'] += is_opaque(p) + sum(k.startswith(b'{') for k in imported)
            candidates = artifact_candidates(p)
            closure.update(candidates)
            s['providers'] += 1
            s['missing_or_unwitnessed_provider'] += not candidates
            selected_source = isinstance(p, str) and p in providers
            s['provider_source_absent_or_implicit_unknown'] += not selected_source
            s['selected_provider_not_emitted'] += selected_source and not candidates
            s['multi_provider_artifacts'] += len(candidates) > 1
        for (sec, sym), node in own.items():
            name, _, _, _, path, fields, refs = node
            s['oid_nodes'] += 1
            s['opaque_owner_identifiers'] += is_opaque(name)
            oid = emitted(node)
            s['emitted_numeric_nodes'] += oid is not None
            absolute = _absolute_oid(oid)
            anchor = anchors.get((n, sec, name)) if isinstance(name, str) else None
            verified = (absolute and isinstance(anchor, dict) and anchor.get('oid') == oid and n in src
                        and _sha(anchor.get('source_sha256')) and src[n]['sha256'] == anchor['source_sha256'])
            s['verified_anchor_nodes'] += verified
            s['unknown_anchor_nodes'] += absolute and not verified
            s['unresolved_oid_nodes'] += not absolute
            old['unresolved_oid_nodes'] += not absolute
            old_anchor = anchor
            old['unknown_anchor_nodes'] += absolute and old_anchor != oid
            s['suffix_only_nodes'] += not node[1] and isinstance(path, list) and bool(path)
            s['inconsistent_explicit_oid'] += node[1] and oid is None
            for _, items, _ in refs.values():
                for kind, target, provider, _ in items:
                    s['reference_items'] += 1
                    old['reference_items'] += 1
                    s['opaque_reference_identifiers'] += is_opaque(target) + is_opaque(provider)
                    s['unknown_reference_items'] += (kind in ('unknown', 'qualified_opaque')
                                                     or is_opaque(target) or is_opaque(provider))
                    target_key = token(target) if target is not None else None
                    if kind in ('qualified', 'qualified_opaque'):
                        legacy_names = [provider] if provider is not None else []
                    elif kind == 'symbol':
                        legacy_names = [n] if any((sec, target_key) in own for sec in SECTIONS) else [
                            p for p, symbols in imp.values() if target_key in symbols]
                    else:
                        legacy_names = []
                    legacy_hits = sum((sec, target_key) in mods[p][1] for p in legacy_names
                                      if isinstance(p, str) and p in mods for sec in SECTIONS)
                    old['missing_reference_witnesses'] += legacy_hits != 1 or len(legacy_names) != 1
                    candidates, claims = ref_candidates(imp, own, n, kind, target, provider)
                    t = token(target) if target is not None else None
                    hits = [mods[p][1][sec, t] for p in candidates for sec in SECTIONS if (sec, t) in mods[p][1]]
                    s['missing_reference_witnesses'] += not hits
                    s['multiple_reference_witnesses'] += len(hits) > 1 or len(candidates) > 1 or claims > 1
                    s['reference_without_absolute_syntax'] += len(hits) == 1 and not _absolute_oid(emitted(hits[0]))
        for fields in [v[5] for v in own.values()]+list(types.values()):
            opaque_fields = [opaque_count(v) for k, v in fields.items() if k != 'units']
            s['opaque_selected_fields'] += sum(v > 0 for v in opaque_fields)
            s['opaque_selected_values'] += sum(opaque_fields)
            s['hashed_units_fields'] += is_opaque(fields.get('units'))
            syntax = fields.get('syntax', fields.get('base_type'))
            if isinstance(syntax, dict) and 'sequence_of_entry' in syntax:
                syntax = syntax['sequence_of_entry']
            if syntax is None or isinstance(syntax, str) and syntax in BUILTINS:
                continue
            s['type_references'] += 1
            if not isinstance(syntax, str) or not _safe_component(syntax):
                s['unwitnessed_type_references'] += 1
                continue
            t = token(syntax)
            choices = {n} if t in types else set()
            for p, syms in imp.values():
                if t in syms:
                    choices.update(a for a in artifact_candidates(p) if t in mods[a][2])
            s['unwitnessed_type_references'] += not choices
            s['multiple_type_candidates'] += len(choices) > 1
        screen[n] = {'counts': dict(s), 'provider_candidates': sorted(closure)}
        legacy[n] = old
    for owners in groups.values():
        if len(owners) > 1:
            for n in {v[0] for v in owners}:
                screen[n]['counts']['ambiguous_owned_keys'] += 1
                legacy[n]['ambiguous_owned_keys'] += 1
    flagged_fields = ('missing_or_unwitnessed_provider', 'multi_provider_artifacts', 'missing_reference_witnesses',
                      'multiple_reference_witnesses', 'reference_without_absolute_syntax', 'unresolved_oid_nodes',
                      'ambiguous_owned_keys', 'unwitnessed_type_references', 'multiple_type_candidates',
                      'opaque_selected_fields', 'opaque_owner_identifiers', 'opaque_type_identifiers',
                      'opaque_import_identifiers', 'opaque_reference_identifiers', 'unknown_reference_items')
    flagged = {n for n, s in screen.items() if any(s['counts'][f] for f in flagged_fields)}
    closure_flagged = set(flagged)
    reverse = defaultdict(set)
    for n, s in screen.items():
        for p in s['provider_candidates']:
            reverse[p].add(n)
    todo = list(flagged)
    while todo:
        for p in reverse[todo.pop()]-closure_flagged:
            todo.append(p)
            closure_flagged.add(p)
    if expected_legacy_screens is not None:
        need(canonical(legacy) == canonical(expected_legacy_screens), 'legacy necessary screen replay drift')
    result = {'version': VERSION, 'semantic_qualified': False, 'modules': screen, 'legacy_necessary_screens': legacy,
              'flagged_modules': sorted(flagged), 'closure_flagged_modules': sorted(closure_flagged),
              'unique_emitted_keys': sum(len(v) == 1 for v in groups.values()),
              'ambiguous_emitted_keys': sum(len(v) > 1 for v in groups.values())}
    if expected_screens is not None:
        need(canonical(result) == canonical(expected_screens), 'structural screen replay drift')
    return result
