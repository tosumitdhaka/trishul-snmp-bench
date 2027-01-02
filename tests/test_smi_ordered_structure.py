"""Untimed structural projection controls; no product execution or source downloads."""
import copy
import unittest

from suites.smi import ordered_structure as proof


def module(name, *, imports=None, objects=None, notifications=None, types=None):
    return {'module': name, 'imports': imports or {}, 'objects': objects or {},
            'notifications': notifications or {}, 'types': types or {}}


def node(oid='1.3.6.1', **fields):
    base = {'class': 'objecttype', 'object_type': 'OBJECT-TYPE', 'nodetype': 'scalar'}
    if oid is not None:
        base.update(oid=oid, oid_path=list(map(int, oid.split('.'))))
    return {**base, **fields}


def result(name, path, sha='a'*64):
    return {'name': name, 'status': 'compiled', 'source': {'relative_path': path, 'sha256': sha}}


class OrderedStructureTests(unittest.TestCase):
    def setUp(self):
        self.mods = {
            'A-MIB': module('A-MIB', imports={'B-MIB': ['leaf', 'RowType'], 'ABSENT-MIB': ['missing']},
                            objects={'root': node(syntax='SEQUENCE OF RowType',
                                                  members=['leaf', 'missing'],
                                                  constraints={'kind': 'enum', 'data': [['st1', 1], ['st1', 2]]},
                                                  enums={'st1': 2}, units='test-free-form-prose'),
                                     'suffix': node(None, oid_path=[9])}),
            'B-MIB': module('B-MIB', objects={'leaf': node()}, types={'RowType': {'base_type': 'INTEGER'}}),
            'C-MIB': module('C-MIB', imports={'A-MIB': ['root']}, objects={'c': node('1.3.6.2')})}
        self.results = [result(n, n) for n in self.mods]
        self.providers = {n: n for n in self.mods}

    def replay(self, p=None, **kwargs):
        return proof.replay_structural(p or proof.project_structural(self.mods), self.results,
                                       self.providers, **kwargs)

    def test_reconstruct_missing_source_suffix_collision_and_closure(self):
        p = proof.project_structural(self.mods)
        x = self.replay(p)
        self.assertFalse(x['semantic_qualified'])
        self.assertEqual(x['ambiguous_emitted_keys'], 1)
        self.assertEqual(x['unique_emitted_keys'], 1)
        a = x['modules']['A-MIB']['counts']
        self.assertEqual(a['missing_or_unwitnessed_provider'], 1)
        self.assertEqual(a['provider_source_absent_or_implicit_unknown'], 1)
        self.assertEqual(a['selected_provider_not_emitted'], 0)
        self.assertEqual(a['missing_reference_witnesses'], 1)
        self.assertEqual(a['suffix_only_nodes'], 1)
        self.assertEqual(a['verified_anchor_nodes'], 0)
        self.assertEqual(a['unwitnessed_type_references'], 0)
        self.assertIn('C-MIB', x['closure_flagged_modules'])
        self.assertEqual(x, self.replay(p, expected_screens=x, expected_legacy_screens=x['legacy_necessary_screens']))
        self.assertNotIn('test-free-form-prose', proof.canonical(p).decode())
        self.assertEqual(p['modules'][0][2][0][6]['constraints']['data'], [['st1', 1], ['st1', 2]])

    def test_same_module_section_collision_and_two_exact_reference_candidates(self):
        self.mods['B-MIB']['notifications']['leaf'] = node()
        x = self.replay()
        self.assertEqual(x['ambiguous_emitted_keys'], 1)
        self.assertEqual(x['modules']['A-MIB']['counts']['multiple_reference_witnesses'], 1)
        self.assertEqual(x['legacy_necessary_screens']['A-MIB']['missing_reference_witnesses'], 2)

    def test_provider_alias_requires_pinned_source_not_name_guess(self):
        self.mods['A-MIB']['imports'] = {'ALIAS-MIB': ['leaf', 'RowType']}
        self.mods['A-MIB']['objects']['root']['members'] = ['leaf']
        self.providers['ALIAS-MIB'] = 'B-MIB'
        x = self.replay()['modules']['A-MIB']['counts']
        self.assertEqual(x['missing_reference_witnesses'], 0)
        self.assertEqual(x['unwitnessed_type_references'], 0)
        self.providers['ALIAS-MIB'] = 'absent-path'
        x = self.replay()['modules']['A-MIB']['counts']
        self.assertEqual(x['missing_reference_witnesses'], 1)
        self.assertEqual(x['unwitnessed_type_references'], 1)

    def test_multiple_claimed_providers_not_silent_even_if_only_one_emitted(self):
        self.mods['A-MIB']['imports']['ABSENT-MIB'].append('leaf')
        self.assertEqual(self.replay()['modules']['A-MIB']['counts']['multiple_reference_witnesses'], 1)

    def test_source_anchor_requires_exact_source_identity(self):
        a = {('A-MIB', 'objects', 'root'): {'oid': '1.3.6.1', 'source_sha256': 'a'*64}}
        self.assertEqual(self.replay(anchors=a)['modules']['A-MIB']['counts']['verified_anchor_nodes'], 1)
        a[('A-MIB', 'objects', 'root')]['source_sha256'] = 'b'*64
        self.assertEqual(self.replay(anchors=a)['modules']['A-MIB']['counts']['verified_anchor_nodes'], 0)
        # Syntactically plausible suffix path is never an absolute witness.
        self.mods['A-MIB']['objects']['suffix']['oid_path'] = [1, 3, 6]
        a[('A-MIB', 'objects', 'suffix')] = {'oid': '1.3.6', 'source_sha256': 'a'*64}
        self.assertEqual(self.replay(anchors=a)['modules']['A-MIB']['counts']['verified_anchor_nodes'], 0)

    def test_duplicate_node_and_type_rejected(self):
        p = proof.project_structural(self.mods)
        p['modules'][0][2].insert(0, copy.deepcopy(p['modules'][0][2][0]))
        with self.assertRaisesRegex(ValueError, 'duplicate/bad object'):
            self.replay(p)
        p = proof.project_structural(self.mods)
        p['modules'][1][3].append(copy.deepcopy(p['modules'][1][3][0]))
        with self.assertRaisesRegex(ValueError, 'duplicate type'):
            self.replay(p)

    def test_malicious_unallowlisted_content_is_opaque_and_forgery_fails(self):
        row = self.mods['A-MIB']['objects']['root']
        row['description'] = 'PRIVATE CONTENT'
        row['constraints'] = {'description': 'PRIVATE CONTENT'}
        row['syntax'] = {'sequence_of_entry': 'RowType', 'scalar_sha256': 'x'*64}
        row['members'] = ['opaque weird target', {'module':'B-MIB','object':'leaf','description':'PRIVATE CONTENT'}]
        p = proof.project_structural(self.mods)
        self.assertNotIn('PRIVATE CONTENT', proof.canonical(p).decode())
        self.assertNotIn('opaque weird target', proof.canonical(p).decode())
        projected = p['modules'][0][2][0][6]
        self.assertTrue(proof.is_opaque(projected['constraints']))
        self.assertTrue(proof.is_opaque(projected['syntax']))
        projected['constraints'] = {'description': 'secretToken123'}
        with self.assertRaisesRegex(ValueError, 'invalid selected constraint'):
            self.replay(p)

    def test_independent_old_projection_and_tampered_counts(self):
        p = proof.project_structural(self.mods)
        modules = [['A-MIB', ['ABSENT-MIB', 'B-MIB'], 0], ['B-MIB', [], 1], ['C-MIB', ['A-MIB'], 0]]
        owners = [[n, sec, row[1], row[3]] for n, _, rows, _ in p['modules'] for row in rows for sec in [row[0]]]
        refs = sorted([[n, row[0], row[1], f, v[2]] for n, _, rows, _ in p['modules'] for row in rows
                       for f, v in row[7].items() if v[1]], key=proof.canonical)
        x = self.replay(p, expected_modules=modules, expected_owners=owners, expected_refs=refs)
        bad = copy.deepcopy(x)
        bad['modules']['A-MIB']['counts']['missing_reference_witnesses'] = 0
        with self.assertRaisesRegex(ValueError, 'structural screen replay drift'):
            self.replay(p, expected_screens=bad)
        with self.assertRaisesRegex(ValueError, 'structural owner projection drift'):
            self.replay(p, expected_owners=owners[:-1])
        with self.assertRaisesRegex(ValueError, 'structural reference commitment drift'):
            self.replay(p, expected_refs=[])
        modules[0][2] = 999
        with self.assertRaisesRegex(ValueError, 'structural module projection drift'):
            self.replay(p, expected_modules=modules)

    def test_explicit_old_path_and_owner_fields_cannot_drift(self):
        p = proof.project_structural(self.mods)
        rows = []
        for n, _, owners, _ in p['modules']:
            for sec, symbol, has_oid, oid, _, path, fields, _ in owners:
                entry = {'module': n, 'object': symbol, 'class': fields['class'],
                         'object_type': fields['object_type'], 'nodetype': fields.get('nodetype', 'scalar')}
                rows.append([n, sec, symbol, oid if has_oid else None,
                             proof.legacy_hash('oid_path', path), 'unknown',
                             proof.legacy_hash('typed_index_entry', entry)])
        self.replay(p, expected_owners=rows)
        bad = copy.deepcopy(rows)
        bad[0][6] = '0'*64
        with self.assertRaisesRegex(ValueError, 'structural owner field commitment drift'):
            self.replay(p, expected_owners=bad)
        bad = copy.deepcopy(rows)
        bad[0][4] = '0'*64
        with self.assertRaisesRegex(ValueError, 'structural path commitment drift'):
            self.replay(p, expected_owners=bad)

    def test_all_required_emitted_maps_must_be_present_dicts(self):
        for field in ('imports', 'objects', 'notifications', 'types'):
            with self.subTest(field=field):
                bad = copy.deepcopy(self.mods)
                del bad['A-MIB'][field]
                with self.assertRaisesRegex(ValueError, 'required emitted map'):
                    proof.project_structural(bad)
                bad = copy.deepcopy(self.mods)
                bad['A-MIB'][field] = []
                with self.assertRaisesRegex(ValueError, 'required emitted map'):
                    proof.project_structural(bad)

    def test_opaque_matching_owner_and_reference_is_unknown_not_binding(self):
        self.mods = {'A-MIB': module('A-MIB', objects={
            'opaque name': node(), 'root': node('1.3.6.2', members=['opaque name'])})}
        self.results = [result('A-MIB', 'A-MIB')]
        self.providers = {'A-MIB': 'A-MIB'}
        x = self.replay()
        a = x['modules']['A-MIB']['counts']
        self.assertEqual(a['missing_reference_witnesses'], 1)
        self.assertEqual(a['opaque_owner_identifiers'], 1)
        self.assertEqual(a['opaque_reference_identifiers'], 1)
        self.assertIn('A-MIB', x['flagged_modules'])
        # Keep old legacy source-name screen for historical comparison only.
        self.assertEqual(x['legacy_necessary_screens']['A-MIB']['missing_reference_witnesses'], 0)

    def test_nested_opaque_constraint_label_and_opaque_type_import_are_flagged(self):
        self.mods = {'A-MIB': module('A-MIB', imports={'A-MIB': ['opaque import']},
            types={'opaque type': {'base_type': 'INTEGER'}}, objects={
                'root': node(constraints={'kind':'enum','data':[['opaque label', 1]]})})}
        self.results = [result('A-MIB', 'A-MIB')]
        self.providers = {'A-MIB': 'A-MIB'}
        x = self.replay()
        a = x['modules']['A-MIB']['counts']
        self.assertEqual(a['opaque_selected_fields'], 1)
        self.assertEqual(a['opaque_selected_values'], 1)
        self.assertEqual(a['opaque_type_identifiers'], 1)
        self.assertEqual(a['opaque_import_identifiers'], 1)
        self.assertIn('A-MIB', x['flagged_modules'])
        raw = proof.canonical(proof.project_structural(self.mods)).decode()
        for secret in ('opaque label','opaque import','opaque type'):
            self.assertNotIn(secret, raw)

    def test_new_structural_version_not_silently_old_receipt(self):
        q = proof.project_structural(self.mods)
        self.assertEqual(q['version'], 2)
        q['version'] = 1
        with self.assertRaisesRegex(ValueError, 'bad structural protocol'):
            self.replay(q)

    def test_committed_qualified_item_and_outer_hash_cannot_hide_visible_mutation(self):
        self.mods['A-MIB']['objects']['root']['members'] = [{'module':'MISSING-MIB','object':'leaf'}]
        q = proof.project_structural(self.mods)
        self.assertEqual(self.replay(q)['modules']['A-MIB']['counts']['missing_reference_witnesses'], 1)
        row = next(row for row in q['modules'][0][2] if row[1] == 'root')
        item = row[7]['members'][1][0]
        item[2] = 'B-MIB'
        with self.assertRaisesRegex(ValueError, 'qualified reference item commitment'):
            self.replay(q)
        item[3] = proof.commitment('reference_item', {'module':'B-MIB','object':'leaf'})
        with self.assertRaisesRegex(ValueError, 'reference field commitment'):
            self.replay(q)

    def test_extra_qualified_shape_is_unknown_not_candidate_selection(self):
        self.mods['A-MIB']['objects']['root']['members'] = [
            {'module':'B-MIB','object':'leaf','description':'PRIVATE EXTRA TEXT'}]
        q = proof.project_structural(self.mods)
        x = self.replay(q)
        self.assertNotIn('PRIVATE EXTRA TEXT', proof.canonical(q).decode())
        self.assertEqual(x['modules']['A-MIB']['counts']['missing_reference_witnesses'], 1)
        self.assertEqual(x['modules']['A-MIB']['counts']['unknown_reference_items'], 1)
        self.assertEqual(x['legacy_necessary_screens']['A-MIB']['missing_reference_witnesses'], 0)

    def test_reproducible_order_preserves_ordered_members(self):
        p = proof.project_structural(self.mods)
        self.assertEqual(p, proof.project_structural(dict(reversed(list(self.mods.items())))))
        self.mods['A-MIB']['objects']['root']['members'].reverse()
        self.assertNotEqual(p, proof.project_structural(self.mods))


if __name__ == '__main__':
    unittest.main()
