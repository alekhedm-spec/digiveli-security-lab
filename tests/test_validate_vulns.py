"""Tests for scripts/validate_vulns.py. Run: python3 -m unittest discover -s tests -v

All entries here are synthetic and describe no real vulnerability.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
import validate_vulns as vv  # noqa: E402

TODAY = dt.date(2026, 12, 7)
VALID = {
    'schema_version': '1.0',
    'id': 'DVSL-2026-0001',
    'title': 'Synthetic example: path check bypass',
    'status': 'fixed',
    'severity': 'medium',
    'summary': 'Synthetic test entry used only by the validator unit tests.',
    'authorization': 'own-project',
    'cvss': {'version': '3.1', 'vector': 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N'},
    'cwe': ['CWE-22'],
    'aliases': ['CVE-2026-12345'],
    'affected': [{'project': 'example-project', 'versions': '< 1.2.0'}],
    'fixed_in': ['1.2.0'],
    'references': ['https://example.com/advisory'],
    'dates': {'reported': '2026-11-01', 'fixed': '2026-11-10', 'published': '2026-11-20'},
}


class RegistryTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.registry = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, entry: object, name: str | None = None) -> None:
        name = name or f'{entry["id"]}.json'  # type: ignore[index]
        (self.registry / name).write_text(json.dumps(entry), encoding='utf-8')

    def run_validate(self) -> list[str]:
        _, failures = vv.validate(self.registry, vv.DEFAULT_SCHEMA, TODAY)
        return failures

    def variant(self, **changes: object) -> dict:
        entry = copy.deepcopy(VALID)
        for key, value in changes.items():
            if value is None:
                entry.pop(key, None)
            else:
                entry[key] = value
        return entry

    def assertFails(self, needle: str) -> None:
        failures = self.run_validate()
        self.assertTrue(any(needle in f for f in failures), failures)

    # --- positive cases ---
    def test_empty_registry_passes(self) -> None:
        self.assertEqual(self.run_validate(), [])

    def test_valid_entry_passes(self) -> None:
        self.write(VALID)
        self.assertEqual(self.run_validate(), [])

    def test_minimal_disclosed_entry_passes(self) -> None:
        entry = {k: VALID[k] for k in ('schema_version', 'id', 'title', 'severity',
                                       'summary', 'authorization', 'affected')}
        entry |= {'status': 'disclosed',
                  'dates': {'reported': '2026-11-01', 'published': '2026-11-02'}}
        self.write(entry)
        self.assertEqual(self.run_validate(), [])

    # --- public-repo safety ---
    def test_open_status_rejected(self) -> None:
        self.write(self.variant(status='open'))
        self.assertFails("'open' not in")

    def test_unknown_property_rejected(self) -> None:
        self.write(self.variant(exploit='steps'))
        self.assertFails("unexpected property 'exploit'")

    def test_future_publication_rejected(self) -> None:
        entry = self.variant()
        entry['dates']['published'] = '2027-01-01'
        self.write(entry)
        self.assertFails('dates.published is in the future')

    def test_unexpected_file_rejected(self) -> None:
        (self.registry / 'notes.txt').write_text('x\n', encoding='utf-8')
        self.assertFails('unexpected file in registry')

    def test_subdirectory_rejected(self) -> None:
        sub = self.registry / '2026'
        sub.mkdir()
        (sub / 'DVSL-2026-0001.json').write_text('{"status": "open"}', encoding='utf-8')
        self.assertFails('2026: unexpected non-file entry in registry')

    def test_symlink_rejected(self) -> None:
        target = self.registry.parent / f'{self.registry.name}-outside.json'
        target.write_text(json.dumps(VALID), encoding='utf-8')
        try:
            (self.registry / 'DVSL-2026-0001.json').symlink_to(target)
            self.assertFails('DVSL-2026-0001.json: unexpected non-file entry')
        finally:
            target.unlink()

    # --- structural ---
    def test_missing_required_field(self) -> None:
        self.write(self.variant(authorization=None))
        self.assertFails("missing required 'authorization'")

    def test_bad_id_pattern(self) -> None:
        self.write(self.variant(id='DVSL-26-1'), name='DVSL-26-1.json')
        self.assertFails('$.id: does not match')

    def test_id_filename_mismatch(self) -> None:
        self.write(VALID, name='DVSL-2026-0002.json')
        self.assertFails('does not match filename')

    def test_duplicate_id(self) -> None:
        self.write(VALID)
        (self.registry / 'DVSL-2026-0001.copy.json').write_text(json.dumps(VALID), encoding='utf-8')
        self.assertFails('duplicate id')

    def test_invalid_json(self) -> None:
        (self.registry / 'DVSL-2026-0001.json').write_text('{', encoding='utf-8')
        self.assertFails('invalid JSON')

    def test_non_https_reference(self) -> None:
        self.write(self.variant(references=['http://example.com']))
        self.assertFails('$.references[0]: does not match')

    def test_bad_date(self) -> None:
        entry = self.variant()
        entry['dates']['reported'] = '2026-13-01'
        self.write(entry)
        self.assertFails('not a YYYY-MM-DD date')

    # --- semantic ---
    def test_fixed_requires_fixed_in_and_date(self) -> None:
        entry = self.variant(fixed_in=None)
        del entry['dates']['fixed']
        self.write(entry)
        failures = self.run_validate()
        self.assertTrue(any('requires non-empty fixed_in' in f for f in failures), failures)
        self.assertTrue(any('requires dates.fixed' in f for f in failures), failures)

    def test_dates_order(self) -> None:
        entry = self.variant()
        entry['dates']['published'] = '2026-10-01'
        self.write(entry)
        self.assertFails('dates.published is before dates.reported')

    def test_cvss_version_mismatch(self) -> None:
        self.write(self.variant(cvss={'version': '4.0', 'vector': VALID['cvss']['vector']}))
        self.assertFails('cvss.vector prefix does not match')

    # --- fail-closed schema handling ---
    def test_unsupported_schema_keyword_fails_closed(self) -> None:
        with self.assertRaises(vv.SchemaError):
            vv.check_schema({'type': 'string', 'minimum': 1})

    def test_unsupported_keyword_in_optional_property_fails_on_empty_registry(self) -> None:
        schema = json.loads(vv.DEFAULT_SCHEMA.read_text(encoding='utf-8'))
        schema['properties']['cvss']['allOf'] = [{}]
        schema_path = self.registry.parent / f'{self.registry.name}-schema.json'
        schema_path.write_text(json.dumps(schema), encoding='utf-8')
        try:
            with self.assertRaises(vv.SchemaError):
                vv.validate(self.registry, schema_path, TODAY)
            self.assertEqual(vv.main(['--registry', str(self.registry),
                                      '--schema', str(schema_path)]), 2)
        finally:
            schema_path.unlink()

    def test_shipped_schema_is_supported(self) -> None:
        vv.check_schema(json.loads(vv.DEFAULT_SCHEMA.read_text(encoding='utf-8')))

    def test_cli_exit_codes(self) -> None:
        self.assertEqual(vv.main(['--registry', str(self.registry), '--today', '2026-12-07']), 0)
        self.write(self.variant(status='open'))
        self.assertEqual(vv.main(['--registry', str(self.registry), '--today', '2026-12-07']), 1)
        self.assertEqual(vv.main(['--registry', str(self.registry / 'missing')]), 2)


if __name__ == '__main__':
    unittest.main()
