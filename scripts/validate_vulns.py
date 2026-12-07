#!/usr/bin/env python3
"""Validate the public vulnerability registry (vulns/*.json).

Dependency-free. Structural rules come from schemas/vuln-entry.schema.json,
interpreted by a minimal JSON Schema subset (type, enum, required,
properties, additionalProperties, items, minItems, minLength, maxLength,
pattern, format: date). Unsupported keywords fail closed so the schema and
validator cannot silently drift. Registry-specific rules are checked after.

Exit codes: 0 = valid, 1 = invalid entries, 2 = usage / setup error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA = ROOT / 'schemas' / 'vuln-entry.schema.json'
DEFAULT_REGISTRY = ROOT / 'vulns'

SUPPORTED = {
    '$schema', '$id', 'title', 'description', 'type', 'enum', 'required',
    'properties', 'additionalProperties', 'items', 'minItems', 'minLength',
    'maxLength', 'pattern', 'format',
}
TYPES = {
    'object': dict, 'array': list, 'string': str,
}


class SchemaError(Exception):
    """The schema itself uses something this validator does not support."""


def check_schema(schema: Any, path: str = '#') -> None:
    """Walk the whole schema once, independent of any data, and fail closed."""
    if not isinstance(schema, dict):
        raise SchemaError(f'schema node at {path} is not an object')
    unknown = set(schema) - SUPPORTED
    if unknown:
        raise SchemaError(f'unsupported schema keywords at {path}: {sorted(unknown)}')
    if 'type' in schema and schema['type'] not in TYPES:
        raise SchemaError(f'unsupported type {schema["type"]!r} at {path}')
    if 'format' in schema and schema['format'] != 'date':
        raise SchemaError(f'unsupported format {schema["format"]!r} at {path}')
    if 'additionalProperties' in schema and not isinstance(schema['additionalProperties'], bool):
        raise SchemaError(f'additionalProperties must be boolean at {path}')
    for key, sub in schema.get('properties', {}).items():
        check_schema(sub, f'{path}/properties/{key}')
    if 'items' in schema:
        check_schema(schema['items'], f'{path}/items')


def check(value: Any, schema: dict, path: str, errors: list[str]) -> None:
    """Validate value against a schema already accepted by check_schema()."""
    expected = schema.get('type')
    if expected:
        if not isinstance(value, TYPES[expected]):
            errors.append(f'{path}: expected {expected}')
            return
    if 'enum' in schema and value not in schema['enum']:
        errors.append(f'{path}: {value!r} not in {schema["enum"]}')
    if isinstance(value, str):
        if len(value) < schema.get('minLength', 0):
            errors.append(f'{path}: shorter than {schema["minLength"]}')
        if 'maxLength' in schema and len(value) > schema['maxLength']:
            errors.append(f'{path}: longer than {schema["maxLength"]}')
        if 'pattern' in schema and not re.search(schema['pattern'], value):
            errors.append(f'{path}: does not match {schema["pattern"]}')
        fmt = schema.get('format')
        if fmt == 'date':
            try:
                dt.date.fromisoformat(value)
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
                    raise ValueError
            except ValueError:
                errors.append(f'{path}: not a YYYY-MM-DD date')
    if isinstance(value, list):
        if len(value) < schema.get('minItems', 0):
            errors.append(f'{path}: fewer than {schema["minItems"]} items')
        if 'items' in schema:
            for i, item in enumerate(value):
                check(item, schema['items'], f'{path}[{i}]', errors)
    if isinstance(value, dict):
        props = schema.get('properties', {})
        for key in schema.get('required', []):
            if key not in value:
                errors.append(f'{path}: missing required {key!r}')
        if schema.get('additionalProperties', True) is False:
            for key in sorted(set(value) - set(props)):
                errors.append(f'{path}: unexpected property {key!r}')
        for key, sub in props.items():
            if key in value:
                check(value[key], sub, f'{path}.{key}', errors)


def registry_rules(entry: dict, file: Path, today: dt.date) -> list[str]:
    errors: list[str] = []
    if entry.get('id') and file.stem != entry['id']:
        errors.append(f'id {entry["id"]!r} does not match filename {file.name!r}')
    dates = entry.get('dates') if isinstance(entry.get('dates'), dict) else {}
    parsed: dict[str, dt.date] = {}
    for key, raw in dates.items():
        try:
            parsed[key] = dt.date.fromisoformat(raw)
        except (TypeError, ValueError):
            pass  # reported by schema check
    reported = parsed.get('reported')
    for key in ('fixed', 'published'):
        if reported and key in parsed and parsed[key] < reported:
            errors.append(f'dates.{key} is before dates.reported')
    for key, value in parsed.items():
        if value > today:
            errors.append(f'dates.{key} is in the future')
    if entry.get('status') == 'fixed':
        if not entry.get('fixed_in'):
            errors.append('status "fixed" requires non-empty fixed_in')
        if 'fixed' not in dates:
            errors.append('status "fixed" requires dates.fixed')
    cvss = entry.get('cvss')
    if isinstance(cvss, dict) and isinstance(cvss.get('vector'), str):
        if not cvss['vector'].startswith(f'CVSS:{cvss.get("version")}/'):
            errors.append('cvss.vector prefix does not match cvss.version')
    return errors


def validate(registry: Path, schema_path: Path, today: dt.date) -> tuple[int, list[str]]:
    schema = json.loads(schema_path.read_text(encoding='utf-8'))
    check_schema(schema)
    failures: list[str] = []
    files = sorted(p for p in registry.glob('*.json') if p.is_file() and not p.is_symlink())
    seen: dict[str, str] = {}
    # The registry is flat: anything that is not a regular top-level file
    # (subdirectories, symlinks) would bypass validation, so reject it.
    for other in sorted(registry.iterdir()):
        if other.is_symlink() or not other.is_file():
            failures.append(f'{other.name}: unexpected non-file entry in registry')
        elif other.suffix != '.json' and other.name != 'README.md':
            failures.append(f'{other.name}: unexpected file in registry')
    for file in files:
        try:
            entry = json.loads(file.read_text(encoding='utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            failures.append(f'{file.name}: invalid JSON ({exc})')
            continue
        errors: list[str] = []
        check(entry, schema, '$', errors)
        if isinstance(entry, dict):
            errors += registry_rules(entry, file, today)
            entry_id = entry.get('id')
            if isinstance(entry_id, str):
                if entry_id in seen:
                    errors.append(f'duplicate id, also in {seen[entry_id]}')
                seen[entry_id] = file.name
        failures += [f'{file.name}: {e}' for e in errors]
    return len(files), failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--registry', type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument('--schema', type=Path, default=DEFAULT_SCHEMA)
    parser.add_argument('--today', type=dt.date.fromisoformat,
                        default=dt.datetime.now(dt.timezone.utc).date(),
                        help='override current UTC date (tests)')
    args = parser.parse_args(argv)
    if not args.registry.is_dir() or not args.schema.is_file():
        print('FAIL: registry directory or schema file not found', file=sys.stderr)
        return 2
    try:
        count, failures = validate(args.registry, args.schema, args.today)
    except (SchemaError, json.JSONDecodeError) as exc:
        print(f'FAIL: schema error: {exc}', file=sys.stderr)
        return 2
    print(f'CHECKED_ENTRIES={count}')
    print(f'FINDINGS={len(failures)}')
    for failure in failures:
        print(f'INVALID: {failure}')
    print(f'VULN_REGISTRY={"FAIL" if failures else "PASS"}')
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
