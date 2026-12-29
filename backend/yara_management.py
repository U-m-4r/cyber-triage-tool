"""Workspace-wide YARA overrides, scoped to the configured rule directory."""
import re
from pathlib import Path

from flask import current_app, has_app_context
from pymongo.errors import DuplicateKeyError

from backend.db import get_db
from forensics import yara_scanner as scanner


class StaleRules(Exception):
    pass


def load_state(directory, db=None):
    if db is None and has_app_context() and current_app.config['DB_MODE'] == 'mongo':
        db = get_db()
    key = str(Path(directory).resolve())
    if db is not None:
        state = db.yara_settings.find_one({'_id': key})
        if state:
            return state
    return {'_id': key, 'revision': 0, 'changes': {}}


def _single_rule(text):
    if not isinstance(text, str) or not text.strip() or len(text.encode()) > 16384 or '\x00' in text:
        raise ValueError('Enter one YARA rule up to 16 KiB.')
    if not re.match(r'^\s*rule\s+', text):
        raise ValueError('Start with a public rule declaration, such as rule Example { ... }.')
    try:
        rules = list(scanner.yara.compile(source=text, includes=False))
    except scanner.yara.Error as exc:
        raise ValueError(str(exc)) from exc
    if len(rules) != 1:
        raise ValueError('Save exactly one rule at a time.')
    return rules[0]


def catalog(directory, state):
    inventory = scanner.inventory(directory)
    changes = state['changes']
    by_file = {}
    for rule in inventory['rules']:
        by_file.setdefault(rule['source'], []).append(rule)
    for source, items in by_file.items():
        text = (Path(directory) / source).read_text(encoding='utf-8-sig')
        starts = scanner.declarations(text)
        # Only expose independently compilable declarations for editing. Leave
        # operator-managed source files with dependencies intact.
        if [m[1] for m in starts] != [item['name'] for item in items]:
            continue
        ends = [m.start() for m in starts[1:]] + [len(text)]
        for item, start, end in zip(items, starts, ends):
            block = text[start.start():end].strip()
            try:
                rule = _single_rule(block)
            except ValueError:
                continue
            if rule.identifier == item['name']:
                item['original'] = block

    names = [item['name'] for item in inventory['rules']]
    for name, change in changes.items():
        if change['custom']:
            if name in names:
                raise ValueError('Configured rule conflicts with a custom rule.')
            inventory['rules'].append({'name': name, 'source': 'Dashboard', 'custom': True})
    for item in inventory['rules']:
        name = item['name']
        change = changes.get(name, {})
        if names.count(name) > 1:
            item.pop('original', None)
        item['text'] = change.get('text', item.get('original'))
        item['enabled'] = change.get('enabled', True)
        if change:
            compiled = _single_rule(item['text'])
            item.update(meta=dict(compiled.meta), tags=list(compiled.tags))
    inventory['revision'] = state['revision']
    inventory['base_id'] = inventory['ruleset_id']
    if changes:
        compiled, identifier = scanner.active_rules(directory, changes)
        inventory['ruleset_id'] = identifier
        inventory['compiled_rules'] = len(list(compiled)) if compiled is not None else 0
    return inventory


def save(directory, db, payload):
    state = load_state(directory, db)
    before = catalog(directory, state)
    if payload.get('revision') != state['revision'] or payload.get('base_id') != before['base_id']:
        raise StaleRules
    enabled = payload.get('enabled')
    if type(enabled) is not bool:
        raise ValueError('Choose an enabled or disabled state.')
    text = payload.get('text')
    name = _single_rule(text).identifier
    existing = next((item for item in before['rules'] if item['name'] == name), None)
    if payload.get('name') is None:
        if existing:
            raise ValueError('That rule name already exists.')
        if len(before['rules']) >= 128:
            raise ValueError('The dashboard supports up to 128 rules.')
    elif not existing or existing['name'] != payload['name'] or not existing['text']:
        raise ValueError('Keep the existing rule identifier when editing.')
    changes = state['changes']
    if existing and enabled and text == existing.get('original'):
        changes.pop(name, None)
    else:
        changes[name] = {'text': text, 'enabled': enabled, 'custom': not existing or bool(existing.get('custom'))}
    previous = state['revision']
    state['revision'] += 1
    try:
        result = catalog(directory, state)
    except scanner.yara.Error as exc:
        raise ValueError(str(exc)) from exc
    try:
        write = db.yara_settings.replace_one({'_id': state['_id'], 'revision': previous}, state,
                                             upsert=previous == 0)
    except DuplicateKeyError as exc:
        raise StaleRules from exc
    if not write.matched_count and write.upserted_id is None:
        raise StaleRules
    return result
