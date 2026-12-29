"""YARA rule scanning -> IOC match records (PART C, item 7).

Compiles every ``*.yar`` / ``*.yara`` file under a rules directory (default:
``<repo>/rules``) and scans a target file, surfacing each match as a normalized
IOC record:
    rule, namespace, tags, target, matched_strings, meta

Reference: YARA — VirusTotal, "YARA: The pattern matching swiss knife for malware
researchers" (virustotal.github.io/yara).
"""
import os
import hashlib
import re
from pathlib import Path

try:
    import yara
    AVAILABLE = True
    UNAVAILABLE_REASON = None
except Exception as exc:  # pragma: no cover - only when dep missing
    yara = None
    AVAILABLE = False
    UNAVAILABLE_REASON = f"yara-python not available: {exc}"

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_RULES_DIR = os.path.join(_REPO_ROOT, "rules")


def _collect_rule_files(rules_dir):
    files = {}
    for root, _dirs, names in os.walk(rules_dir):
        _dirs.sort()
        for name in sorted(names):
            if name.lower().endswith((".yar", ".yara")):
                # namespace = filename stem; used to disambiguate matches.
                path = os.path.join(root, name)
                relative = os.path.relpath(path, rules_dir).replace(os.sep, '/')
                files['rules_' + hashlib.sha256(relative.encode()).hexdigest()] = path
    return files


def compile_rules(rules_dir=DEFAULT_RULES_DIR):
    """Compile all rule files under ``rules_dir`` into a single yara.Rules object.

    Returns None if the directory has no rule files. Raises RuntimeError if
    yara-python is unavailable or a rule fails to compile.
    """
    if not AVAILABLE:
        raise RuntimeError(UNAVAILABLE_REASON)
    if not os.path.isdir(rules_dir):
        return None
    filepaths = _collect_rule_files(rules_dir)
    if not filepaths:
        return None
    return yara.compile(filepaths=filepaths)


def ruleset_id(rules_dir=DEFAULT_RULES_DIR):
    digest = hashlib.sha256()
    for namespace, path in _collect_rule_files(rules_dir).items():
        digest.update(namespace.encode())
        with open(path, 'rb') as source:
            digest.update(source.read())
    return digest.hexdigest()


def declarations(text):
    return list(re.finditer(r'(?m)^rule\s+(\w+)\b', text))


def active_rules(directory, changes):
    """Compile the exact enabled sources and fingerprint the same snapshot."""
    if not changes or all(change['custom'] and not change['enabled'] for change in changes.values()):
        return compile_rules(directory), ruleset_id(directory)
    sources = {}
    for namespace, path in _collect_rule_files(directory).items():
        text = Path(path).read_text(encoding='utf-8-sig')
        starts = declarations(text)
        end = len(text)
        for start in reversed(starts):
            change = changes.get(start[1])
            if change and not change['custom']:
                replacement = change['text'] + '\n' if change['enabled'] else ''
                text = text[:start.start()] + replacement + text[end:]
            end = start.start()
        if text.strip():
            sources[namespace] = text
    for name, change in changes.items():
        if change['custom'] and change['enabled']:
            sources['dashboard_' + name] = change['text']
    digest = hashlib.sha256()
    for namespace, source in sorted(sources.items()):
        digest.update(namespace.encode() + b'\x00' + source.encode() + b'\x00')
    rules = yara.compile(sources=sources, includes=False) if sources else None
    if rules is not None and not list(rules):
        rules = None
    return rules, digest.hexdigest()


def inventory(rules_dir=DEFAULT_RULES_DIR):
    """Inventory of actual compiled rules, with original source and scope labels."""
    files = _collect_rule_files(rules_dir)
    compiled = compile_rules(rules_dir)
    rules = []
    if compiled is not None:
        # Compile per file only for source attribution. Scanning still compiles
        # the configured directory as a whole, including its namespaces.
        for namespace, path in files.items():
            for rule in yara.compile(filepaths={namespace:path}):
                rules.append({'name':rule.identifier, 'source':os.path.relpath(path,rules_dir).replace(os.sep,'/'),
                              'meta':dict(rule.meta), 'tags':list(rule.tags), 'enabled':True})
    return {'directory':str(rules_dir), 'ruleset_id':ruleset_id(rules_dir),
            'compiled_rules':len(rules), 'rules':rules,
            'limitation':'Narrow byte-pattern review indicators; zero matches do not establish safety.'}


def scan_bytes(data, compiled_rules, target, timeout=10):
    """Scan a complete bounded file; target is its original evidence location."""
    if not AVAILABLE:
        raise RuntimeError(UNAVAILABLE_REASON)
    if compiled_rules is None:
        raise RuntimeError('RULES_NOT_CONFIGURED')
    return [_match_to_ioc(m, target) for m in compiled_rules.match(data=data, timeout=timeout)]


def _match_to_ioc(match, target):
    """Normalize a yara.Match into an IOC dict."""
    strings = []
    for s in getattr(match, "strings", []):
        # yara-python >=4.3 exposes StringMatch objects; older returns tuples.
        identifier = getattr(s, "identifier", None)
        if identifier is not None:
            strings.append(identifier)
        elif isinstance(s, (list, tuple)) and len(s) >= 2:
            strings.append(str(s[1]))
    return {
        "rule": match.rule,
        "namespace": match.namespace,
        "tags": list(match.tags),
        "target": target,
        "matched_strings": sorted(set(strings)),
        "meta": dict(match.meta),
    }


def scan_file(filepath, rules_dir=DEFAULT_RULES_DIR, compiled_rules=None, timeout=10):
    """Scan a single file, returning a list of IOC match dicts (possibly empty).

    Pass ``compiled_rules`` to reuse a previously compiled ruleset across many
    files. Raises RuntimeError if yara-python is unavailable.
    """
    if not AVAILABLE:
        raise RuntimeError(UNAVAILABLE_REASON)
    rules = compiled_rules or compile_rules(rules_dir)
    if rules is None:
        return []
    matches = rules.match(filepath, timeout=timeout)
    return [_match_to_ioc(m, os.path.basename(filepath)) for m in matches]
