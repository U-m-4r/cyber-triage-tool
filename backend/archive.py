"""Content-addressed local preservation; never execute or overwrite archived bytes."""
import hashlib
import io
import os
from pathlib import Path
import re
import tempfile

from flask import current_app


def root():
    default = (Path(current_app.config['TEMP_DIR']).parent / 'archive' if current_app.testing
               else Path(__file__).resolve().parents[1] / 'storage')
    return Path(current_app.config.get('ARCHIVE_DIR') or default).resolve()


def digest_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda:stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def put(stream, category, expected=None):
    if category not in {'evidence', 'pdf', 'snapshot'}:
        raise ValueError('Invalid archive category')
    directory = root() / category
    directory.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=directory)
    try:
        h, size = hashlib.sha256(), 0
        with os.fdopen(fd, 'wb') as target:
            for block in iter(lambda:stream.read(1024 * 1024), b''):
                h.update(block); size += len(block); target.write(block)
            target.flush(); os.fsync(target.fileno())
        digest = h.hexdigest()
        if expected and digest != expected:
            raise ValueError('Evidence changed after intake hashing; archive refused')
        destination = directory / digest
        try:
            if os.name == 'nt':
                os.rename(temporary, destination)  # Windows refuses an existing destination
            else:
                os.link(temporary, destination)  # atomic create without replacement
        except FileExistsError:
            if digest_file(destination) != digest:
                raise ValueError('Existing archive failed integrity verification') from None
        return {'category':category, 'sha256':digest, 'size_bytes':size, 'status':'RETAINED'}
    finally:
        Path(temporary).unlink(missing_ok=True)


def put_bytes(data, category):
    return put(io.BytesIO(data), category)


def verified_path(receipt):
    category, digest = receipt.get('category'), receipt.get('sha256', '')
    if category not in {'evidence', 'pdf', 'snapshot'} or not re.fullmatch('[0-9a-f]{64}', digest):
        raise ValueError('Invalid archive receipt')
    path = root() / category / digest
    if not path.is_file() or digest_file(path) != digest:
        raise ValueError('Archived bytes missing or failed SHA-256 verification')
    return path
