"""Request and response helpers shared by backend route groups."""
import hashlib
import os
import tempfile
import uuid
from datetime import datetime, timezone

from flask import current_app, g, jsonify, request
from werkzeug.utils import secure_filename


HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming read to bound memory on large images


def compute_sha256(filepath):
    """Compute the SHA-256 digest of a file for chain-of-custody integrity.

    The file is opened strictly read-only ("rb") and read in fixed-size chunks so
    the original evidence is never modified and arbitrarily large images do not have
    to be loaded into memory at once. SHA-256 is the cryptographic hash mandated by
    NIST FIPS 180-4 (Secure Hash Standard); a matching digest on re-read proves the
    evidence has not been altered since intake.
    """
    digest = hashlib.sha256()
    with open(filepath, "rb") as handle:  # read-only: source evidence stays immutable
        for chunk in iter(lambda: handle.read(HASH_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _save_uploaded_file():
    if "file" not in request.files:
        return None, None, (jsonify({"error": "No file uploaded"}), 400)

    uploaded_file = request.files["file"]
    if uploaded_file.filename == "":
        return None, None, (jsonify({"error": "Uploaded filename is empty"}), 400)

    # Sanitize incoming filename before writing to disk.
    safe_name = secure_filename(uploaded_file.filename)
    ext = os.path.splitext(uploaded_file.filename)[1].lower() or ".csv"
    if safe_name:
        filename = f"{uuid.uuid4().hex}_{safe_name}"
    else:
        filename = f"{uuid.uuid4().hex}{ext}"

    temp_dir = current_app.config["TEMP_DIR"]
    os.makedirs(temp_dir, exist_ok=True)
    fd, filepath = tempfile.mkstemp(suffix="_" + filename, dir=temp_dir)
    try:
        with os.fdopen(fd, "wb") as handle:
            uploaded_file.save(handle)
        digest = compute_sha256(filepath)
    except Exception:
        os.remove(filepath)
        raise

    # Chain of custody: hash the evidence immediately on intake, before any parsing.
    custody = {
        "original_filename": uploaded_file.filename,
        "algorithm": "SHA-256",  # NIST FIPS 180-4
        "sha256": digest,
        "size_bytes": os.path.getsize(filepath),
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }
    g.uploaded_path = filepath
    return filepath, custody, None


def _api_error(message, status_code, code):
    payload = {"error": {"code": code, "message": message}}
    if request.path in ('/api/analyze', '/api/ingest', '/api/forensics/ingest'):
        payload.update(overall_scan_status='UNAVAILABLE' if status_code == 503 else
                       'SKIPPED_LIMIT' if status_code == 413 else 'INVALID_INPUT' if status_code == 400 else 'FAILED',
                       warnings=[message])
    return jsonify(payload), status_code


def _clean_mongo_doc(doc):
    """Remove MongoDB's _id field so the doc is JSON-serialisable."""
    if doc and "_id" in doc:
        del doc["_id"]
    return doc


def _is_demo_case(case):
    # Preserve the warning on legacy auto-seeded records, without rewriting user data.
    return bool(case.get("isDemo")) or case.get("id") in {
        "CASE-2026-0147", "CASE-2026-0143", "CASE-2026-0139", "CASE-2026-0136"
    }
