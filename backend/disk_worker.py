"""Read-only native disk scan in a disposable, killable process."""
import contextlib
import io
import json
from pathlib import Path
import sys


def main():
    options = json.loads(sys.stdin.read())
    from forensics.disk_image import analyze_disk_image, ScanLimits
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            result = analyze_disk_image(options['path'], limits=ScanLimits(**options['limits']),
                rules_dir=options.get('rules_dir'), pe_options=options.get('pe_options'),
                yara_enabled=options.get('yara_enabled', True), yara_changes=options.get('yara_changes'))
        # The parent owns this private path; no recovered evidence is executed.
        Path(sys.argv[1]).write_text(json.dumps({'result':result}, allow_nan=False), encoding='utf-8')
    except Exception as exc:
        Path(sys.argv[1]).write_text(json.dumps({'error':str(exc)}), encoding='utf-8')
        raise SystemExit(1)


if __name__ == '__main__':
    main()
