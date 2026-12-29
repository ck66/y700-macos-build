#!/usr/bin/env python3
"""Extract the raw disk image of every root window (OS, SystemOS, App) from the target IPSW on macOS,
verify its SHA-256 against the OS profile [root] pins, and cache it as out/ipsw/<build>/<name>.raw.dmg.

The images are the exact bytes the SHNGROOT userdata image carries in each window, and the exact
inputs of scripts/make-root-policies.py. Nothing is written to a repository.
"""
import contextlib
import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    unixnu, device, os_profile, out_json = sys.argv[1:5]
    unixnu, device = Path(unixnu).resolve(), Path(device).resolve()
    sys.path.insert(0, str(unixnu / 'scripts'))
    from unixnu.cli import parser
    from unixnu.config import Context
    from unixnu.ipsw import Ipsw
    from unixnu import userdata as ud

    ctx = Context(parser().parse_args(['build', 'userdata', '-D', str(device), '--os', os_profile]))
    spec, root = ctx.board['userdata'], ctx.board['root']
    source = Ipsw(ctx)
    cache = source.cache
    cache.mkdir(parents=True, exist_ok=True)
    report = {}
    for window in spec.get('windows', []):
        name = window['name']
        lower = name.lower()
        pin = root[lower + '_image_sha256']
        volume_uuid = root[lower + '_volume_uuid']
        raw = cache / f'{name}.raw.dmg'
        if raw.is_file() and sha256_file(raw) == pin:
            size = raw.stat().st_size
            print(f'{name}: cached {raw} ({size} bytes) matches profile pin', flush=True)
        else:
            dmg = source.disk_image(window['component'])
            size = ud.image_size(dmg)
            partial = raw.with_suffix('.raw.dmg.partial')
            digest = hashlib.sha256()
            with partial.open('wb') as target, contextlib.closing(ud.disk_blocks(dmg, size)) as blocks:
                for data in blocks:
                    digest.update(data)
                    target.write(data)
            got = digest.hexdigest()
            if got != pin:
                partial.unlink(missing_ok=True)
                raise SystemExit(f'{name}: raw image sha256 {got} != profile pin {pin}')
            partial.rename(raw)
            print(f'{name}: wrote {raw} ({size} bytes) sha256 {got} (matches profile pin)', flush=True)
        report[name] = {'path': str(raw), 'bytes': size, 'sha256': pin, 'volume_uuid': volume_uuid}
    Path(out_json).write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
