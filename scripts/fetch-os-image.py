#!/usr/bin/env python3
"""Extract and decrypt the IPSW "OS" system volume image on macOS, for scripts/make-macos-data-seed.py.

Reads the remote IPSW member by member with HTTP range requests (RangeFile of the pinned UniXNU
checkout, scripts/unixnu/ipsw.py), extracts only the OS component into the cache directory, and
decrypts it with macOS /usr/bin/aea when the member is AEA encrypted (the key is fetched by
`ipsw fw aea --key`, as scripts/unixnu/ipsw.py does). Prints key=value lines, the last of which is
the decrypted image path:

    OSDMG=/path/to/141-22233-021.dmg
    RUNTIME=/path/to/out/asphalt/macos-27.3-26C5035r/asphalt_macos_ufs/runtime
    CACHE=/path/to/out/ipsw/26C5035r
    MEMBER=141-22233-021.dmg.aea
    MEMBER_SHA256=...
    OSDMG_SHA256=...
    OS_IMAGE_PIN=...
    OS_IMAGE_PIN_MATCH=yes|no

The Apple files stay on the runner: nothing here is written to a repository.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import io
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import zipfile
from pathlib import Path

CHUNK = 8 << 20


def log(message):
    print(f'== {message}', flush=True)


class RangeFile(io.RawIOBase):
    """Read-only seekable view of a remote file, fetched with HTTP range requests (UniXNU ipsw.RangeFile)."""

    def __init__(self, url, block=CHUNK, retries=4):
        self.url, self.block, self.retries = url, block, retries
        self.position = 0
        self.cache = {}
        self._prefetch = None
        self.size = self._request()
        self._request(0, 0)

    def _request(self, start=None, end=None, stop=None):
        import http.client
        import urllib.error
        import urllib.request
        headers = {'Accept-Encoding': 'identity'}
        if start is not None:
            headers['Range'] = f'bytes={start}-{end}'
        label = 'size query' if start is None else f'bytes {start}-{end}'
        for attempt in range(self.retries):
            if stop is not None and stop.is_set():
                raise concurrent.futures.CancelledError()
            try:
                request = urllib.request.Request(self.url, headers=headers, method='HEAD' if start is None else 'GET')
                with urllib.request.urlopen(request, timeout=30 if stop is not None else 60 if start is None else 120) as response:
                    if start is None:
                        size = int(response.headers['Content-Length'])
                        if response.status != 200 or size <= 0:
                            raise OSError('invalid IPSW size response')
                        return size
                    expected = end - start + 1
                    if response.status != 206:
                        raise OSError('server did not return HTTP 206 for the requested range')
                    if response.headers.get('Content-Range') != f'bytes {start}-{end}/{self.size}':
                        raise OSError('Content-Range differs from the requested IPSW range')
                    data = response.read(expected + 1) if stop is None else self._read_until(response, expected, stop)
                    if len(data) != expected:
                        raise OSError(f'short range response: received {len(data)} of {expected} bytes')
                    return data
            except (OSError, http.client.HTTPException) as error:
                if isinstance(error, urllib.error.HTTPError):
                    error.close()
                    if error.code not in (408, 425, 429, 500, 502, 503, 504):
                        raise SystemExit(f'IPSW {label} failed: HTTP {error.code} {error.reason}') from error
                if attempt + 1 == self.retries:
                    raise SystemExit(f'IPSW {label} failed after {self.retries} attempts: {error}') from error
                delay = 2 ** attempt
                log(f'ipsw: warning - {label} - {type(error).__name__}: {error} - retry {attempt + 2}/{self.retries} in {delay}s')
                if stop is None:
                    time.sleep(delay)
                elif stop.wait(delay):
                    raise concurrent.futures.CancelledError()

    @staticmethod
    def _read_until(response, expected, stop):
        data = bytearray()
        deadline = time.monotonic() + 120
        while len(data) < expected:
            if stop.is_set():
                raise concurrent.futures.CancelledError()
            if time.monotonic() >= deadline:
                raise TimeoutError('range transfer exceeded 120s')
            chunk = response.read1(min(65536, expected - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)

    @contextlib.contextmanager
    def prefetch(self, start, length, workers=16):
        if not 1 <= workers <= 64 or start < 0 or length < 0 or start + length > self.size:
            raise SystemExit('invalid IPSW parallel range window')
        first = start // self.block
        end = (start + length + self.block - 1) // self.block
        workers = min(workers, end - first) if length else 1
        if workers <= 1:
            yield 1
            return
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix='ipsw-range')
        state = {'pool': pool, 'stop': __import__('threading').Event(), 'pending': {}, 'next': first, 'end': end, 'workers': workers}
        self._prefetch = state
        try:
            self._fill_prefetch()
            yield workers
        finally:
            state['stop'].set()
            for future in state['pending'].values():
                future.cancel()
            pool.shutdown(wait=True, cancel_futures=True)
            self._prefetch = None

    def _fill_prefetch(self):
        state = self._prefetch
        while state['next'] < state['end'] and len(state['pending']) < state['workers']:
            index = state['next']
            state['next'] += 1
            if index in self.cache:
                continue
            start = index * self.block
            end = min(start + self.block, self.size) - 1
            state['pending'][index] = state['pool'].submit(self._request, start, end, state['stop'])

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        self.position = {0: offset, 1: self.position + offset, 2: self.size + offset}[whence]
        return self.position

    def _block(self, index):
        if index not in self.cache:
            start = index * self.block
            end = min(start + self.block, self.size) - 1
            pending = self._prefetch['pending'] if self._prefetch is not None else {}
            future = pending.get(index)
            data = future.result() if future is not None else self._request(start, end)
            if future is not None:
                del pending[index]
            if len(self.cache) >= 4:
                self.cache.pop(next(iter(self.cache)))
            self.cache[index] = data
            if future is not None:
                self._fill_prefetch()
        return self.cache[index]

    def readinto(self, buffer):
        want = min(len(buffer), self.size - self.position)
        done = 0
        while done < want:
            index, inside = divmod(self.position, self.block)
            data = self._block(index)[inside:inside + want - done]
            buffer[done:done + len(data)] = data
            done += len(data)
            self.position += len(data)
        return done


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def select_member(manifest, config, component='OS'):
    if (manifest['ProductVersion'], manifest['ProductBuildVersion']) != (config['version'], config['build']):
        raise SystemExit(f"this IPSW is {manifest['ProductVersion']} ({manifest['ProductBuildVersion']}), not {config['version']} ({config['build']})")
    for item in manifest['BuildIdentities']:
        info = item['Info']
        if (info['DeviceClass'] == config['device_class'] and info['RestoreBehavior'] == 'Erase'
                and int(item['ApChipID'], 16) == int(config['chip_id']) and int(item['ApBoardID'], 16) == int(config['board_id'])):
            try:
                return item['Manifest'][component]['Info']['Path']
            except KeyError:
                raise SystemExit(f'component {component} is not in this IPSW')
    raise SystemExit(f"no Erase build identity for {config['device_class']} in this IPSW")


def extract(stream, member, destination, jobs):
    with zipfile.ZipFile(stream) as archive:
        entry = archive.getinfo(member)
        size, compress = entry.file_size, entry.compress_size
    if destination.is_file() and destination.stat().st_size == size:
        log(f'ipsw: cached {destination} ({size >> 20} MiB)')
        return size
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + '.partial')
    digest = hashlib.sha256()
    log(f'ipsw: extracting {member} ({size >> 20} MiB) with up to {jobs} parallel ranges')
    started = reported = time.monotonic()
    done = 0
    with zipfile.ZipFile(stream) as archive, archive.open(member) as source, partial.open('wb') as target:
        window = stream.prefetch(stream.tell(), compress, jobs)
        with window:
            while chunk := source.read(CHUNK):
                target.write(chunk)
                digest.update(chunk)
                done += len(chunk)
                now = time.monotonic()
                if now - reported >= 15 or done == size:
                    elapsed = max(now - started, 0.001)
                    speed = done / elapsed
                    eta = int((size - done) / speed) if speed else 0
                    log(f'ipsw: {member} - {100 * done / size:.1f}% - {done / (1 << 20):.1f}/{size / (1 << 20):.1f} MiB - '
                        f'{speed / (1 << 20):.1f} MiB/s - elapsed {int(elapsed)}s - ETA {eta}s')
                    reported = now
    if partial.stat().st_size != size:
        partial.unlink()
        raise SystemExit(f'incomplete extraction of {member}')
    partial.rename(destination)
    log(f'ipsw: extracted {destination} sha256={digest.hexdigest()}')
    return size


def decrypt_aea(archive, ipsw_tool):
    plain = archive.with_suffix('')
    if plain.is_file() and plain.stat().st_size > 0:
        log(f'ipsw: decrypted image already present: {plain}')
        return plain
    if not Path('/usr/bin/aea').is_file():
        raise SystemExit('AEA encrypted image needs macOS /usr/bin/aea')
    tool = shutil.which(ipsw_tool) if not Path(ipsw_tool).is_file() else ipsw_tool
    if not tool:
        raise SystemExit('the ipsw tool is needed to fetch the AEA key: brew install blacktop/tap/ipsw')
    log(f'ipsw: fetching the AEA key of {archive.name} with {tool}')
    result = subprocess.run([tool, 'fw', 'aea', '--key', str(archive)], capture_output=True, text=True)
    keys = [line.strip() for line in result.stdout.splitlines() if line.strip().startswith('base64:')]
    if result.returncode or len(keys) != 1:
        raise SystemExit(f'could not fetch the AEA key of {archive.name}: {(result.stderr or result.stdout).strip()[-400:]}')
    partial = plain.with_suffix(plain.suffix + '.partial')
    log(f'ipsw: decrypting {archive.name} ({archive.stat().st_size >> 20} MiB)')
    started = time.monotonic()
    result = subprocess.run(['/usr/bin/aea', 'decrypt', '-i', str(archive), '-o', str(partial), '-key-value', keys[0]],
                            capture_output=True, text=True)
    if result.returncode:
        partial.unlink(missing_ok=True)
        raise SystemExit(f'aea decrypt of {archive.name} failed: {(result.stderr or result.stdout).strip()[-400:]}')
    partial.rename(plain)
    log(f'ipsw: decrypted {plain} in {int(time.monotonic() - started)}s')
    return plain


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--unixnu', type=Path, required=True, help='pinned UniXNU checkout (profiles/os, scripts/unixnu)')
    parser.add_argument('--device', type=Path, required=True, help='device repository (board.toml)')
    parser.add_argument('--os', required=True, help='OS profile directory name, e.g. macos-27.3-26C5035r')
    parser.add_argument('--jobs', type=int, default=int(os.environ.get('UNIXNU_IPSW_JOBS', '16')))
    parser.add_argument('--ipsw-url', help='override [ipsw].url of the profile')
    parser.add_argument('--ipsw-tool', default='ipsw', help='the ipsw tool (AEA key fetch)')
    parser.add_argument('--delete-aea', action='store_true', help='delete the encrypted archive after decryption')
    args = parser.parse_args()

    profile = tomllib.loads((args.unixnu / 'profiles/os' / args.os / 'profile.toml').read_text())
    board = tomllib.loads((args.device / 'board.toml').read_text())
    config = profile['ipsw']
    url = args.ipsw_url or config['url']
    pin = profile.get('root', {}).get('os_image_sha256')
    defconfig = board.get('package', {}).get('defconfig', {}).get(args.os) or board['kernel']['defconfig']
    runtime = args.unixnu / 'out' / board['board']['name'] / args.os / defconfig.removesuffix('_defconfig') / 'runtime'
    cache = args.unixnu / 'out' / 'ipsw' / config['build']

    log(f'ipsw: remote {url}')
    stream = RangeFile(url)
    log(f'ipsw: size {stream.size >> 20} MiB')
    with zipfile.ZipFile(stream) as archive:
        manifest = plistlib.loads(archive.read('BuildManifest.plist'))
    member = select_member(manifest, config, 'OS')
    destination = cache / Path(member).name
    extract(stream, member, destination, max(1, min(64, args.jobs)))
    member_sha = sha256_file(destination)
    image = destination
    if destination.suffix == '.aea':
        image = decrypt_aea(destination, args.ipsw_tool)
    image_sha = sha256_file(image)
    if args.delete_aea and destination.suffix == '.aea' and destination.exists():
        destination.unlink()
        log(f'ipsw: removed {destination.name} after decryption')
    print(f'OSDMG={image}')
    print(f'RUNTIME={runtime}')
    print(f'CACHE={cache}')
    print(f'MEMBER={member}')
    print(f'MEMBER_SHA256={member_sha}')
    print(f'OSDMG_SHA256={image_sha}')
    print(f'OS_IMAGE_PIN={pin}')
    print(f'OS_IMAGE_PIN_MATCH={"yes" if pin == image_sha else "no"}')


if __name__ == '__main__':
    main()
