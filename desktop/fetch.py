"""Fetch build inputs from their publishers. No dependency installation."""
from concurrent.futures import ThreadPoolExecutor
import hashlib, json, os, subprocess, sys
from pathlib import Path
from urllib.parse import urlsplit, unquote
here = Path(__file__).resolve().parent
root = here.parent
cache = root / 'outputs' / 'desktop-cache'
pins = json.loads((here / 'runtimes.json').read_text())

def sha(file):
    h = hashlib.sha256()
    with file.open('rb') as stream:
        for chunk in iter(lambda: stream.read(2**20), b''):
            h.update(chunk)
    return h.hexdigest()

def runtime(item, fetch=False):
    url, checksum = item
    link = urlsplit(url)
    if link.scheme != 'https' or link.netloc not in ('github.com','nodejs.org'):
        raise ValueError('Unknown runtime publisher')
    name = unquote(Path(link.path).name)
    if Path(name).name != name or not name.endswith(('.zip','.tar.gz','.tar.xz')):
        raise ValueError('Unexpected file name')
    file = cache / name
    if file.is_symlink():
        raise ValueError('Invalid cached runtime')
    if fetch and not file.exists():
        cache.mkdir(parents=True, exist_ok=True)
        tmp = file.with_suffix(file.suffix + '.part')
        subprocess.run(['curl','--disable','--proto','=https','--proto-redir','=https','-fsSL','--retry','3','--connect-timeout','20','--max-time','600','-o',str(tmp),url], check=True)
        if sha(tmp) != checksum:
            raise ValueError('Wrong SHA-256 for '+name)
        os.replace(tmp,file)
    if sha(file) != checksum:
        raise ValueError('Check runtime archive '+name)
    return file

if __name__ == '__main__':
    with ThreadPoolExecutor(3) as pool:
        for result in pool.map(lambda entry: runtime(entry,True), [item for t in (sys.argv[1:] or pins) for item in pins[t].values()]):
            print('Verified',result.name,flush=True)
