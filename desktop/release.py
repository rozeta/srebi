"""Assemble a static download page containing only release files. Never serve user data."""
from fetch import here,root,sha
import json,shutil
version=json.loads((root/'package.json').read_text())['version']
d=root/'outputs'/('Srebi-'+version)
packages={'mac':f'Srebi-{version}-mac-arm64.dmg','win':f'Srebi-{version}-windows-x64-setup.exe','linux':f'srebi_{version}-1_amd64.deb'}
html=(here/'site.html').read_text()
for k,name in packages.items():
    f=d/name
    if f.is_symlink() or not f.is_file() or f.stat().st_size<100000000:
        raise ValueError('Invalid package '+name)
    html=html.replace('@'+k+'@',str(round(f.stat().st_size/1_000_000))+' MB')
shutil.copy2(root/'public/downloads/srebi-starter.zip',d/'srebi-starter.zip')
shutil.copy2(root/'public/desk/sky.jpg',d/'sky.jpg')
shutil.copy2(here/'icon.png',d/'icon.png')
(d/'index.html').write_text(html)
(d/'SHA256SUMS.txt').write_text(''.join(sha(d/f)+'  '+f+'\n' for f in [*packages.values(),'srebi-starter.zip']))
