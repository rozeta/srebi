"""macOS release workstation. Build only from verified archives and the starter manifest."""
import hashlib, re, struct, json, os, plistlib, shutil, subprocess, sys, tempfile, zipfile, tarfile
from pathlib import Path
from fetch import here,root,runtime,pins,sha

version=json.loads((root/'package.json').read_text())['version']
release=root/'outputs'/('Srebi-'+version)
source=root/'public/downloads/srebi-starter.zip'

def run(*args, cwd=root, quiet=False):
    subprocess.run([str(arg) for arg in args],check=True,cwd=cwd,stdout=subprocess.DEVNULL if quiet else None)

def runtime_files(target,resources,archive):
    rt=resources/'runtime'
    rt.mkdir()
    run('tar','-xzf',archive['python'],'-C',rt)
    win=target=='win32-x64'
    node=archive['node']
    if win:
        with zipfile.ZipFile(node) as z:
            for member,dest in [('node.exe','node.exe'),('LICENSE','NODE-LICENSE')]:
                (rt/dest).write_bytes(z.read(node.stem+'/'+member))
    else:
        label=node.name.split('.tar.')[0]
        run('tar','-xf',node,'-C',rt,'--strip-components','1',label+'/bin/node',label+'/LICENSE')
        (rt/'bin/node').rename(rt/'node')
        (rt/'LICENSE').rename(rt/'NODE-LICENSE')
    # Preserve all runtime copyright notices. There is no automatic pip/npm install.
    for link in rt.rglob('*'):
        if link.is_symlink() and not link.resolve().is_relative_to(rt):
            raise ValueError('Runtime link outside package')
    (resources/'default_app.asar').unlink(missing_ok=True)
    app=resources/'app'
    run('unzip','-qq',source,'-d',app)
    with zipfile.ZipFile(source) as inputs:
        if set(inputs.namelist()) != {str(p.relative_to(app)) for p in app.rglob('*') if p.is_file()}:
            raise ValueError('Unlisted entry in app')
        for f in inputs.namelist():
            if (app/f).read_bytes()!=inputs.read(f):
                raise ValueError('Staging changed '+f)

    # Desktop OAuth credentials only. Keep the client separate from the public source.
    if os.environ.get('SREBI_DESKTOP_CLIENT_FILE'):
        file=Path(os.environ['SREBI_DESKTOP_CLIENT_FILE'])
        st=file.lstat()
        if (not file.is_absolute() or file.is_symlink() or not file.is_file() or st.st_nlink!=1
                or st.st_uid!=os.getuid() or st.st_mode&0o077 or st.st_size>16000 or file.resolve().is_relative_to(root)):
            raise ValueError('Expected a private desktop client outside the source tree')
        client=json.loads(file.read_text())['installed']
        expected=(app/'selfhost/backup/desktop-client.sha256').read_text().strip()
        identity=(client['project_id']+'\n'+client['client_id']).encode()
        if (hashlib.sha256(identity).hexdigest()!=expected
                or not re.fullmatch(r'[a-z0-9-]+\.apps\.googleusercontent\.com',client['client_id'])
                or not re.fullmatch(r'[A-Za-z0-9_-]{5,256}',client['client_secret'])):
            raise ValueError('Unexpected OAuth desktop client')
        resource=resources/'srebi-desktop.json'
        resource.write_text(json.dumps({'installed':{k:client[k] for k in ('client_id','client_secret','project_id')}}))
        resource.chmod(0o644)

def mac_icon(tmp,contents):
    dest=tmp/'Srebi.iconset'
    dest.mkdir()
    for n in [16,32,128,256,512]:
        for scale in [1,2]:
            out=dest/(f'icon_{n}x{n}'+('@2x' if scale==2 else '')+'.png')
            run('sips','-Z',n*scale,here/'icon.png','--out',out,quiet=True)
    run('iconutil','--convert','icns',dest,'-o',contents/'Resources/Srebi.icns')

def mac(target,tmp,archive):
    run('ditto','-x','-k',archive['electron'],tmp/'electron')
    volume=tmp/'image'
    volume.mkdir()
    app=volume/'Srebi.app'
    (tmp/'electron/Electron.app').rename(app)
    c=app/'Contents'
    resources=c/'Resources'
    for name in ('LICENSE','LICENSES.chromium.html','version'):
        shutil.copy2(tmp/'electron'/name,resources/('electron-'+name))
    runtime_files(target,resources,archive)
    mac_icon(tmp,c)
    path=c/'Info.plist'
    meta=plistlib.loads(path.read_bytes())
    meta.update(CFBundleDisplayName='Srebi',CFBundleExecutable='Srebi',CFBundleName='Srebi',CFBundleIconFile='Srebi.icns',
                CFBundleIdentifier='org.srebi.desktop',CFBundleShortVersionString=version,CFBundleVersion=version,
                LSApplicationCategoryType='public.app-category.productivity',NSAppTransportSecurity={'NSAllowsLocalNetworking':True})
    for k in list(meta):
        if k.endswith('UsageDescription') or k=='ElectronAsarIntegrity':
            del meta[k]
    path.write_bytes(plistlib.dumps(meta))
    (c/'MacOS/Electron').rename(c/'MacOS/Srebi')
    for pkg in (c/'Frameworks').glob('Electron Helper*.app'):
        helper=pkg/'Contents/Info.plist'
        pl=plistlib.loads(helper.read_bytes())
        pl['CFBundleDisplayName']=pkg.stem.replace('Electron','Srebi')
        pl['CFBundleIdentifier']=pl['CFBundleIdentifier'].replace('com.github.Electron','org.srebi.desktop')
        helper.write_bytes(plistlib.dumps(pl))
    for directory in (app,c,resources):directory.chmod(0o755)
    run('codesign','--force','--deep','--sign','-',app)
    run('codesign','--verify','--deep','--strict',app)
    # Exercise the bundled runtime. Bytecode caches must never invalidate
    # the code signature after the first message is sent or opened.
    rt=resources/'runtime'
    subprocess.run([rt/'node','scripts/standard-proof.mjs'],cwd=resources/'app',
                   env={'PATH':'/usr/bin:/bin','SREBI_PYTHON':str(rt/'python/bin/python3')},
                   timeout=90,check=True,stdout=subprocess.DEVNULL)
    subprocess.run([rt/'node','scripts/origin-proof.mjs'],cwd=resources/'app',
                   env={'PATH':'/usr/bin:/bin','SREBI_PYTHON':str(rt/'python/bin/python3')},
                   timeout=90,check=True,stdout=subprocess.DEVNULL)
    subprocess.run([rt/'node','scripts/cloud-proof.mjs'],cwd=resources/'app',
                   env={'PATH':'/usr/bin:/bin','SREBI_PYTHON':str(rt/'python/bin/python3')},
                   timeout=90,check=True,stdout=subprocess.DEVNULL)
    subprocess.run([rt/'node','scripts/travel-proof.mjs'],cwd=resources/'app',
                   env={'PATH':'/usr/bin:/bin','SREBI_PYTHON':str(rt/'python/bin/python3')},
                   timeout=90,check=True,stdout=subprocess.DEVNULL)
    run('codesign','--verify','--deep','--strict',app)
    (volume/'Applications').symlink_to('/Applications')
    output=release/f'Srebi-{version}-mac-arm64.dmg'
    run('hdiutil','create','-quiet','-ov','-volname','Srebi','-fs','HFS+','-format','UDZO','-srcfolder',volume,output)
    run('hdiutil','verify','-quiet',output)
    # Also keep a locally runnable copy separate from any installation.
    dest=root/'outputs'/('mac-'+version)
    dest.mkdir(exist_ok=True)
    current=dest/'Srebi.app'
    if current.exists():
        plist=plistlib.loads((current/'Contents/Info.plist').read_bytes())
        if plist.get('CFBundleIdentifier')!='org.srebi.desktop':raise ValueError('Unrelated app')
        current.rename(tmp/'previous.app')
    app.rename(current)
    return output

def windows(target,tmp,archive):
    folder=tmp/'Srebi'
    run('unzip','-qq',archive['electron'],'-d',folder)
    runtime_files(target,folder/'resources',archive)
    (folder/'electron.exe').rename(folder/'Srebi.exe')
    ico=tmp/'Srebi.ico'
    sizes=[16,32,48,64,128,256]
    offset=6+16*len(sizes)
    entries,images=[],[]
    for n in sizes:
        f=tmp/f'icon-{n}.png'
        run('sips','-Z',n,here/'icon.png','--out',f,quiet=True)
        png=f.read_bytes()
        entries.append(struct.pack('<BBBBHHII',n%256,n%256,0,0,1,32,len(png),offset))
        images.append(png)
        offset+=len(png)
    ico.write_bytes(struct.pack('<HHH',0,1,len(entries))+b''.join(entries+images))
    shutil.copy2(ico,folder/'Srebi.ico')
    cleanup=tmp/'cleanup.nsh'
    commands=[]
    for f in sorted(folder.rglob('*'),reverse=True):
        name=str(f.relative_to(folder)).replace('/','\\').replace('$','$$')
        if f.is_symlink() or '"' in name or '\n' in name:raise ValueError('Invalid path')
        commands.append(('RMDir' if f.is_dir() else 'Delete')+' "$INSTDIR\\'+name+'"')
    cleanup.write_text('\n'.join(commands)+'\n')
    output=release/f'Srebi-{version}-windows-x64-setup.exe'
    run(os.getenv('MAKENSIS','makensis'),'-V2',f'-DVERSION={version}',f'-DICON={ico}',f'-DOUTPUT={output}',f'-DSTAGE={folder}',f'-DCLEANUP={cleanup}',here/'installer.nsi')
    with output.open('rb') as fd:assert fd.read(2)==b'MZ'
    return output

def deb_tree(directory,path):
    with tarfile.open(path,'w:gz',compresslevel=4,format=tarfile.GNU_FORMAT) as tar:
        for f in sorted(directory.rglob('*')):
            rec=tar.gettarinfo(str(f),'./'+str(f.relative_to(directory)))
            rec.uid=rec.gid=0
            rec.uname=rec.gname='root'
            if rec.isfile():
                rec.mode=0o755 if rec.mode&0o111 else 0o644
                with f.open('rb') as fd:tar.addfile(rec,fd)
            else:
                if rec.isdir():rec.mode=0o755
                tar.addfile(rec)

def linux(target,tmp,archive):
    tree=tmp/'data'
    folder=tree/'opt/srebi'
    folder.mkdir(parents=True)
    run('unzip','-qq',archive['electron'],'-d',folder)
    runtime_files(target,folder/'resources',archive)
    (folder/'electron').rename(folder/'srebi')
    # No setuid helpers or sandbox-disabling switches. Chromium needs user namespaces.
    (folder/'chrome-sandbox').unlink(missing_ok=True)
    bin=tree/'usr/bin'
    bin.mkdir(parents=True)
    (bin/'srebi').symlink_to('/opt/srebi/srebi')
    cli=bin/'srebi-ai'
    cli.write_text('#!/bin/sh\nexport PORT=4318\nexec /opt/srebi/resources/runtime/node /opt/srebi/resources/app/scripts/ai.mjs "$@"\n')
    cli.chmod(0o755)
    entries=tree/'usr/share/applications'
    entries.mkdir(parents=True)
    (entries/'srebi.desktop').write_text('[Desktop Entry]\nType=Application\nName=Srebi\nExec=/opt/srebi/srebi\nIcon=srebi\nTerminal=false\nCategories=Network;Email;\n')
    ic=tree/'usr/share/icons/hicolor/512x512/apps'
    ic.mkdir(parents=True)
    run('sips','-Z','512',here/'icon.png','--out',ic/'srebi.png',quiet=True)
    control=tmp/'control'
    control.mkdir()
    size=sum(x.stat().st_size for x in tree.rglob('*') if not x.is_symlink() and x.is_file())//1024
    (control/'control').write_text(f"""Package: srebi
Version: {version}-1
Section: mail
Priority: optional
Architecture: amd64
Installed-Size: {size}
Maintainer: Srebi contributors <maintainers@srebi.invalid>
Depends: libc6 (>= 2.31), libgtk-3-0 | libgtk-3-0t64, libnss3, libasound2 | libasound2t64, libxss1, libgbm1, libx11-6, libx11-xcb1, libxtst6, libnotify4, libsecret-1-0, ca-certificates
Recommends: clamav, clamav-freshclam
Description: Srebi personal desktop mail
 A private local mailbox for your own domain, with opt-in AI tools.
""")
    (tmp/'debian-binary').write_bytes(b'2.0\n')
    deb_tree(control,tmp/'control.tar.gz')
    deb_tree(tree,tmp/'data.tar.gz')
    output=release/f'srebi_{version}-1_amd64.deb'
    with output.open('wb') as d:
        d.write(b'!<arch>\n')
        for name in ['debian-binary','control.tar.gz','data.tar.gz']:
            size=(tmp/name).stat().st_size
            d.write(f'{name+"/":16}{0:<12}{0:<6}{0:<6}{"100644":8}{size:<10}`\n'.encode())
            with (tmp/name).open('rb') as f:shutil.copyfileobj(f,d)
            if size%2:d.write(b'\n')
    return output

if __name__=='__main__':
    release.mkdir(exist_ok=True,parents=True)
    run('node','scripts/build.mjs')
    for target in (sys.argv[1:] or pins):
        archive={k:runtime(item) for k,item in pins[target].items()}
        with tempfile.TemporaryDirectory(dir=root/'outputs',prefix='srebi-build-') as directory:
            print('Building',target,flush=True)
            file={'darwin-arm64':mac,'win32-x64':windows,'linux-x64':linux}[target](target,Path(directory),archive)
            print(file.name,sha(file),flush=True)
