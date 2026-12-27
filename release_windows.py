"""Build into an empty staging folder, never zip an existing project or dist folder."""
from pathlib import Path
import webengine_pack
from urllib.parse import urlsplit
from importlib import metadata
from datetime import datetime
import os,subprocess,sys,tempfile,zipfile,shutil,ipaddress

ROOT=Path(__file__).resolve().parent

def server_address(raw):
    text=raw.strip().rstrip('/')
    if not text:return ''
    u=urlsplit(text)
    host=u.hostname or ''
    if (u.scheme!='https' or u.username is not None or u.password is not None or u.path or u.query or u.fragment
        or '.' not in host or host.endswith(('.localhost','.local')) or any(c.isspace() for c in text)):
        raise ValueError('Use a public HTTPS base URL only, or leave server-url.txt empty for offline mode.')
    try:ip=ipaddress.ip_address(host)
    except ValueError:ip=None
    if ip and not ip.is_global:raise ValueError('Local server addresses cannot be distributed.')
    if u.port is not None and not u.port:raise ValueError('Invalid port')
    return text

def notices(folder):
    about=folder/'Notices'
    about.mkdir()
    names=[]
    for name in ('PySide6-Addons','PySide6-Essentials','PySide6-WebEngine','PySide6-Pdf','shiboken6','PyAudioWPatch','cryptography','cffi'):
        try:pkg=metadata.distribution(name)
        except metadata.PackageNotFoundError:continue
        names.append(name+' '+pkg.version)
        for item in pkg.files or ():
            if '.dist-info/' in str(item) and any(x in str(item).lower() for x in ('license','copying','notice','copyright')):
                path=Path(pkg.locate_file(item))
                if path.is_file():
                    dst=about/name/str(item).split('.dist-info/',1)[1]
                    dst.parent.mkdir(exist_ok=True,parents=True)
                    shutil.copyfile(path,dst)
    for name in ('LICENSE.txt','LICENSE'):
        src=Path(sys.base_prefix)/name
        if src.exists():shutil.copyfile(src,about/'Python-LICENSE.txt');break
    (about/'Components.txt').write_text('CozyCast uses Qt for Python and Qt WebEngine.\n'+'\n'.join(names)+'\nhttps://www.qt.io/licensing/open-source-lgpl-obligations\nhttps://download.qt.io/archive/qt/\n',encoding='utf8')
    extra=ROOT/'release-notices'
    if extra.is_dir():shutil.copytree(extra,about/'Additional')

def pack(app,out):
    files=[p for p in app.rglob('*') if p.is_file()]
    names={p.name.lower() for p in files}
    for needed in ('cozycast.exe','qtwebengineprocess.exe','home.png','style.qss','server-url.txt'):
        if needed not in names:raise RuntimeError('Missing build component '+needed)
    for p in files:
        if p.is_symlink() or p.suffix.lower() in ('.sqlite3','.sqlite','.db','.ini','.pem','.key','.wav','.mp3','.env') or p.name.lower() in ('.env','python-path.txt','manage.py','settings.py','local_studio.py'):
            raise RuntimeError('Unexpected file in application build: '+str(p))
    with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        for p in files:z.write(p,Path('CozyCast')/p.relative_to(app))
    with zipfile.ZipFile(out) as z:
        if z.testzip():raise RuntimeError('ZIP failed verification')

def main():
    os.chdir(ROOT)
    raw=(ROOT/'server-url.txt').read_text(encoding='utf-8-sig')
    url=server_address(raw)
    if not url:raise ValueError('Set server-url.txt to the CozyCast HTTPS service before building the online release.')
    print('Building for',url or 'OFFLINE accounts only. Discover and Admin need a hosted server.',flush=True)
    from sign_release import prepare,sign
    from cast_version import VERSION
    key,pin=prepare(ROOT)
    web_args=webengine_pack.prepare()
    out=ROOT/'releases'/datetime.now().strftime('%Y%m%d-%H%M%S')
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as temp:
        stage=Path(temp)
        (stage/'server-url.txt').write_text(url,encoding='utf8')
        subprocess.run([sys.executable,'-m','PyInstaller','--clean','--onedir','--windowed','--name','CozyCast',
            '--distpath',str(stage/'dist'),'--workpath',str(stage/'build'),'--specpath',temp,'--paths',str(ROOT),
            '--hidden-import','main','--hidden-import','launcher','--add-data',str(pin)+':.','--hidden-import','admin_panel',*web_args,
            '--collect-all','pyaudiowpatch','--add-data',str(ROOT/'style.qss')+':.',
            '--add-data',str(ROOT/'server/catalog/static/cozy/home.png')+':server/catalog/static/cozy',
            '--add-data',str(stage/'server-url.txt')+':.',str(ROOT/'launch.py')],check=True)
        app=stage/'dist/CozyCast'
        webengine_pack.verify(app)
        if not any(p.read_bytes()==pin.read_bytes() for p in app.rglob(pin.name)):
            raise RuntimeError('Missing update verification key')
        notices(app)
        pack(app,out/'CozyCast-Windows.zip')
        candidates=[shutil.which('ISCC.exe')]+[str(Path(os.environ.get(k,''))/sub/f'Inno Setup {v}/ISCC.exe') for v in (6,7) for k,sub in [('LOCALAPPDATA','Programs'),('ProgramFiles(x86)',''),('ProgramFiles','')]]
        compiler=next((c for c in candidates if c and Path(c).is_file()),None)
        print('ZIP verified:',out/'CozyCast-Windows.zip',flush=True)
        if compiler:
            subprocess.run([compiler,'/DAppVersion='+VERSION,'/DAppSource='+str(app),'/O'+str(out),str(ROOT/'CozyCast.iss')],check=True)
            sign(out,key)
        else:raise RuntimeError('ZIP only. Install Inno Setup 6 or 7 and run Make-Download.bat again to produce the update.')
    os.startfile(out)

if __name__=='__main__':main()
