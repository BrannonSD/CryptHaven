"""Read-only ciphertext transport. Deliberately imports no CryptHaven/crypto code."""
import argparse, os, pathlib, re, secrets, shutil
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

def main():
    p=argparse.ArgumentParser();p.add_argument('--vault',required=True);p.add_argument('--port',type=int,default=8765)
    p.add_argument('--selftest',action='store_true')
    args=p.parse_args();vault=pathlib.Path(args.vault).resolve(strict=True)
    if 'remote browser test' not in vault.name.lower(): raise SystemExit('Only a named Remote Browser Test copy is accepted')
    data=(vault/'data').resolve(strict=True)
    if data.parent!=vault:raise SystemExit('Invalid data directory')
    for f in (vault/'vault_index.json',vault/'vault_key_envelope.json'):
        if f.is_symlink() or f.stat().st_file_attributes & 0x400:raise SystemExit('Reparse points rejected')
    with (vault/'vault_index.json').open('rb') as f:
        if f.read(1)!=b'\x03':raise SystemExit('v3 index required')
    token=os.environ.pop('CRYPTHAVEN_REMOTE_CAPABILITY','')
    if not re.fullmatch(r'[A-Za-z0-9_-]{43,128}',token):raise SystemExit('Launch capability required')
    static=pathlib.Path(__file__).parent/'static'
    routes={'/':'index.html','/app.js':'app.js','/crypto.js':'crypto.js','/kdf-worker.js':'kdf-worker.js','/style.css':'style.css','/argon2.js':'argon2.js'}
    if args.selftest:
        if vault.name!='Synthetic Remote Browser Test':raise SystemExit('Selftest only allowed with synthetic vault')
        routes.update({'/selftest':'selftest.html','/selftest.js':'selftest.js','/vectors.json':'vectors.json'})
    types={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass # no URLs, headers, or identifiers logged
        def reply(self,status,body=b'',ctype='text/plain'):
            self.send_response(status);self.headers_out(ctype,len(body));self.end_headers();self.wfile.write(body)
        def headers_out(self,ctype,size):
            self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(size))
            self.send_header('Cache-Control','no-store');self.send_header('Referrer-Policy','no-referrer')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; img-src blob:; media-src blob:; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'")
            self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=()')
        def do_GET(self):
            url=urlsplit(self.path);path=url.path
            if url.query:return self.reply(400)
            if path.startswith('/api/'):
                auth=self.headers.get('Authorization','')
                if len(auth)>200 or not secrets.compare_digest(auth.encode(),('Bearer '+token).encode()):return self.reply(401)
                if path=='/api/envelope': target=vault/'vault_key_envelope.json';ctype='application/json'
                elif path=='/api/index':target=vault/'vault_index.json';ctype='application/octet-stream'
                elif path.startswith('/api/blob/'):
                    ident=path[len('/api/blob/'):]
                    if not re.fullmatch(r'[A-Za-z0-9._-]{1,128}',ident) or ident in ('.','..'):return self.reply(400)
                    target=data/ident;ctype='application/octet-stream'
                    if target.resolve().parent!=data:return self.reply(400)
                else:return self.reply(404)
            elif path in routes:target=static/routes[path];ctype=types.get(target.suffix,'application/octet-stream')
            else:return self.reply(404)
            try:
                if not target.is_file() or target.is_symlink() or target.stat().st_file_attributes & 0x400:return self.reply(404)
                with target.open('rb') as f:
                    self.send_response(200);self.headers_out(ctype,os.fstat(f.fileno()).st_size);self.end_headers();shutil.copyfileobj(f,self.wfile,256*1024)
            except (BrokenPipeError,ConnectionResetError):pass
            except OSError:pass
        def do_POST(self):self.reply(405)
        do_PUT=do_DELETE=do_PATCH=do_POST
    server=ThreadingHTTPServer(('127.0.0.1',args.port),Handler)
    print('Read-only ciphertext server ready on 127.0.0.1:'+str(args.port),flush=True)
    server.serve_forever()
if __name__=='__main__':main()
