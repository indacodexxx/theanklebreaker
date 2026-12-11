import os,json,secrets,hashlib,hmac,re,time,subprocess,sys
from http.server import ThreadingHTTPServer,SimpleHTTPRequestHandler
from http.cookies import SimpleCookie
os.chdir(os.path.dirname(os.path.abspath(__file__)))
DB=os.environ.get('DATABASE_URL')
if DB:
    try:
        import psycopg
    except ImportError:
        subprocess.check_call([sys.executable,'-m','pip','install','psycopg[binary]==3.2.13'])
        import psycopg
    with psycopg.connect(DB) as c:
        c.execute("CREATE TABLE IF NOT EXISTS dc_users (id text PRIMARY KEY,email text UNIQUE NOT NULL, salt text NOT NULL, password text NOT NULL, data jsonb NOT NULL DEFAULT '{}'::jsonb)")
        c.execute("CREATE TABLE IF NOT EXISTS dc_sessions (token text PRIMARY KEY, uid text REFERENCES dc_users(id) ON DELETE CASCADE, expires bigint NOT NULL)")
def digest(p,s):
    return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()
def tokenhash(t): return hashlib.sha256(t.encode()).hexdigest()
class Handler(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        super().end_headers()
    def reply(self,status,data,cookie=None):
        b=json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(b)))
        if cookie is not None: self.send_header('Set-Cookie','dc_session='+cookie+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+('604800' if cookie else '0'))
        self.end_headers();self.wfile.write(b)
    def session(self,c):
        jar=SimpleCookie(self.headers.get('Cookie',''))
        t=jar.get('dc_session')
        if not t:return None
        return c.execute('SELECT uid FROM dc_sessions WHERE token=%s AND expires>%s',(tokenhash(t.value),int(time.time()))).fetchone()
    def do_GET(self):
        if self.path.split('?')[0]!='/api/account':
            return super().do_GET()
        if not DB:return self.reply(503,{'error':'Base de données non connectée'})
        try:
            with psycopg.connect(DB) as c:
                u=self.session(c)
                if not u:return self.reply(401,{'error':'Connexion requise'})
                email,data=c.execute('SELECT email,data FROM dc_users WHERE id=%s',(u[0],)).fetchone()
                return self.reply(200,{'email':email,'data':data})
        except Exception:return self.reply(503,{'error':'Service indisponible'})
    def do_POST(self):
        if not DB:return self.reply(503,{'error':'Base de données non connectée'})
        if self.headers.get('Origin')!='https://dresscode-studio.onrender.com':return self.reply(403,{'error':'Origine refusée'})
        try:
            n=int(self.headers.get('Content-Length','0'))
            if n<0 or n>20000000:return self.reply(413,{'error':'Données trop volumineuses'})
            d=json.loads(self.rfile.read(n))
            with psycopg.connect(DB) as c:
                if self.path in ('/api/register','/api/login'):
                    e=str(d.get('email','')).strip().lower();p=str(d.get('password',''))
                    if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',e) or len(e)>254 or not 12<=len(p)<=128:return self.reply(400,{'error':'E-mail valide et mot de passe de 12 caractères minimum requis'})
                    if self.path=='/api/register':
                        uid=secrets.token_hex(16);s=secrets.token_hex(16)
                        row=c.execute('INSERT INTO dc_users(id,email,salt,password) VALUES(%s,%s,%s,%s) ON CONFLICT(email) DO NOTHING RETURNING id',(uid,e,s,digest(p,s))).fetchone()
                        if not row:return self.reply(409,{'error':'Compte déjà existant'})
                    else:
                        row=c.execute('SELECT id,salt,password FROM dc_users WHERE email=%s',(e,)).fetchone()
                        if not row or not hmac.compare_digest(digest(p,row[1]),row[2]):return self.reply(401,{'error':'Identifiants incorrects'})
                        uid=row[0]
                    t=secrets.token_urlsafe(32)
                    c.execute('INSERT INTO dc_sessions VALUES(%s,%s,%s)',(tokenhash(t),uid,int(time.time())+604800))
                    c.commit();return self.reply(200,{'ok':True},t)
                u=self.session(c)
                if not u:return self.reply(401,{'error':'Connexion requise'})
                if self.path=='/api/save':
                    c.execute('UPDATE dc_users SET data=%s::jsonb WHERE id=%s',(json.dumps(d),u[0]));c.commit();return self.reply(200,{'ok':True})
                if self.path=='/api/logout':
                    jar=SimpleCookie(self.headers.get('Cookie',''));c.execute('DELETE FROM dc_sessions WHERE token=%s',(tokenhash(jar['dc_session'].value),));c.commit();return self.reply(200,{'ok':True},'')
                return self.reply(404,{'error':'Route inconnue'})
        except Exception:return self.reply(503,{'error':'Service indisponible'})
ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','10000'))),Handler).serve_forever()
