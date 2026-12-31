#!/usr/bin/env python3
import concurrent.futures, getpass, hashlib, hmac, json, os, re, secrets, socket, sqlite3, subprocess, tempfile, time, urllib.parse, urllib.request, ssl, threading, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB=os.environ.get('VYOS_MANAGER_DB','/var/lib/vyos-manager/nodes.db')
HOST=os.environ.get('VYOS_MANAGER_HOST','127.0.0.1')
PORT=int(os.environ.get('VYOS_MANAGER_PORT','8765'))
COMMUNITY=os.environ.get('VYOS_MANAGER_SNMP_COMMUNITY','').strip()
SSH_USER=os.environ.get('VYOS_MANAGER_SSH_USER','vyos').strip()
SSH_KEY=os.environ.get('VYOS_MANAGER_SSH_KEY','/etc/vyos-manager/vyos_readonly_ed25519')
SSH_KNOWN_HOSTS=os.environ.get('VYOS_MANAGER_SSH_KNOWN_HOSTS','/etc/vyos-manager/known_hosts')
TLS_CERT=os.environ.get('VYOS_MANAGER_TLS_CERT','/etc/vyos-manager/tls.crt')
TLS_KEY=os.environ.get('VYOS_MANAGER_TLS_KEY','/etc/vyos-manager/tls.key')
COOKIE='vfm_session'
SESSION_TTL=12*60*60
LOGIN_FAILS={}
LOGIN_LOCK=threading.Lock()

with open(os.path.join(os.path.dirname(__file__),'ui.html'),encoding='utf-8') as f: HTML=f.read()

def dbconn():
    folder=os.path.dirname(DB)
    if folder: os.makedirs(folder,exist_ok=True)
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY,name TEXT NOT NULL,address TEXT NOT NULL,port INTEGER NOT NULL DEFAULT 22,snmp_port INTEGER NOT NULL DEFAULT 161,created_at INTEGER NOT NULL,community TEXT NOT NULL DEFAULT '')")
    cols={r[1] for r in c.execute('PRAGMA table_info(nodes)')}
    if 'snmp_port' not in cols: c.execute('ALTER TABLE nodes ADD COLUMN snmp_port INTEGER NOT NULL DEFAULT 161')
    if 'community' not in cols: c.execute("ALTER TABLE nodes ADD COLUMN community TEXT NOT NULL DEFAULT ''")
    if 'group_name' not in cols: c.execute("ALTER TABLE nodes ADD COLUMN group_name TEXT NOT NULL DEFAULT 'Ungrouped'")
    c.execute('CREATE TABLE IF NOT EXISTS samples(node_id INTEGER NOT NULL,ts_ms INTEGER NOT NULL,cpu_percent REAL,memory_percent REAL,rx_bps REAL,tx_bps REAL,interfaces_json TEXT NOT NULL,PRIMARY KEY(node_id,ts_ms))')
    c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE,display_name TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','viewer')),salt BLOB NOT NULL,password_hash BLOB NOT NULL,created_at INTEGER NOT NULL)")
    c.execute('CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)')
    os.chmod(DB,0o600)
    return c

def password_hash(password,salt=None):
    salt=salt or secrets.token_bytes(16)
    return salt,hashlib.pbkdf2_hmac('sha256',password.encode(),salt,310000)

def user_view(row): return {'id':row['id'],'username':row['username'],'display_name':row['display_name'],'role':row['role']}

def create_user(username,display_name,role,password):
    username=username.strip().lower(); display_name=display_name.strip()
    if not re.fullmatch(r'[a-z0-9_.-]{3,64}',username): raise ValueError('Username must be 3–64 characters: letters, numbers, dot, underscore, or dash.')
    if not display_name or len(display_name)>100: raise ValueError('Display name must be 1–100 characters.')
    if role not in ('admin','viewer'): raise ValueError('Role must be admin or viewer.')
    if len(password)<12 or len(password)>1024: raise ValueError('Password must be at least 12 characters.')
    salt,digest=password_hash(password)
    with dbconn() as c: ident=c.execute('INSERT INTO users(username,display_name,role,salt,password_hash,created_at) VALUES(?,?,?,?,?,?)',(username,display_name,role,salt,digest,int(time.time()))).lastrowid
    return ident

def active_user(token):
    if not token:return None
    digest=hashlib.sha256(token.encode()).hexdigest(); now=int(time.time())
    with dbconn() as c:
        row=c.execute('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?',(digest,now)).fetchone()
        c.execute('DELETE FROM sessions WHERE expires_at<=?',(now,))
    return user_view(row) if row else None

def login_limit(ip,success=False):
    now=time.monotonic()
    with LOGIN_LOCK:
        count,start=LOGIN_FAILS.get(ip,(0,now))
        if now-start>900:count,start=0,now
        if success:LOGIN_FAILS.pop(ip,None);return 0
        if count>=10:return max(1,int(900-(now-start)))
        LOGIN_FAILS[ip]=(count+1,start)
        return 0

def redact_config(text):
    out=[]
    for line in text.splitlines():
        line=re.sub(r"""(?i)(\b(?:plaintext-password|encrypted-password|password|secret|shared-secret|secret-key|encryption-key|community|private-key|authentication-key|pre-shared-secret|key)\b\s+)(?:'[^']*'|"[^"]*"|\S+)""",r'\1<REDACTED>',line)
        out.append(line)
    return '\n'.join(out)

def ssh_read(node,command):
    if not os.path.isfile(SSH_KEY): raise RuntimeError('SSH key is not installed on the Ubuntu host.')
    if not os.path.isfile(SSH_KNOWN_HOSTS): raise RuntimeError('SSH host key is not configured. Verify the router fingerprint and add it to the configured known_hosts file.')
    if not SSH_USER or any(x in SSH_USER for x in ('@',' ','\n')): raise RuntimeError('SSH username is invalid.')
    args=['ssh','-T','-i',SSH_KEY,'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+SSH_KNOWN_HOSTS,'-o','ConnectTimeout=5','-o','ServerAliveInterval=5',SSH_USER+'@'+node['address'],command]
    p=subprocess.run(args,capture_output=True,text=True,timeout=20)
    if p.returncode: raise RuntimeError('SSH read failed. Check the read-only account, key, known host, and router reachability.')
    return p.stdout[:200000]

def attach_history(item):
    now=int(time.time()*1000)
    if item.get('snmp_status')=='online':
        current={i['name']:{'in':i.get('in_octets'),'out':i.get('out_octets')} for i in item.get('interfaces',[])}
        with dbconn() as c:
            prev=c.execute('SELECT ts_ms,interfaces_json FROM samples WHERE node_id=? ORDER BY ts_ms DESC LIMIT 1',(item['id'],)).fetchone()
            rx=tx=None
            if prev:
                old=json.loads(prev['interfaces_json']); dt=max((now-prev['ts_ms'])/1000,0.001); rx_sum=0; tx_sum=0; seen=False
                for name,vals in current.items():
                    before=old.get(name,{})
                    a,b=vals.get('in'),vals.get('out'); pa,pb=before.get('in'),before.get('out')
                    if isinstance(a,int) and isinstance(pa,int) and a>=pa: rx_sum+=(a-pa)*8/dt; seen=True
                    if isinstance(b,int) and isinstance(pb,int) and b>=pb: tx_sum+=(b-pb)*8/dt; seen=True
                if seen: rx,tx=rx_sum,tx_sum
            c.execute('INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?)',(item['id'],now,item.get('cpu_percent'),item.get('memory_percent'),rx,tx,json.dumps(current)))
            c.execute('DELETE FROM samples WHERE ts_ms<?',(now-86400000,))
    with dbconn() as c:
        rows=c.execute('SELECT ts_ms,cpu_percent,memory_percent,rx_bps,tx_bps FROM samples WHERE node_id=? ORDER BY ts_ms DESC LIMIT 120',(item['id'],)).fetchall()
    item['history']=[dict(r) for r in reversed(rows)]
    return item

def clean_value(s):
    s=s.strip()
    s=re.sub(r'^(?:STRING|INTEGER|Counter64|Counter32|Gauge32|Gauge|Timeticks|OID|Hex-STRING|IpAddress|NULL):\s*','',s,flags=re.I)
    return s.strip().strip('"')
def as_int(s):
    s=clean_value(s)
    m=re.search(r'\((\d+)\)',s)
    if m: return int(m.group(1))
    m=re.search(r'-?\d+',s)
    return int(m.group(0)) if m else None

def snmp_output(tool,host,port,oids,community=None):
    community=COMMUNITY if community is None else community
    if not community: raise RuntimeError('not-configured')
    if any(ch in community for ch in (chr(10),chr(13),'"',chr(92))): raise RuntimeError('invalid community format')
    with tempfile.TemporaryDirectory(prefix='vfm-snmp-') as cfg:
        conf=os.path.join(cfg,'snmp.conf')
        with open(conf,'w',encoding='utf-8') as f: f.write('defVersion 2c'+chr(10)+'defCommunity '+community+chr(10))
        os.chmod(conf,0o600)
        env=os.environ.copy(); env['SNMPCONFPATH']=cfg
        target='udp:'+host+':'+str(port)
        args=[tool,'-v2c','-t','1','-r','0','-On']
        args+=['-Oqv'] if tool=='snmpget' else ['-Oq']
        args += [target]+oids
        p=subprocess.run(args,capture_output=True,text=True,timeout=8,env=env)
        if p.returncode and not p.stdout.strip(): raise RuntimeError('no-response')
        return p.stdout

def walk_records(text,base):
    result={}
    base=base.lstrip('.')
    for line in text.splitlines():
        if '=' not in line: continue
        oid,val=line.split('=',1); oid=oid.strip().lstrip('.')
        if not oid.startswith(base+'.'): continue
        rest=oid[len(base)+1:].split('.')
        if len(rest)<2 or not rest[0].isdigit() or not rest[1].isdigit(): continue
        result.setdefault(int(rest[1]),{})[int(rest[0])]=clean_value(val)
    return result

def uptime_text(ticks):
    if ticks is None:return None
    sec=ticks//100; d,sec=divmod(sec,86400); h,sec=divmod(sec,3600); m,s=divmod(sec,60)
    return (str(d)+'d ' if d else '')+f'{h:02}:{m:02}:{s:02}'

def collect(node):
    base={'id':node['id'],'name':node['name'],'address':node['address'],'snmp_port':node['snmp_port']}
    community=node['community'] or COMMUNITY
    if not community: return dict(base,snmp_status='not-configured',snmp_error='No SNMP community is set for this router or as the global default.',interfaces=[])
    try:
        vals=snmp_output('snmpget',node['address'],node['snmp_port'],['.1.3.6.1.2.1.1.5.0','.1.3.6.1.2.1.1.3.0','.1.3.6.1.2.1.1.1.0'],community).splitlines()
        if not vals or any('No Such' in v or 'Timeout' in v for v in vals): raise RuntimeError('no-response')
        sys_name=clean_value(vals[0]) if len(vals)>0 else None
        ticks=as_int(vals[1]) if len(vals)>1 else None
        sys_descr=clean_value(vals[2]) if len(vals)>2 else None
        iftable=walk_records(snmp_output('snmpwalk',node['address'],node['snmp_port'],['.1.3.6.1.2.1.2.2.1'],community),'.1.3.6.1.2.1.2.2.1')
        ifxtable=walk_records(snmp_output('snmpwalk',node['address'],node['snmp_port'],['.1.3.6.1.2.1.31.1.1.1'],community),'.1.3.6.1.2.1.31.1.1.1')
        interfaces=[]
        for idx,row in sorted(iftable.items()):
            ext=ifxtable.get(idx,{})
            name=clean_value(ext.get(1,row.get(2,'if'+str(idx))))
            admin=as_int(row.get(7,'')); oper=as_int(row.get(8,''))
            in_octets=as_int(ext.get(6,row.get(10,''))); out_octets=as_int(ext.get(10,row.get(16,'')))
            labels={1:'up',2:'down',3:'testing',4:'unknown',5:'dormant',6:'notPresent',7:'lowerLayerDown'}
            interfaces.append({'name':name,'admin_status':labels.get(admin,'unknown'),'oper_status':labels.get(oper,'unknown'),'in_octets':in_octets,'out_octets':out_octets})
        cpu=None; memory=None
        try:
            cpus=snmp_output('snmpwalk',node['address'],node['snmp_port'],['.1.3.6.1.2.1.25.3.3.1.2'],community)
            loads=[as_int(x.split('=',1)[1] if '=' in x else x) for x in cpus.splitlines()]; loads=[x for x in loads if x is not None]
            if loads: cpu=round(sum(loads)/len(loads))
        except Exception: pass
        try:
            storage=walk_records(snmp_output('snmpwalk',node['address'],node['snmp_port'],['.1.3.6.1.2.1.25.2.3.1'],community),'.1.3.6.1.2.1.25.2.3.1')
            ratios=[]
            for row in storage.values():
                desc=clean_value(row.get(3,'')).lower()
                unit,size,used=as_int(row.get(4,'')),as_int(row.get(5,'')),as_int(row.get(6,''))
                if ('physical memory' in desc or desc in ('memory','real memory') or 'ram' in desc) and 'virtual' not in desc and size and used is not None: ratios.append(round(100*used/size))
            if ratios: memory=max(0,min(100,max(ratios)))
        except Exception: pass
        return dict(base,snmp_status='online',sys_name=sys_name,sys_descr=sys_descr,uptime=uptime_text(ticks),cpu_percent=cpu,memory_percent=memory,interfaces=interfaces)
    except Exception as e:
        print('SNMP poll failed for '+str(node['address'])+': '+str(e),flush=True)
        return dict(base,snmp_status='unreachable',snmp_error='No SNMP response. Check the read-only community, UDP 161 access, and the router client allow-list.',interfaces=[])

class Handler(BaseHTTPRequestHandler):
    def current_user(self):
        raw=self.headers.get('Cookie','')
        for part in raw.split(';'):
            k,sep,v=part.strip().partition('=')
            if sep and k==COOKIE:return active_user(urllib.parse.unquote(v))
        return None
    def origin_ok(self):
        origin=self.headers.get('Origin','')
        try:return urllib.parse.urlsplit(origin).netloc==self.headers.get('Host','') and urllib.parse.urlsplit(origin).scheme=='https'
        except Exception:return False
    def require_user(self,admin=False):
        user=self.current_user()
        if not user:self.send_json(401,{'error':'login required'});return None
        if admin and user['role']!='admin':self.send_json(403,{'error':'administrator role required'});return None
        return user
    def send_json(self,code,obj,headers=None):
        b=json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer');self.send_header('Strict-Transport-Security','max-age=31536000');self.send_header('Cache-Control','no-store')
        for k,v in (headers or {}).items():self.send_header(k,v)
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        path=urllib.parse.urlsplit(self.path).path
        if path=='/login':
            with open(os.path.join(os.path.dirname(__file__),'login.html'),encoding='utf-8') as f:b=f.read().encode()
            self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer');self.send_header('Strict-Transport-Security','max-age=31536000');self.end_headers();self.wfile.write(b);return
        if path=='/admin':
            if not self.require_user(admin=True):return
            with open(os.path.join(os.path.dirname(__file__),'admin.html'),encoding='utf-8') as f:b=f.read().encode()
            self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer');self.send_header('Strict-Transport-Security','max-age=31536000');self.end_headers();self.wfile.write(b);return
        if path=='/api/session':
            self.send_json(200,{'user':self.current_user()});return
        if path=='/':
            if not self.current_user():self.send_response(302);self.send_header('Location','/login');self.end_headers();return
            b=HTML.encode(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer');self.send_header('Strict-Transport-Security','max-age=31536000'); self.end_headers(); self.wfile.write(b); return
        user=self.require_user()
        if not user:return
        if path=='/api/nodes':
            with dbconn() as c: nodes=[dict(x) for x in c.execute('SELECT * FROM nodes ORDER BY name COLLATE NOCASE')]
            if nodes:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(8,len(nodes))) as pool: result=list(pool.map(collect,nodes))
            else: result=[]
            result=[attach_history(item) for item in result]
            self.send_json(200,result); return
        m=re.fullmatch(r'/api/nodes/(\d+)/(config|bgp)',path)
        if m:
            try:
                with dbconn() as c:node=c.execute('SELECT * FROM nodes WHERE id=?',(int(m.group(1)),)).fetchone()
                if not node:self.send_json(404,{'error':'router not found'});return
                cmd='show configuration commands' if m.group(2)=='config' else 'show ip bgp summary'
                output=ssh_read(node,cmd)
                self.send_json(200,{'router':node['name'],'kind':m.group(2),'output':redact_config(output),'read_only':True})
            except Exception as e:self.send_json(503,{'error':str(e)})
            return
        if path=='/api/users':
            if user['role']!='admin':self.send_json(403,{'error':'administrator role required'});return
            with dbconn() as c:rows=c.execute('SELECT id,username,display_name,role FROM users ORDER BY username').fetchall()
            self.send_json(200,[dict(x) for x in rows]);return
        if path=='/api/update/check':
            try:
                req=urllib.request.Request('https://api.github.com/repos/suginrajb/vyos-fleet-manager/releases/latest',headers={'Accept':'application/vnd.github+json','User-Agent':'VyOS-Fleet-Manager'})
                with urllib.request.urlopen(req,timeout=8) as res:release=json.load(res)
                assets=[{'name':a.get('name'),'size':a.get('size'),'digest':a.get('digest')} for a in release.get('assets',[])]
                names={a['name'] for a in assets};signed_assets={'vyos-fleet-manager-ubuntu.tar.gz','SHA256SUMS','SHA256SUMS.sig'}<=names
                trusted_key=os.path.isfile('/etc/vyos-manager/update-public.pem')
                helper=os.path.isfile('/usr/local/sbin/vyos-manager-upgrade') and os.access('/usr/local/sbin/vyos-manager-upgrade',os.X_OK)
                enabled=bool(signed_assets and trusted_key and helper and not release.get('draft') and not release.get('prerelease'))
                note='Signed release is ready; the updater verifies the signature and checksum before installing.' if enabled else ('Latest release is missing signed assets.' if not signed_assets else ('Install the release verification public key on Ubuntu.' if not trusted_key else 'Run the latest installer to enable the update helper.'))
                self.send_json(200,{'available':True,'tag':release.get('tag_name'),'url':release.get('html_url'),'assets':assets,'install_enabled':enabled,'note':note})
            except Exception:self.send_json(200,{'available':False,'install_enabled':False,'note':'No published release is available yet.'})
            return
        if path=='/api/update/status':
            if user['role']!='admin':self.send_json(403,{'error':'administrator role required'});return
            try:
                with open('/var/lib/vyos-manager/update-status.json',encoding='utf-8') as f:status=json.load(f)
                self.send_json(200,status)
            except FileNotFoundError:self.send_json(200,{'state':'idle','message':'No update has been started.'})
            except Exception:self.send_json(200,{'state':'unknown','message':'Update status is unavailable.'})
            return
        self.send_json(404,{'error':'not found'})
    def do_POST(self):
        path=urllib.parse.urlsplit(self.path).path
        if not self.origin_ok():self.send_json(403,{'error':'invalid request origin'});return
        try:
            size=int(self.headers.get('Content-Length','0'))
            if size<0 or size>8192: raise ValueError('invalid request size')
            d=json.loads(self.rfile.read(size))
            if not isinstance(d,dict):raise ValueError('JSON object required')
            if path=='/api/login':
                wait=login_limit(self.client_address[0])
                if wait:self.send_json(429,{'error':'too many sign-in attempts; try again later'},{'Retry-After':str(wait)});return
                username=str(d.get('username','')).strip().lower();password=str(d.get('password',''))
                with dbconn() as c:row=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
                salt=bytes(row['salt']) if row else b'\0'*16;_,candidate=password_hash(password,salt);stored=bytes(row['password_hash']) if row else b'\0'*32
                ok=bool(row) and hmac.compare_digest(candidate,stored)
                if not ok:login_limit(self.client_address[0]);self.send_json(401,{'error':'invalid username or password'});return
                login_limit(self.client_address[0],success=True)
                token=secrets.token_urlsafe(32);now=int(time.time())
                with dbconn() as c:c.execute('INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),row['id'],now+SESSION_TTL,now))
                self.send_json(200,{'user':user_view(row)},{'Set-Cookie':COOKIE+'='+urllib.parse.quote(token)+'; Path=/; Max-Age='+str(SESSION_TTL)+'; Secure; HttpOnly; SameSite=Strict'})
                return
            user=self.require_user(admin=path in ('/api/nodes','/api/users','/api/update/install'))
            if not user:return
            if path=='/api/logout':
                raw=self.headers.get('Cookie','')
                for part in raw.split(';'):
                    k,sep,v=part.strip().partition('=')
                    if sep and k==COOKIE:
                        with dbconn() as c:c.execute('DELETE FROM sessions WHERE token_hash=?',(hashlib.sha256(urllib.parse.unquote(v).encode()).hexdigest(),))
                self.send_json(200,{'ok':True},{'Set-Cookie':COOKIE+'=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict'});return
            if path=='/api/users':
                ident=create_user(str(d.get('username','')),str(d.get('display_name','')),str(d.get('role','viewer')),str(d.get('password','')))
                self.send_json(201,{'id':ident});return
            if path=='/api/update/install':
                if not os.path.isfile('/etc/vyos-manager/update-public.pem') or not os.access('/usr/local/sbin/vyos-manager-upgrade',os.X_OK):self.send_json(409,{'error':'verified updater is not configured; install the signing public key and latest installer first'});return
                request_path='/var/lib/vyos-manager/update-request'
                try:
                    with open('/var/lib/vyos-manager/update-status.json',encoding='utf-8') as f:st=json.load(f)
                    if st.get('state')=='running' and int(time.time())-int(st.get('updated_at',0))<1800:self.send_json(409,{'error':'an update is already running'});return
                except FileNotFoundError:pass
                except Exception:pass
                if os.path.exists(request_path):self.send_json(409,{'error':'an update request is already queued'});return
                try:
                    fd=os.open(request_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                    with os.fdopen(fd,'w') as f:f.write('upgrade\n')
                except FileExistsError:self.send_json(409,{'error':'an update request is already queued'});return
                except Exception:self.send_json(503,{'error':'could not queue the updater request'});return
                self.send_json(202,{'accepted':True,'message':'Update request queued. The root systemd job verifies the signed release before installation.'});return
            if path!='/api/nodes': self.send_json(404,{'error':'not found'}); return
            name=str(d.get('name','')).strip(); address=str(d.get('address','')).strip(); port=int(d.get('snmp_port',161));community=d.get('community','');group_name=str(d.get('group_name','Ungrouped')).strip() or 'Ungrouped'
            if not isinstance(community,str):raise ValueError('SNMP community must be text.')
            community=community.strip()
            if len(community)>255 or any(ch in community for ch in ('\n','\r','"',chr(92))):raise ValueError('SNMP community contains unsupported characters or is too long.')
            if not name or not address or len(name)>100 or len(address)>253 or len(group_name)>80 or not 1<=port<=65535: raise ValueError('provide valid router name, address, group (max 80 chars), and SNMP port (1–65535)')
            if not re.fullmatch(r'[A-Za-z0-9_.:-]+',address): raise ValueError('address must be an IP address or hostname')
            with dbconn() as c: ident=c.execute('INSERT INTO nodes(name,address,snmp_port,created_at,community,group_name) VALUES(?,?,?,?,?,?)',(name,address,port,int(time.time()),community,group_name)).lastrowid
            self.send_json(201,{'id':ident})
        except sqlite3.IntegrityError:self.send_json(409,{'error':'that username already exists'})
        except (ValueError,TypeError,json.JSONDecodeError) as e: self.send_json(400,{'error':str(e)})
    def do_DELETE(self):
        if not self.origin_ok():self.send_json(403,{'error':'invalid request origin'});return
        if not self.require_user(admin=True):return
        try:
            m=re.fullmatch(r'/api/nodes/(\d+)',urllib.parse.urlsplit(self.path).path)
            if m:
                with dbconn() as c:cur=c.execute('DELETE FROM nodes WHERE id=?',(int(m.group(1)),))
                self.send_json(200 if cur.rowcount else 404,{'deleted':bool(cur.rowcount)});return
            m=re.fullmatch(r'/api/users/(\d+)',urllib.parse.urlsplit(self.path).path)
            if m:
                ident=int(m.group(1));user=self.current_user()
                if ident==user['id']:self.send_json(400,{'error':'cannot delete the currently signed-in user'});return
                with dbconn() as c:
                    row=c.execute('SELECT role FROM users WHERE id=?',(ident,)).fetchone()
                    admins=c.execute("SELECT count(*) FROM users WHERE role='admin'").fetchone()[0]
                    if row and row['role']=='admin' and admins<=1:self.send_json(400,{'error':'cannot delete the last administrator'});return
                    cur=c.execute('DELETE FROM users WHERE id=?',(ident,))
                self.send_json(200 if cur.rowcount else 404,{'deleted':bool(cur.rowcount)});return
            self.send_json(404,{'error':'not found'})
        except ValueError:self.send_json(400,{'error':'invalid id'})
    def log_message(self,*args): pass

class RedirectHandler(BaseHTTPRequestHandler):
    def redirect(self):
        dest='https://'+os.environ.get('VYOS_MANAGER_PUBLIC_HOST','172.19.11.110')+self.path
        self.send_response(301 if self.command in ('GET','HEAD') else 403);self.send_header('Location',dest);self.send_header('Cache-Control','no-store');self.end_headers()
    do_GET=redirect
    do_HEAD=redirect
    def do_POST(self):self.send_error(403,'Use HTTPS')
    def do_PUT(self):self.send_error(403,'Use HTTPS')
    def do_DELETE(self):self.send_error(403,'Use HTTPS')
    def log_message(self,*args):pass

def main():
    if len(sys.argv)>1 and sys.argv[1]=='user-count':
        dbconn().close()
        with dbconn() as c:print(c.execute('SELECT count(*) FROM users').fetchone()[0])
        return
    if len(sys.argv)>1 and sys.argv[1]=='create-admin':
        username=input('Admin username: ').strip().lower();display=input('Display name: ').strip();p1=getpass.getpass('Password (12+ characters): ');p2=getpass.getpass('Confirm password: ')
        if p1!=p2:raise SystemExit('Passwords did not match.')
        try:create_user(username,display,'admin',p1)
        except (ValueError,sqlite3.IntegrityError) as e:raise SystemExit(str(e))
        print('Administrator created. Sign in over HTTPS.')
        return
    dbconn().close()
    server=ThreadingHTTPServer((HOST,PORT),Handler);context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2;context.load_cert_chain(TLS_CERT,TLS_KEY);server.socket=context.wrap_socket(server.socket,server_side=True)
    redirect=ThreadingHTTPServer((HOST,int(os.environ.get('VYOS_MANAGER_HTTP_PORT','80'))),RedirectHandler)
    threading.Thread(target=redirect.serve_forever,daemon=True).start()
    print('VyOS Fleet Manager listening on https://'+os.environ.get('VYOS_MANAGER_PUBLIC_HOST','172.19.11.110')+':'+str(PORT),flush=True);server.serve_forever()

if __name__=='__main__':main()
