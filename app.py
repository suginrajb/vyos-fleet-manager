#!/usr/bin/env python3
import concurrent.futures, json, os, re, socket, sqlite3, subprocess, tempfile, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB=os.environ.get('VYOS_MANAGER_DB','/var/lib/vyos-manager/nodes.db')
HOST=os.environ.get('VYOS_MANAGER_HOST','127.0.0.1')
PORT=int(os.environ.get('VYOS_MANAGER_PORT','8765'))
COMMUNITY=os.environ.get('VYOS_MANAGER_SNMP_COMMUNITY','').strip()

with open(os.path.join(os.path.dirname(__file__),'ui.html'),encoding='utf-8') as f: HTML=f.read()

def dbconn():
    folder=os.path.dirname(DB)
    if folder: os.makedirs(folder,exist_ok=True)
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row
    c.execute('CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY,name TEXT NOT NULL,address TEXT NOT NULL,port INTEGER NOT NULL DEFAULT 22,snmp_port INTEGER NOT NULL DEFAULT 161,created_at INTEGER NOT NULL)')
    cols={r[1] for r in c.execute('PRAGMA table_info(nodes)')}
    if 'snmp_port' not in cols: c.execute('ALTER TABLE nodes ADD COLUMN snmp_port INTEGER NOT NULL DEFAULT 161')
    c.execute('CREATE TABLE IF NOT EXISTS samples(node_id INTEGER NOT NULL,ts_ms INTEGER NOT NULL,cpu_percent REAL,memory_percent REAL,rx_bps REAL,tx_bps REAL,interfaces_json TEXT NOT NULL,PRIMARY KEY(node_id,ts_ms))')
    return c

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

def snmp_output(tool,host,port,oids):
    if not COMMUNITY: raise RuntimeError('not-configured')
    if any(ch in COMMUNITY for ch in (chr(10),chr(13),'"',chr(92))): raise RuntimeError('invalid community format')
    with tempfile.TemporaryDirectory(prefix='vfm-snmp-') as cfg:
        conf=os.path.join(cfg,'snmp.conf')
        with open(conf,'w',encoding='utf-8') as f: f.write('defVersion 2c'+chr(10)+'defCommunity '+COMMUNITY+chr(10))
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
    if not COMMUNITY: return dict(base,snmp_status='not-configured',snmp_error='Community is not configured on the Ubuntu host.',interfaces=[])
    try:
        vals=snmp_output('snmpget',node['address'],node['snmp_port'],['.1.3.6.1.2.1.1.5.0','.1.3.6.1.2.1.1.3.0','.1.3.6.1.2.1.1.1.0']).splitlines()
        if not vals or any('No Such' in v or 'Timeout' in v for v in vals): raise RuntimeError('no-response')
        sys_name=clean_value(vals[0]) if len(vals)>0 else None
        ticks=as_int(vals[1]) if len(vals)>1 else None
        sys_descr=clean_value(vals[2]) if len(vals)>2 else None
        iftable=walk_records(snmp_output('snmpwalk',node['address'],node['snmp_port'],['.1.3.6.1.2.1.2.2.1']),'.1.3.6.1.2.1.2.2.1')
        ifxtable=walk_records(snmp_output('snmpwalk',node['address'],node['snmp_port'],['.1.3.6.1.2.1.31.1.1.1']),'.1.3.6.1.2.1.31.1.1.1')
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
            cpus=snmp_output('snmpwalk',node['address'],node['snmp_port'],['.1.3.6.1.2.1.25.3.3.1.2'])
            loads=[as_int(x.split('=',1)[1] if '=' in x else x) for x in cpus.splitlines()]; loads=[x for x in loads if x is not None]
            if loads: cpu=round(sum(loads)/len(loads))
        except Exception: pass
        try:
            storage=walk_records(snmp_output('snmpwalk',node['address'],node['snmp_port'],['.1.3.6.1.2.1.25.2.3.1']),'.1.3.6.1.2.1.25.2.3.1')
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
    def send_json(self,code,obj):
        b=json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path=='/':
            b=HTML.encode(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers(); self.wfile.write(b); return
        if self.path=='/api/nodes':
            with dbconn() as c: nodes=[dict(x) for x in c.execute('SELECT * FROM nodes ORDER BY name COLLATE NOCASE')]
            if nodes:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(8,len(nodes))) as pool: result=list(pool.map(collect,nodes))
            else: result=[]
            result=[attach_history(item) for item in result]
            self.send_json(200,result); return
        self.send_json(404,{'error':'not found'})
    def do_POST(self):
        if self.path!='/api/nodes': self.send_json(404,{'error':'not found'}); return
        try:
            size=int(self.headers.get('Content-Length','0'))
            if size>8192: raise ValueError('request too large')
            d=json.loads(self.rfile.read(size)); name=str(d.get('name','')).strip(); address=str(d.get('address','')).strip(); port=int(d.get('snmp_port',161))
            if not name or not address or len(name)>100 or len(address)>253 or not 1<=port<=65535: raise ValueError('provide a name, address, and valid SNMP port (1–65535)')
            if not re.fullmatch(r'[A-Za-z0-9_.:-]+',address): raise ValueError('address must be an IP address or hostname')
            with dbconn() as c: ident=c.execute('INSERT INTO nodes(name,address,snmp_port,created_at) VALUES(?,?,?,?)',(name,address,port,int(time.time()))).lastrowid
            self.send_json(201,{'id':ident})
        except (ValueError,TypeError,json.JSONDecodeError) as e: self.send_json(400,{'error':str(e)})
    def do_DELETE(self):
        if not self.path.startswith('/api/nodes/'): self.send_json(404,{'error':'not found'}); return
        try: ident=int(self.path.removeprefix('/api/nodes/'))
        except ValueError: self.send_json(400,{'error':'invalid id'}); return
        with dbconn() as c: cur=c.execute('DELETE FROM nodes WHERE id=?',(ident,))
        self.send_json(200 if cur.rowcount else 404,{'deleted':bool(cur.rowcount)})
    def log_message(self,*args): pass

if __name__=='__main__':
    dbconn().close(); print('VyOS Fleet Manager listening on http://'+HOST+':'+str(PORT),flush=True); ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
