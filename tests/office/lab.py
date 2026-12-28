import sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()/'office-deps'))
import paramiko as ssh, socket,threading,http.server,urllib.request,json
def serve(s):
 threading.Thread(target=s.serve_forever,daemon=True).start()
class App(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200);self.end_headers();self.wfile.write(b'healthy')
 def log_message(self,*a):pass
def start():
 global app
 app=http.server.HTTPServer(('127.0.0.1',0),App)
 serve(app)
def health():
 try:
  return urllib.request.urlopen('http://127.0.0.1:%d/'%app.server_port,timeout=2).read()==b'healthy'
 except OSError:return False
host,key=ssh.RSAKey.generate(2048),ssh.RSAKey.generate(2048)
class Lab(ssh.ServerInterface):
 def check_auth_publickey(self,u,k):return ssh.AUTH_SUCCESSFUL if u=='qa' and k==key else ssh.AUTH_FAILED
 def check_channel_request(self,k,i):return 0 if k=='session' else 1
 def check_channel_exec_request(self,ch,cmd):
  if cmd==b'recover' and not health(): start()
  if cmd not in [b'recover',b'status']:return False
  ch.send(b'up' if health() else b'down');ch.send_exit_status(0);ch.shutdown_write()
  return True
sock=socket.socket();sock.bind(('127.0.0.1',0));sock.listen()
def accept():
 global server
 server=ssh.Transport(sock.accept()[0]);server.add_server_key(host);server.start_server(server=Lab())
threading.Thread(target=accept,daemon=True).start()
client=ssh.Transport(socket.create_connection(sock.getsockname()));client.connect(hostkey=host,username='qa',pkey=key)
start();assert health()
app.shutdown();app.server_close()
for line in sys.stdin:
 q=json.loads(line)
 if isinstance(q,str):
  with client.open_session(timeout=5) as c:
   c.settimeout(6);c.exec_command(q);out=c.recv(16).decode()
 else:
  req=dict(model='kiki-ops',max_tokens=120,temperature=0,chat_template_kwargs={'enable_thinking':False},messages=[dict(role='user',content='로컬 훈련. app.service 중단, HTTP 연결 실패. 역할 '+q[0]+'. 근거와 다음 조치 한 문장만 한국어로. /no_think\n'+q[1][:450]+'\n'+q[2][-240:])])
  out=json.load(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8080/v1/chat/completions',json.dumps(req).encode(),{'Content-Type':'application/json'}),timeout=60))['choices'][0]['message']['content'].strip()
 print(json.dumps(out),flush=True)
