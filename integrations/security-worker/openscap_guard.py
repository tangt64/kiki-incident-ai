import io,json,runpy,sys
from pathlib import Path
raw=sys.stdin.buffer.read(65537)
pinned=json.loads(Path('/opt/kiki/scap/catalog-target.json').read_text())
if len(raw)>65536 or json.loads(raw)!=pinned:
 print(json.dumps({'error':'NODE_PINNED_SCOPE_REQUIRED'}));sys.exit(1)
sys.stdin=io.TextIOWrapper(io.BytesIO(json.dumps(pinned).encode()))
runpy.run_path('/opt/kiki/openscap_scan_impl.py',run_name='__main__')
