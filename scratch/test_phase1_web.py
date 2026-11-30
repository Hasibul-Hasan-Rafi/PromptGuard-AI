import sys
sys.path.insert(0, ".")
import json
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import threading
from backend.web import PromptGuardHandler

server = ThreadingHTTPServer(("127.0.0.1", 0), PromptGuardHandler)
port = server.server_port
t = threading.Thread(target=server.serve_forever, daemon=True)
t.start()

conn = HTTPConnection("127.0.0.1", port, timeout=5)

# Test /analyze with SQLi
conn.request("POST", "/analyze", json.dumps({"text": "' OR '1'='1"}).encode("utf-8"), {"Content-Type": "application/json"})
res1 = conn.getresponse()
print("web /analyze SQLi:", res1.status, json.loads(res1.read()))

# Test /v2/analyze with XSS
conn.request("POST", "/v2/analyze", json.dumps({"text": "<script>alert(1)</script>"}).encode("utf-8"), {"Content-Type": "application/json"})
res2 = conn.getresponse()
print("web /v2/analyze XSS:", res2.status, json.loads(res2.read()))

# Test /v2/analyze with benign
conn.request("POST", "/v2/analyze", json.dumps({"text": "Hello world"}).encode("utf-8"), {"Content-Type": "application/json"})
res3 = conn.getresponse()
print("web /v2/analyze benign:", res3.status, json.loads(res3.read()))

conn.close()
server.shutdown()
server.server_close()

