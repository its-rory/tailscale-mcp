from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from threading import Thread
from playwright.sync_api import sync_playwright
import os
hits=[]
class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        hits.append(self.path)
        self.send_response(200);self.end_headers();self.wfile.write(b"SUCCESS")
    def log_message(self,*a):pass
t=ThreadingHTTPServer(("127.0.0.1",0),Target);Thread(target=t.serve_forever,daemon=True).start()
target=f"http://127.0.0.1:{t.server_port}"
class Auth(BaseHTTPRequestHandler):
    def do_GET(self):
        policy="default-src 'none'; frame-ancestors 'none'; form-action 'self'"+(" "+target if self.path=="/new" else "")+"; base-uri 'none'"
        self.send_response(200);self.send_header("Content-Type","text/html");self.send_header("Content-Security-Policy",policy);self.send_header("Referrer-Policy","same-origin");self.end_headers()
        self.wfile.write(b'<form method="post" action="/authorize"><button>Authorize</button></form>')
    def do_POST(self):
        self.send_response(303);self.send_header("Location",target+"/callback");self.end_headers()
    def log_message(self,*a):pass
a=ThreadingHTTPServer(("127.0.0.1",0),Auth);Thread(target=a.serve_forever,daemon=True).start()
auth=f"http://127.0.0.1:{a.server_port}"
with sync_playwright() as p:
    browser=p.chromium.launch(**({"executable_path": os.environ["CHROMIUM_PATH"]} if os.environ.get("CHROMIUM_PATH") else {}),headless=True,args=["--no-sandbox","--disable-dev-shm-usage","--disable-gpu"])
    for mode in ("old","new"):
        page=browser.new_page()
        messages=[]
        page.on("console", lambda msg: messages.append(msg.text))
        page.goto(auth+"/"+mode)
        before=len(hits)
        page.get_by_role("button",name="Authorize").click()
        page.wait_for_timeout(800)
        reached=len(hits)>before
        print(mode,"callback reached:",reached,"url:",page.url)
        if mode=="old":
            print("CSP rejection:",any("form-action" in m for m in messages))
            assert not reached
        else:
            assert reached and page.url==target+"/callback"
        page.close()
    browser.close()
a.shutdown();t.shutdown()
