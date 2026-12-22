# Webhook receiver of lab/alerts: writes one JSON line per POST to a file.
#   recv.py ADDRESS PORT FILE [CERT KEY]
# /refuse answers 403 and quotes the request, as some services do.
import http.server, json, ssl, sys, time

class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        with open(sys.argv[3], "a") as f:
            f.write(json.dumps({"t": time.time(), "from": self.client_address[0], "path": self.path,
                                "auth": self.headers.get("Authorization", ""), "type": self.headers.get("Content-Type", ""), "body": body}) + "\n")
        self.send_response(403 if self.path.startswith("/refuse") else 200)
        self.end_headers()
        self.wfile.write(("no hook at " + self.path).encode())

    def log_message(self, *a):
        pass

s = http.server.ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), H)
if len(sys.argv) > 4:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(sys.argv[4], sys.argv[5])
    s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
