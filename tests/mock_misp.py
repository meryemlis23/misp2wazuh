"""
Faux serveur MISP pour tester export_misp_cdb.py sans MISP reel.

Reproduit les comportements observes sur le lab :
  - warninglists de type hostname qui correspondent aux sous-domaines (matched = domaine parent) ;
  - warninglist de hashes de type string (verification locale) ;
  - valeur "pathologique" dont le lot ne repond jamais a temps ;
  - coupure de MISP (503) pendant quelques secondes ;
  - changement de version d'une warninglist (invalidation du cache) ;
  - MISP qui renvoie 0 attribut (garde-fou anti-vidage).
"""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_KEY = "A" * 40

ATTRIBUTES = [
    {"type": "ip-dst", "value": "162.243.103.246"},              # aucune warninglist -> misp
    {"type": "ip-dst", "value": "50.16.16.211"},                 # AWS -> misp_wl
    {"type": "ip-dst", "value": "8.8.8.8"},                      # DNS public -> exclu
    {"type": "ip-dst", "value": "10.1.2.3"},                     # non routable -> rejete
    {"type": "ip-dst", "value": "45.33.12.0/24"},                # prefixe -> "45.33.12."
    {"type": "ip-dst|port", "value": "91.92.93.94|443"},         # composite
    {"type": "ip-dst", "value": "2a01:4f8::1"},                  # IPv6 -> cle entre guillemets
    {"type": "domain", "value": "phishing-test.blogspot.com"},   # liste hard via le parent -> misp_wl
    {"type": "hostname", "value": "www.google.com"},             # liste hard via le parent -> misp_wl
    {"type": "domain", "value": "google.com"},                   # liste hard exacte -> exclu
    {"type": "domain", "value": "evil.duckdns.org"},             # liste soft -> misp_wl
    {"type": "domain", "value": "Evil-Domain.COM."},             # normalisation
    {"type": "domain", "value": "patho.example.org"},            # jamais verifiable -> misp_wl
    {"type": "domain", "value": "not a domain"},                 # rejete
    {"type": "sha256", "value": "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"},
    {"type": "filename|md5", "value": "x.exe|0123456789abcdef0123456789abcdef"},
] + [{"type": "domain", "value": f"d{i}.example.net"} for i in range(20)]

INDEX = [
    {"id": "1", "name": "Top 10K most-used sites from Tranco", "type": "hostname", "version": 7, "enabled": True,
     "valid_attributes": "hostname, domain, url, domain|ip"},
    {"id": "2", "name": "List of known google domains", "type": "hostname", "version": 3, "enabled": True,
     "valid_attributes": "domain, hostname, domain|ip, url"},
    {"id": "3", "name": "List of known IPv4 public DNS resolvers", "type": "cidr", "version": 5, "enabled": True,
     "valid_attributes": "ip-src, ip-dst, domain|ip"},
    {"id": "4", "name": "List of known Amazon AWS IP address ranges", "type": "cidr", "version": 9, "enabled": True,
     "valid_attributes": "ip-src, ip-dst"},
    {"id": "5", "name": "List of known dynamic DNS domains", "type": "hostname", "version": 2, "enabled": True,
     "valid_attributes": "hostname, domain"},
    {"id": "6", "name": "List of known hashes for empty files", "type": "string", "version": 4, "enabled": True,
     "valid_attributes": "md5, sha1, sha256, filename|md5, filename|sha1, filename|sha256"},
    {"id": "7", "name": "Disabled hash list", "type": "regex", "version": 1, "enabled": False,
     "valid_attributes": "md5"},
]
HASH_ENTRIES = {"6": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                      "d41d8cd98f00b204e9800998ecf8427f"]}
WARNINGLIST_HITS = {
    "50.16.16.211": [(4, "50.16.0.0/14")],
    "8.8.8.8": [(3, "8.8.8.8/32")],
    "phishing-test.blogspot.com": [(1, "blogspot.com"), (2, "blogspot.com")],
    "www.google.com": [(1, "google.com"), (2, "google.com")],
    "google.com": [(1, "google.com"), (2, "google.com")],
    "evil.duckdns.org": [(5, "duckdns.org")],
}
NAMES = {int(wl["id"]): wl["name"] for wl in INDEX}
PATHOLOGICAL = "patho.example.org"


class MockMisp:
    """Serveur dans un thread. mode : normal | empty | outage | wlchanged ;
    pathological=True : le lot contenant patho.example.org ne repond jamais a temps."""

    def __init__(self, mode="normal", pathological=False, slow_seconds=2.0, outage_seconds=4.0):
        self.mode = mode
        self.pathological = pathological
        self.slow_seconds = slow_seconds
        self.outage_seconds = outage_seconds
        self.stats = {"check_calls": 0, "check_values": 0, "view_calls": 0}
        self._outage_until = 0.0
        self._outage_done = False
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()

    def _down(self):
        return time.time() < self._outage_until

    def _handler(self):
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, obj, code=200):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def authorized(self):
                if self.headers.get("Authorization") == API_KEY:
                    return True
                self.reply({"message": "Authentication failed"}, 403)
                return False

            def do_GET(self):
                if not self.authorized():
                    return
                if self.path == "/servers/getVersion":
                    return self.reply({"message": "down"}, 503) if mock._down() else self.reply({"version": "2.5.46"})
                if self.path == "/warninglists/index":
                    index = [dict(wl) for wl in INDEX]
                    if mock.mode == "wlchanged":
                        index[0]["version"] += 1
                    return self.reply({"Warninglists": [{"Warninglist": wl} for wl in index]})
                if self.path.startswith("/warninglists/view/"):
                    mock.stats["view_calls"] += 1
                    wl_id = self.path.rsplit("/", 1)[1]
                    wl = next(w for w in INDEX if w["id"] == wl_id)
                    entries = [{"value": v} for v in HASH_ENTRIES.get(wl_id, [])]
                    return self.reply({"Warninglist": {**wl, "WarninglistEntry": entries}})
                self.reply({}, 404)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if not self.authorized():
                    return
                if self.path == "/attributes/restSearch":
                    attributes = [] if mock.mode == "empty" else ATTRIBUTES
                    limit, page = body["limit"], body["page"]
                    return self.reply({"response": {"Attribute": attributes[(page - 1) * limit: page * limit]}})
                if self.path == "/warninglists/checkValue":
                    mock.stats["check_calls"] += 1
                    mock.stats["check_values"] += len(body)
                    if mock.mode == "outage" and not mock._outage_done:
                        mock._outage_done = True
                        mock._outage_until = time.time() + mock.outage_seconds
                    if mock._down():
                        return self.reply({"message": "down"}, 503)
                    if mock.pathological and PATHOLOGICAL in body:
                        time.sleep(mock.slow_seconds)
                        return
                    hits = {v: [{"id": str(i), "name": NAMES[i], "matched": m} for i, m in WARNINGLIST_HITS[v]]
                            for v in body if v in WARNINGLIST_HITS}
                    return self.reply(hits if hits else [])
                self.reply({}, 404)

        return Handler
