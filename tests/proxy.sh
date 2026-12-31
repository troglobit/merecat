#!/bin/sh
# Verify proxy-pass directive: forwarding, header injection, path stripping,
# query string and POST body forwarding, and proxy-redirect header rewriting.

set -ex

# Start a minimal Python HTTP backend on port 9090.
# - GET /redir/** returns a 302 with a Location: pointing back to the backend.
# - All other GETs echo the request path and proxy headers as JSON.
python3 - <<'EOF' &
import hashlib, http.server, json

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length)
        body = json.dumps({
            "path": self.path,
            "len":  len(data),
            "sha":  hashlib.sha256(data).hexdigest(),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type",   "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_PATCH = do_POST

    def do_GET(self):
        if self.path.startswith("/redir/"):
            # Return a redirect whose Location uses the backend's own address.
            # Merecat's proxy-redirect should rewrite it to the frontend URL.
            loc = "http://localhost:9090" + self.path + "/target"
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        body = json.dumps({
            "path":             self.path,
            "x-forwarded-for":  self.headers.get("X-Forwarded-For", ""),
            "x-real-ip":        self.headers.get("X-Real-IP",        ""),
            "x-forwarded-proto":self.headers.get("X-Forwarded-Proto", ""),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type",   "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

http.server.HTTPServer(("127.0.0.1", 9090), Handler).serve_forever()
EOF
BACKEND=$!
trap "kill $BACKEND 2>/dev/null; true" EXIT
sleep 1

# Pass 1/22: request is forwarded and response comes from the backend
echo "Pass 1/22"
curl -s http://localhost:8086/proxy/hello | grep '"path".*"/proxy/hello"'

# Pass 2/22: X-Forwarded-For and X-Real-IP headers are injected.
# Use 127.0.0.1 explicitly to guarantee an IPv4 loopback address.
echo "Pass 2/22"
curl -s http://127.0.0.1:8086/proxy/test | grep '"x-forwarded-for".*"127.0.0.1"'
curl -s http://127.0.0.1:8086/proxy/test | grep '"x-real-ip".*"127.0.0.1"'
# A client can claim to be forwarded for someone, X-Real-IP is still its
# own and its address is added to the list
resp=$(curl -s -H 'X-Forwarded-For: 192.0.2.1' http://127.0.0.1:8086/proxy/test)
echo "$resp" | grep '"x-real-ip".*"127.0.0.1"'
echo "$resp" | grep '"x-forwarded-for": "192.0.2.1, 127.0.0.1"'

# What a backend may read as a way out of its path is not sent to it
for path in '/v2proxy/../other' '/v2proxy/%2e%2e/other' '/v2proxy/.%2E/other' \
            '/proxy/..%2fother' '/proxy/x/..' '/proxy/..\other'; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --path-as-is "http://localhost:8086$path")
    test "$code" = "400"
done
curl -s --path-as-is 'http://localhost:8086/proxy/a..b/..c/d..?x=/../y' | grep '"path": "/proxy/a..b/..c/d..?x=/../y"'

# The access and password files that go for a file go for a backend
mkdir -p srv/proxy
echo 'deny from 127.0.0.1' > srv/proxy/.htaccess
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8086/proxy/x)" = "403"
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8086/proxy/sub/dir/x)" = "403"
rm srv/proxy/.htaccess
../src/htpasswd -bc srv/proxy/.htpasswd proxyuser proxypass
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8086/proxy/x)" = "401"
test "$(curl -s -o /dev/null -w '%{http_code}' -u proxyuser:proxypass http://127.0.0.1:8086/proxy/x)" = "200"
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8086/v2proxy/x)" = "200"
rm -r srv/proxy

# Pass 3/22: path prefix stripped when backend URL carries a path component
#   GET /v2proxy/hello -> GET /v2/hello forwarded to backend
echo "Pass 3/22"
curl -s http://localhost:8086/v2proxy/hello | grep '"path".*"/v2/hello"'

# Pass 4/22: path prefix stripped when backend URL has a trailing slash only
#   GET /strip/hello -> GET /hello forwarded to backend
echo "Pass 4/22"
curl -s http://localhost:8086/strip/hello | grep '"path".*"/hello"'

# Pass 5/22: proxy-redirect rewrites Location: header in backend response
#   Backend returns: Location: http://localhost:9090/redir/foo/target
#   Merecat rewrites:          Location: http://localhost:8086/redir/foo/target
echo "Pass 5/22"
loc=$(curl -s -o /dev/null -D - http://localhost:8086/redir/foo | grep -i '^Location:')
echo "$loc" | grep "http://localhost:8086/redir/foo/target"

# Pass 6/22: query string is forwarded exactly once
#   GET /proxy/search?q=foo&n=2 -> same path and query on the backend
echo "Pass 6/22"
curl -s 'http://localhost:8086/proxy/search?q=foo&n=2' | grep '"path".*"/proxy/search?q=foo&n=2"'

# Pass 7/22: query string survives path prefix stripping
#   GET /v2proxy/search?q=bar -> GET /v2/search?q=bar on the backend
echo "Pass 7/22"
curl -s 'http://localhost:8086/v2proxy/search?q=bar' | grep '"path".*"/v2/search?q=bar"'

# A long URL is forwarded whole when its prefix is stripped
long=$(head -c 4500 /dev/zero | tr '\0' x)
curl -s "http://localhost:8086/strip/$long" | grep "\"path\".*\"/$long\""

# Pass 8/22: POST body larger than one read() arrives complete at the backend
#   1 MiB body cannot fit in the socket buffers with the headers, so this
#   exercises the request body buffering (CNST_PROXY_BODY) path.
echo "Pass 8/22"
body=$(mktemp)
head -c 1048576 /dev/urandom > "$body"
sha=$(sha256sum "$body" | cut -d' ' -f1)
resp=$(curl -s --data-binary @"$body" http://localhost:8086/proxy/upload)
rm -f "$body"
echo "$resp" | grep '"len": 1048576'
echo "$resp" | grep "\"sha\": \"$sha\""

# Pass 9/22: POST body over the 8 MiB cap is rejected with 413 up front
echo "Pass 9/22"
code=$(head -c 9437184 /dev/zero | curl -s -o /dev/null -w '%{http_code}' \
	--data-binary @- http://localhost:8086/proxy/upload)
test "$code" = "413"

# Pass 10/22: backend that closes without sending anything yields 502
echo "Pass 10/22"
python3 - <<'EOF' &
import socket
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9091)); srv.listen(8)
while True:
    c, _ = srv.accept()
    # Read the full request, then close without sending a byte: the
    # proxy sees a clean EOF (not RST) with an empty response buffer.
    req = b""
    while b"\r\n\r\n" not in req:
        data = c.recv(65536)
        if not data:
            break
        req += data
    c.close()
EOF
MUTE=$!
sleep 1
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://localhost:8086/dead/x || true)
kill $MUTE 2>/dev/null || true
test "$code" = "502"

# Pass 11/22: malformed proxy-redirect refuses to start instead of
# silently dropping the rule and serving /api/** from the docroot
echo "Pass 11/22"
badconf=$(mktemp)
cat > "$badconf" <<CONF
server bad {
    port = 8099
    proxy-pass "/api/**" {
        backend        = "http://localhost:9090"
        proxy-redirect = "http://localhost:9090"
    }
}
CONF
# Exit 1 = refused at startup (pass); 0 or 124 (still running when
# timeout fires) = started despite the malformed rule (fail)
timeout 5 ../src/merecat -f "$badconf" -n -l err srv && rc=0 || rc=$?
rm -f "$badconf"
test "$rc" != "0" && test "$rc" != "124"

# Same for an unclosed IPv6 bracket in the backend URL
badconf=$(mktemp)
cat > "$badconf" <<CONF
server bad {
    port = 8099
    proxy-pass "/api/**" {
        backend = "http://[::1:3000"
    }
}
CONF
timeout 5 ../src/merecat -f "$badconf" -n -l err srv && rc=0 || rc=$?
rm -f "$badconf"
test "$rc" != "0" && test "$rc" != "124"

# Pass 12/22: backend that resets the connection (closes without reading
# the request) yields 502, not an empty reply
echo "Pass 12/22"
python3 - <<'EOF' &
import socket
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9092)); srv.listen(8)
while True:
    c, _ = srv.accept()
    # Close with the forwarded request unread: the kernel answers the
    # in-flight data with RST, which surfaces as EPOLLERR at the proxy.
    c.close()
EOF
RST=$!
sleep 1
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://localhost:8086/rst/x || true)
kill $RST 2>/dev/null || true
test "$code" = "502"

# Pass 13/22: successful proxied requests show up in the access log with
# the backend's status code
echo "Pass 13/22"
logconf=$(mktemp)
logfile=$(mktemp)
cat > "$logconf" <<CONF
server logtest {
    port = 8098
    proxy-pass "/proxy/**" {
        backend = "http://localhost:9090"
    }
}
CONF
../src/merecat -f "$logconf" -n -l info srv > "$logfile" 2>&1 &
LOGPID=$!
sleep 1
curl -s -o /dev/null http://localhost:8098/proxy/logged
sleep 1
kill $LOGPID 2>/dev/null || true
rm -f "$logconf"
grep '"GET /proxy/logged HTTP/1.1" 200' "$logfile"
rm -f "$logfile"

# Pass 14/22: IPv6-only backend, configured as a bracketed literal
echo "Pass 14/22"
python3 - <<'EOF' &
import http.server, json, socket

class V6Server(http.server.HTTPServer):
    address_family = socket.AF_INET6

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "family": "inet6",
                           "host": self.headers.get("Host", "")}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

V6Server(("::1", 9093), Handler).serve_forever()
EOF
V6PID=$!
sleep 1
resp=$(curl -s --max-time 10 http://localhost:8086/v6/hello || true)
kill $V6PID 2>/dev/null || true
echo "$resp" | grep '"path": "/v6/hello"'
echo "$resp" | grep '"family": "inet6"'
# Host: header must carry the bracketed literal, RFC 7230
echo "$resp" | grep '"host": "\[::1\]"'

# Pass 15/22: proxy-redirect = "default" derives FROM and TO from the rule
#   Rule: pattern "/dredir/**", backend "http://localhost:9090/" (strip)
#   Backend returns: Location: http://localhost:9090/redir/foo/target
#   Merecat rewrites to the relative /dredir/redir/foo/target
echo "Pass 15/22"
loc=$(curl -s -o /dev/null -D - http://localhost:8086/dredir/redir/foo | grep -i '^Location:')
echo "$loc" | grep "Location: /dredir/redir/foo/target"

# Backend for pass 16-19.  Like an HTTP/1.1 app server it never closes
# the connection on its own, and it takes its time between writes.
gone=$(mktemp -u)
GONE="$gone" python3 - <<'EOF' &
import os, socket, threading, time

def serve(c):
    req = b""
    while b"\r\n\r\n" not in req:
        data = c.recv(65536)
        if not data:
            return
        req += data
    method, path = req.split(b"\r\n")[0].decode().split()[:2]

    if method == "HEAD":
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
    elif path == "/stream/events":
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
                  b"data: one\n\n")
        try:
            while True:
                time.sleep(0.2)
                c.sendall(b": tick\n\n")
        except OSError:
            # The proxy hung up on us, as it should when its client did
            open(os.environ["GONE"], "w").close()
        return
    elif path == "/stream/chunked":
        c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        for part in (b"alpha", b"beta", b"gamma"):
            c.sendall(b"%x;ext=1\r\n%s\r\n" % (len(part), part))
            time.sleep(0.2)
        c.sendall(b"0\r\nX-Trailer: yes\r\n\r\n")
    elif path == "/stream/big":
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12582912\r\n\r\n")
        for _ in range(12):
            c.sendall(bytes(1048576))
    time.sleep(30)

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9094)); srv.listen(8)
while True:
    c, _ = srv.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
EOF
STREAM=$!
streamconf=$(mktemp)
cat > "$streamconf" <<CONF
server stream {
    port = 8097
    proxy-pass "/stream/**" {
        backend = "http://localhost:9094"
    }
    proxy-pass "/short/**" {
        backend        = "http://localhost:9094/stream"
        stream-timeout = 2
    }
}
CONF
../src/merecat -f "$streamconf" -n -l err srv &
STREAMSRV=$!
trap "kill $BACKEND $STREAM $STREAMSRV 2>/dev/null; rm -f $gone $streamconf; true" EXIT
sleep 1

# Pass 16/22: a response with no end is passed on as it arrives, and
# the backend connection goes away when the client does
echo "Pass 16/22"
resp=$(curl -sN --max-time 2 http://localhost:8097/stream/events || true)
echo "$resp" | grep 'data: one'
sleep 2
test -e "$gone"

# Pass 17/22: chunked response, with a chunk extension and a trailer,
# from a backend that keeps the connection open
echo "Pass 17/22"
resp=$(curl -s --max-time 5 http://localhost:8097/stream/chunked)
test "$resp" = "alphabetagamma"

# Pass 18/22: response larger than any buffer of ours arrives intact
echo "Pass 18/22"
sha=$(head -c 12582912 /dev/zero | sha256sum | cut -d' ' -f1)
got=$(curl -s --max-time 20 http://localhost:8097/stream/big | sha256sum | cut -d' ' -f1)
test "$got" = "$sha"

# A client that does not read what it asked for keeps nobody else waiting
python3 - <<'PY' &
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.connect(("127.0.0.1", 8097))
s.sendall(b"GET /stream/big HTTP/1.1\r\nHost: x\r\n\r\n")
time.sleep(8)
PY
STALL=$!
sleep 2
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://localhost:8097/index.html || true)
kill $STALL 2>/dev/null || true
test "$code" = "200"

# Pass 19/22: HEAD response has no body to wait for, despite its
# Content-Length
echo "Pass 19/22"
code=$(curl -sI -o /dev/null -w '%{http_code}' --max-time 5 http://localhost:8097/stream/head)
test "$code" = "200"

# Pass 20/22: PATCH, which RESTCONF needs, is forwarded with its body
echo "Pass 20/22"
resp=$(curl -s -X PATCH -d 'hello' http://localhost:8086/proxy/patch)
echo "$resp" | grep '"path": "/proxy/patch"'
echo "$resp" | grep '"len": 5'

# Pass 21/22: an event stream older than its stream-timeout is ended,
# as a response that is complete
echo "Pass 21/22"
resp=$(curl -sN --max-time 15 http://localhost:8097/short/events)
echo "$resp" | grep 'data: one'

# Pass 22/22: a request on a kept connection gets the time it takes, not
# what is left of the time we keep an idle connection.  The stream goes
# on until curl has had enough, which is its exit status 28.
echo "Pass 22/22"
rc=0
curl -s -o /dev/null -H "Connection: keep-alive" http://localhost:8097/index.html \
     --next -sN -o /dev/null --max-time 7 http://localhost:8097/stream/events || rc=$?
test $rc -eq 28
