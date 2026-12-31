#!/bin/sh
# What a CGI program writes goes to an HTTPS client encrypted, like
# everything else.
set -ex

if ! command -v openssl >/dev/null; then
    exit 77
fi

mkdir -p tls/cgi-bin
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
	-keyout tls/key.pem -out tls/cert.pem 2>/dev/null
echo 'tls-index' > tls/index.html
cat > tls/cgi-bin/echo.cgi <<'CGI'
#!/bin/sh
echo "Content-Type: text/plain"
echo
echo "method=$REQUEST_METHOD"
echo "https=$HTTPS"
cat
CGI
cat > tls/cgi-bin/nph-raw.cgi <<'CGI'
#!/bin/sh
printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nnph-ran\n'
CGI
chmod 755 tls/cgi-bin/*.cgi

cat > tls.conf <<CONF
cgi "/cgi-bin/*" {
    enabled = true
}

server secure {
    port = 8091
    proxy-pass "/back/**" {
        backend = "http://127.0.0.1:9096"
    }
    ssl {
        certfile = "$PWD/tls/cert.pem"
        keyfile  = "$PWD/tls/key.pem"
    }
}

server older {
    port = 8096
    ssl {
        ciphers  = "ECDHE-RSA-AES256-GCM-SHA384"
        certfile = "$PWD/tls/cert.pem"
        keyfile  = "$PWD/tls/key.pem"
    }
}

server newer {
    port = 8100
    ssl {
        ciphers  = "TLS_AES_256_GCM_SHA384"
        certfile = "$PWD/tls/cert.pem"
        keyfile  = "$PWD/tls/key.pem"
    }
}
CONF

../src/merecat -f tls.conf -n tls 2> tls.err &
pid=$!
trap 'kill $pid; cat tls.err; rm -rf tls tls.conf tls.err' EXIT
sleep 1
# Built without HTTPS support
if ! kill -0 $pid; then
    trap 'cat tls.err; rm -rf tls tls.conf tls.err' EXIT
    exit 77
fi

URL=https://127.0.0.1:8091

curl -sk $URL/index.html | grep '^tls-index$'

# A program that reads nothing is not left waiting for the client
curl -sk --max-time 10 $URL/cgi-bin/echo.cgi | grep '^method=GET'

# The program is told that the request came encrypted
curl -sk --max-time 10 $URL/cgi-bin/echo.cgi | grep '^https=on$'

# Only the ciphers in the .conf file, not those OpenSSL would add
curl -sk --tls-max 1.2 --max-time 10 https://127.0.0.1:8096/index.html | grep '^tls-index$'
! curl -sk --tlsv1.3 --max-time 10 https://127.0.0.1:8096/index.html
curl -sk --tlsv1.3 --max-time 10 https://127.0.0.1:8100/index.html | grep '^tls-index$'
! curl -sk --tls-max 1.2 --max-time 10 https://127.0.0.1:8100/index.html

# Nothing older than TLSv1.2 unless the .conf file asks for it
! curl -sk --tlsv1.1 --tls-max 1.1 --max-time 10 $URL/index.html
resp=$(curl -sk --max-time 10 -d 'posted-body' $URL/cgi-bin/echo.cgi)
echo "$resp" | grep '^method=POST'
echo "$resp" | grep '^posted-body$'
head -c 300000 /dev/zero | tr '\0' x > tls/big.txt
test "$(curl -sk --max-time 20 --data-binary @tls/big.txt $URL/cgi-bin/echo.cgi | wc -c)" -gt 300000

# One that writes its own status line is no exception
curl -sk --max-time 10 $URL/cgi-bin/nph-raw.cgi | grep '^nph-ran$'

# TLS 1.2 as well, where a close out of turn is a broken record
if curl -sk --tls-max 1.2 $URL/index.html >/dev/null; then
    curl -sk --tls-max 1.2 --max-time 10 $URL/cgi-bin/echo.cgi | grep '^method=GET'
fi

# A program that cannot be run, and one that says nothing, still end
# the reply in a way the client can make sense of
printf '#!/no/such/interpreter\n' > tls/cgi-bin/broken.cgi
printf '#!/bin/sh\n'              > tls/cgi-bin/silent.cgi
chmod 755 tls/cgi-bin/broken.cgi tls/cgi-bin/silent.cgi
test "$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' $URL/cgi-bin/broken.cgi)" = "500"
rc=0
curl -sk --max-time 10 $URL/cgi-bin/silent.cgi || rc=$?
test "$rc" = "52"			# empty, not cut off

# A request for a backend, with the end of its body in a record that
# did not fit in what we had room to read.  The rest is with the TLS
# layer then, and nothing more is coming on the socket to say so.
python3 - <<'PY'
import http.server, socket, ssl, threading, time

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        reply = b"len=%d\n" % len(body)
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)
    def log_message(self, *args):
        pass

backend = http.server.HTTPServer(("127.0.0.1", 9096), Handler)
threading.Thread(target=backend.serve_forever, daemon=True).start()

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 8091)))
head = b"POST /back/x HTTP/1.0\r\nX-Pad: " + b"p" * 900 + b"\r\n"
rest = b"Content-Length: 16000\r\n\r\n" + b"x" * 16000
s.sendall(head)
time.sleep(0.5)
s.sendall(rest)
s.settimeout(5)
data = b""
while True:
    more = s.recv(65536)
    if not more:
        break
    data += more
assert b"len=16000" in data, data
PY

# A long directory listing arrives whole
mkdir -p tls/many
(cd tls/many && seq 1 20000 | sed 's/^/a-file-with-a-rather-long-name-/' | xargs touch)
curl -sk --max-time 30 $URL/many/ | tail -c 20 | grep '</html>'

# A file that gets shorter while it is sent ends that reply, not the
# server.  What is sent encrypted is read from memory, where the part
# of the file that is gone cannot be read at all.
head -c 40000000 /dev/zero > tls/shrinks.bin
python3 - <<'PY'
import os, socket, ssl
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 8091)))
s.sendall(b"GET /shrinks.bin HTTP/1.0\r\n\r\n")
got = len(s.recv(65536))
os.truncate("tls/shrinks.bin", 0)
s.settimeout(10)
try:
    while True:
        more = s.recv(65536)
        if not more:
            break
        got += len(more)
except (socket.timeout, OSError):
    pass
assert got < 40000000, got
PY
curl -sk --max-time 5 $URL/index.html | grep '^tls-index$'
grep 'file changed while sending' tls.err
