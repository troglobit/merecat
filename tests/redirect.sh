#!/bin/sh
# https://en.wikipedia.org/wiki/URL_redirection

curl -Ls -w %{url_effective} http://127.0.0.1:8080 |grep http://127.0.0.1:8086/

set -ex
URL=http://127.0.0.1:8086
location() {
    curl -s -o /dev/null -D - --path-as-is "$URL$1" | tr -d '\r' | sed -n 's/^Location: //p'
}

# A redirect from the .conf file, with the host, path and query of the
# request filled in as the text they are
URL=http://127.0.0.1:8080
test "$(location '/sub/page.html')"         = "http://127.0.0.1:8086/sub/page.html"
test "$(location '/page?x=1&y=$host')"      = 'http://127.0.0.1:8086/page?x=1&y=$host'
test "$(location '/*')"                     = "http://127.0.0.1:8086/*"
test "$(location '/a%20b/$request_uri')"    = 'http://127.0.0.1:8086/a%20b/$request_uri'
URL=http://127.0.0.1:8086

# A directory without its slash is redirected to the one with
test "$(location /gallery)"      = "/gallery/"
test "$(location '/gallery?x=1')" = "/gallery/?x=1"

# And to nowhere else, whatever the path says before it gets there
test "$(location '//evil.example/x%2f..%2f..%2fgallery')"  = "/evil.example/x%2f..%2f..%2fgallery/"
test "$(location '/\evil.example/..%2fgallery')"           = "/evil.example/..%2fgallery/"

# The reply to HEAD is headers only, also when it is an error, or the
# next reply on the connection comes after a page nobody expects
python3 - <<'PY'
import socket
s = socket.create_connection(("127.0.0.1", 8086))
s.sendall(b"HEAD /nope HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n"
          b"HEAD /gallery HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
s.settimeout(2)
data = b""
try:
    while True:
        more = s.recv(65536)
        if not more:
            break
        data += more
except socket.timeout:
    pass
assert data.startswith(b"HTTP/1.1 404"), data
assert b"<html" not in data.lower(), data
PY
