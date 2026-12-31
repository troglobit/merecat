#!/bin/sh
# Verify directory listing: a directory with no index file gets an auto-generated
# HTML table, while a directory with an index file serves that file instead.
set -ex

# Pass 1/2: directory with no index file -> listing with <table>
curl -s http://localhost:8086/gallery/ | grep -i '<table'

# Pass 2/2: directory with index.html -> index served, no listing
curl -s http://localhost:8086/withindex/ | grep 'withindex-index'

# A listing longer than the client takes at once is sent to its end
mkdir -p srv/many
(cd srv/many && seq 1 20000 | sed 's/^/a-file-with-a-rather-long-name-/' | xargs touch)
curl -s --max-time 30 http://localhost:8086/many/ > many.html
grep -c 'a-file-with-a-rather-long-name-' many.html | grep '^20000$'
tail -c 20 many.html | grep '</html>'
rm -r srv/many many.html

# The page shows the URL and the host as text, whatever they are made of
python3 - <<'PY'
import socket

def get(req):
    s = socket.create_connection(("127.0.0.1", 8086))
    s.sendall(req)
    s.settimeout(5)
    data = b""
    while True:
        more = s.recv(65536)
        if not more:
            break
        data += more
    return data

data = get(b"GET /<i>x/../gallery/ HTTP/1.0\r\n\r\n")
assert b" 200 " in data and b"<table" in data and b"<i>" not in data, data
data = get(b"GET /gallery/ HTTP/1.0\r\nHost: <i>x\r\n\r\n")
assert b" 400 " in data and b"<i>" not in data, data
data = get(b"GET /gallery/ HTTP/1.0\r\nHost: localhost:8086 \r\n\r\n")
assert b" 200 " in data, data
PY
