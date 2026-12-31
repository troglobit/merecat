#!/bin/sh
# Requests that a client sends without waiting for the reply to the
# one before are all answered, in order, on a kept connection.
set -ex

python3 - <<'PY'
import socket

def talk(data):
    s = socket.create_connection(("127.0.0.1", 8086))
    s.sendall(data)
    s.settimeout(3)
    got = b""
    try:
        while True:
            more = s.recv(65536)
            if not more:
                break
            got += more
    except socket.timeout:
        pass
    s.close()
    return got

keep = b"Host: x\r\nConnection: keep-alive\r\n\r\n"

# Three in one segment, the last one closes
got = talk(b"GET /index.html HTTP/1.1\r\n" + keep +
           b"HEAD /no-such-file HTTP/1.1\r\n" + keep +
           b"GET /index.html HTTP/1.0\r\n\r\n")
assert got.count(b"HTTP/1.1 200") == 1, got
assert got.count(b"HTTP/1.1 404") == 1, got
assert got.count(b"HTTP/1.0 200") == 1, got
assert got.index(b"HTTP/1.1 200") < got.index(b"HTTP/1.1 404") < got.index(b"HTTP/1.0 200"), got

# The second one in two pieces, the first of them with the first request
s = socket.create_connection(("127.0.0.1", 8086))
s.sendall(b"GET /index.html HTTP/1.1\r\n" + keep + b"GET /index.ht")
s.settimeout(3)
got = s.recv(65536)
assert got.count(b"HTTP/1.1 200") == 1, got
s.sendall(b"ml HTTP/1.0\r\n\r\n")
got = b""
while True:
    more = s.recv(65536)
    if not more:
        break
    got += more
assert got.count(b"HTTP/1.0 200") == 1, got
PY
