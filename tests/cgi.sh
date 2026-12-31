#!/bin/sh
set -ex

curl http://localhost:8086/cgi-bin/printenv 2>/dev/null |grep 'SERVER_SOFTWARE=merecat/'

URL=http://127.0.0.1:8086
cat > srv/cgi-bin/body.cgi <<'CGI'
#!/bin/sh
echo "Content-Type: text/plain"
echo
echo "length=$CONTENT_LENGTH"
cat
CGI
cat > srv/cgi-bin/nph-own.cgi <<'CGI'
#!/bin/sh
printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nnph-ran\n'
CGI
chmod 755 srv/cgi-bin/body.cgi srv/cgi-bin/nph-own.cgi

code() {
    curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"
}

curl -s -d 'hello' $URL/cgi-bin/body.cgi | grep '^hello$'

# A length that is not a plain number is one that we, and whoever is
# in front of us or behind, may each make something else of
test "$(code -X POST -H 'Content-Length: -5' $URL/cgi-bin/body.cgi)" = "400"
test "$(code -X POST -H 'Content-Length: 5x' $URL/cgi-bin/body.cgi)" = "400"
test "$(code -H 'Content-Length: 5' -H 'Content-Length: 6' -d 'hello' $URL/cgi-bin/body.cgi)" = "400"
test "$(code -H 'Transfer-Encoding: chunked' -d 'hello' $URL/cgi-bin/body.cgi)" = "400"

# What a program writes reaches the client when it is written, not
# first when the program is done
cat > srv/cgi-bin/slow.cgi <<'CGI'
#!/bin/sh
echo "Content-Type: text/plain"
echo
echo first
sleep 5
echo last
CGI
chmod 755 srv/cgi-bin/slow.cgi
curl -sN --max-time 2 $URL/cgi-bin/slow.cgi > slow.out || true
grep '^first$' slow.out
rm slow.out

cat > srv/cgi-bin/big.cgi <<'CGI'
#!/bin/sh
echo "Content-Type: application/octet-stream"
echo
cat > /dev/null
head -c 20000000 /dev/zero
CGI
chmod 755 srv/cgi-bin/big.cgi

python3 - <<'PY'
import socket, time

def talk(*parts, wait=1.0):
    s = socket.create_connection(("127.0.0.1", 8086))
    for part in parts:
        s.sendall(part)
        time.sleep(0.3)
    s.settimeout(wait)
    data = b""
    try:
        while True:
            more = s.recv(65536)
            if not more:
                break
            data += more
    except socket.timeout:
        pass
    s.close()
    return data

# The program gets the body, and not what the client sent after it
data = talk(b"POST /cgi-bin/body.cgi HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabcdefgh")
assert b"length=3\nabc" in data and b"abcd" not in data, data

# A body nobody reads is not the next request
body = b"GET /cgi-bin/printenv HTTP/1.1\r\nHost: x\r\n\r\n"
data = talk(b"GET /index.html HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n"
            b"Content-Length: %d\r\n\r\n" % len(body), body)
assert b"Connection: close" in data and b"CGI printenv" not in data, data

# Nor is what follows a request we refuse, there is no telling where it ends
data = talk(b"HEAD /index.html HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n", body)
assert b" 400 " in data and b"Connection: close" in data and b"CGI printenv" not in data, data

# A reply to a POST gets to its end, also when the client is slow to
# send the body and slow to read
s = socket.create_connection(("127.0.0.1", 8086))
s.sendall(b"POST /cgi-bin/big.cgi HTTP/1.0\r\nContent-Length: 5\r\n\r\n")
time.sleep(1)
s.sendall(b"hello")
time.sleep(5)
s.settimeout(20)
got = 0
while True:
    more = s.recv(1 << 20)
    if not more:
        break
    got += len(more)
s.close()
assert got > 20000000, got

# A client that never sends the body it promised has a child of ours
# waiting for it.  That child must not keep the connections of others.
other = socket.create_connection(("127.0.0.1", 8086))
held = socket.create_connection(("127.0.0.1", 8086))
held.sendall(b"POST /cgi-bin/body.cgi HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
time.sleep(1)
other.sendall(b"GET /cgi-bin/nph-own.cgi HTTP/1.0\r\n\r\n")
other.settimeout(5)
data = b""
while True:
    more = other.recv(65536)   # times out if the connection is never closed
    if not more:
        break
    data += more
assert b"nph-ran" in data, data
PY
