#!/bin/sh
# A throttle is shared by the requests it is sending for right now,
# not by every request there ever was on a kept connection.
set -ex

mkdir -p throttle
head -c 30000 /dev/zero > throttle/file.bin
echo '**.bin 20000' > throttle.txt

cat > throttle.conf <<CONF
server one {
    port = 8094
}
CONF

../src/merecat -f throttle.conf -t throttle.txt -n throttle &
pid=$!
trap 'kill $pid; rm -rf throttle throttle.conf throttle.txt' EXIT
sleep 1

python3 - <<'PY'
import socket
s = socket.create_connection(("127.0.0.1", 8094))
s.settimeout(5)
for _ in range(200):
    s.sendall(b"GET /file.bin HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nRange: bytes=0-0\r\n\r\n")
    data = b""
    while b"\r\n\r\n" not in data:
        data += s.recv(65536)
    assert b" 206 " in data, data
    while not data.endswith(b"\r\n\r\n\0"):
        data += s.recv(65536)
s.close()
PY

# At 20 kB/s this takes a second or two.  With the throttle split in
# two hundred, it would take minutes.
test "$(curl -s --max-time 10 http://127.0.0.1:8094/file.bin | wc -c)" = "30000"
