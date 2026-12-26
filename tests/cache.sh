#!/bin/sh
# The headers for browser caching, enabled with max-age
set -ex

mkdir -p cache
echo 'one' > cache/file.txt
truncate -s 2G cache/huge.bin || exit 77

cat > cache.conf <<CONF
max-age = 60

server one {
    port = 8093
}
CONF

../src/merecat -f cache.conf -n cache &
pid=$!
trap 'kill $pid; rm -rf cache cache.conf' EXIT
sleep 1

URL=http://127.0.0.1:8093
etag() {
    curl -s -o /dev/null -D - "$@" | tr -d '\r' | sed -n 's/^ETag: //p'
}

curl -s -o /dev/null -D - $URL/file.txt | grep '^Cache-Control: max-age=60'

# The same for the same file, however much of it is asked for
tag=$(etag $URL/file.txt)
echo "$tag" | grep '^"[0-9a-f]*-[0-9a-f]*"$'
test "$(etag $URL/file.txt)" = "$tag"
test "$(etag -r 0-1 $URL/file.txt)" = "$tag"

# Another when the file has changed
echo 'three' > cache/file.txt
test "$(etag $URL/file.txt)" != "$tag"

# A large file is not read to tell what to call it
start=$(date +%s)
curl -s -o /dev/null -r 0-0 $URL/huge.bin
test $(($(date +%s) - start)) -lt 2

# A file that gets shorter while it is sent ends that reply
head -c 60000000 /dev/zero > cache/shrinks.bin
python3 - <<'PY'
import os, socket, time
s = socket.create_connection(("127.0.0.1", 8093))
s.sendall(b"GET /shrinks.bin HTTP/1.0\r\n\r\n")
got = len(s.recv(65536))
os.truncate("cache/shrinks.bin", 0)
s.settimeout(10)
while True:
    more = s.recv(1 << 20)     # times out if the reply never ends
    if not more:
        break
    got += len(more)
assert got < 60000000, got
PY
