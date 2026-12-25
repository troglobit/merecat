#!/bin/sh
# An .htpasswd in the web server root protects all of it, also the
# files in its directories.
set -ex

mkdir -p htroot/dir/sub
echo 'top'  > htroot/top.html
echo 'file' > htroot/dir/sub/file.html
../src/htpasswd -bc htroot/.htpasswd testuser testpass

cat > htroot.conf <<CONF
server one {
    port = 8088
}
CONF

../src/merecat -f htroot.conf -n htroot &
pid=$!
trap 'kill $pid; rm -rf htroot htroot.conf' EXIT
sleep 1

code()
{
    curl -s -o /dev/null -w '%{http_code}' "$@"
}

for file in /top.html /dir/ /dir/sub/file.html; do
    [ "$(code http://127.0.0.1:8088$file)"                      = 401 ]
    [ "$(code -u testuser:testpass http://127.0.0.1:8088$file)" = 200 ]
done
