#!/bin/sh
# A server with a path serves files from that directory in the web
# server root, sharing cgi-bin/ with the other servers.
set -ex

cat > path.conf <<CONF
cgi "/cgi-bin/*" {
    enabled = true
}
server one {
    port = 8087
    path = "img"
}
CONF

../src/merecat -f path.conf -n srv &
pid=$!
trap 'kill $pid; rm -f path.conf' EXIT
sleep 1

code()
{
    curl -s --path-as-is -o /dev/null -w '%{http_code}' "http://127.0.0.1:8087$1"
}

[ "$(code /merecat.jpg)"      = 200 ]
[ "$(code /img/merecat.jpg)"  = 404 ]
[ "$(code /index.html)"       = 404 ]
[ "$(code /../index.html)"    = 404 ]
[ "$(code /cgi-bin/printenv)" = 200 ]
