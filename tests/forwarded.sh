#!/bin/sh
# The client is the one that connected, unless that is a trusted-proxy,
# which is then taken at its word in X-Forwarded-For.
set -ex

mkdir -p forwarded/cgi-bin forwarded/net
cat > forwarded/cgi-bin/who.cgi <<'CGI'
#!/bin/sh
echo "Content-Type: text/plain"
echo
echo "addr=$REMOTE_ADDR for=$HTTP_X_FORWARDED_FOR"
CGI
chmod 755 forwarded/cgi-bin/who.cgi
echo 'allow from 192.0.2.0/24' > forwarded/net/.htaccess
echo 'net-file'                > forwarded/net/file.txt

cat > forwarded.conf <<CONF
trusted-proxy = { "127.0.0.0/8", "198.51.100.7" }

cgi "/cgi-bin/*" {
    enabled = true
}

server one {
    port = 8090
    proxy-pass "/proxy/**" {
        backend = "http://127.0.0.1:9095"
    }
}
CONF

python3 - <<'PY' &
import http.server
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("for=%s real=%s\n" % (self.headers.get("X-Forwarded-For", ""),
                                      self.headers.get("X-Real-IP", ""))).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", 9095), Handler).serve_forever()
PY
backend=$!
../src/merecat -f forwarded.conf -n forwarded &
pid=$!
trap 'kill $pid $backend; rm -rf forwarded forwarded.conf' EXIT
sleep 1

OWN=http://127.0.0.1:8086
URL=http://127.0.0.1:8090
who() {
    curl -s "$@"
}
code() {
    curl -s -o /dev/null -w '%{http_code}' "$@"
}

# Without trusted-proxy the header changes nothing, a CGI still gets it
who -H 'X-Forwarded-For: 192.0.2.1' $OWN/cgi-bin/printenv > forwarded/env.txt
grep '^REMOTE_ADDR=127.0.0.1$'            forwarded/env.txt
grep '^HTTP_X_FORWARDED_FOR=192.0.2.1$'   forwarded/env.txt
code=$(code -H 'X-Forwarded-For: 192.0.2.1' $OWN/ssi/locked/file.html)
test "$code" = "200"
if curl -s -o /dev/null http://[::1]:8086/; then
    code=$(code -H 'X-Forwarded-For: 127.0.0.1' http://[::1]:8086/ssi/locked/file.html)
    test "$code" = "403"
fi

# A trusted proxy says who its client is, last in the list
who -H 'X-Forwarded-For: 192.0.2.7' $URL/cgi-bin/who.cgi                | grep '^addr=192.0.2.7 for=192.0.2.7$'
who -H 'X-Forwarded-For: 10.9.9.9, 192.0.2.7' $URL/cgi-bin/who.cgi      | grep '^addr=192.0.2.7 '
who -H 'X-Forwarded-For: 10.9.9.9,192.0.2.7 ' $URL/cgi-bin/who.cgi      | grep '^addr=192.0.2.7 '
who -H 'X-Forwarded-For: 2001:db8::1' $URL/cgi-bin/who.cgi              | grep '^addr=2001:db8::1 '
# Our own proxies in the list are skipped, the rest is hearsay
who -H 'X-Forwarded-For: 10.9.9.9, 192.0.2.7, 198.51.100.7, 127.0.0.2' $URL/cgi-bin/who.cgi | grep '^addr=192.0.2.7 '
who -H 'X-Forwarded-For: 127.0.0.2' $URL/cgi-bin/who.cgi                | grep '^addr=127.0.0.2 '
# More than one header makes one list, in the order they came
who -H 'X-Forwarded-For: 192.0.2.7' -H 'X-Forwarded-For: 192.0.2.8' $URL/cgi-bin/who.cgi | grep '^addr=192.0.2.8 for=192.0.2.7, 192.0.2.8$'
who -H 'X-Forwarded-For: 192.0.2.7' -H 'X-Forwarded-For: 127.0.0.2' $URL/cgi-bin/who.cgi | grep '^addr=192.0.2.7 '
# A list that fills its buffer to the last byte is not cut short
who -H "X-Forwarded-For: $(head -c 188 /dev/zero | tr '\0' x)" -H 'X-Forwarded-For: 192.0.2.71' $URL/cgi-bin/who.cgi | grep '^addr=192.0.2.71 '
test "$(code -H "X-Forwarded-For: $(head -c 6000 /dev/zero | tr '\0' 1)" $URL/cgi-bin/who.cgi)" = "400"
# What is not an address is not a client
who -H 'X-Forwarded-For: 192.0.2.7, nonsense' $URL/cgi-bin/who.cgi      | grep '^addr=127.0.0.1 '
who -H 'X-Forwarded-For: ' $URL/cgi-bin/who.cgi                         | grep '^addr=127.0.0.1 '
who $URL/cgi-bin/who.cgi                                                | grep '^addr=127.0.0.1 for=$'

# The next request on a kept connection is not from the same client
who -H 'X-Forwarded-For: 192.0.2.7' $URL/cgi-bin/who.cgi --next -s $URL/cgi-bin/who.cgi > forwarded/kept.txt
grep '^addr=192.0.2.7 ' forwarded/kept.txt
grep '^addr=127.0.0.1 ' forwarded/kept.txt

# Access files go by the client
code=$(code $URL/net/file.txt)
test "$code" = "403"
code=$(code -H 'X-Forwarded-For: 192.0.2.7' $URL/net/file.txt)
test "$code" = "200"
# One that connects from elsewhere is not believed
if curl -s -o /dev/null http://[::1]:8090/; then
    who -H 'X-Forwarded-For: 192.0.2.7' http://[::1]:8090/cgi-bin/who.cgi | grep '^addr=::1 '
fi

# To a backend we add the one that connected to the list
who $URL/proxy/x                                  | grep '^for=127.0.0.1 real=127.0.0.1$'
who -H 'X-Forwarded-For: 192.0.2.7' $URL/proxy/x  | grep '^for=192.0.2.7, 127.0.0.1 real=192.0.2.7$'

# A proxy we cannot make out is no reason to trust everyone
for bad in "" "localhost" "10.0.0.0/33" "10.0.0.1/" "2001:db8::/129" "10.0.0.1/8x"; do
    echo "trusted-proxy = { \"$bad\" }" > forwarded/bad.conf
    timeout 5 ../src/merecat -f forwarded/bad.conf -p 8099 -n forwarded 2> forwarded/err.txt && rc=0 || rc=$?
    test "$rc" != "0" && test "$rc" != "124"
    grep 'Invalid trusted-proxy' forwarded/err.txt
    if grep -i 'starting on' forwarded/err.txt; then
        exit 1
    fi
done
