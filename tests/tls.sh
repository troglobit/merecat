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
    ssl {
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
