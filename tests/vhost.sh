#!/bin/sh
# Virtual hosts, each with a directory of its own, and what they share
set -ex

mkdir -p vhost/cgi-bin vhost/icons vhost/site.test
echo 'site-index' > vhost/site.test/index.html
cat > vhost/cgi-bin/admin <<'CGI'
#!/bin/sh
# the source of a program is not for reading
echo "Content-Type: text/plain"
echo
echo "admin-ran"
CGI
chmod 755 vhost/cgi-bin/admin

cat > vhost.conf <<CONF
virtual-host = true

cgi "**.cgi|/cgi-bin/*" {
    enabled = true
}

server one {
    port = 8092
}
CONF

../src/merecat -f vhost.conf -n vhost &
pid=$!
trap 'kill $pid; rm -rf vhost vhost.conf' EXIT
sleep 1

URL=http://127.0.0.1:8092
get() {
    curl -s -H "Host: $1" "$URL$2"
}

get site.test /index.html       | grep '^site-index$'
get site.test /cgi-bin/admin    | grep '^admin-ran$'

# The shared directories are no hosts.  Asked for as one, a program
# would be a plain file in the root of that host, and sent as it is.
for host in cgi-bin CGI-BIN cgi-bin:80 icons; do
    for path in /admin /cgi-bin/admin /; do
        if get $host $path | grep 'not for reading\|admin-ran'; then
            exit 1
        fi
    done
done
