#!/bin/sh
# https://en.wikipedia.org/wiki/HTTP_compression
set -ex

curl -H "Accept-Encoding: gzip" -I http://localhost:8086/main.css 2>/dev/null |grep gzip

# A reply deflated on the way out, or made up as we go like an error
# page, has no Content-Length.  A client asking for keep-alive must
# still see it end, not wait for the idle timeout.
cp srv/main.css srv/plain.css		# no .gz next to this one
hdrs=$(curl -s --max-time 2 -H "Accept-Encoding: gzip" -H "Connection: keep-alive" -D- -o /dev/null http://localhost:8086/plain.css)
echo "$hdrs" | grep -i 'Content-Encoding: gzip'
curl -s --max-time 2 -H "Connection: keep-alive" -o /dev/null http://localhost:8086/no-such-file

# The .gz next to a file is sent in its place.  Not when it is a link,
# which may lead to a file that is not for sending.
mkdir -p srv/elsewhere
echo 'not-for-sending' > srv/elsewhere/hidden.txt
echo 'linked-page'     > srv/linked.html
touch -d '2020-01-01' srv/linked.html
ln -s elsewhere/hidden.txt srv/linked.html.gz
curl -s -H "Accept-Encoding: gzip" http://localhost:8086/linked.html | grep '^linked-page$'
ln -sf /etc/hostname srv/linked.html.gz
curl -s -H "Accept-Encoding: gzip" http://localhost:8086/linked.html | grep '^linked-page$'
