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
