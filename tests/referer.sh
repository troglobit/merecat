#!/bin/sh
# With check-referer, what the url-pattern covers is only for pages of
# our own, however the request for it is written.
set -ex

mkdir -p referer/dir
echo 'page'  > referer/dir/index.html
echo 'other' > referer/dir/notes.txt

cat > referer.conf <<CONF
check-referer = true
url-pattern   = "**.html"
local-pattern = "localhost"

server one {
    port = 8095
}
CONF

mkdir -p referer/site/pages
echo 'sited' > referer/site/pages/index.html
cat > referer2.conf <<CONF
check-referer = true
url-pattern   = "pages/**.html"
local-pattern = "localhost"

server two {
    port = 8104
    path = "site"
}
CONF
../src/merecat -f referer2.conf -n referer &
pid2=$!

../src/merecat -f referer.conf -n referer &
pid=$!
trap 'kill $pid $pid2; rm -rf referer referer.conf referer2.conf' EXIT
sleep 1

URL=http://localhost:8095
code()
{
    curl -s -o /dev/null -w '%{http_code}' "$@"
}

test "$(code $URL/dir/index.html)"                            = "403"
test "$(code -e http://elsewhere.example/ $URL/dir/index.html)" = "403"
test "$(code -e http://localhost/ $URL/dir/index.html)"         = "200"
test "$(code $URL/dir/notes.txt)"                             = "200"

# The same page, by the name of its directory
test "$(code $URL/dir/)"                              = "403"
test "$(code -e http://elsewhere.example/ $URL/dir/)" = "403"
test "$(code -e http://localhost/ $URL/dir/)"         = "200"

# And with the files of the server in a directory of their own
test "$(code http://localhost:8104/pages/index.html)"         = "403"
test "$(code http://localhost:8104/pages/)"                   = "403"
test "$(code -e http://localhost/ http://localhost:8104/pages/)" = "200"
