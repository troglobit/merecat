#!/bin/sh
# An encoded NUL in the path is a bad request, in a query it is data.
# See issue #54
set -ex

code()
{
    curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8086$1"
}

[ "$(code /index.html)"         = 200 ]
[ "$(code /index.html%00.png)"  = 400 ]
[ "$(code /%%00)"               = 400 ]
[ "$(code /index.html%2500)"    = 404 ]
[ "$(code '/index.html?q=%00')" = 200 ]
