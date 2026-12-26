#!/bin/sh
# Verify .htaccess access control:
#   - directory without .htaccess -> 200
#   - "deny from 127.0.0.1" -> 403
#   - "allow from 127.0.0.1" -> 200
set -ex

mkdir -p srv/htaccess-test
echo '<html>htaccess-test</html>' > srv/htaccess-test/index.html

# Pass 1/3: no .htaccess -> 200 OK
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8086/htaccess-test/)
if [ "$code" != "200" ]; then
    echo "Expected 200 without .htaccess, got $code"
    exit 1
fi

# Pass 2/3: deny rule -> 403 Forbidden
printf 'deny from 127.0.0.1\n' > srv/htaccess-test/.htaccess
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8086/htaccess-test/)
if [ "$code" != "403" ]; then
    echo "Expected 403 with deny rule, got $code"
    if [ "$code" = "200" ]; then
        echo "htaccess support may not be compiled in (--enable-htaccess)"
        exit 77
    fi
    exit 1
fi

# Pass 3/3: allow rule -> 200 OK
printf 'allow from 127.0.0.1\n' > srv/htaccess-test/.htaccess
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8086/htaccess-test/)
if [ "$code" != "200" ]; then
    echo "Expected 200 with allow rule, got $code"
    exit 1
fi

# The first rule that matches is the one that applies
check() {
    printf "$1" > srv/htaccess-test/.htaccess
    code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8086/htaccess-test/)
    if [ "$code" != "$2" ]; then
        echo "Expected $2, got $code"
        exit 1
    fi
}
check 'deny from 127.0.0.1\nallow from 0.0.0.0/0\n'             403
check 'allow from 127.0.0.1\ndeny from 0.0.0.0/0\n'             200
check 'deny from 10.0.0.0/8\nallow from 0.0.0.0/0\n'            200
# A rule has the netmask it says, not that of the rule before it
check 'allow from 10.0.0.0/16\nallow from 172.16.0.0/16\n'      403
check 'deny from 10.0.0.0/8\nallow from 127.99.99.99\n'         403
check 'allow from 127.0.0.0/255.0.0.0\n'                        200
check 'allow from 127.0.0.0/8\n'                                200
check 'allow from 126.0.0.0/7\n'                                200
check 'allow from 128.0.0.0/1\n'                                403
# What cannot be made out is no rule at all, access is denied
check 'allow from 10.0.0.0/abc\n'                               403
check 'allow from 10.0.0.0/8x\n'                                403
check "deny from 10.0.0.1 $(head -c 600 /dev/zero | tr '\0' ' ')\nallow from 0.0.0.0/0\n" 403
