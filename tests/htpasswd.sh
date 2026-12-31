#!/bin/sh
# Verify .htpasswd Basic authentication:
#   - request without credentials -> 401
#   - request with correct credentials -> 200
#   - the same for each of the password hashes htpasswd can make
#   - htpasswd -v and -D
set -ex

HTPASSWD=../src/htpasswd

# Skip if not compiled in
if [ ! -x "$HTPASSWD" ]; then
    echo "htpasswd binary not found, skipping"
    exit 77
fi

# Create protected directory and password file
mkdir -p srv/secret
printf 'testpass\n' | $HTPASSWD -c srv/secret/.htpasswd testuser
echo '<html>secret</html>' > srv/secret/index.html

# Pass 1/4: no credentials -> 401 Unauthorized
code=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:8086/secret/)
if [ "$code" != "401" ]; then
    echo "Expected 401 without credentials, got $code"
    if [ "$code" = "200" ]; then
        echo "htpasswd support may not be compiled in (--enable-htpasswd)"
        exit 77
    fi
    exit 1
fi

# Pass 2/4: correct credentials -> 200 OK
code=$(curl -s -o /dev/null -w '%{http_code}' --user testuser:testpass http://localhost:8086/secret/)
if [ "$code" != "200" ]; then
    echo "Expected 200 with valid credentials, got $code"
    exit 1
fi

# Pass 3/4: every hash htpasswd can make is accepted by the server.
# Some are optional in crypt(), on systems without one htpasswd fails
# and that hash is skipped.
code()
{
    curl -s -o /dev/null -w '%{http_code}' --user "$1" http://localhost:8086/secret/
}

for opt in -5 -2 -B -m; do
    if ! $HTPASSWD -b $opt srv/secret/.htpasswd "user$opt" "pass$opt"; then
        [ "$opt" != "-5" ] || exit 1
        continue
    fi
    [ "$(code "user$opt:pass$opt")" = 200 ]
    [ "$(code "user$opt:wrong")"    = 401 ]
done
[ "$(code testuser:testpass)" = 200 ]

# Pass 4/4: verify and delete
$HTPASSWD -bv srv/secret/.htpasswd user-5 pass-5
if $HTPASSWD -bv srv/secret/.htpasswd user-5 wrong; then
    exit 1
fi
$HTPASSWD -D srv/secret/.htpasswd user-5
[ "$(code user-5:pass-5)" = 401 ]
[ "$(code testuser:testpass)" = 200 ]

# A password may have a colon in it, all of it counts
$HTPASSWD -b srv/secret/.htpasswd colon 'pass:word'
[ "$(code colon:pass:word)" = 200 ]
[ "$(code colon:pass)"      = 401 ]
[ "$(code testuser:testpass:more)" = 401 ]

# A name cannot bring a line of its own into the file
if $HTPASSWD -b srv/secret/.htpasswd "$(printf 'eve\nghost:x')" pass; then
    exit 1
fi
if grep -q '^ghost' srv/secret/.htpasswd; then
    exit 1
fi

# The end of a long line is not a user
hash=$(grep '^testuser:' srv/secret/.htpasswd | cut -d: -f2)
printf '#%sghost2:%s\n' "$(head -c 498 /dev/zero | tr '\0' x)" "$hash" >> srv/secret/.htpasswd
[ "$(code ghost2:testpass)"   = 401 ]
[ "$(code testuser:testpass)" = 200 ]

# Without a login there is no telling what is in the directory, the
# password file included
code() {
    curl -s -o /dev/null -w '%{http_code}' "$@"
}
[ "$(code http://localhost:8086/secret/no-such-file)"     = 401 ]
[ "$(code http://localhost:8086/secret/no/such/dir/file)" = 401 ]
[ "$(code http://localhost:8086/secret/index.html/more)"  = 401 ]
[ "$(code --user testuser:testpass http://localhost:8086/secret/no-such-file)" = 404 ]
[ "$(code --user testuser:testpass http://localhost:8086/secret/.htpasswd)"    = 404 ]
[ "$(code http://localhost:8086/no-such-file)"            = 404 ]
