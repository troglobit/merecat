#!/bin/sh
# The exec directive, when enabled, and the other settings of the ssi
# section in merecat.conf.
set -ex

ssi=$(cd ../www/cgi-bin && pwd)/ssi
if [ ! -x "$ssi" ]; then
    exit 77
fi

mkdir -p ssi-exec
cat > ssi-exec/hello.cgi <<'CGI'
#!/bin/sh
echo "Content-Type: text/plain"
echo
echo "hello $SCRIPT_NAME"
CGI
chmod 755 ssi-exec/hello.cgi
head -c 2097152 /dev/zero > ssi-exec/big.bin

cat > ssi-exec/exec.shtml <<'SHTML'
<!--#set var="who" value="$QUERY_STRING_UNESCAPED" -->
cmd:<!--#exec cmd="echo ran in; pwd" -->
var:<!--#exec cmd='printf "[%s] " "$who" $DOCUMENT_NAME' -->
cgi:<!--#exec cgi="/hello.cgi" -->
page:<!--#include file="inner.shtml" -->
text:<!--#include file="upload.txt" -->
SHTML
echo '<!--#exec cmd="echo inner ran" -->'  > ssi-exec/inner.shtml
echo '<!--#exec cmd="echo upload ran" --><!--#set var="PATH" value="/nowhere" --><!--#config timefmt="-x %Y" --><!--#set var="who" value="upload" -->' > ssi-exec/upload.txt
echo 'after:<!--#exec cmd='"'"'printf "[%s] " "$who" "$DATE_GMT"; ls -d .'"'"' -->' >> ssi-exec/exec.shtml
cat > ssi-exec/settings.shtml <<'SHTML'
date:<!--#echo var="DATE_GMT" -->
size:<!--#fsize file="big.bin" -->
error:<!--#include file="missing.html" -->
SHTML
echo 'one:<!--#include file="two.html" -->'     > ssi-exec/depth.shtml
echo 'two:<!--#include file="three.html" -->'   > ssi-exec/two.html
echo 'three:<!--#include file="four.html" -->'  > ssi-exec/three.html
echo 'four'                                     > ssi-exec/four.html

cat > ssi-exec.conf <<CONF
cgi "**.cgi" {
    enabled = true
}

ssi "**.shtml" {
    enabled    = true
    cgi-path   = "$ssi"
    allow-exec = true
    max-depth  = 3
    errmsg     = "[oops]"
    timefmt    = "year %Y"
    sizefmt    = "abbrev"
}

server one {
    port = 8089
}
CONF

../src/merecat -f ssi-exec.conf -n ssi-exec &
pid=$!
trap 'kill $pid; rm -rf ssi-exec ssi-exec.conf' EXIT
sleep 1

URL=http://127.0.0.1:8089

# A command runs in the directory of the page.  The shell expands the
# variables, so what the client sent is never a command, and with
# quotes around the variable it stays one argument.
page=$(curl -s "$URL/exec.shtml?x%3B%20touch%20owned.txt%20%60touch%20owned.txt%60%20*")
echo "$page" | grep '^cmd:ran in$'
echo "$page" | grep "^$PWD/ssi-exec\$"
echo "$page" | grep '^var:\[x; touch owned.txt `touch owned.txt` \*\] \[exec.shtml\] $'
echo "$page" | grep '^cgi:hello /hello.cgi$'
[ ! -e ssi-exec/owned.txt ]

# Only pages run commands, not other files they include
echo "$page" | grep '^page:inner ran$'
echo "$page" | grep '^text:\[oops\]$'

# What such a file sets is not in the environment of a later command:
# PATH is intact for ls, the variable the file changed is not set, and
# dates have the format of the page
echo "$page" | grep '^after:\[\] \[year [0-9]*\] \.$'

page=$(curl -s "$URL/settings.shtml")
echo "$page" | grep '^date:year [0-9][0-9][0-9][0-9]$'
echo "$page" | grep '^size:2M$'
echo "$page" | grep '^error:\[oops\]$'

curl -s "$URL/depth.shtml" | grep '^one:two:three:\[oops\]$'

# The page of a user never runs a program, whatever the server allows
page=$(cd ssi-exec && env -i SSI_FILE=exec.shtml SSI_ROOT=. SCRIPT_NAME=/exec.shtml \
       SSI_EXEC=true SSI_CGI=true SSI_PATTERN='**.shtml' CGI_PATTERN='**.cgi' SSI_HOME="$PWD" "$ssi")
echo "$page" | grep '^cmd:\[an error'
echo "$page" | grep '^cgi:\[an error'
if echo "$page" | grep 'ran in\|hello'; then
    exit 1
fi
