#!/bin/sh -e
srvfiles="main.css index.html img/merecat.jpg"
if [ -z "$srcdir" ]; then
    srcdir=.
fi

mkdir -p srv/img srv/cgi-bin srv/gallery srv/withindex srv/ssi

for file in $srvfiles; do
    cp ${srcdir}/../www/$file srv/$file
    gzip -c srv/$file   > srv/$file.gz
done
cp ${srcdir}/../www/cgi-bin/printenv srv/cgi-bin/
# The ssi helper is built, so it lives in the build tree, unlike the
# files above which are distributed.  In a VPATH build, as distcheck
# does, looking for it under $srcdir silently finds nothing and merecat
# then starts with SSI disabled.
if [ -x ../www/cgi-bin/ssi ]; then
    cp ../www/cgi-bin/ssi srv/cgi-bin/
fi

# dirlisting: gallery has no index, withindex has one
echo 'file1' > srv/gallery/file1.txt
echo 'file2' > srv/gallery/file2.txt
echo '<html>withindex-index</html>' > srv/withindex/index.html

# ssi: minimal .shtml that echoes its own URI and filename
cat > srv/ssi/test.shtml <<'SHTML'
<!--#echo var="DOCUMENT_URI" -->
<!--#echo var="DOCUMENT_NAME" -->
SHTML

# ssi: files to include, next to the page and from the web root
echo 'ssi-secret' > srv/ssi/secret.txt
echo 'ssi-part'   > srv/ssi/part.html
echo 'ssi-top'    > srv/top.html
cat > srv/ssi/include.shtml <<'SHTML'
file:<!--#include file="part.html" -->
virtual:<!--#include virtual="/top.html" -->
relative:<!--#include virtual="part.html" -->
dotdot:<!--#include virtual="/ssi/../top.html" -->
absolute:<!--#include file="/etc/hostname" -->
SHTML

# ssi: files the server would not send to just anyone
mkdir -p srv/ssi/locked
echo 'allow from 127.0.0.1' > srv/ssi/locked/.htaccess
echo 'ssi-locked'           > srv/ssi/locked/file.html
echo 'ssi-private'          > srv/ssi/private.html
chmod 600 srv/ssi/private.html
cat > srv/ssi/locked/page.shtml <<'SHTML'
sibling:<!--#include file="file.html" -->
public:<!--#include virtual="/top.html" -->
SHTML
cat > srv/ssi/access.shtml <<'SHTML'
locked:<!--#include file="locked/file.html" -->
htaccess:<!--#include file="locked/.htaccess" -->
private:<!--#include file="private.html" -->
script:<!--#include file="hello.cgi" -->
fsize:<!--#fsize file="locked/file.html" -->
flastmod:<!--#flastmod file="private.html" -->
size:<!--#fsize file="part.html" -->
SHTML

# ssi: pages that include themselves, directly and by way of another
echo 'self:<!--#include file="self.shtml" -->'   > srv/ssi/self.shtml
echo 'ping:<!--#include file="pong.shtml" -->'   > srv/ssi/ping.shtml
echo 'pong:<!--#include file="ping.shtml" -->'   > srv/ssi/pong.shtml

# ssi: file sizes, two tags in one directive, and a directive too long
head -c 1234567 /dev/zero > srv/ssi/big.bin
cat > srv/ssi/format.shtml <<'SHTML'
bytes:<!--#fsize file="big.bin" -->
<!--#config sizefmt="abbrev" -->abbrev:<!--#fsize file="big.bin" -->
two:<!--#echo var="SERVER_PORT" var="SERVER_PORT" -->
SHTML
printf 'long:<!--#echo var="%s" -->:after\n' "$(head -c 5000 /dev/zero | tr '\0' x)" >> srv/ssi/format.shtml

# ssi: variables and conditions
echo '<!--#set var="part" value="from-$name" -->' > srv/ssi/setter.html
cat > srv/ssi/vars.shtml <<'SHTML'
<!--#set var="name" value="a<b" -->
entity:<!--#echo var="name" -->
none:<!--#echo encoding="none" var="name" -->
url:<!--#echo encoding="url" var="name" -->
unset:<!--#echo var="no_such_variable" -->
<!--#set var="both" value="${name}/$SERVER_PORT \$1" -->
expand:<!--#echo encoding="none" var="both" -->
<!--#set var="file" value="part" -->
include:<!--#include file="$file.html" -->
<!--#include file="setter.html" -->
shared:<!--#echo encoding="none" var="part" -->
SHTML
cat > srv/ssi/if.shtml <<'SHTML'
set:<!--#if expr="$SERVER_PORT" -->yes<!--#else -->no<!--#endif -->
unset:<!--#if expr="$no_such_variable" -->yes<!--#else -->no<!--#endif -->
elif:<!--#if expr="a = b" -->if<!--#elif expr="c != d" -->elif<!--#else -->else<!--#endif -->
logic:<!--#if expr="(a = b || c == c) && !(d > e)" -->yes<!--#else -->no<!--#endif -->
regex:<!--#if expr="$QUERY_STRING = /^id=[0-9]+$/" -->number<!--#else -->other<!--#endif -->
quoted:<!--#if expr="$QUERY_STRING_UNESCAPED = 'a || b'" -->same<!--#else -->differs<!--#endif -->
nested:<!--#if expr="" -->A<!--#if expr="x" -->B<!--#endif -->C<!--#else -->D<!--#if expr="x" -->E<!--#endif -->F<!--#endif -->
hidden:<!--#if expr="a = b" --><!--#include file="secret.txt" --><!--#echo var="SERVER_PORT" --><!--#endif -->:
stray:<!--#endif -->
open:<!--#if expr="x" -->to the end
SHTML
echo '<!--#set var="mine" value="<1>" --><!--#printenv -->' > srv/ssi/printenv.shtml

# ssi: programs, which only the virtual tag of include runs here
cat > srv/ssi/hello.cgi <<'CGI'
#!/bin/sh
echo "Content-Type: text/plain"
echo "X-Header: not-for-the-page"
echo
echo "hello $QUERY_STRING $SCRIPT_NAME $REQUEST_METHOD"
CGI
chmod 755 srv/ssi/hello.cgi
cp srv/ssi/hello.cgi srv/ssi/noexec.cgi
chmod 644 srv/ssi/noexec.cgi
cat > srv/ssi/cgi.shtml <<'SHTML'
cgi:<!--#include virtual="hello.cgi?name=World" -->
root:<!--#include virtual="/cgi-bin//printenv" -->
noexec:<!--#include virtual="noexec.cgi" -->
cmd:<!--#exec cmd="echo ran; echo ran > exec-ran.txt" -->
execcgi:<!--#exec cgi="hello.cgi" -->
SHTML

# ssi: what the client sent, echoed back
cat > srv/ssi/echo.shtml <<'SHTML'
query:<!--#echo var="QUERY_STRING_UNESCAPED" -->
agent:<!--#echo var="HTTP_USER_AGENT" -->
SHTML

# Symlink cgi-bin into the test working directory so merecat's pre-chdir
# access() check for ssi cgi-path = "cgi-bin/ssi" succeeds.
ln -sf srv/cgi-bin cgi-bin

echo "Starting merecat httpd, config file ${srcdir}/merecat.conf"
../src/merecat -f ${srcdir}/merecat.conf -n -l debug srv &
echo $! >merecat.pid

sleep 2
