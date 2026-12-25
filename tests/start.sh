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

# Symlink cgi-bin into the test working directory so merecat's pre-chdir
# access() check for ssi cgi-path = "cgi-bin/ssi" succeeds.
ln -sf srv/cgi-bin cgi-bin

echo "Starting merecat httpd, config file ${srcdir}/merecat.conf"
../src/merecat -f ${srcdir}/merecat.conf -n -l debug srv &
echo $! >merecat.pid

sleep 2
