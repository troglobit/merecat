#!/bin/sh
# Verify Server-Side Includes: an .shtml file with <!--#echo var="DOCUMENT_URI"-->
# is processed by cgi-bin/ssi and the variable value appears in the response.
set -ex

SSI=../www/cgi-bin/ssi

# Skip if ssi binary not built
if [ ! -x "$SSI" ]; then
    echo "ssi binary not found, skipping"
    exit 77
fi

URL=http://localhost:8086
ERR='an error occurred while processing this directive'

# Pass 1/7: DOCUMENT_URI is echoed into the response body
curl -s $URL/ssi/test.shtml | grep '/ssi/test.shtml'

# Pass 2/7: DOCUMENT_NAME (filename only) is echoed correctly
curl -s $URL/ssi/test.shtml | grep 'test.shtml'

# Pass 3/7: a page is the only file a request can have parsed, a path
# after the page is not another one
status=$(curl -s -o /dev/null -w '%{http_code}' $URL/ssi/test.shtml/ssi/secret.txt)
[ "$status" = "404" ]

# Pass 4/7: cgi-bin/ssi does not run as a CGI of its own
if curl -s $URL/cgi-bin/ssi/ssi/secret.txt | grep 'ssi-secret'; then
    exit 1
fi

# Pass 5/7: include a file next to the page and one from the web root,
# but nothing by way of .. or an absolute file name
page=$(curl -s $URL/ssi/include.shtml)
echo "$page" | grep 'file:ssi-part'
echo "$page" | grep 'virtual:ssi-top'
echo "$page" | grep 'relative:ssi-part'
echo "$page" | grep "dotdot:.$ERR"
echo "$page" | grep "absolute:.$ERR"

# Pass 6/7: a file behind another .htaccess, not world readable, or a
# script, is not for include, fsize, or flastmod either
page=$(curl -s $URL/ssi/access.shtml)
for tag in locked htaccess private script slashes dot fsize flastmod; do
    echo "$page" | grep "$tag:.$ERR"
done
echo "$page" | grep 'size:9'

# Pass 7/7: a page behind an .htaccess can include what is behind the
# same one, and what is open to all
page=$(curl -s http://127.0.0.1:8086/ssi/locked/page.shtml)
echo "$page" | grep 'sibling:ssi-locked'
echo "$page" | grep 'public:ssi-top'
