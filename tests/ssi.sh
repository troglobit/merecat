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

# Pass 1/5: DOCUMENT_URI is echoed into the response body
curl -s $URL/ssi/test.shtml | grep '/ssi/test.shtml'

# Pass 2/5: DOCUMENT_NAME (filename only) is echoed correctly
curl -s $URL/ssi/test.shtml | grep 'test.shtml'

# Pass 3/5: a page is the only file a request can have parsed, a path
# after the page is not another one
status=$(curl -s -o /dev/null -w '%{http_code}' $URL/ssi/test.shtml/ssi/secret.txt)
[ "$status" = "404" ]

# Pass 4/5: cgi-bin/ssi does not run as a CGI of its own
if curl -s $URL/cgi-bin/ssi/ssi/secret.txt | grep 'ssi-secret'; then
    exit 1
fi

# Pass 5/5: include a file next to the page and one from the web root,
# but nothing by way of .. or an absolute file name
page=$(curl -s $URL/ssi/include.shtml)
echo "$page" | grep 'file:ssi-part'
echo "$page" | grep 'virtual:ssi-top'
echo "$page" | grep 'relative:ssi-part'
echo "$page" | grep "dotdot:.$ERR"
echo "$page" | grep "absolute:.$ERR"
