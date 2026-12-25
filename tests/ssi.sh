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

# Pass 1/10: DOCUMENT_URI is echoed into the response body
curl -s $URL/ssi/test.shtml | grep '/ssi/test.shtml'

# Pass 2/10: DOCUMENT_NAME (filename only) is echoed correctly
curl -s $URL/ssi/test.shtml | grep 'test.shtml'

# Pass 3/10: a page is the only file a request can have parsed, a path
# after the page is not another one
status=$(curl -s -o /dev/null -w '%{http_code}' $URL/ssi/test.shtml/ssi/secret.txt)
[ "$status" = "404" ]

# Pass 4/10: cgi-bin/ssi does not run as a CGI of its own
status=$(curl -s -o /dev/null -w '%{http_code}' $URL/cgi-bin/ssi/ssi/secret.txt)
[ "$status" = "403" ]
if curl -s $URL/cgi-bin/ssi/ssi/secret.txt | grep 'ssi-secret'; then
    exit 1
fi

# Pass 5/10: include a file next to the page and one from the web root,
# but nothing by way of .. or an absolute file name
page=$(curl -s $URL/ssi/include.shtml)
echo "$page" | grep 'file:ssi-part'
echo "$page" | grep 'virtual:ssi-top'
echo "$page" | grep 'relative:ssi-part'
echo "$page" | grep "dotdot:.$ERR"
echo "$page" | grep "absolute:.$ERR"

# Pass 6/10: a file behind another .htaccess, not world readable, or a
# script, is not for include, fsize, or flastmod either
page=$(curl -s $URL/ssi/access.shtml)
for tag in locked htaccess private script slashes dot fsize flastmod; do
    echo "$page" | grep "$tag:.$ERR"
done
echo "$page" | grep 'size:9'

# Pass 7/10: a page behind an .htaccess can include what is behind the
# same one, and what is open to all
page=$(curl -s http://127.0.0.1:8086/ssi/locked/page.shtml)
echo "$page" | grep 'sibling:ssi-locked'
echo "$page" | grep 'public:ssi-top'

# Pass 8/10: a page that includes itself gets an error where it does,
# not an empty reply from a program that ran out of stack
curl -s $URL/ssi/self.shtml | grep "^self:.$ERR"
curl -s $URL/ssi/ping.shtml | grep "^ping:pong:.$ERR"

# Pass 9/10: markup from the client is echoed as text
page=$(curl -s -A '<script>alert(1)</script>' "$URL/ssi/echo.shtml?<b>bold</b>")
echo "$page" | grep 'query:&lt;b&gt;bold&lt;/b&gt;'
echo "$page" | grep 'agent:&lt;script&gt;alert(1)&lt;/script&gt;'

# Pass 10/10: a page is 200 also when a directive in it fails
status=$(curl -s -o /dev/null -w '%{http_code}' $URL/ssi/self.shtml)
[ "$status" = "200" ]
