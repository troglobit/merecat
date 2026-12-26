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

# Pass 1/19: DOCUMENT_URI is echoed into the response body
curl -s $URL/ssi/test.shtml | grep '/ssi/test.shtml'

# Pass 2/19: DOCUMENT_NAME (filename only) is echoed correctly
curl -s $URL/ssi/test.shtml | grep 'test.shtml'

# Pass 3/19: a page is the only file a request can have parsed, a path
# after the page is not another one
status=$(curl -s -o /dev/null -w '%{http_code}' $URL/ssi/test.shtml/ssi/secret.txt)
[ "$status" = "404" ]

# Pass 4/19: cgi-bin/ssi does not run as a CGI of its own
status=$(curl -s -o /dev/null -w '%{http_code}' $URL/cgi-bin/ssi/ssi/secret.txt)
[ "$status" = "403" ]
if curl -s $URL/cgi-bin/ssi/ssi/secret.txt | grep 'ssi-secret'; then
    exit 1
fi

# Pass 5/19: include a file next to the page and one from the web root,
# but nothing by way of .. or an absolute file name
page=$(curl -s $URL/ssi/include.shtml)
echo "$page" | grep 'file:ssi-part'
echo "$page" | grep 'virtual:ssi-top'
echo "$page" | grep 'relative:ssi-part'
echo "$page" | grep "dotdot:.$ERR"
echo "$page" | grep "absolute:.$ERR"

# Pass 6/19: a file behind another .htaccess, not world readable, or a
# script, is not for include, fsize, or flastmod either
page=$(curl -s $URL/ssi/access.shtml)
for tag in locked htaccess private script fsize flastmod; do
    echo "$page" | grep "$tag:.$ERR"
done
echo "$page" | grep 'size:9'

# Pass 7/19: a page behind an .htaccess can include what is behind the
# same one, and what is open to all
page=$(curl -s http://127.0.0.1:8086/ssi/locked/page.shtml)
echo "$page" | grep 'sibling:ssi-locked'
echo "$page" | grep 'public:ssi-top'

# Pass 8/19: a page that includes itself gets an error where it does,
# not an empty reply from a program that ran out of stack
curl -s $URL/ssi/self.shtml | grep "^self:.$ERR"
curl -s $URL/ssi/ping.shtml | grep "^ping:pong:.$ERR"

# Pass 9/19: markup from the client is echoed as text
page=$(curl -s -A '<script>alert(1)</script>' "$URL/ssi/echo.shtml?%3Cb%3Ea+b%20c</b>")
echo "$page" | grep 'query:&lt;b&gt;a+b c&lt;/b&gt;'
echo "$page" | grep 'agent:&lt;script&gt;alert(1)&lt;/script&gt;'

# Pass 10/19: a page is 200 also when a directive in it fails
status=$(curl -s -o /dev/null -w '%{http_code}' $URL/ssi/self.shtml)
[ "$status" = "200" ]

# Pass 11/19: sizes in bytes have thousands separators
page=$(curl -s $URL/ssi/format.shtml)
echo "$page" | grep 'bytes:1,234,567'
echo "$page" | grep 'abbrev:1M'

# Pass 12/19: nothing is printed between the tags of a directive, and
# one that is too long is an error, with the page intact after it
echo "$page" | grep 'two:80868086'
echo "$page" | grep "long:.$ERR.:after"

# Pass 13/19: the page has the character set of the server
curl -sI $URL/ssi/test.shtml | grep -i 'Content-Type: text/html; charset=UTF-8'

# Pass 14/19: set a variable, echo it in the three encodings, and use
# it in the value of another tag, also from an included file
page=$(curl -s $URL/ssi/vars.shtml)
echo "$page" | grep 'entity:a&lt;b'
echo "$page" | grep 'none:a<b'
echo "$page" | grep 'url:a%3Cb'
echo "$page" | grep 'unset:(none)'
echo "$page" | grep 'expand:a<b/8086 $1'
echo "$page" | grep 'include:ssi-part'
echo "$page" | grep 'shared:from-a<b'

# Pass 15/19: if, elif, else, and endif
page=$(curl -s "$URL/ssi/if.shtml?id=42")
echo "$page" | grep 'set:yes'
echo "$page" | grep 'unset:no'
echo "$page" | grep 'elif:elif'
echo "$page" | grep 'logic:yes'
echo "$page" | grep 'regex:number'
echo "$page" | grep "nested:.$ERR.DEF"
echo "$page" | grep 'hidden::'
echo "$page" | grep "stray:.$ERR"
echo "$page" | grep 'open:to the end'
curl -s "$URL/ssi/if.shtml?id=42x" | grep 'regex:other'

# Pass 16/19: the value of a variable is never an operator, it cannot
# change what an expression means
page=$(curl -s "$URL/ssi/if.shtml?a%20%7C%7C%20b")
echo "$page" | grep 'quoted:same'
echo "$page" | grep 'regex:other'

# Pass 17/19: printenv lists the variables, escaped, without what the
# server only tells the ssi program
page=$(curl -s $URL/ssi/printenv.shtml)
echo "$page" | grep '^mine=&lt;1&gt;$'
echo "$page" | grep '^DOCUMENT_URI=/ssi/printenv.shtml$'
echo "$page" | grep '^SERVER_PORT=8086$'
if echo "$page" | grep 'SSI_FILE\|SSI_ROOT\|CGI_PATTERN\|HTTP_AUTHORIZATION'; then
    exit 1
fi

# Pass 18/19: include virtual runs a CGI program the way the server
# does, for its output without the headers, and never sends its source
page=$(curl -s -d x=1 "$URL/ssi/cgi.shtml?page=1")
echo "$page" | grep '^cgi:hello name=World /ssi/hello.cgi GET$'
echo "$page" | grep '^root:CGI printenv'
echo "$page" | grep '^QUERY_STRING=page=1$'
echo "$page" | grep "^noexec:.$ERR"
if echo "$page" | grep 'X-Header\|bin/sh\|SSI_'; then
    exit 1
fi

# Pass 19/19: the exec directive is off unless the server enables it
echo "$page" | grep "^cmd:.$ERR"
echo "$page" | grep "^execcgi:.$ERR"
[ ! -e srv/ssi/exec-ran.txt ]
