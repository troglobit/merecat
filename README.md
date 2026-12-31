Merecat httpd ∴ Embedded Web Server
===================================
[![License Badge][]][License] [![GitHub Status][]][GitHub] [![Coverity Status]][Coverity Scan]

<img align="right" width="500" src="www/img/merecat.jpg" alt="http://imgur.com/user/SunShot">

[Merecat][] started out as a pun at [Mongoose][], but is now useful for
actual web serving purposes.  It is however not a real [Meerkat][],
merely yet another copycat, forked from the great [thttpd][] created by
Jef&nbsp;Poskanzer.

Merecat httpd expands on the features originally offered by thttpd, but
still has a limited feature set:

 - CGI/1.1
 - Virtual hosts
 - HTTP/1.1 Keep-alive
 - URL-traffic-based throttling
 - Built-in gzip deflate using zlib
 - Basic `.htpasswd` and `.htaccess` support
 - Custom error pages, also per virtual host
 - Server-Side Includes (SSI), for `.shtml` pages
 - User-Agent blocking (`user-agent-deny`), to keep bad bots out
 - Runs behind other proxies (`trusted-proxy`), and still sees the client
 - HTTPS support using OpenSSL/LibreSSL, works with [Let's Encrypt][]!
 - Dual server support, both HTTP/HTTPS from one process
 - HTTP redirect, to gently redirect from HTTP server to HTTPS
 - Server `location` rewrites, e.g. for Let's Encrypt HTTP-01 renewals
 - Reverse proxy (`proxy-pass`), to front local app servers like nginx does
 - Native PHP support, using `php-cgi` if enabled in `merecat.conf`

The resulting footprint (< 200 kiB) makes it quick and suitable for small
and embedded systems!

Merecat is available as free/open source software under the simplified
2-clause [BSD license][license].  For more information, see the manual
pages [`merecat(8)`][man8 page] and [`merecat.conf(5)`][man5 page].

The rest of this README covers some basic functions and recommendations.
For more in-depth use-case examples, see the following HowTos:

 - https://troglobit.com/howtos/merecat-basic-cig-in-c/
 - https://troglobit.com/howtos/merecat-and-lets-encrypt/
 - https://troglobit.com/howtos/merecat-and-ikiwiki/
 - https://troglobit.com/howtos/merecat-and-cgit/


Docker
------

Try out [Docker Merecat](https://hub.docker.com/r/troglobit/merecat/)
safely isolated from the rest of the system, with easy deployment.


Authentication
--------------

To protect a directory in your `~USERNAME/public_html/`, create the file
`.htpasswd` using the included `htpasswd` tool:

```shell
user@example:~/> cd public_html/Downloads
user@example:~/public_html/Downloads/> htpasswd -c .htpasswd friend
New password: *****
Re-type password: *****
Adding user friend.
```

Passwords are stored as salted SHA-512 hashes.  The tool can also
verify (`-v`) and delete (`-D`) users, see `htpasswd(1)` for more.

The file also protects all sub-directories.  Both this feature and user
home directories are enabled by default, they can be disabled with the
`configure` script.  See the [Features](#features) section below.


Virtual Hosts
-------------

Setting up virtual hosts on a server can be a bit of a hassle with other
web servers.  With Merecat you simply create directories for each host
in the web server root:

```
/var/www/
  |-- icons/
  |-- cgi-bin/
  |-- errors/
  |    `-- err404.html
  |-- ftp.example.com/
   `- www.example.com/
```

Edit `/etc/merecat.conf`:

```conf
virtual-host = true
cgi "/cgi-bin/*|**.cgi" {
    enabled = true
}
```

Now the web server root, `/var/www/`, no longer serves files, only
virtual host directories do, except for the shared files in `icons/`,
`cgi-bin/`, and `errors/`.

Merecat scrubs the environment before forking CGI children, so variables
from the shell or systemd `EnvironmentFile` are not visible to CGI
scripts.  Use `setenv` to inject custom variables:

```conf
cgi "/cgi-bin/*|**.cgi" {
    enabled = true
    setenv  = { "GIT_PROJECT_ROOT=/srv/repos", "GIT_HTTP_EXPORT_ALL=1" }
}
```

On Linux bind mounts can be used to set up FTP and web access to the
same files. Example `/etc/fstab`:

```
/srv/ftp  /var/www/ftp.example.com  none  defaults,bind  0  0
```


Optimizing Performance
----------------------

There are many tricks to optimizing the performance of your web server.
One of the most important ones is browser caching.  Merecat supports
both `ETag:` and `Cache-Control:`, however to enable the latter you need
to define the `max-age` setting in `/etc/merecat.conf`:

```conf
max-age = 3600        # One hour
```

The value is completely site dependent.  For an embedded system you
might want to set it to the maximum value, whereas for other scenarios
you will likely want something else.  By default this is disabled (0).

Another trick is to employ `gzip` compression.  Merecat has built-in
support for serving HTML, CSS, and other `text/*` files if there is a
`.gz` version of the same file.  Here is an example of how to compress
relevant files:

```shell
root@example:~/> cd /var/www/
root@example:/var/www/> for file in `find . -name '*.html' -o -name '*.css'`; do \
      gzip -c $file > $file.gz; done
```

This approach is more CPU friendly than letting Merecat "deflate" files
on the fly, which it otherwise does.

On a busy site you may also need to raise the number of simultaneous
client connections, which defaults to 1024:

```conf
max-connections = 4096
```

Each connection costs a file descriptor, two when proxied to a backend.
Merecat raises its own descriptor limit to match, but cannot go above
the hard limit, e.g., `LimitNOFILE` in the systemd unit file.


HTTPS Support
-------------

If `configure` finds OpenSSL installed, HTTPS support is enabled, this
can be disabled using `--without-ssl`.  However, to gain access to the
SSL/TLS settings you also need support for `merecat.conf`, so you must
install [libConfuse][].  See below for all Build Requirements.

By default TLSv1.2 is the oldest protocol version a client can negotiate.
Use the `protocol` setting in the `ssl` section to change this, e.g., to
`"TLSv1.3"`.  An HTTPS server also sends an HSTS header with every reply,
telling browsers to remember the site as HTTPS only.

To set up Merecat for HTTPS the following `/etc/merecat.conf` settings
must be enabled:

```conf
server secure {
    port = 443
    ssl {
        certfile = /etc/letsencrypt/live/example.com/fullchain.pem
        keyfile  = /etc/letsencrypt/live/example.com/privkey.pem
        dhfile   = /etc/letsencrypt/live/example.com/dhparam.pem
    }
}
```

### Let's Encrypt

Merecat fully supports [Let's Encrypt][] certificates, including HTTP-01
renewals.  Use the server location directive:

```conf
server default {
        port = 80
        location "/.well-known/acme-challenge/**" {
                 path = "letsencrypt/.well-known/acme-challenge/"
        }
        redirect "/**" {
                 code = 301
                 location = "https://$host$request_uri$args"
        }
}
```

The `path` must be relative to the server root directory.  Use bind
mounts to get `/var/lib/letsencrypt` into your server root.  This way
we can ensure `certbot` only writes to its own directory and cannot
write to any file in the server root.

Then run `certbot` with the following arguments and then add all virtual
hosts you want to support from Merecat:

```shell
root@example:/var/www/> certbot certonly --webroot --webroot-path /var/lib/letsencrypt
```

For a HowTo see:

- https://troglobit.com/howtos/merecat-and-lets-encrypt/

### Self-signed Certificate

To create a self signed certificate and enable perfect forward secrecy,
PFS, i.e. Diffie-Hellman parameters (optional), use the `openssl` tool as
shown below.  Notice the use of a sub-shell with `openssl.cnf` where
most of the certificate settings are, and more importantly notice the
use of `subjectAltName`, or SAN.  The latter is required by most
browsers today.

```shell
root@example:/var/www/> mkdir private certs
root@example:/var/www/> openssl req -x509 -newkey rsa:4096 -nodes    \
            -keyout private/server.key -new -out certs/server.pem    \
            -subj /CN=www.acme.com -reqexts SAN -extensions SAN      \
            -sha256 -days 3650 -config <(cat /etc/ssl/openssl.cnf    \
             <(printf '[SAN]\nsubjectAltName=DNS:www.acme.com'))
root@example:/var/www/> openssl dhparam -out certs/dhparm.pem 4096
```


HTTP Redirect
-------------

For a setup with two servers, the following example can be used to run
HTTPS on port 4443, HTTP on port 8080 and redirect to the HTTPS server
on any access:

```conf
server secure {
    port     = 4443
    ssl {
        certfile = certs/server.pem
        keyfile  = private/server.key
        dhfile   = certs/dhparm.pem
    }
}

server default {
    port = 8080
    redirect "/**" {
        code = 303
        location = "https://$host:4443$request_uri$args"
    }
}
```

Supported HTTP redirect codes are: 301, 302, 303, and 307.

The location setting supports three nginx style variables as shown
in the example.  Please note the quotes around the pattern, or the
.conf parser will think the pattern is a C-style comment.


Server Directory
----------------

Two servers normally serve the same files.  With the `path` setting a
server gets its own directory in the web server root:

```conf
server default {
    port = 80
}

server admin {
    port = 8080
    path = "admin"
}
```

Here port 8080 serves the files in `/var/www/admin/`, and port 80 the
rest of `/var/www/`.  This works like a virtual host directory, only
the server selects the directory instead of the `Host:` header, so the
shared `icons/` and `cgi-bin/` are available here too.  When combined
with `virtual-host = true`, the host directories are looked up inside
`path`.


Reverse Proxy
-------------

Merecat can sit in front of local application servers, the way nginx
often does, and handle HTTPS for them.  A `proxy-pass` rule in a server
section forwards all matching requests to a backend:

```conf
server secure {
    port = 443
    ssl {
        certfile = /etc/letsencrypt/live/example.com/fullchain.pem
        keyfile  = /etc/letsencrypt/live/example.com/privkey.pem
    }

    proxy-pass "/api/**" {
        backend = "http://localhost:3000"
    }
}
```

Everything else is served from the web server root as usual.  The
backend sees the client in the `X-Forwarded-For`, `X-Real-IP`, and
`X-Forwarded-Proto` headers.

When Merecat itself runs behind a proxy, list that proxy in the
`trusted-proxy` setting to get the real client in the log, in
`REMOTE_ADDR`, and for `.htaccess` files:

```
trusted-proxy = { "127.0.0.1", "10.0.0.0/8" }
```

When the backend URL has a path, it replaces the part of the URL that
matched the pattern.  Here `/app/login` is forwarded as `/login`:

```conf
    proxy-pass "/app/**" {
        backend        = "http://localhost:4000/"
        proxy-redirect = "default"
    }
```

The `proxy-redirect` setting rewrites redirects from the backend, so
`Location: http://localhost:4000/login` reaches the browser as
`Location: /app/login`.

With virtual hosts, the `host` setting limits a rule to one of them.
This sends all of `git.example.com` to a backend and leaves the other
hosts to be served from their directories:

```conf
virtual-host = true

server secure {
    port = 443
    ssl {
        ...
    }

    proxy-pass "/**" {
        host    = "git.example.com"
        backend = "http://localhost:3000"
    }
}
```

Only plain HTTP backends are supported, and a server section can have
up to eight rules.  Responses are passed on as they arrive, so event
streams (SSE) work.  A request body is buffered and limited to 8 MiB.
See `merecat.conf(5)` for the details.


Build Requirements
------------------

Merecat depends on a few external libraries, if enabled, e.g. OpenSSL,
zlib, and [libConfuse][].  On Debian/Ubuntu systems you can install the
dependencies with:

```shell
user@example:~/> sudo apt install pkg-config libconfuse-dev libssl-dev zlib1g-dev
```

If you build the deps. from source, they may default to use an install
prefix of `/usr/local`.  Non Debian/Ubuntu systems rarely support this
GNU standard, so here is how you reference it for the Merecat
`configure` script:

```shell
user@example:~/merecat/> PKG_CONFIG_LIBDIR=/usr/local/lib/pkgconfig ./configure
```

To build Merecat without support for `/etc/merecat.conf`:

```shell
user@example:~/merecat/> ./configure --without-config
```

If you build from GIT sources and not a released tarball, then remember:

```shell
user@example:~/merecat/> ./autogen.sh
```

To install `httpd` into `/usr/sbin/`, default index and icons into
`/var/www`, and config file to `/etc/merecat.conf`:

```shell
user@example:~/merecat/> ./configure --prefix=/usr --localstatedir=/var --sysconfdir=/etc
user@example:~/merecat/> make
user@example:~/merecat/> sudo make install
```

Cross compiling Merecat for an another target is possible by setting the
`--host` flag to the configure script.  This is well documented in the
[GNU Documentation][configure].  Note: usually the `--build` system is
automatically detected.

> Merecat builds are silent by default.  For detailed compiler output,
> disable silent mode with `configure --disable-silent-rules`, or build
> with `make V=1`.


Features
--------

Merecat consists of a front-end, `merecat.c`, and a standalone HTTP
library, `libhttpd.c`, which can be tweaked in various ways and used
for embedding a web server in another application if needed.

The most common options are available from the `merecat` command line
and the `merecat.conf` configuration file.  Other, less common options,
can be enabled using the `configure` script:

```
--enable-builtin-icons  Enable built-in icons for dir listings
--enable-msie-padding   Add padding to error messages for Internet Explorer
--disable-dirlisting    Disable directory listings when no index file is found
--disable-htaccess      Disable .htaccess files for access control
--disable-htpasswd      Disable .htpasswd files for authentication
--disable-public-html   Disable $HOME/public_html as ~USERNAME/
--without-config        Disable /etc/merecat.conf support using libConfuse
--without-ssl           Disable HTTPS support, default: enabled
--without-symlinks      Disable httpd and in.httpd symlinks to merecat
--without-zlib          Disable mod_deflate (gzip) using zlib
```

The source file `merecat.h` has even more features that can be tweaked,
some of those are mentioned in the man page, but the header file has
very useful comments as well.


Origin & References
-------------------

Merecat is a stitched up fork of [sthttpd][] with lots of lost patches
found lying around the web.  The sthttpd project in turn is a fork from
the original [thttpd][] -- the tiny/turbo/throttling HTTP server.

* [thttpd][] was created by Jef Poskanzer <mailto:jef@mail.acme.com>
* [sthttpd][] was spawned by Anthony G. Basile <mailto:blueness@gentoo.org>
* [Merecat][] is maintained by Joachim Wiberg <mailto:troglobit@gmail.com>

[Merecat]:          https://merecat.troglobit.com
[Meerkat]:          https://en.wikipedia.org/wiki/Meerkat
[license]:          https://github.com/troglobit/merecat/blob/master/LICENSE
[Mongoose]:         https://github.com/cesanta/mongoose
[Let's Encrypt]:    https://letsencrypt.org/
[libConfuse]:       https://github.com/martinh/libconfuse/
[configure]:        https://www.gnu.org/software/automake/manual/html_node/Cross_002dCompilation.html
[man5 page]:        https://man.troglobit.com/man5/merecat.conf.5.html
[man8 page]:        https://man.troglobit.com/man8/merecat.8.html
[thttpd]:           https://www.acme.com/software/thttpd/
[sthttpd]:          https://github.com/blueness/sthttpd/
[License]:          https://en.wikipedia.org/wiki/BSD_licenses
[License Badge]:    https://img.shields.io/badge/License-BSD%202--Clause-orange.svg
[GitHub]:           https://github.com/troglobit/merecat/actions/workflows/build.yml/
[GitHub Status]:    https://github.com/troglobit/merecat/actions/workflows/build.yml/badge.svg
[Coverity Scan]:    https://scan.coverity.com/projects/18686
[Coverity Status]:  https://scan.coverity.com/projects/18686/badge.svg
