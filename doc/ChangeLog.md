Change Log
==========

All relevant changes are documented in this file.


[v3.01][UNRELEASED]
-------------------

### Changes
- Security issues can now be reported in private on GitHub, which is
  the preferred way, see `SECURITY.md`


[v3.00][] - 2026-12-31
----------------------

Notable new features: HTTPS support, multiple servers from one process,
reverse proxy support, HTTP/1.1 keep-alive, and built-in gzip deflate
compression using zlib.

> [!IMPORTANT]
> Upgrading from v2.31?  The `merecat.conf` settings `cgi-pattern` and
> `cgi-limit` are now a `cgi "PATTERN" {}` section, `check-symlink` is
> `check-symlinks`, and an error in the file stops the server instead
> of being skipped.  Most command line options are gone in favor of
> the `.conf` file, `-s` has a new meaning, and `SIGUSR1` no longer
> stops the server.  Programs in `~user/public_html` are never run.

### Changes
- HTTPS support, works with certificates from Let's Encrypt.  Requires
  OpenSSL >= 3.0
  - The oldest protocol to accept, default TLSv1.2, the `ciphers`, and
    DH parameters (`dhfile`) are set in the `ssl` section.  Only the
    listed ciphers are used
  - An expired, or not yet valid, certificate or intermediate is an
    error at startup, and so are `ssl` settings that OpenSSL cannot
    use.  The new `-k` command line option makes the former a warning,
    for embedded systems without a real-time clock
  - The certificate and key are read before any `chroot`, they need
    not be in it
  - HTTPS servers always send an HSTS header: `max-age=31536000;
    includeSubDomains; preload`.  Not yet configurable, browsers will
    remember the site as HTTPS-only for a full year
- Multiple servers from one process, each a `server` section with its
  own port.  The default port is 80, or 443 when HTTPS is enabled
  - `redirect` sections, e.g. from HTTP to HTTPS, with `$host`,
    `$request_uri`, and `$args` of the request in the new location.
    They replace the `redirect` CGI program, which is removed along
    with its man page
  - `location` sections, similar to nginx but with security
    limitations and the virtual host support native to thttpd
  - `path` setting, to serve the files of a server from its own
    directory in the web server root
  - Up to 8 sections of each kind, one too many is an error at startup
- Reverse proxy, `proxy-pass` sections, similar to nginx `proxy_pass`.
  Front local application servers (Node.js, Python, Go, etc.) with
  Merecat as the TLS-terminating entry point.  Closes #20

  ```
  server default {
      proxy-pass "/api/**" {
          backend = "http://localhost:3000"
      }
  }
  ```

  - The backend hostname is resolved at startup.  IPv6 backends are
    given as bracketed literals, e.g. `http://[::1]:3000`.  When a
    name has both A and AAAA records the IPv4 address is preferred
  - When the backend URL carries a path, the matched URL prefix is
    stripped before forwarding, like nginx
  - Forwarded requests include `X-Forwarded-For`, `X-Real-IP`, and
    `X-Forwarded-Proto` headers.  The address that connected is added
    to the `X-Forwarded-For` the client sent, and `X-Real-IP` is never
    what the client claims
  - `.htaccess` and `.htpasswd` files apply to a proxied request like
    they do to a file with the same path, and a path with `..` in it
    is not forwarded
  - Requests are forwarded as HTTP/1.0.  The request body is buffered
    in full and capped at 8 MiB, larger bodies are rejected with 413
  - The response is passed on to the client as it arrives, so its size
    is not limited and event streams (SSE) work.  A backend that stalls
    for 60 seconds is dropped, with a 502 to the client if nothing has
    been sent yet.  A `text/event-stream` response may stay silent for
    as long as the client is there.  It is ended after an hour, or the
    `stream-timeout` of the rule, for the client to connect again
  - `host` setting, to only match requests with that `Host:` header.
    With `virtual-host = true` this gives each host its own backend on
    the same port
  - `proxy-redirect` setting, to rewrite the `Location:` and
    `Refresh:` headers of a backend that redirects to its own host or
    path: `"FROM TO"`, or `default` to derive both from the rule
  - Proxied requests are access logged with the status code returned
    by the backend
- HTTP/1.1 keep-alive and pipelined requests.  An idle connection is
  kept for five seconds, and a reply without a `Content-Length` closes
  the connection.  So does a request with a body that is not for a CGI
  program or a proxy.  A `Content-Length` that is not a plain number,
  and any `Transfer-Encoding`, is a bad request
- Built-in gzip compression when built with zlib, of `GET` and `HEAD`
  replies, with a `Vary: Accept-Encoding` header.  Not for tar archives
  and `application/octet-stream`.  See the `compression-level` setting
- Incompatible changes from v2.31:
  - `merecat.conf`: `cgi-pattern` and `cgi-limit` are replaced by
    `cgi "PATTERN" {}` sections, and `check-symlink` is renamed
    `check-symlinks`
  - The server refuses to start on an error in the `.conf` file, or
    when the file given with `-f` does not exist, instead of silently
    continuing with defaults
  - Command line: `-s` now means log to syslog in the foreground,
    symlink checking moved to `-S`.  When built with libConfuse
    (default) the options `-d`, `-g`, `-r`, `-S`, `-u`, and `-v` are
    dropped in favor of the `.conf` file.  The `-c CGI` option remains,
    it enables CGI when running without a `.conf` file
  - `SIGUSR1` no longer shuts the server down, it toggles the debug
    log level.  Use `SIGTERM` or `SIGINT` to stop the server
  - Files in `~user/public_html` are never run as CGI or PHP, a
    request for one is refused.  They ran as the user of the server,
    not as their owner
  - `cgi-bin/ssi` only runs when the server starts it for a page that
    matches the `ssi` pattern.  The thttpd way of calling it as a CGI,
    `/cgi-bin/ssi/path/to/doc.html`, is no longer supported.  It let a
    client read files the server refuses to serve, e.g., not world
    readable ones
  - Dot files are no longer shown in directory listings, enable with
    `list-dotfiles = true`
  - Server stats are no longer sent to syslog periodically, re-enable
    in `merecat.conf` if you need the `STATS_TIME` feature
  - `Cache-Control: no-cache,no-store` is sent when `max-age` is
    unset.  The `Expires` header is gone, and `ETag` is sent only when
    `max-age > 0`
  - The systemd unit file no longer chroots the server by default
- Access control:
  - `.htaccess` support, limited to IPv4, the first rule that matches
    applies.  Feature by Felix J. Ogris
  - `.htaccess` and `.htpasswd` also protect sub-directories, parent
    directories are searched up to the server root
  - Neither file can be downloaded or is shown in a directory listing.
    A request for one, or for a missing file, is answered 404 instead
    of 403, to not advertise what exists
  - `.htaccess`, `.htpasswd`, and `~user/public_html` support is
    enabled by default.  Use `--disable-htaccess`,
    `--disable-htpasswd`, and `--disable-public-html` to build without
  - The `.htpasswd` file can be a symlink
  - `htpasswd` stores passwords as SHA-512 instead of MD5.  New
    options, as in the Apache tool: `-2` (SHA-256), `-5` (SHA-512),
    `-B` (bcrypt), `-C COST`, `-r ROUNDS`, `-m` (MD5), `-b` (password
    on the command line), `-n` (show on stdout), `-D` (delete user),
    and `-v` (verify password).  Existing password files keep working
  - `user-agent-deny` setting, for blocking bad bots
- `trusted-proxy` setting, for running behind other proxies.  The
  client in the log, in `REMOTE_ADDR`, and for `.htaccess` files is
  then read from the `X-Forwarded-For` header of a listed proxy.  From
  everyone else the header is not used, CGI programs get it as
  `HTTP_X_FORWARDED_FOR`
- `max-connections` setting for the number of simultaneous client
  connections, default 1024.  The connection table was previously sized
  from `RLIMIT_NOFILE`, which on a systemd system, where services get a
  hard limit of 524288, left an idle server holding 190 MiB.  The
  descriptor limit is now raised to match the configured number instead,
  and an idle server stays at a few MiB.  The bundled systemd unit caps
  this with `LimitNOFILE=16384`, raise both to serve more connections
- CGI:
  - The default pattern is `**.cgi|/cgi-bin/*`, from disabled, with a
    limit of 50 programs at a time, from 1, that may each run for 90
    seconds, from 30
  - Other methods than `GET`, `HEAD`, and `POST` are passed on: `PUT`,
    `PATCH`, `DELETE`, etc.  From thttpd v2.29, by Jef Poskanzer.
    `OPTIONS` is answered by the server
  - Several missing CGI/1.1 environment variables are set, see the
    file doc/cgi.txt, and `HTTPS=on` for requests over HTTPS
  - `setenv` setting in the `cgi` section
  - `index.cgi` is looked for as the index file of a directory
  - Like Apache: `:PORT` is allowed in `HTTP_HOST`, and a trailing
    slash in `PATH_INFO`
  - Line endings in the headers of a program are made CRLF, per RFC
    3875
- PHP: `php` section to run `php-cgi` for files matching a pattern,
  e.g. `**.php`, and `index.php` as index file
- Server-Side Includes (SSI):
  - `ssi` section to run `cgi-bin/ssi` for files matching a pattern,
    e.g. `**.shtml`, and `index.shtml` as index file
  - New directives: `set`, `printenv`, and `if`, `elif`, `else`, and
    `endif` with string comparison, regular expressions, `&&`, `||`,
    `!`, and parentheses, see `ssi(8)` for details:

    ```
    <!--#set var="lang" value="sv" -->
    <!--#if expr="$lang = sv && $HTTP_USER_AGENT != /bot/" -->
      <!--#include file="hej-$lang.html" -->
    <!--#endif -->
    ```

  - Variables, `$NAME` and `${NAME}`, can be used in the value of
    `set`, in expressions, and in the file name of `include`, `fsize`,
    and `flastmod`
  - New `exec` directive, with `cmd` and `cgi` tags.  It is disabled by
    default, enable with `allow-exec = true` in the `ssi` section of
    `merecat.conf`.  Never enabled for pages in `~user/public_html`,
    or in included files that do not match the `ssi` pattern
  - `include virtual` of a CGI program runs it and inserts its output
  - New `encoding` tag for `echo`: `entity` (default), `url`, or
    `none`.  `echo` prints `(none)` for a variable that is not set,
    instead of the error message
  - The value of a tag can be in single quotes
  - New settings: `max-depth` for how deep `include` can nest, `silent`
    to drop the error messages, and `errmsg`, `timefmt`, and `sizefmt`
    for the defaults of the `config` directive
- `-I IDENT` command line option to set the identity of the program:
  the name in syslog and of the PID and `.conf` files, for running
  several instances.  `-P PIDFN` sets the path of the PID file alone
- Files with the execute bit set can be downloaded.  thttpd returned
  403 Forbidden, which backfires for simple file servers
- PDF files are sent with `Content-Disposition: inline` and a
  filename, for a proper name when saving from the browser
- Linux performance: epoll(7) event backend, sendfile(2) for plain-HTTP
  file transfers, `TCP_NODELAY`, `TCP_DEFER_ACCEPT`, and
  `SO_REUSEPORT`, useful for load balancing
- Updated MIME types, e.g. Ogg video, 7zip, svg.  Built-in icons for
  directory listings, and a cute cat as default favicon
- Building requires pkg-config.  New configure options:
  `--disable-dirlisting`, `--enable-builtin-icons`,
  `--enable-msie-padding`, `--without-ssl`, `--without-zlib`, and
  `--without-symlinks`
- Packaging: a Dockerfile for ease of deployment in limited setups,
  thanks to Roman Shterenzon for bringing it up to date, `debian/`
  moved to a separate branch for easier downstream
  maintenance, and release tarballs come with SHA256 checksums instead
  of MD5
- Documentation: how to use `.htpasswd` with virtual hosts, how to
  optimize performance, and a major cleanup of the rest

### Fixes
- Memory safety:
  - Fix #55: out-of-bounds read with virtual hosts when a request has
    path info longer than its file name, and in the Basic
    authentication decoder on bytes above 127.  The latter by Vlad
    George Iftode
  - Fix overflow in authorization handling
  - Fix CVE-2017-17663, buffer overrun in the `htpasswd` tool, from
    thttpd v2.28
  - Fix crash on a request for `~user/` when the `public_html` of that
    user is a link that leads back to itself
- Requests that got at more than they should:
  - Fix #54: reject an encoded NUL (`%00`) in the path with 400 Bad
    Request.  The path was cut at the NUL, so `file.txt%00.png` served
    `file.txt`
  - Fix the redirect for a directory without its trailing slash, a
    path with more than one leading slash made it a redirect to another
    host.  URLs with a leading double slash, e.g. `//main.css`, work
  - Apply symlink checking also to files in the shared `icons/` and
    `cgi-bin/` of virtual hosts, and do not accept those directories
    as the name of a virtual host
  - Refuse a `Host` with other characters than those of a host name
  - Never serve non-regular files, e.g. FIFOs, return 404
- `.htpasswd` logins:
  - Fix a removed user, or an old password, being accepted from the
    cache of the last login.  The cache is gone, the file is read for
    every request
  - Fix commented out users still being able to log in, with the `#`
    as part of their user name, and the end of a very long line being
    read as a user.  A password may have a colon in it
  - Fix a missing file in a password protected directory being
    reported without a login, which told what is in it
  - Fix a login for a user that is not in the file being refused
    sooner than one with the wrong password
  - Fix check/use race on the file, and on the files being served,
    found by Coverity
- One client keeping all others waiting:
  - Fix the server reading the whole file, to make the `ETag`, before
    every reply.  It is now made from the size and time stamp of the
    file
  - Fix the server crashing or hanging, at full CPU, when a file got
    shorter while it was being sent.  Includes the Debian thttpd
    `SIGBUS` patch for reading from NFS
  - Fix the processes between a CGI program and its client never going
    away when the client stops sending, or reading.  They also kept
    the connections of other clients open
- CGI:
  - Fix a program that ran past its time limit leaving behind what it
    had started, all of it is stopped now.  Also fix programs that
    were done very quickly counting against the CGI limit forever
  - Fix POST body read from the wrong descriptor after daemonizing,
    stdin could be reused for a socket.  A program that reads its input
    on a request without a body gets end of file instead of waiting for
    the client, and never more of a body than its length
  - Fix 500 for a shared CGI of virtual hosts called with path info
- SSI:
  - `include`, `fsize`, and `flastmod` only work with files the server
    would send to the client.  Not with files in a directory with
    another `.htpasswd` than that of the page, files that are not world
    readable, or symlinks out of the server directory when
    `check-symlinks` is enabled.  Also, `..` at the end of a path was
    not caught
  - Fix `include virtual="/file"` with virtual hosts, the path was
    relative to the web server root, not that of the virtual host, so
    a page could include files of other hosts.  `DOCUMENT_URI` no
    longer shows the directory of the virtual host
  - `echo` prints `<`, `>`, `&`, `"`, and `'` as HTML entities.  The
    query string, or a request header like `User-Agent`, was echoed
    as is, markup included.  The same goes for file names in error
    pages
  - Fix crash when a page includes itself.  It now gets the error
    message of the directive, and includes can nest 8 levels deep
  - Errors from `cgi-bin/ssi` itself, like a page that has gone
    missing, are sent as 403 and 404 instead of 200, and pages are
    sent with the `charset` of the server
  - Fix `include` of a file next to a page in `~user/public_html`
  - `DOCUMENT_NAME` and `DOCUMENT_URI` are those of the requested
    page, also in an included file, and `QUERY_STRING_UNESCAPED` is
    unescaped
  - `fsize` prints bytes as 1,234,567, like the man page says, and the
    right size for files over 2 GiB on 32-bit systems
  - A directive with several tags printed a space between them, and
    one longer than 1000 characters was silently cut.  The limit is
    now 4096, with an error for longer ones
- `htpasswd` tool:
  - Fix empty password files on some systems.  An off-by-one in the
    salt generator left the salt string unterminated, causing
    `crypt()` to return NULL
  - Fix non-ASCII characters being dropped from a password typed at
    the terminal, such passwords never matched
  - Fix buffer overflow and EOF hang reading passwords, predictable
    salt, temp file left behind on error, a user name with a newline
    in it adding a second line to the file, and the file being emptied
    when the disk was full
- Startup:
  - Report startup errors before daemonizing, e.g. invalid config or
    port already in use, instead of detaching first and dying silently
  - Fix document root not being set when running without a config
    file, `data_dir` was used instead of `path`.  Thanks to Roman
    Shterenzon
  - Don't treat IPv6 being disabled in the kernel as fatal, warn and
    continue with IPv4 only.  Fixes #47
  - Fix `-t FILE` being rejected by the option parser
  - Never write the PID file through a symlink
- Logging:
  - Fix missing access log entries for 200 OK responses
  - Fix garbage client address in the log and in `REMOTE_ADDR` for
    requests with an `X-Forwarded-For` header, also with IPv6.  Thanks
    to Steve Kemp!
- Fix error replies to `HEAD` requests coming with the error page
- Fix `check-referer` not covering the index file of a directory, when
  asked for by the name of the directory
- Fix long request lines failing, the initial request buffer is now
  16 kiB, from 500 bytes
- Fix `Cache-Control` header being emitted twice for error responses
  (4xx/5xx) when `max-age` is set, and a typo: `no-stored` →
  `no-store`.  Thanks to Ángel (Keisial)
- Fix directory listings of file names with HTML entities, of a URL
  with markup in it, and skip inaccessible files
- Build fixes for macOS, OpenSSL 3, and modern compilers, thanks to
  Roman Shterenzon, and for non GNU C libraries like musl
- Debian packaging fixes


[v2.31][] - 2016-11-06
----------------------

The "it works now" release.

### Changes
- Sort directories first in dir listings
- Include systemd unit file
- Add `debian/` packaging, easy to rebuild and replace for others
- Add `--enable-public-html` to enable `~user/public_html` dirs
- Support for shared `WEBROOT/cgi-bin` as fallback for vhosts
- Update default landing page

### Fixes
- Add missing CSS and jpeg files to install
- Fix dependency tracking when reconfiguring
- Fix `.conf` file parser bugs reported by Gaetan Bisson
- Fix missing `HAVE_LIBCONFUSE` #define causing `.conf` file support to
  not be built, reported by Gaetan Bisson
- Fix malplaced call to `cfg_free()` in .conf file parser, reported by
  Gaetan Bisson
- Update man page and other documentation with missing quotes around CGI
  pattern, issue reported by Gaetan Bisson
- Fix syslog warning: bind 0.0.0.0: Address already in use


[v2.30][] - 2016-10-09
----------------------

Initial release.  Based on [sthttpd][] master, 2015-07-22.

[UNRELEASED]: https://github.com/troglobit/merecat/compare/v3.00...HEAD
[v3.00]:      https://github.com/troglobit/merecat/compare/v2.31...v3.00
[v2.31]:      https://github.com/troglobit/merecat/compare/v2.30...v2.31
[v2.30]:      https://github.com/troglobit/merecat/compare/v2.29...v2.30
[sthttpd]:    https://github.com/blueness/sthttpd/
