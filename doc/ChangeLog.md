Change Log
==========

All relevant changes are documented in this file.


[v3.00][] - 2026-12-31
----------------------

Notable new features: HTTPS support, multiple servers from one process,
reverse proxy support, HTTP/1.1 keep-alive, and built-in gzip deflate
compression using zlib.

### Changes
- Add support for HTTPS, works with certificates from Let's Encrypt.
  Minimum protocol version, default TLSv1.2, `ciphers`, and DH
  parameters (`dhfile`) can be tuned in the `ssl` section.  Requires OpenSSL >= 3.0
- HTTPS servers always respond with an HSTS header: `max-age=31536000;
  includeSubDomains; preload`.  Not yet configurable, browsers will
  remember the site as HTTPS-only for a full year
- Verify HTTPS certificate validity at startup: an expired, or not yet
  valid, certificate or intermediate is a hard error and the server
  refuses to start.  The new `-k` command line option downgrades this
  to a warning, for embedded systems without a real-time clock
- Add support for multiple servers, listen to different ports.  The
  default port is 80, or 443 when HTTPS is enabled
- Add support for built-in HTTP redirect, e.g. from HTTP to HTTPS
- Add reverse proxy support (`proxy-pass`), similar to nginx `proxy_pass`.
  Front local application servers (Node.js, Python, Go, etc.) with Merecat
  acting as the TLS-terminating entry point.  Configure in `merecat.conf`:

  ```
  server default {
      proxy-pass "/api/**" {
          backend = "http://localhost:3000"
      }
  }
  ```

  The backend hostname is resolved at startup.  IPv6 backends are
  supported using bracketed literals, e.g. `http://[::1]:3000`; when a
  name has both A and AAAA records the IPv4 address is preferred.
  Forwarded requests include `X-Forwarded-For`, `X-Real-IP`, and
  `X-Forwarded-Proto` headers.  The address that connected is added
  to the `X-Forwarded-For` the client sent, and `X-Real-IP` is never
  what the client claims.  When the backend URL carries a path
  component, the matched URL prefix is stripped before forwarding
  (nginx-style path rewriting).  Up to 8 rules are supported per server
  block.  Closes #20

  Requests are forwarded as HTTP/1.0.  The request body is buffered in
  full and capped at 8 MiB; larger bodies are rejected with 413.  The
  response is passed on to the client as it arrives, so its size is not
  limited and event streams (SSE) work.  A backend that stalls for 60
  seconds is dropped, with a 502 to the client if nothing has been sent
  yet.  The exception is a `text/event-stream` response, which may stay
  silent for as long as the client is there.  It is ended after an hour,
  or the `stream-timeout` of the rule, for the client to connect again.
  Proxied requests are access logged with the status code returned by
  the backend

- Add `host` filter to `proxy-pass` rules for multihoming (virtual host)
  setups.  When `virtual-host = true` is enabled, each `proxy-pass` rule
  can restrict which `Host:` header it matches, enabling different backends
  on the same port:

  ```
  virtual-host = true
  server secure {
      port = 443
      proxy-pass "/**" {
          host    = "git.example.com"
          backend = "http://localhost:3000"
      }
  }
  ```

- Add `proxy-redirect` to rewrite `Location:` and `Refresh:` response
  headers returned by the backend.  Use it when a backend issues absolute
  redirects with its own host or path prefix that needs to be rewritten to
  the frontend URL:

  ```
  proxy-pass "/app/**" {
      backend        = "http://localhost:4000/"
      proxy-redirect = "http://localhost:4000 http://localhost"
  }
  ```

  The keyword `default` derives both prefixes from the rule itself,
  like nginx: FROM is the backend URL and TO the URL pattern up to its
  first glob character

- Add support for server location directive, similar to nginx but with
  security limitations and native vhost support native to thttpd
- Add `path` setting to server sections, to serve the files of a server
  from its own directory in the web server root
- Add gzip deflate compression when built with zlib, also compress
  HEAD as well as GET requests
- Add true `Connection: keep-alive` support
- Add missing `Vary: Accept-Encoding` header
- Skip gzip compression for tar archives and `application/octet-stream`
- Serve PDF files with `Content-Disposition: inline` and a filename,
  for a proper name when saving from the browser
- Send `Cache-Control: no-cache,no-store` when `max-age` is unset.  The
  `Expires` header is no longer emitted, and `ETag` only when
  `max-age > 0`
- Allow downloading files with the execute bit set, thttpd returned
  403 Forbidden, which backfires for simple file servers
- Answer `OPTIONS` requests directly, and parse `PUT`, `PATCH`, `DELETE`, etc.
  for dispatch to CGI
- CGI: Allow handling other HTTP methods besides GET/HEAD/POST, from
  thttpd v2.29, change by Jef Poskanzer
- CGI: Allow `:PORT` in `HTTP_POST`, like Apache
- CGI: Allow trailing slash in `PATH_INFO`, like Apache
- CGI: Change default `CGI_PATTERN` from disabled to `**.cgi|/cgi-bin/*`
- CGI: Add support for looking for an `index.cgi` index file
- CGI: Add several missing standard CGI/1.1 environment variables, see
  the file doc/cgi.txt for details
- CGI: Raise default concurrency limit from 1 to 50 and the run time
  limit from 30 to 90 seconds
- PHP:
  - Add support for `php-cgi` and `index.php` index file
  - Add support for PHP pattern matching, run php-cgi if `**.php`
- Server-Side Includes (SSI):
  - Add support for SSI pattern matching, run cgi-bin/ssi if `**.shtml`
  - Add support for silencing default SSI `errmsg`
  - Add support for looking for `index.shtml` index file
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
  - New `encoding` tag for `echo`: `entity` (default), `url`, or `none`
  - `echo` prints `(none)` for a variable that is not set, instead of
    the error message
  - New `exec` directive, with `cmd` and `cgi` tags.  It is disabled by
    default, enable with `allow-exec = true` in the `ssi` section of
    `merecat.conf`.  Never enabled for pages in `~user/public_html`,
    or in included files that do not match the `ssi` pattern
  - The value of a tag can be in single quotes
  - `include virtual` of a CGI program runs it and inserts its output
  - New `ssi` settings in `merecat.conf`: `max-depth` for how deep
    `include` can nest, and `errmsg`, `timefmt`, and `sizefmt` for the
    defaults of the `config` directive
  - `cgi-bin/ssi` only runs when the server starts it for a page that
    matches the `ssi` pattern.  The thttpd way of calling it as a CGI,
    `/cgi-bin/ssi/path/to/doc.html`, is no longer supported.  It let a
    client read files the server refuses to serve, e.g., not world
    readable ones
- Dot files are no longer shown in dir listings, use the `merecat.conf`
  setting `list-dotfiles = true` to enable
- Server stats are no longer periodically sent to syslog, re-enable in
  `merecat.conf` if you need the `STATS_TIME` feature
- New `trusted-proxy` setting, for running behind other proxies.  The
  client in the log, in `REMOTE_ADDR`, and for `.htaccess` files is
  then read from the `X-Forwarded-For` header of a listed proxy.  From
  everyone else the header is not used, CGI programs get it as
  `HTTP_X_FORWARDED_FOR`
- New `merecat.conf` settings: `user-agent-deny` for blocking bad bots,
  `setenv` in the `cgi` section, and `compression-level` for gzip
- Add `max-connections` to set the number of simultaneous client
  connections, default 1024.  The connection table was previously sized
  from `RLIMIT_NOFILE`, which on a systemd system, where services get a
  hard limit of 524288, left an idle server holding 190 MiB.  The
  descriptor limit is now raised to match the configured number instead,
  and an idle server stays at a few MiB.  The bundled systemd unit caps
  this with `LimitNOFILE=16384`, raise both to serve more connections
- Incompatible `merecat.conf` changes: `cgi-pattern` and `cgi-limit`
  are replaced by `cgi "PATTERN" {}` sections, and `check-symlink` is
  renamed `check-symlinks`
- Refuse to start on `.conf` file parse errors, or when the file given
  with `-f` does not exist, instead of silently continuing with
  defaults
- Command line changes: `-s` now means log to syslog in the foreground,
  symlink checking moved to `-S`.  When built with libConfuse (default)
  the options `-d`, `-g`, `-r`, `-S`, `-u`, and `-v` are dropped in
  favor of the `.conf` file.  The `-c CGI` option remains, it enables
  CGI when running without a `.conf` file.  New option `-P PIDFN`
  overrides the PID file path
- `SIGUSR1` no longer shuts the server down, it toggles the debug log
  level.  Use `SIGTERM` or `SIGINT` to stop the server
- Apply Debian thttpd `SIGBUS` patch for reading from NFS
- Add `-I IDENT` command line option to override program identity.
  This change makes it possible to change syslog, PID file name, *and*
  `.conf` file name.  Useful when running multiple instances of Merecat
- Add `--enable-msie-padding` to `configure` script
- Add `.htaccess` support, limited to IPv4.  Feature by Felix J. Ogris
- Allow `.htpasswd` file to be symlinked
- `htpasswd` now stores passwords as SHA-512 instead of MD5.  New
  options, as in the Apache tool: `-2` (SHA-256), `-5` (SHA-512), `-B`
  (bcrypt), `-C COST`, `-r ROUNDS`, `-m` (MD5), `-b` (password on the
  command line), `-n` (show on stdout), `-D` (delete user), and `-v`
  (verify password).  Existing password files keep working
- `.htaccess` and `.htpasswd` now also protect sub-directories, parent
  directories are searched up to the server root
- DOC: How to use `.htpasswd` and virtual hosts
- DOC: Added section on how to optimize performance
- Update MIME types, e.g. Ogg video, 7zip, svg
- Add Dockerfile for ease of deployment in limited setups
- Add cute cat default favicon
- Built-in icons for FTP dir listings; folder, file, etc.
- Refactor, deprecated POSIX API's, e.g. `bzero() --> memset()`
- Enable `SO_REUSEPORT` if available, useful for load balancing
- Linux performance: epoll(7) event backend, sendfile(2) for plain-HTTP
  file transfers, `TCP_NODELAY`, and `TCP_DEFER_ACCEPT`
- Remove `redirect` CGI program and man page, superseded by the
  built-in redirect directive
- Move `debian/` packaging to a separate branch for easier downstream
  maintenance
- Building now requires pkg-config.  New configure options:
  `--disable-dirlisting`, `--enable-builtin-icons`, `--without-ssl`,
  `--without-zlib`, and `--without-symlinks`
- `.htaccess`, `.htpasswd`, and `~user/public_html` support is now
  enabled by default.  Use `--disable-htaccess`, `--disable-htpasswd`,
  and `--disable-public-html` to build without
- Release tarballs now come with SHA256 checksums instead of MD5

### Fixes
- Fix #54: reject requests with an encoded NUL (`%00`) in the path with
  400 Bad Request.  The path was cut at the NUL, so `file.txt%00.png`
  served `file.txt`
- Fix #55: out-of-bounds read with virtual hosts when a request has
  path info longer than its file name, and in the Basic authentication
  decoder on bytes above 127.  The latter by Vlad George Iftode
- Apply symlink checking also to files in the shared `icons/` and
  `cgi-bin/` of virtual hosts, and fix 500 for a shared CGI called with
  path info
- Fix five second delay for clients asking for `Connection: keep-alive`
  on replies without a `Content-Length`: files compressed on the fly,
  error pages, and directory listings.  Such a reply ends where the
  connection does, so the connection is now closed after it
- Fix requests cut short after five seconds on a reused keep-alive
  connection, e.g. a proxied event stream.  The idle timer was left
  running when the next request arrived
- SSI: fix `include virtual="/file"` with virtual hosts, the path was
  relative to the web server root, not that of the virtual host, so a
  page could include files of other hosts.  `DOCUMENT_URI` no longer
  shows the directory of the virtual host
- SSI: `include`, `fsize`, and `flastmod` only work with files the
  server would send to the client.  Not with files in a directory with
  another `.htaccess` or `.htpasswd` than that of the page, where only
  the directory of the file itself was checked, and only for `include`
  of an `.htpasswd`.  Not with PHP scripts, files that are not world
  readable, or symlinks out of the server directory when
  `check-symlinks` is enabled.  Also, `..` at the end of a path was
  not caught
- SSI: `echo` prints `<`, `>`, `&`, `"`, and `'` as HTML entities.  The
  query string, or a request header like `User-Agent`, was echoed
  as is, markup included.  The same goes for file names in error pages
- SSI: fix crash when a page includes itself.  It now gets the error
  message of the directive, and includes can nest 8 levels deep
- SSI: errors from `cgi-bin/ssi` itself, like a page that has gone
  missing, are sent as 403 and 404 instead of 200
- SSI: pages are sent with the `charset` of the server, they had none
- SSI: `QUERY_STRING_UNESCAPED` was not unescaped
- SSI: `fsize` prints bytes as 1,234,567, like the man page says, and
  the right size for files over 2 GiB on 32-bit systems
- SSI: a directive with several tags printed a space between them,
  and one longer than 1000 characters was silently cut.  The limit is
  now 4096, with an error for longer ones
- SSI: fix `include` of a file next to a page in `~user/public_html`
- SSI: `DOCUMENT_NAME` and `DOCUMENT_URI` are those of the requested
  page, also when used in an included file
- Fix `htpasswd` silently producing empty password files on some systems.
  An off-by-one in the salt generator left the salt string unterminated,
  causing `crypt()` to return NULL and skip writing the password entry
- CGI: fix negative `REMOTE_PORT` for client ports above 32767
- Fix `.htpasswd` and `.htaccess` in the web server root not applying
  to its sub-directories, unless virtual hosts or `global-passwd` was
  enabled.  Only files in the root itself were protected
- Fix commented out users in `.htpasswd` still being able to log in,
  with the `#` as part of their user name.  Also, `htpasswd -D` now
  removes every line of a user, not only the first
- Fix `htpasswd` dropping non-ASCII characters from a password typed
  at the terminal, such passwords never matched
- More `htpasswd` fixes: buffer overflow and EOF hang reading
  passwords, predictable salt, temp file left behind on error, a user
  name with a newline in it adding a second line to the file, and the
  file being emptied when the disk was full
- Fix TLS handshake blocking the event loop; a client trickling
  handshake bytes stalled the entire server.  Also fix a use-after-free
  when the handshake failed
- Fix missing access log entries for 200 OK responses
- Fix CGI POST body read from the wrong descriptor after daemonizing,
  stdin could be reused for a socket
- Report startup errors before daemonizing, e.g. invalid config or
  port already in use, instead of detaching first and dying silently
- Refuse to start on an error in `merecat.conf`, instead of starting
  with the settings read up to the error
- Fix check/use race on `.htaccess` and `.htpasswd` files, and on the
  files being served, found by Coverity
- Return 404 instead of 403 for `.htaccess` and `.htpasswd` probes,
  and for missing files, to not advertise what exists
- Fix CGI, PHP, and SSI over HTTPS, the client got an empty reply.
  Also, the output of `nph-` CGI programs is now encrypted, and a CGI
  program that reads its input on a request without a body gets end of
  file instead of waiting for the client
- Fix `.htaccess` rules: the first rule that matches now applies also
  when it is a `deny`, a netmask no longer carries over to the next
  rule, and a prefix length that is not a number is an error
- Fix a removed `.htpasswd` user, or an old password, being accepted
  from the cache of the last login.  The cache is gone, the file is
  read for every request.  Also, a password may now have a colon in
  it, and the end of a very long line is no longer read as a user
- Fix the shared `cgi-bin` and `icons` directories being accepted as
  the name of a virtual host
- Fix the server reading the whole file, to make the `ETag`, before
  every reply.  A request for a large file kept all other clients
  waiting.  The `ETag` is now made from the size and time stamp of the
  file
- Fix the server waiting for a client that does not read a proxied
  reply.  As long as that client kept its connection, nobody else was
  served
- Fix the processes between a CGI program and its client never going
  away when the client stops sending, or reading.  They also kept the
  connections of other clients open
- Fix the body of a request that is not for a CGI program or a proxy
  being read as the next request on a kept connection.  A `Content-
  Length` that is not a plain number, and any `Transfer-Encoding`, is
  now a bad request, and a CGI program gets no more of the body than
  its length
- Fix error replies to `HEAD` requests coming with the error page.  On
  a kept connection the page was in the way of the next reply
- Fix the redirect for a directory without its trailing slash, a path
  with more than one leading slash made it a redirect to another host
- Fix a link named like the pre-compressed `.gz` of a file being
  followed, to files that a request for them would not be given
- Fix crash on a request for `~user/` when the `public_html` of that
  user is a link that leads back to itself
- Proxy: apply `.htaccess` and `.htpasswd` files to requests for a
  backend, like for a file with the same path.  Before, they were
  forwarded unchecked, also with `global-passwd`
- Proxy: do not forward a path with `..` in it, the backend could read
  it as a path outside of the one it was given
- Fix the server hanging, at full CPU, or the reply never ending, when
  a file got shorter while it was being sent
- Fix throttling, each request on a kept connection was counted as one
  more sender sharing the limit, for good
- Refuse to start with an `ssl` protocol, cipher list, or `dhfile`
  that OpenSSL cannot use, before the server ran without what was
  asked for
- CGI: set `HTTPS=on` for requests that came over HTTPS, programs
  could not tell
- Up to 8 `server`, `redirect`, and `location` sections, from 2.  One
  too many, also of `proxy-pass`, is now an error at startup.  Before,
  it was left out without a word
- Fix `check-referer` not covering the index file of a directory, when
  asked for by the name of the directory
- Refuse a `Host` with other characters than those of a host name, and
  escape the URL shown in directory listings
- Fix requests for missing files in a password protected directory
  being answered 404 without a login, which told what is in it.  Also,
  a request for an `.htpasswd` or `.htaccess` file got no reply at
  all, now 404
- Proxy: fix reply cut short when one of several `proxy-redirect`
  rewrites did not fit, and a backend reply with an empty `Content-
  Length` being read past its headers
- Use only the `ciphers` that are listed.  A lone cipher was dropped,
  and a list for TLSv1.3 only, or for the older protocols only, had
  the defaults of OpenSSL added for the other
- Files in `~user/public_html` are never run as CGI or PHP, a request
  for one is refused.  They ran as the user of the server, not as
  their owner
- Fix output from CGI programs being held back until there was a
  kilobyte of it, or the program was done.  A program that reports its
  progress now shows it as it goes
- Fix a CGI program that ran past its time limit leaving behind what
  it had started, all of it is stopped now.  Also fix programs that
  were done very quickly counting against the CGI limit forever
- Fix `SIGUSR1` and `SIGUSR2` taking effect first with the next
  request, and the statistics being logged from inside the signal
  handler
- Fix pipelined requests getting no reply.  When a client sent its
  next request before the reply to the first, the server dropped it
  and the client was left waiting
- Fix HTTPS and `proxy-pass` with `chroot`.  The certificate, the key,
  and the host names of the server and its backends were looked for
  inside the chroot, they are read before it now, and can stay outside
- Fix garbage client address in the log and in `REMOTE_ADDR` for
  requests with an `X-Forwarded-For` header
- Fix upload of large files when HTTPS is enabled
- Fix `-t FILE` being rejected by the option parser
- Fix dir listing of filenames with HTML entities, skip inaccessible
  files
- Never serve non-regular files, e.g. FIFOs, return 404
- Fix handling of URLs with a leading double slash, e.g. `//main.css`
- Normalize CGI response header line endings to CRLF, per RFC 3875
- Fix overflow in authorization handling, and increase the initial
  request buffer from 500 bytes to 16 kiB, long request lines failed
- Don't treat IPv6 being disabled in the kernel as fatal, warn and
  continue with IPv4 only.  Fixes #47
- systemd unit file no longer chroots the server by default
- Fix `.htaccess` allow/deny rules not working on dual-stack IPv6 systems.
  `allow from <ip>` never matched any client, effectively making access
  control files always deny all traffic
- Fix `Cache-Control` header being emitted twice for error responses
  (4xx/5xx) when `max-age` is set.  Also correct a typo: `no-stored`
  → `no-store`.  Thanks to Ángel (Keisial)
- Fix document root not being set when running without a config file;
  `data_dir` was used instead of `path`.  Thanks to Roman Shterenzon
- Fix `merecat.conf` SSL example to use block syntax instead of the
  invalid `ssl = on` key
- Fix build on macOS: add `-D_DARWIN_C_SOURCE` for Darwin extensions,
  replace `mkostemp()` with `mkstemp()` + `fcntl(FD_CLOEXEC)`, and
  replace deprecated `getdtablesize()` with `sysconf(_SC_OPEN_MAX)`.
  Thanks to Roman Shterenzon
- Fix K&R-style `qsort` comparison callbacks in `libhttpd.c` and
  `tdate_parse.c`; use proper `const void *` prototypes to silence
  warnings on modern compilers.  Thanks to Roman Shterenzon
- ssl: upgrade to OpenSSL 3; replace deprecated `PEM_read_DHparams()`
  with `PEM_read_bio_Parameters()` + `SSL_CTX_set0_tmp_dh_pkey()`.
  Thanks to Roman Shterenzon
- Dockerfile: update base image from Alpine 3.6 to 3.21, fix
  `ENTRYPOINT` to exec form so merecat receives signals directly.
  Thanks to Roman Shterenzon
- Fix CVE-2017-17663, buffer overrun in htpasswd tool, from thttpd v2.28
- Fixes for non GNU C libraries like musl: `__progname`, `%m`, etc.
- Fix `X-Forwarded-For` when using IPv6, thanks to Steve Kemp!
- Debian packaging fixes
- Make sure both `.htpasswd` *and* `.htaccess` are declared forbidden
  files and not allowed to be downloaded or shown in directory listings
- Use `memmove()` instead of `strcpy()` for possibly overlapping regions
- Cleanup of default `merecat.conf`, default disabled options to their
  built-in default values
- Spelling fixes and major documentation cleanup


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

[UNRELEASED]: https://github.com/troglobit/merecat/compare/v2.31...HEAD
[v3.00]:      https://github.com/troglobit/merecat/compare/v2.31...v3.00
[v2.31]:      https://github.com/troglobit/merecat/compare/v2.30...v2.31
[v2.30]:      https://github.com/troglobit/merecat/compare/v2.29...v2.30
[sthttpd]:    https://github.com/blueness/sthttpd/
