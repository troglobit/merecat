/* libhttpd.c - HTTP protocol library
**
** Copyright (C) 1995-2015  Jef Poskanzer <jef@mail.acme.com>
** Copyright (C) 2016-2021  Joachim Wiberg <troglobit@gmail.com>
** All rights reserved.
**
** Redistribution and use in source and binary forms, with or without
** modification, are permitted provided that the following conditions
** are met:
** 1. Redistributions of source code must retain the above copyright
**    notice, this list of conditions and the following disclaimer.
** 2. Redistributions in binary form must reproduce the above copyright
**    notice, this list of conditions and the following disclaimer in the
**    documentation and/or other materials provided with the distribution.
**
** THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
** AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
** IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
** ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNERS OR CONTRIBUTORS BE
** LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
** CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
** SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
** INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
** CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
** ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
** THE POSSIBILITY OF SUCH DAMAGE.
*/

#include <config.h>

#include <stddef.h>
#include <sys/types.h>
#include <sys/param.h>
#include <sys/stat.h>

#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <stdarg.h>

#include <stdint.h>		/* int64_t */
#include <inttypes.h>		/* PRId64 */

#ifdef HAVE_OSRELDATE_H
#include <osreldate.h>
#endif

#ifdef HAVE_SYS_SENDFILE_H
#include <sys/sendfile.h>
#endif


#ifdef HAVE_DIRENT_H
# include <dirent.h>
# define NAMLEN(dirent) strlen((dirent)->d_name)
#else
# define dirent direct
# define NAMLEN(dirent) (dirent)->d_namlen
# ifdef HAVE_SYS_NDIR_H
#  include <sys/ndir.h>
# endif
# ifdef HAVE_SYS_DIR_H
#  include <sys/dir.h>
# endif
# ifdef HAVE_NDIR_H
#  include <ndir.h>
# endif
#endif

extern char *crypt(const char *key, const char *setting);
extern FILE *tempfile(void);

#include "base64.h"
#include "file.h"
#include "libhttpd.h"
#include "htfile.h"
#include "match.h"
#include "merecat.h"
#include "mmc.h"
#include "ssl.h"
#include "tdate_parse.h"
#include "timers.h"

#ifdef SHOW_SERVER_VERSION
#define EXPOSED_SERVER_SOFTWARE SERVER_SOFTWARE
#else
#define EXPOSED_SERVER_SOFTWARE PACKAGE_NAME
#endif

#ifndef STDIN_FILENO
#define STDIN_FILENO 0
#endif
#ifndef STDOUT_FILENO
#define STDOUT_FILENO 1
#endif
#ifndef STDERR_FILENO
#define STDERR_FILENO 2
#endif

#ifndef SHUT_WR
#define SHUT_WR 1
#endif

#ifdef __CYGWIN__
#define timezone  _timezone
#endif

#ifndef MAX
#define MAX(a,b) ((a) > (b) ? (a) : (b))
#endif
#ifndef MIN
#define MIN(a,b) ((a) < (b) ? (a) : (b))
#endif

#define SETSOCKOPT(sd, level, opt)					\
	do {								\
		int val = 1;						\
		if (setsockopt(sd, level, opt, &val, sizeof(val)) < 0)	\
			syslog(LOG_CRIT, "Failed enabling %s: %s",	\
			       #opt, strerror(errno));			\
	} while (0)

/* Forwards. */
static void check_options(void);
static void free_httpd_server(struct httpd *hs);
static int initialize_listen_socket(sockaddr_t *sa);
static void add_response(struct http_conn *hc, const char *str);
static void send_mime(struct http_conn *hc, int status, char *title, char *encodings, const char *extraheads, const char *type, off_t length,
		      time_t mod);
static void send_response(struct http_conn *hc, int status, char *title, const char *extraheads, char *form, char *arg);
static void send_response_tail(struct http_conn *hc);
static void defang(char *str, char *dfstr, int dfsize);

#ifdef ERR_DIR
static int send_err_file(struct http_conn *hc, int status, char *title, const char *extraheads, char *filename);
#endif
#ifdef AUTH_FILE
static void send_authenticate(struct http_conn *hc, char *realm);
static int auth_check(struct http_conn *hc, char *dir);
static int auth_check2(struct http_conn *hc, char *dir);
#endif
#ifdef ACCESS_FILE
static int access_check(struct http_conn *hc, char *dir);
static int access_check2(struct http_conn *hc, char *dir);
#endif
static void send_dirredirect(struct http_conn *hc);
static int hexit(char c);
static void strdecode(char *to, char *from);
static int nul_in_path(const char *url);

#ifdef GENERATE_INDEXES
static void strencode(char *to, int tosize, char *from);
#endif
#ifdef TILDE_MAP_1
static int tilde_map_1(struct http_conn *hc);
#endif
#ifdef TILDE_MAP_2
static int tilde_map_2(struct http_conn *hc);
#endif
static int vhost_map(struct http_conn *hc);
static char *expand_symlinks(char *path, char **trailer, int no_symlink_check, int tildemapped);
static char *bufgets(struct http_conn *hc);
static void de_dotdot(char *file);
static void init_mime(void);
static void figure_mime(struct http_conn *hc);

#ifdef CGI_TIMELIMIT
static void cgi_kill2(arg_t arg, struct timeval *now);
static void cgi_kill(arg_t arg, struct timeval *now);
#endif
#ifdef GENERATE_INDEXES
static int ls(struct http_conn *hc);
#endif
static char *build_env(char *fmt, char *arg);

#ifdef SERVER_NAME_LIST
static char *hostname_map(char *hostname);
#endif
static char **make_envp(struct http_conn *hc);
static char **make_argp(struct http_conn *hc);
static void cgi_interpose_input(struct http_conn *hc, int wfd);
static void post_post_garbage_hack(struct http_conn *hc);
static void cgi_interpose_output(struct http_conn *hc, int rfd, int parse);
static void cgi_child(struct http_conn *hc);
static int cgi(struct http_conn *hc);
static void make_log_entry(struct http_conn *hc);
static int check_referer(struct http_conn *hc);
static int really_check_referer(struct http_conn *hc);
static int sockaddr_check(sockaddr_t *sa);
static size_t sockaddr_len(sockaddr_t *sa);

#ifndef HAVE_ATOLL
static long long atoll(const char *str);
#endif

/* This global keeps track of whether we are in the main process or a
** sub-process.  The reason is that httpd_send_response() can get called
** in either context; when it is called from the main process it must use
** non-blocking I/O to avoid stalling the server, but when it is called
** from a sub-process it wants to use blocking I/O so that the whole
** response definitely gets written.  So, it checks this variable.  A bit
** of a hack but it seems to do the right thing.
*/
static int sub_process = 0;


static int set_cloexec(int sd)
{
	return fcntl(sd, F_SETFD, FD_CLOEXEC);
}

static int clear_cloexec(int sd)
{
	return fcntl(sd, F_SETFD, 0);
}

/* Set no-delay / non-blocking mode on a socket. */
int httpd_set_ndelay(int sd)
{
	int flags, newflags;

	flags = fcntl(sd, F_GETFL, 0);
	if (-1 == flags)
		return -1;

	newflags = flags | (int)O_NDELAY;
	if (newflags != flags)
		return fcntl(sd, F_SETFL, newflags);

	return 0;
}


/* Clear no-delay / non-blocking mode on a socket. */
int httpd_clear_ndelay(int sd)
{
	int flags, newflags;

	flags = fcntl(sd, F_GETFL, 0);
	if (-1 == flags)
		return -1;

	newflags = flags & ~(int)O_NDELAY;
	if (newflags != flags)
		return fcntl(sd, F_SETFL, newflags);

	return 0;
}


static void check_options(void)
{
#if defined(TILDE_MAP_1) && defined(TILDE_MAP_2)
	syslog(LOG_CRIT, "both TILDE_MAP_1 and TILDE_MAP_2 are defined");
	exit(1);
#endif
}


static void free_httpd_server(struct httpd *hs)
{
	if (hs->binding_hostname)
		free(hs->binding_hostname);
	if (hs->cwd)
		free(hs->cwd);
	if (hs->root)
		free(hs->root);
	if (hs->cgi_pattern)
		free(hs->cgi_pattern);
	if (hs->cgi_tracker)
		free(hs->cgi_tracker);
	if (hs->charset)
		free(hs->charset);
	if (hs->url_pattern)
		free(hs->url_pattern);
	if (hs->local_pattern)
		free(hs->local_pattern);
	free(hs);
}

#define ENA(t) t ? "ON" : "OFF"
static void httpd_greeting(struct httpd *hs, sockaddr_t *sav4, sockaddr_t *sav6)
{
	char name[202] = { 0 };
	char buf[128];

	if (hs->binding_hostname) {
		sockaddr_t *sa;

		if (hs->listen4_fd != -1)
			sa = sav4;
		else
			sa = sav6;

		snprintf(name, sizeof(name), "%s, ", httpd_ntoa(sa));
	}

	/* Port and enabled features in this server */
	snprintf(buf, sizeof(buf), "port: %hu, vhost: %s, ssl: %s, php: %s, ssi: %s",
		 hs->port, ENA(hs->vhost), ENA(hs->ctx), ENA(hs->php_cgi), ENA(hs->ssi_cgi));

	syslog(LOG_NOTICE, "%s starting on %s%s", PACKAGE_STRING, name, buf);
}

int httpd_cgi_init(struct httpd *hs, int enabled, char *cgi_pattern, int cgi_limit, char **setenv, int setenv_len)
{
	char *cp;

	if (!hs) {
		errno = EINVAL;
		return -1;
	}

	hs->cgi_setenv     = setenv;
	hs->cgi_setenv_len = setenv_len;

	if (!cgi_pattern) {
		hs->cgi_enabled = 0;
		hs->cgi_pattern = NULL;
		hs->cgi_limit = 0;
		hs->cgi_count = 0;
		return 0;
	}

	/* Match CGI pattern but never execute */
	hs->cgi_enabled = enabled;

	/* Nuke any leading slashes. */
	if (cgi_pattern[0] == '/')
		++cgi_pattern;

	hs->cgi_pattern = strdup(cgi_pattern);
	if (!hs->cgi_pattern) {
		syslog(LOG_CRIT, "Failed initializing CGI: %s", strerror(errno));
		return -1;
	}

	/* Nuke any leading slashes in the cgi pattern. */
	while ((cp = strstr(hs->cgi_pattern, "|/")))
		/* -2 for the offset, +1 for the '\0' */
		memmove(cp + 1, cp + 2, strlen(cp) - 1);

	hs->cgi_tracker = calloc(cgi_limit, sizeof(pid_t));
	hs->cgi_limit = cgi_limit;
	hs->cgi_count = 0;

	return 0;
}

/*
** Initialize HTTP redirects
**/
int httpd_redirect_add(struct httpd *hs, int code, char *pattern, char *location)
{
	struct http_redir *redirect;

	if (!hs || !pattern || !location) {
		errno = EINVAL;
		return -1;
	}

	redirect = NEW(struct http_redir, 1);
	if (!redirect)
		return -1;

	redirect->code     = code;
	redirect->pattern  = pattern;
	redirect->location = location;

	LIST_INSERT(redirect, hs->redirect);

	return 0;
}

void httpd_redirect_free(struct httpd *hs)
{
	struct http_redir *redirect;

	LIST_FOREACH(redirect, hs->redirect)
		free(redirect);
}

/*
** Initialize HTTP locations
**/
int httpd_location_add(struct httpd *hs, char *pattern, char *path)
{
	struct http_location *loc;

	if (!hs || !pattern || !path) {
		errno = EINVAL;
		return -1;
	}

	loc = NEW(struct http_location, 1);
	if (!loc)
		return -1;

	loc->pattern  = pattern;
	loc->path     = path;

	LIST_INSERT(loc, hs->location);

	return 0;
}

void httpd_location_free(struct httpd *hs)
{
	struct http_location *loc;

	LIST_FOREACH(loc, hs->location)
		free(loc);
}

/*
** Make a HTTP reverse proxy rule.  The backend URL is resolved here, at
** startup, to avoid blocking DNS lookups during request handling, and
** while the files a lookup needs are there: before any chroot().
**/
/* Copy the first n bytes of str into a fresh string ending in '/' */
static char *slash_prefix(const char *str, size_t n)
{
	char *s = malloc(n + 2);

	if (!s)
		return NULL;

	memcpy(s, str, n);
	if (n == 0 || s[n - 1] != '/')
		s[n++] = '/';
	s[n] = 0;

	return s;
}

struct http_proxy *httpd_proxy_new(char *pattern, char *vhost, char *backend, char *redirect,
				   int stream_timeout)
{
	struct http_proxy *pr;
	struct addrinfo hints, *res;
	const char *ptr;
	char hostbuf[256];
	char portstr[8];
	int n;

	if (!pattern || !backend) {
		errno = EINVAL;
		return NULL;
	}

	pr = NEW(struct http_proxy, 1);
	if (!pr)
		return NULL;

	pr->pattern  = pattern;
	pr->backend  = backend;
	pr->port     = 80;
	pr->resolved = 0;
	pr->stream_timeout = stream_timeout;

	if (vhost) {
		pr->vhost = strdup(vhost);
		if (!pr->vhost)
			goto err;
	}

	/* Parse backend URL: http://host[:port][/path] */
	ptr = backend;
	if (strncasecmp(ptr, "http://", 7) == 0)
		ptr += 7;

	/* Extract hostname: [v6:literal] or up to ':' or '/' or end */
	if (*ptr == '[') {
		ptr++;
		n = (int)strcspn(ptr, "]");
		if (ptr[n] != ']') {
			syslog(LOG_ERR, "proxy-pass: missing ']' in backend '%s'", backend);
			goto err;
		}
	} else {
		n = (int)strcspn(ptr, ":/");
	}
	if (n >= (int)sizeof(hostbuf))
		n = (int)sizeof(hostbuf) - 1;
	strncpy(hostbuf, ptr, n);
	hostbuf[n] = '\0';
	pr->host = strdup(hostbuf);
	if (!pr->host)
		goto err;
	ptr += n;
	if (*ptr == ']')
		ptr++;

	/* Extract port if present */
	if (*ptr == ':') {
		ptr++;
		pr->port = (uint16_t)atoi(ptr);
		ptr += strspn(ptr, "0123456789");
		if (!pr->port)
			pr->port = 80;
	}

	/* Extract path prefix (everything remaining).
	 * strip_prefix is set when the backend URL has an explicit path
	 * (including a bare trailing "/"), mirroring nginx proxy_pass semantics:
	 *   http://host        -> preserve full request URI
	 *   http://host/       -> strip matched prefix, forward remainder
	 *   http://host/v2     -> strip matched prefix, prepend /v2
	 */
	if (*ptr == '/') {
		pr->path         = strdup(ptr);
		pr->strip_prefix = 1;
	} else {
		pr->path         = strdup("/");
		pr->strip_prefix = 0;
	}
	if (!pr->path)
		goto err;

	/* Parse proxy-redirect: "FROM TO" rewrites Location/Refresh headers.
	 * The "default" keyword derives FROM from the backend URL and TO
	 * from the URL pattern, like nginx proxy_redirect default.
	 */
	if (redirect && redirect[0] && strcmp(redirect, "off") != 0) {
		if (strcmp(redirect, "default") == 0) {
			/* FROM is the backend URL, TO the pattern up to its
			 * first glob.  Both end in '/' so the rewrite cannot
			 * match past a path boundary, e.g. FROM ":4000"
			 * matching a ":40001" redirect.  A backend without a
			 * path preserves the request URI, so its redirects
			 * already carry the frontend path: TO is then "/". */
			pr->redirect_from = slash_prefix(backend, strlen(backend));
			pr->redirect_to   = slash_prefix(pattern, pr->strip_prefix ? strcspn(pattern, "*?|") : 0);
			if (!pr->redirect_from || !pr->redirect_to)
				goto err;
		} else {
			const char *sp = strchr(redirect, ' ');

			if (!sp || sp == redirect || !sp[1]) {
				syslog(LOG_ERR, "proxy-pass: proxy-redirect must be \"FROM TO\" or \"default\", got: %s", redirect);
				goto err;
			}
			pr->redirect_from = strndup(redirect, sp - redirect);
			pr->redirect_to   = strdup(sp + 1);
			if (!pr->redirect_from || !pr->redirect_to)
				goto err;
		}
	}

	/* Pre-resolve the backend hostname to avoid blocking at request time */
	memset(&hints, 0, sizeof(hints));
#ifdef USE_IPV6
	hints.ai_family   = AF_UNSPEC;
#else
	hints.ai_family   = AF_INET;
#endif
	hints.ai_socktype = SOCK_STREAM;
	snprintf(portstr, sizeof(portstr), "%u", pr->port);
	if (getaddrinfo(pr->host, portstr, &hints, &res) == 0) {
		struct addrinfo *ai = res;

		/* Prefer IPv4 on dual answers, e.g. localhost, so a
		** backend bound to 127.0.0.1 keeps working
		*/
		for (struct addrinfo *a = res; a; a = a->ai_next) {
			if (a->ai_family == AF_INET) {
				ai = a;
				break;
			}
		}
		memcpy(&pr->sa, ai->ai_addr, ai->ai_addrlen);
		pr->salen    = ai->ai_addrlen;
		pr->resolved = 1;
		freeaddrinfo(res);
	} else {
		syslog(LOG_ERR, "proxy-pass: cannot resolve backend host '%s'", pr->host);
	}

	return pr;
err:
	free(pr->redirect_to);
	free(pr->redirect_from);
	free(pr->path);
	free(pr->vhost);
	free(pr->host);
	free(pr);
	return NULL;
}

void httpd_proxy_add(struct httpd *hs, struct http_proxy *pr)
{
	LIST_INSERT(pr, hs->proxy);
}

void httpd_proxy_free(struct httpd *hs)
{
	struct http_proxy *pr;

	LIST_FOREACH(pr, hs->proxy) {
		free(pr->redirect_to);
		free(pr->redirect_from);
		free(pr->vhost);
		free(pr->host);
		free(pr->path);
		free(pr);
	}
}

/*
** Match the request URL against configured proxy rules.
** Returns the first matching rule, or NULL if no match.
**
** When a rule has a vhost filter, the request's Host: header must match
** (port suffix ignored) before the URL pattern is tested.
*/
struct http_proxy *httpd_proxy_match(struct http_conn *hc)
{
	struct http_proxy *pr;

	LIST_FOREACH(pr, hc->hs->proxy) {
		if (!pr->backend)
			continue;

		if (pr->vhost) {
			/* Use absolute-URL host if present, else Host: header */
			const char *host = hc->reqhost[0] ? hc->reqhost : hc->hdrhost;
			size_t n = strlen(pr->vhost);

			/* Compare ignoring any :port suffix in the Host: header */
			if (strncasecmp(pr->vhost, host, n) != 0 ||
			    (host[n] != '\0' && host[n] != ':'))
				continue;
		}

		if (match(pr->pattern, hc->encodedurl))
			return pr;
	}

	return NULL;
}

/* Initialize listen sockets.  Try v6 first because of a Linux peculiarity;
** like some other systems, it has magical v6 sockets that also listen for
** v4, but in Linux if you bind a v4 socket first then the v6 bind fails.
*/
int httpd_listen(struct httpd *hs, sockaddr_t *sav4, sockaddr_t *sav6)
{
	if (!sav6)
		hs->listen6_fd = -1;
	else
		hs->listen6_fd = initialize_listen_socket(sav6);
	if (!sav4)
		hs->listen4_fd = -1;
	else
		hs->listen4_fd = initialize_listen_socket(sav4);

	/* If we didn't get any valid sockets, fail. */
	if (hs->listen4_fd == -1 && hs->listen6_fd == -1)
		return -1;

	httpd_greeting(hs, sav4, sav6);

	return 0;
}

struct httpd *httpd_init(char *hostname, unsigned short port, void *ssl_ctx, char *charset,
			 int max_age, char *cwd, int no_log, int no_symlink_check,
			 int vhost, int global_passwd, char *url_pattern,
			 char *local_pattern, int no_empty_referers, int list_dotfiles)
{
	struct httpd *hs;
	static char ghnbuf[256];

	check_options();

	hs = NEW(struct httpd, 1);
	if (!hs) {
		syslog(LOG_CRIT, "out of memory allocating struct httpd");
		return NULL;
	}

	if (hostname) {
		hs->binding_hostname = strdup(hostname);
		if (!hs->binding_hostname) {
			syslog(LOG_CRIT, "out of memory copying hostname");
			free_httpd_server(hs);
			return NULL;
		}

		hs->server_hostname = hs->binding_hostname;
	} else {
		hs->binding_hostname = NULL;
		hs->server_hostname  = NULL;
		if (gethostname(ghnbuf, sizeof(ghnbuf)) < 0)
			ghnbuf[0] = '\0';

#ifdef SERVER_NAME_LIST
		if (ghnbuf[0] != '\0')
			hs->server_hostname = hostname_map(ghnbuf);
#endif

		if (!hs->server_hostname) {
#ifdef SERVER_NAME
			hs->server_hostname = SERVER_NAME;
#else
			if (ghnbuf[0] != '\0')
				hs->server_hostname = ghnbuf;
#endif
		}
	}

	hs->port = port;
	hs->ctx = ssl_ctx;

	hs->charset = strdup(charset);
	hs->max_age = max_age;

	hs->cwd = strdup(cwd);
	if (!hs->cwd) {
		syslog(LOG_CRIT, "out of memory copying cwd");
		free_httpd_server(hs);
		return NULL;
	}

	if (!url_pattern) {
		hs->url_pattern = NULL;
	} else {
		hs->url_pattern = strdup(url_pattern);
		if (!hs->url_pattern) {
			syslog(LOG_CRIT, "out of memory copying url_pattern");
			free_httpd_server(hs);
			return NULL;
		}
	}

	if (!local_pattern) {
		hs->local_pattern = NULL;
	} else {
		hs->local_pattern = strdup(local_pattern);
		if (!hs->local_pattern) {
			syslog(LOG_CRIT, "out of memory copying local_pattern");
			free_httpd_server(hs);
			return NULL;
		}
	}

	hs->no_log = no_log;
	hs->no_symlink_check = no_symlink_check;
	hs->vhost = vhost;
	hs->global_passwd = global_passwd;
	hs->no_empty_referers = no_empty_referers;
	hs->list_dotfiles = list_dotfiles;

	hs->php_cgi = php_cgi;
	hs->php_pattern = php_pattern;

	hs->ssi_cgi = ssi_cgi;
	hs->ssi_pattern = ssi_pattern;

	init_mime();

	hs->listen4_fd = -1;
	hs->listen6_fd = -1;

	return hs;
}


static int initialize_listen_socket(sockaddr_t *sa)
{
	int listen_fd;
	int flags;

	/* Check sockaddr. */
	if (!sockaddr_check(sa)) {
		syslog(LOG_CRIT, "unknown sockaddr family on listen socket");
		return -1;
	}

	/* Create socket. */
	listen_fd = socket(sa->sa.sa_family, SOCK_STREAM, 0);
	if (listen_fd < 0) {
		/* EAFNOSUPPORT/EPROTONOSUPPORT means the address family is
		 * disabled in the kernel (e.g. ipv6.disabled=1).  This is not
		 * fatal — httpd_listen() will fall back to the other family. */
		if (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)
			syslog(LOG_WARNING, "Skipping %s socket: %s",
			       sa->sa.sa_family == AF_INET6 ? "IPv6" : "IPv4",
			       strerror(errno));
		else
			syslog(LOG_CRIT, "Failed opening socket for %s: %s",
			       httpd_ntoa(sa), strerror(errno));
		return -1;
	}

	if (-1 == set_cloexec(listen_fd))
		syslog(LOG_ERR, "failed setting CLOEXEC on listen socket: %s",
		       strerror(errno));

	/* Allow reuse of local addresses. */
	SETSOCKOPT(listen_fd, SOL_SOCKET, SO_REUSEADDR);
#ifdef SO_REUSEPORT
	SETSOCKOPT(listen_fd, SOL_SOCKET, SO_REUSEPORT);
#endif
	/* Bind to it. */
	if (bind(listen_fd, &sa->sa, sockaddr_len(sa)) < 0) {
		syslog(LOG_CRIT, "Failed binding to %s port %d: %s", httpd_ntoa(sa), httpd_port(sa), strerror(errno));
		(void)close(listen_fd);
		return -1;
	}

	/* Set the listen file descriptor to no-delay / non-blocking mode. */
	if (-1 == httpd_set_ndelay(listen_fd)) {
		syslog(LOG_ERR, "failed setting listen socket non-blocking: %s",
		       strerror(errno));
		(void)close(listen_fd);
		return -1;
	}

	/* Start a listen going. */
	if (listen(listen_fd, LISTEN_BACKLOG) < 0) {
		syslog(LOG_CRIT, "listen: %s", strerror(errno));
		(void)close(listen_fd);
		return -1;
	}

	/* Defer accept until data arrives (HTTP request), saving a wakeup. */
#ifdef TCP_DEFER_ACCEPT
	{
		int timeout = 1;
		if (setsockopt(listen_fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &timeout, sizeof(timeout)) < 0)
			syslog(LOG_WARNING, "Failed setting TCP_DEFER_ACCEPT: %s", strerror(errno));
	}
#endif

	/* Use accept filtering, if available. */
#ifdef SO_ACCEPTFILTER
	{
#if (__FreeBSD_version >= 411000)
#define ACCEPT_FILTER_NAME "httpready"
#else
#define ACCEPT_FILTER_NAME "dataready"
#endif
		struct accept_filter_arg af;

		memset(&af, 0, sizeof(af));
		strcpy(af.af_name, ACCEPT_FILTER_NAME);
		setsockopt(listen_fd, SOL_SOCKET, SO_ACCEPTFILTER, &af, sizeof(af));
	}
#endif /* SO_ACCEPTFILTER */

	return listen_fd;
}


void httpd_exit(struct httpd *hs)
{
	httpd_ssl_exit(hs);
	httpd_unlisten(hs);
	httpd_redirect_free(hs);
	httpd_location_free(hs);
	httpd_proxy_free(hs);
	free_httpd_server(hs);
}


void httpd_unlisten(struct httpd *hs)
{
	if (hs->listen4_fd != -1) {
		(void)close(hs->listen4_fd);
		hs->listen4_fd = -1;
	}
	if (hs->listen6_fd != -1) {
		(void)close(hs->listen6_fd);
		hs->listen6_fd = -1;
	}
}


/* Conditional macro to allow two alternate forms for use in the built-in
** error pages.  If EXPLICIT_ERROR_PAGES is defined, the second and more
** explicit error form is used; otherwise, the first and more generic
** form is used.
*/
#ifdef EXPLICIT_ERROR_PAGES
#define ERROR_FORM(a,b) b
#else
#define ERROR_FORM(a,b) a
#endif


static char *ok200title = "OK";
static char *ok206title = "Partial Content";

static char *err301title = "Moved Permanently";
static char *err301form = "The actual URL is '%s'.\n";

static char *err302title = "Found";
static char *err302form = "The actual URL is '%s'.\n";

static char *err303title = "See Other";
static char *err303form = "The actual URL is '%s'.\n";

static char *err304title = "Not Modified";

static char *err307title = "Temporary Redirect";
static char *err307form = "The actual URL is '%s'.\n";

char *httpd_err400title = "Bad Request";
char *httpd_err400form = "Your request has bad syntax(%s) or is inherently impossible to satisfy.\n";

#ifdef AUTH_FILE
static char *err401title = "Unauthorized";
static char *err401form = "Authorization required for the URL '%s'.\n";
#endif

static char *err403title = "Forbidden";

#ifndef EXPLICIT_ERROR_PAGES
static char *err403form = "You do not have permission to get URL '%s' from this server.\n";
#endif

static char *err404title = "Not Found";
static char *err404form = "The requested URL '%s' was not found on this server.\n";

char *httpd_err408title = "Request Timeout";
char *httpd_err408form = "No request appeared within a reasonable time period.\n";

char *httpd_err413title = "Request Entity Too Large";
char *httpd_err413form = "The request body for the URL '%s' is too large for this server.\n";

static char *err500title = "Internal Error";
static char *err500form = "There was an unusual problem serving the requested URL '%s'.\n";

static char *err501title = "Not Implemented";
static char *err501form = "The requested method '%s' is not implemented by this server.\n";

char *httpd_err502title = "Bad Gateway";
char *httpd_err502form = "The proxy failed to connect to the upstream server for the URL '%s'.\n";

char *httpd_err503title = "Service Temporarily Overloaded";
char *httpd_err503form = "The requested URL '%s' is temporarily overloaded.  Please try again later.\n";


/* Append a string to the buffer waiting to be sent as response. */
static void add_response(struct http_conn *hc, const char *str)
{
	size_t len;

	len = strlen(str);
	httpd_realloc_str(&hc->response, &hc->maxresponse, hc->responselen + len);
	memmove(&(hc->response[hc->responselen]), str, len + 1);
	hc->responselen += len;
}

/* HTTP Strict Transport Security: https://www.chromium.org/hsts */
static void add_hsts(struct http_conn *hc)
{
	if (hc->ssl)
		add_response(hc, "Strict-Transport-Security: max-age=" HSTS_MAX_AGE
			     "; includeSubDomains; preload\r\n");
}

/* Send the buffered response. */
void httpd_send_response(struct http_conn *hc)
{
	/* If we are in a sub-process, turn off no-delay mode. */
	if (sub_process)
		(void)httpd_clear_ndelay(hc->conn_fd);

	/* Log the completed request.  We do this unconditionally here rather
	 * than inside the responselen block below because for 200 file responses
	 * the headers are sent inline with the file body via writev() in
	 * handle_send(), which zeros responselen before finish_connection() calls
	 * us.  Guarding on status != 0 prevents logging for idle keep-alive
	 * connections that have not yet received a request. */
	if (hc->status != 0)
		make_log_entry(hc);

	/* Send any buffered response (error pages, redirects, etc.). */
	if (hc->responselen > 0) {
		ssize_t rc = httpd_write(hc, hc->response, hc->responselen);

		/* The main process does not wait for the client.  What is
		** left stays in the buffer, for the caller to send later.
		*/
		if (!sub_process && (rc >= 0 || errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (rc > 0) {
				hc->responselen -= rc;
				memmove(hc->response, &hc->response[rc], hc->responselen);
			}
			return;
		}

		hc->responselen = 0;
	}
}

static int content_encoding(struct http_conn *hc, char *encodings, char *buf, size_t len)
{
	char *skip[] = {	/* Sorted in order of most likely */
		"x-tar",
		"octet-stream",
	};
	size_t i;
	int hasenc = 0;
	int addgz = 0;
	int ret = 0;
	int gz;

	/* Skip Content-Encoding for Content-Type intended for download */
	for (i = 0; i < NELEMS(skip); i++) {
		if (strstr(hc->type, skip[i]))
			return 0;
	}

	gz = hc->compression_type == COMPRESSION_GZIP;
	if (encodings && encodings[0]) {
		hasenc = 1;
		addgz  = gz && !strstr(encodings, "gzip");
	}

	if (hasenc)
		ret = snprintf(buf, len, "Content-Encoding: %s%s\r\n", encodings, addgz ? ", gzip" : "");
	else if (gz)
		ret = snprintf(buf, len, "Content-Encoding: gzip\r\n");

	return ret;
}

static void
send_mime(struct http_conn *hc, int status, char *title, char *encodings,
	  const char *extraheads, const char *type, off_t length, time_t mod)
{
	time_t now;
	const char *rfc1123fmt = "%a, %d %b %Y %H:%M:%S GMT";
	char fixed_type[500];
	char buf[1000];
	int partial_content;
	int nolength = 0;
	int s100;

	if (status != 200)
		hc->compression_type = COMPRESSION_NONE;

	hc->status = status;
	hc->bytes_to_send = length;
	if (hc->mime_flag) {
		char nowbuf[100];
		char modbuf[100];
		char etagbuf[45] = { 0 };

		/* Fill in last_byte_index, if necessary. */
		if (hc->got_range && (hc->last_byte_index == -1 || hc->last_byte_index >= length))
			hc->last_byte_index = length - 1;

		if (status == 200 && hc->got_range &&
		    (hc->last_byte_index >= hc->first_byte_index) &&
		    ((hc->last_byte_index != length - 1) || (hc->first_byte_index != 0)) &&
		    (hc->range_if == (time_t)-1 || hc->range_if == hc->sb.st_mtime)) {
			partial_content = 1;
			hc->status = status = 206;
			title = ok206title;
			hc->compression_type = COMPRESSION_NONE;  /* probably some way to get around this... */
		} else {
			partial_content = 0;
			hc->got_range = 0;
		}

		now = time(NULL);
		if (!mod)
			mod = now;
		strftime(nowbuf, sizeof(nowbuf), rfc1123fmt, gmtime(&now));
		strftime(modbuf, sizeof(modbuf), rfc1123fmt, gmtime(&mod));
		snprintf(fixed_type, sizeof(fixed_type), type, hc->hs->charset);

		/* Match Apache as close as possible, but follow RFC 2616, section 4.2 */
		snprintf(buf, sizeof(buf),
			 "%.20s %d %s\r\n"
			 "Date: %s\r\n"
			 "Server: %s\r\n"
			 "Last-Modified: %s\r\n"
			 "Accept-Ranges: bytes\r\n",
			 hc->protocol, status, title, nowbuf, EXPOSED_SERVER_SOFTWARE, modbuf);
		add_response(hc, buf);

		add_hsts(hc);

		if (partial_content) {
			snprintf(buf, sizeof(buf),
				 "Content-Range: bytes %" PRId64 "-%" PRId64 "/%" PRId64 "\r\n"
				 "Content-Length: %" PRId64 "\r\n",
				 (int64_t)hc->first_byte_index, (int64_t)hc->last_byte_index,
				 (int64_t)length, (int64_t)(hc->last_byte_index - hc->first_byte_index + 1));
			add_response(hc, buf);
		} else if (length >= 0) {
			/*
			 * Avoid sending Content-Length on content we
			 * deflate or have .gz files of already.  In the
			 * former case we don't know the length yet.
			 */
			if (hc->compression_type == COMPRESSION_NONE) {
				snprintf(buf, sizeof(buf), "Content-Length: %" PRId64 "\r\n", (int64_t)length);
				add_response(hc, buf);
			} else {
				nolength = 1;
			}
		} else if (status != 304) {
			nolength = 1;
		}

		/*
		 * Without a Content-Length the body ends where the
		 * connection does, so we cannot keep it.  The client
		 * would sit waiting for more until we time it out.
		 */
		if (nolength && hc->method != METHOD_HEAD)
			hc->do_keep_alive = 0;

		snprintf(buf, sizeof(buf), "Content-Type: %s\r\n", fixed_type);
		add_response(hc, buf);
		if (strstr(fixed_type, "application/pdf")) {
			char *ptr = strrchr(hc->expnfilename, '/');

			if (ptr)
				ptr++;
			else
				ptr = hc->expnfilename;
			snprintf(buf, sizeof(buf), "Content-Disposition: inline; filename=%s\r\n", ptr);
			add_response(hc, buf);
		}

		if (content_encoding(hc, encodings, buf, sizeof(buf)))
			add_response(hc, buf);

		/* EntityTag -- https://en.wikipedia.org/wiki/HTTP_ETag
		 * From what stat() says of the file, like other servers,
		 * reading all of a large file here would keep everyone waiting.
		 */
		if (hc->file_address)
			snprintf(etagbuf, sizeof(etagbuf), "ETag: \"%llx-%llx\"\r\n",
				 (unsigned long long)hc->sb.st_mtime, (unsigned long long)hc->sb.st_size);

		s100 = status / 100;
		int effective_max_age = hc->hs->max_age;
		if (s100 != 2 && s100 != 3)
			effective_max_age = 0;

		if (effective_max_age >= 0) {
			if (effective_max_age == 0)
				snprintf(buf, sizeof(buf), "Cache-Control: no-cache,no-store\r\n");
			else
				snprintf(buf, sizeof(buf), "Cache-Control: max-age=%d\r\n%s", effective_max_age, etagbuf);
			add_response(hc, buf);

			/* Expires was superseded by Cache-Control in HTTP/1.1 */
#ifdef USE_SUPERSEDED_EXPIRES
			char expbuf[100];
			time_t expires;

			/* NOTE: This header requires that the web server's clock is
			**       properly set, which is very unlikely for many small
			**       or embedded systems.
			*/
			expires = now + effective_max_age;
			strftime(expbuf, sizeof(expbuf), rfc1123fmt, gmtime(&expires));
			snprintf(buf, sizeof(buf), "Expires: %s\r\n", expbuf);
			add_response(hc, buf);
#endif
		}

		if (hc->do_keep_alive)
			snprintf(buf, sizeof(buf), "Connection: keep-alive\r\n");
		else
			snprintf(buf, sizeof(buf), "Connection: close\r\n");
		add_response(hc, buf);

		if (extraheads[0] != '\0')
			add_response(hc, extraheads);
		add_response(hc, "\r\n");
	}
}


static int str_alloc_count = 0;
static size_t str_alloc_size = 0;

void httpd_realloc_str(char **str, size_t *curr_len, size_t new_len)
{
	if (*curr_len == 0) {
		*curr_len = MAX(200, new_len + 100);
		*str = NEW(char, *curr_len + 1);

		++str_alloc_count;
		str_alloc_size += *curr_len;
	} else if (new_len > *curr_len) {
		str_alloc_size -= *curr_len;
		*curr_len = MAX(*curr_len * 2, new_len * 5 / 4);
		*str = RENEW(*str, char, *curr_len + 1);

		str_alloc_size += *curr_len;
	} else {
		return;
	}

	if (!*str) {
		syslog(LOG_ERR, "out of memory reallocating a string to %zu bytes", *curr_len);
		exit(1);
	}
}

/* Like httpd_realloc_str(), for hc->read_buf when the request is already parsed. */
void httpd_realloc_read_buf(struct http_conn *hc, size_t new_len)
{
	char **field[] = {
		&hc->encodedurl, &hc->protocol, &hc->referer, &hc->useragent,
		&hc->acceptl, &hc->cookie, &hc->contenttype, &hc->hdrhost,
		&hc->authorization, &hc->hostname,
	};
	size_t offset[NELEMS(field)];
	size_t old_size = hc->read_size;
	size_t i;

	for (i = 0; i < NELEMS(field); i++)
		offset[i] = (uintptr_t)*field[i] - (uintptr_t)hc->read_buf;

	httpd_realloc_str(&hc->read_buf, &hc->read_size, new_len);

	/* Unset fields are NULL or string constants, their offset is out of range */
	for (i = 0; i < NELEMS(field); i++) {
		if (offset[i] <= old_size)
			*field[i] = hc->read_buf + offset[i];
	}
}


static void send_response(struct http_conn *hc, int status, char *title, const char *extraheads, char *form, char *arg)
{
	char defanged_arg[1000], buf[2000];

	send_mime(hc, status, title, "", extraheads, "text/html; charset=%s", (off_t) - 1, (time_t)0);
	/* No reply to HEAD has a body, the next reply would come after it */
	if (hc->method == METHOD_HEAD)
		return;

	snprintf(buf, sizeof(buf), "<!DOCTYPE html>\n"
		 "<html>\n"
		 " <head>\n"
		 "  <title>%d %s</title>\n"
		 "  <link rel=\"icon\" type=\"image/x-icon\" href=\"/icons/favicon.ico\">\n"
		 "%s"
		 " </head>\n"
		 " <body>\n"
		 "<div id=\"wrapper\" tabindex=\"-1\">\n"
		 "<h2>%d %s</h2>\n"
		 "<p>\n",
		 status, title,
		 httpd_css_default(),
		 status, title);
	add_response(hc, buf);
	defang(arg, defanged_arg, sizeof(defanged_arg));
	snprintf(buf, sizeof(buf), form, defanged_arg);
	add_response(hc, buf);
#ifdef MSIE_PADDING
	if (match("**MSIE**", hc->useragent)) {
		int n;

		add_response(hc, "<!--\n");
		for (n = 0; n < 6; ++n)
			add_response(hc, "Padding so that MSIE deigns to show this error instead of its own canned one.\n");
		add_response(hc, "-->\n");
	}
#endif
	add_response(hc, "</p>");
	send_response_tail(hc);
}

static char *get_hostname(struct http_conn *hc)
{
	char *host;
	static char *fallback = "";

	if (hc->hs->vhost && hc->hostname)
		host = hc->hostname;
	else
		host = hc->hs->server_hostname;
	if (!host)
		host = fallback;

	return host;
}

static void send_response_tail(struct http_conn *hc)
{
	char buf[1000];

	snprintf(buf, sizeof(buf),
		 " <address>%s httpd at %s port %d</address>\n"
		 "</div>\n"
		 "</body>\n"
		 "</html>\n", EXPOSED_SERVER_SOFTWARE, get_hostname(hc), (int)hc->hs->port);
	add_response(hc, buf);
}


static void defang(char *str, char *dfstr, int dfsize)
{
	char *cp1;
	char *cp2;

	for (cp1 = str, cp2 = dfstr; *cp1 != '\0' && cp2 - dfstr < dfsize - 8; ++cp1, ++cp2) {
		switch (*cp1) {
		case '<':
			*cp2++ = '&';
			*cp2++ = 'l';
			*cp2++ = 't';
			*cp2 = ';';
			break;

		case '>':
			*cp2++ = '&';
			*cp2++ = 'g';
			*cp2++ = 't';
			*cp2 = ';';
			break;

		case '&':
			*cp2++ = '&';
			*cp2++ = 'a';
			*cp2++ = 'm';
			*cp2++ = 'p';
			*cp2 = ';';
			break;

		case '"':
			*cp2++ = '&';
			*cp2++ = 'q';
			*cp2++ = 'u';
			*cp2++ = 'o';
			*cp2++ = 't';
			*cp2 = ';';
			break;

		case '\'':
			*cp2++ = '&';
			*cp2++ = '#';
			*cp2++ = '3';
			*cp2++ = '9';
			*cp2 = ';';
			break;

		case '?':
			*cp2++ = '&';
			*cp2++ = '#';
			*cp2++ = '6';
			*cp2++ = '3';
			*cp2 = ';';
			break;

		default:
			*cp2 = *cp1;
			break;
		}
	}
	*cp2 = '\0';
}


void httpd_send_err(struct http_conn *hc, int status, char *title, const char *extraheads, char *form, char *arg)
{
#ifdef ERR_DIR
	char filename[1000];

	/* Try virtual host, or server directory, error page. */
	if (hc->hostdir[0] != '\0') {
		snprintf(filename, sizeof(filename), "%s/%s/err%d.html", hc->hostdir, ERR_DIR, status);
		if (send_err_file(hc, status, title, extraheads, filename))
			return;
	}

	/* Try server-wide error page. */
	snprintf(filename, sizeof(filename), "%s/err%d.html", ERR_DIR, status);
	if (send_err_file(hc, status, title, extraheads, filename))
		return;

	/* Fall back on built-in error page. */
	send_response(hc, status, title, extraheads, form, arg);
#else
	send_response(hc, status, title, extraheads, form, arg);
#endif
}


#ifdef ERR_DIR
static int send_err_file(struct http_conn *hc, int status, char *title, const char *extraheads, char *filename)
{
	FILE *fp;
	char buf[1000];
	size_t r;

	fp = fopen(filename, "r");
	if (!fp)
		return 0;

	send_mime(hc, status, title, "", extraheads, "text/html; charset=%s", (off_t) - 1, (time_t)0);
	if (hc->method == METHOD_HEAD) {
		(void)fclose(fp);
		return 1;
	}

	for (;;) {
		r = fread(buf, 1, sizeof(buf) - 1, fp);
		if (r == 0)
			break;
		buf[r] = '\0';
		add_response(hc, buf);
	}
	(void)fclose(fp);

#ifdef ERR_APPEND_SERVER_INFO
	send_response_tail(hc);
#endif

	return 1;
}
#endif /* ERR_DIR */

#if defined(ACCESS_FILE) || defined(AUTH_FILE)
/*
** Open a .htaccess/.htpasswd style control file.  Returns an open fd,
** -1 when the file does not exist, or -2 when it exists but cannot be
** opened -- including a symlink with a missing target -- which callers
** must fail closed on.  Checking existence before opening would be a
** check/use race, hence open first and classify failures with lstat();
** the errno from open() alone cannot be trusted, e.g. EMFILE says
** nothing about whether the file exists.
*/
static int open_dotfile(char *path)
{
	struct stat sb;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		if (lstat(path, &sb) < 0)
			return -1;
		return -2;
	}

	return fd;
}
#endif

#ifdef ACCESS_FILE
/* Returns -1 == unauthorized, 0 == no access file, 1 = authorized. */
static int access_check(struct http_conn *hc, char *dir)
{
	int rc = 0;
	char *topdir, *tmp = NULL;

	if (!dir) {
		char *ptr;

		if (strstr(hc->expnfilename, ACCESS_FILE)) {
			syslog(LOG_NOTICE, "%.80s URL \"%.80s\" tried to retrieve access file",
			       httpd_client(hc), hc->encodedurl);
			httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);
			return -1;
		}

		tmp = strdup(hc->expnfilename);
		if (!tmp) {
			syslog(LOG_ERR, "out of memory in access code; "
			       "Denying access.");
			return -1;
		}

		ptr = strrchr(tmp, '/');
		if (!ptr)
			strcpy(tmp, ".");
		else
			*ptr = '\0';

		dir = tmp;
	}

	if (hc->hostdir[0] != '\0')
		topdir = hc->hostdir;
	else
		topdir = ".";

	if (!hc->hs->global_passwd) {
		char *path;
	local:
		path = find_htfile(topdir, dir, ACCESS_FILE);
		if (path) {
			rc = access_check2(hc, path);
			free(path);
		}

		if (tmp)
			free(tmp);

		return rc;
	}

	rc = access_check2(hc, topdir);
	if (!rc)
		goto local;
	if (tmp)
		free(tmp);

	return rc;
}

/* Returns -1 == unauthorized, 0 == no access file, 1 = authorized. */
static int access_check2(struct http_conn *hc, char *dir)
{
	struct in_addr ipv4_addr, ipv4_mask;
	FILE *fp;
	int fd;
	char line[500];
	char *addr, *addr1, *addr2, *mask;
	size_t l;

	/* Construct access filename. */
	httpd_realloc_str(&hc->accesspath, &hc->maxaccesspath, strlen(dir) + 1 + sizeof(ACCESS_FILE));
	snprintf(hc->accesspath, hc->maxaccesspath, "%s/%s", dir, ACCESS_FILE);

	/* Does this directory have an access file? */
	fd = open_dotfile(hc->accesspath);
	if (fd == -1) {
		/* Nope, let the request go through. */
		return 0;
	}

	fp = fd >= 0 ? fdopen(fd, "r") : NULL;
	if (!fp) {
		/* The file exists but we can't open it? Disallow access. */
		if (fd >= 0)
			close(fd);
		syslog(LOG_ERR, "%.80s access file %.80s could not be opened: %s",
		       httpd_client(hc), hc->accesspath, strerror(errno));

		httpd_send_err(hc, 403, err403title, "",
			       ERROR_FORM(err403form,
					  "The requested URL '%.80s' is protected by an access file. (2)"),
			       hc->encodedurl);
		return -1;
	}

	/* Read it. */
	while (fgets(line, sizeof(line), fp)) {
		struct in_addr client_addr;

		/* Nuke newline.  A line without one is cut short, or goes
		 * on, and what follows is then not a rule of its own.
		 */
		l = strlen(line);
		if (l > 0 && line[l - 1] == '\n')
			line[--l] = '\0';
		else if (l == 0 || !feof(fp))
			goto err;

		addr1 = strrchr(line, ' ');
		addr2 = strrchr(line, '\t');
		if (addr1 > addr2)
			addr = addr1;
		else
			addr = addr2;

		if (!addr) {
		err:
			(void)fclose(fp);
			syslog(LOG_ERR, "%.80s access file %.80s: invalid line: %s",
			       httpd_client(hc), hc->accesspath, line);
			httpd_send_err(hc, 403, err403title, "",
				       ERROR_FORM(err403form,
						  "The requested URL '%.80s' is protected by an access file. (1)"),
				       hc->encodedurl);
			return -1;
		}

		ipv4_mask.s_addr = 0xffffffff;
		mask = strchr(++addr, '/');
		if (mask) {
			*mask++ = '\0';
			if (!*mask)
				goto err;

			if (!strchr(mask, '.')) {
				char *end;
				long bits = strtol(mask, &end, 10);

				if (*end || bits < 0 || bits > 32)
					goto err;

				ipv4_mask.s_addr = bits ? htonl(0xffffffffu << (32 - bits)) : 0;
			} else {
				if (!inet_aton(mask, &ipv4_mask))
					goto err;
			}
		}

		if (!inet_aton(addr, &ipv4_addr))
			goto err;

		/*
		 * Use the pre-resolved address string rather than the raw
		 * sockaddr union: on dual-stack IPv6 sockets sin.sin_addr
		 * overlaps sin6_flowinfo (offset 4), not the actual address
		 * (offset 8).  httpd_ntoa() already strips the ::ffff: prefix
		 * from IPv4-mapped addresses, so inet_aton() gives the right
		 * IPv4 value.  Pure IPv6 clients won't match IPv4 rules.
		 */
		if (!inet_aton(hc->client.address, &client_addr))
			continue; /* IPv6 client, skip IPv4 rule */

		if ((client_addr.s_addr & ipv4_mask.s_addr) ==
		    (ipv4_addr.s_addr & ipv4_mask.s_addr)) {
			/* Yes. */
			switch (line[0]) {
			case 'd':
			case 'D':
				goto denied;

			case 'a':
			case 'A':
				(void)fclose(fp);
				return 1;

			default:
				goto err;
			}
		}
	}

denied:
	httpd_send_err(hc, 403, err403title, "",
		       ERROR_FORM(err403form, "The requested URL '%.80s' is protected by an address restriction."),
		       hc->encodedurl);
	(void)fclose(fp);

	return -1;
}
#endif /* ACCESS_FILE */

#ifdef AUTH_FILE
static void send_authenticate(struct http_conn *hc, char *realm)
{
	static char *header;
	static size_t maxheader = 0;
	static char headstr[] = "WWW-Authenticate: Basic realm=\"";

	httpd_realloc_str(&header, &maxheader, sizeof(headstr) + strlen(realm) + 3);
	snprintf(header, maxheader, "%s%s\"\r\n", headstr, realm);
	httpd_send_err(hc, 401, err401title, header, err401form, hc->encodedurl);
	/* If the request was a POST then there might still be data to be read,
	** so we need to do a lingering close.
	*/
	if (hc->method == METHOD_POST || hc->method == METHOD_PUT || hc->method == METHOD_PATCH)
		hc->should_linger = 1;
}


/* Returns -1 == unauthorized, 0 == no auth file, 1 = authorized. */
static int auth_check(struct http_conn *hc, char *dir)
{
	int rc = 0;
	char *topdir, *tmp = NULL;

	if (!dir) {
		char *ptr;

		if (strstr(hc->expnfilename, AUTH_FILE)) {
			syslog(LOG_NOTICE, "%.80s URL \"%.80s\" tried to retrieve auth file",
			       httpd_client(hc), hc->encodedurl);
			httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);
			return -1;
		}

		tmp = strdup(hc->expnfilename);
		if (!tmp) {
			syslog(LOG_ERR, "out of memory in authentication code; "
			       "Denying authorization.");
			return -1;
		}

		ptr = strrchr(tmp, '/');
		if (!ptr)
			strcpy(tmp, ".");
		else
			*ptr = '\0';

		dir = tmp;
	}

	if (hc->hostdir[0] != '\0')
		topdir = hc->hostdir;
	else
		topdir = ".";

	if (!hc->hs->global_passwd) {
		char *path;
	local:
		path = find_htfile(topdir, dir, AUTH_FILE);
		if (path) {
			rc = auth_check2(hc, path);
			free(path);
		}

		if (tmp)
			free(tmp);

		return rc;
	}

	rc = auth_check2(hc, topdir);
	if (!rc)
		goto local;
	if (tmp)
		free(tmp);

	return rc;
}


/* Returns -1 == unauthorized, 0 == no auth file, 1 = authorized. */
static int auth_check2(struct http_conn *hc, char *dir)
{
	char authinfo[550];
	char *authpass;
	int l;
	int fd;
	FILE *fp;
	char line[500];
	char other[500] = "";
	char *cryp;
	char *crypt_result;

	/* Construct auth filename. */
	httpd_realloc_str(&hc->authpath, &hc->maxauthpath, strlen(dir) + 1 + sizeof(AUTH_FILE));
	snprintf(hc->authpath, hc->maxauthpath, "%s/%s", dir, AUTH_FILE);

	/* Does this directory have an auth file? */
	fd = open_dotfile(hc->authpath);
	if (fd == -1)
		/* Nope, let the request go through. */
		return 0;
	if (fd < 0)
		goto denied;

	/* Does this request contain basic authorization info? */
	if (hc->authorization[0] == '\0' || strncmp(hc->authorization, "Basic ", 6) != 0) {
		/* Nope, return a 401 Unauthorized. */
		close(fd);
		send_authenticate(hc, dir);
		return -1;
	}

	/* Decode it. */
	l = b64_decode(&(hc->authorization[6]), (unsigned char *)authinfo, sizeof(authinfo) - 1);
	authinfo[l] = '\0';
	/* Split into user and password. */
	authpass = strchr(authinfo, ':');
	if (!authpass) {
		/* No colon?  Bogus auth info. */
		close(fd);
		send_authenticate(hc, dir);
		return -1;
	}
	*authpass++ = '\0';

	/* Open the password file for reading. */
	fp = fdopen(fd, "r");
	if (!fp)
		goto denied;

	/* Read it. */
	while (fgets(line, sizeof(line), fp)) {
		/* Nuke newline.  A line without one goes on, and what
		 * follows is not a user of its own.
		 */
		l = strlen(line);
		if (l > 0 && line[l - 1] == '\n') {
			line[l - 1] = '\0';
		} else if (!feof(fp)) {
			int c;

			while ((c = fgetc(fp)) != EOF && c != '\n')
				;
			continue;
		}

		/* Split into user and encrypted password. */
		cryp = strchr(line, ':');
		if (!cryp || line[0] == '#')
			continue;
		*cryp++ = '\0';
		strlcpy(other, cryp, sizeof(other));

		/* Is this the right user? */
		if (strcmp(line, authinfo) == 0) {
			/* Yes. */
			(void)fclose(fp);

			/* So is the password right? */
			crypt_result = crypt(authpass, cryp);
			if (crypt_result && strcmp(crypt_result, cryp) == 0) {
				/* Ok! */
				httpd_realloc_str(&hc->remoteuser, &hc->maxremoteuser, strlen(line) + 1);
				strcpy(hc->remoteuser, line);

				return 1;
			}

			/* No. */
			send_authenticate(hc, dir);
			return -1;
		}
	}

	/* Didn't find that user.  Access denied, after as much work as
	** for a user that is there, so the time it takes says nothing.
	*/
	(void)fclose(fp);
	if (other[0])
		(void)crypt(authpass, other);
	send_authenticate(hc, dir);

	return -1;

denied:
	/* The file exists but we can't open it?  Disallow access. */
	if (fd >= 0)
		close(fd);
	syslog(LOG_ERR, "%.80s auth file %.80s could not be opened: %s",
	       httpd_client(hc), hc->authpath, strerror(errno));
	httpd_send_err(hc, 403, err403title, "",
		       ERROR_FORM(err403form, "The requested URL '%s' is protected.\n"),
		       hc->encodedurl);
	return -1;
}

#endif /* AUTH_FILE */

/*
** Fill in $host, $request_uri and $args in the location of a redirect,
** also as ${host}.  Anything else is copied as it is, what the client
** sent is only ever text.
*/
static char *redirect_location(const char *fmt, const char *host, const char *uri, const char *args)
{
	const struct { const char *name, *val; } vars[] = {
		{ "host",        host },
		{ "request_uri", uri  },
		{ "args",        args },
	};
	size_t len = strlen(fmt) + 1, pos = 0, i;
	const char *ptr;
	char *loc;

	/* Each variable takes the place of its name, at least a $ long */
	for (ptr = fmt; (ptr = strchr(ptr, '$')); ptr++)
		len += strlen(host) + strlen(uri) + strlen(args);

	loc = malloc(len);
	if (!loc)
		return NULL;

	while (*fmt) {
		if (*fmt == '$') {
			int brace = fmt[1] == '{';

			ptr = fmt + 1 + brace;
			for (i = 0; i < NELEMS(vars); i++) {
				size_t n = strlen(vars[i].name);

				if (strncmp(ptr, vars[i].name, n))
					continue;
				if (brace ? ptr[n] != '}' : (isalnum((unsigned char)ptr[n]) || ptr[n] == '_'))
					continue;

				pos += strlcpy(&loc[pos], vars[i].val, len - pos);
				fmt  = ptr + n + brace;
				break;
			}
			if (i < NELEMS(vars))
				continue;
		}
		loc[pos++] = *fmt++;
	}
	loc[pos] = 0;

	return loc;
}

static int send_redirect(struct http_conn *hc, struct http_redir *redirect)
{
	char *ptr, *loc, *title, *form;
	char *args = "";
	size_t len;

	switch (redirect->code) {
	case 301:
		title = err301title;
		form  = err301form;
		break;
	case 302:
		title = err302title;
		form  = err302form;
		break;
	case 303:
		title = err303title;
		form  = err303form;
		break;
	case 307:
		title = err307title;
		form  = err307form;
		break;
	default:
		return 0;
	}

	ptr = strchr(hc->hdrhost, ':');
	if (ptr)
		*ptr = 0;

	ptr = strchr(hc->encodedurl, '?');
	if (ptr)
		args = ptr;

	{
		char uri[strcspn(hc->encodedurl, "?") + 1];

		strlcpy(uri, hc->encodedurl, sizeof(uri));
		loc = redirect_location(redirect->location, hc->hdrhost, uri, args);
	}
	if (!loc)
		return 0;

	len = strlen(loc) + 16;
	ptr = malloc(len);
	if (!ptr) {
		free(loc);
		return 0;
	}

	snprintf(ptr, len, "Location: %s\r\n", loc);
	syslog(LOG_DEBUG, "Redirect %d %s", redirect->code, ptr);
	send_response(hc, redirect->code, title, ptr, form, loc);
	free(ptr);
	free(loc);

	return 1;
}

int httpd_redirect(struct http_conn *hc)
{
	struct http_redir *redirect;

	LIST_FOREACH(redirect, hc->hs->redirect) {
		if (!match(redirect->pattern, hc->encodedurl))
			continue;

		/* If redirection fails we should drop the connection anyway */
		if (!send_redirect(hc, redirect))
			syslog(LOG_NOTICE, "Failed redirecting %s to %s, despite matching %s",
			       hc->encodedurl, redirect->location, redirect->pattern);
		return 1;
	}

	return 0;
}

/*
** Serve the files of this server from path, a directory in the web
** server root.  Like a virtual host directory, only selected by the
** server the request came in on instead of by its Host: header.
*/
int httpd_root_set(struct httpd *hs, const char *path)
{
	struct stat st;
	char *root;
	size_t len;

	if (!hs || !path) {
		errno = EINVAL;
		return -1;
	}

	root = strdup(path);
	if (!root)
		return -1;

	de_dotdot(root);
	len = strlen(root);
	while (len > 0 && root[len - 1] == '/')
		root[--len] = 0;

	if (len == 0 || !strcmp(root, ".")) {
		free(root);
		return 0;
	}

	if (!strcmp(root, "..") || (len > 3 && !strcmp(&root[len - 3], "/.."))) {
		errno = EINVAL;
		goto err;
	}

	if (stat(root, &st) < 0)
		goto err;
	if (!S_ISDIR(st.st_mode)) {
		errno = ENOTDIR;
		goto err;
	}

	/* File names are compared with root after symlinks are expanded */
	if (!hs->no_symlink_check) {
		char *rest, *cp = expand_symlinks(root, &rest, 0, 0);

		if (!cp || rest[0] != '\0' || strcmp(cp, root)) {
			errno = ELOOP;
			goto err;
		}
	}

	free(hs->root);
	hs->root = root;

	return 0;
err:
	free(root);
	return -1;
}

/*
** For each location match, rewrite the request to replace the leading
** match with the location path.  Similar to nginx.
*/
int httpd_location(struct http_conn *hc, char **url)
{
	struct http_location *loc;

	LIST_FOREACH(loc, hc->hs->location) {
		int rc;

		if (!loc->path)
			continue;

		rc = match(loc->pattern, hc->encodedurl);
		if (rc) {
			char *ptr = &hc->encodedurl[rc];
			size_t plen, len;

			plen = strlen(loc->path);
			len = strlen(ptr) + plen + 3;

			*url = malloc(len);
			if (!*url) {
				syslog(LOG_ERR, "Failed allocating temporary URL rewrite buffer: %s", strerror(errno));
				exit(1);
			}

			snprintf(*url, len, "%s%s%s%s", loc->path[0] != '/' ? "/" : "", loc->path,
				 *ptr != '/' && loc->path[plen - 1] != '/' ? "/" : "", ptr);
			syslog(LOG_DEBUG, "Location match %s -> URL rewrite %s", loc->pattern, *url);
			hc->location = loc->path;

			return 1;
		}
	}

	return 0;
}

static void send_dirredirect(struct http_conn *hc)
{
	static char *location;
	static char *header;
	static size_t maxlocation = 0, maxheader = 0;
	static char headstr[] = "Location: ";
	char *url = hc->encodedurl;

	/* More than one slash first is the name of a host, to a browser,
	** and it reads a backslash as one.  This is a path on our host.
	*/
	while (url[1] == '/' || url[1] == '\\')
		url++;
	*url = '/';

	if (hc->query[0] != '\0') {
		char *cp;

		cp = strchr(url, '?');
		if (cp)	/* should always find it */
			*cp = '\0';

		httpd_realloc_str(&location, &maxlocation, strlen(url) + 2 + strlen(hc->query));
		snprintf(location, maxlocation, "%s/?%s", url, hc->query);
	} else {
		httpd_realloc_str(&location, &maxlocation, strlen(url) + 1);
		snprintf(location, maxlocation, "%s/", url);
	}

	httpd_realloc_str(&header, &maxheader, sizeof(headstr) + strlen(location));
	snprintf(header, maxheader, "%s%s\r\n", headstr, location);
	send_response(hc, 302, err302title, header, err302form, location);
}


char *httpd_method_str(int method)
{
	switch (method) {
	case METHOD_GET:
		return "GET";

	case METHOD_HEAD:
		return "HEAD";

	case METHOD_POST:
		return "POST";

	case METHOD_PUT:
		return "PUT";

	case METHOD_DELETE:
		return "DELETE";

	case METHOD_CONNECT:
		return "CONNECT";

	case METHOD_OPTIONS:
		return "OPTIONS";

	case METHOD_TRACE:
		return "TRACE";

	case METHOD_PATCH:
		return "PATCH";

	default:
		return "UNKNOWN";
	}
}


static int hexit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;

	return 0;    /* shouldn't happen, we're guarded by isxdigit() */
}


/* Copies and decodes a string.  It's ok for from and to to be the
** same string.
*/
static void strdecode(char *to, char *from)
{
	for (; *from != '\0'; ++to, ++from) {
		if (from[0] == '%' && isxdigit(from[1]) && isxdigit(from[2])) {
			*to = hexit(from[1]) * 16 + hexit(from[2]);
			from += 2;
		} else {
			*to = *from;
		}
	}
	*to = '\0';
}


/* See issue #54 */
static int nul_in_path(const char *url)
{
	for (; *url != '\0' && *url != '?'; ++url) {
		if (url[0] == '%' && url[1] == '0' && url[2] == '0')
			return 1;
	}

	return 0;
}


#ifdef GENERATE_INDEXES
/* Copies and encodes a string. */
static void strencode(char *to, int tosize, char *from)
{
	int tolen;

	for (tolen = 0; *from != '\0' && tolen + 4 < tosize; ++from) {
		if (isalnum(*from) || strchr("/_.-~", *from)) {
			*to = *from;
			++to;
			++tolen;
		} else {
			sprintf(to, "%%%02x", (int)*from & 0xff);
			to += 3;
			tolen += 3;
		}
	}
	*to = '\0';
}
#endif /* GENERATE_INDEXES */


#ifdef TILDE_MAP_1
/* Map a ~username/whatever URL into <prefix>/username. */
static int tilde_map_1(struct http_conn *hc)
{
	static char *temp;
	static size_t maxtemp = 0;
	static char *prefix = TILDE_MAP_1;
	size_t len;

	httpd_realloc_str(&temp, &maxtemp, strlen(hc->expnfilename));
	strlcpy(temp, &hc->expnfilename[1], maxtemp);

	len = strlen(prefix) + 2 + maxtemp;
	httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, len);
	strlcpy(hc->expnfilename, prefix, hc->maxexpnfilename);
	if (prefix[0] != '\0')
		strlcat(hc->expnfilename, "/", hc->maxexpnfilename);
	strlcat(hc->expnfilename, temp, hc->maxexpnfilename);

	return 1;
}
#endif /* TILDE_MAP_1 */

#ifdef TILDE_MAP_2
/* Map a ~username/whatever URL into <user's homedir>/<postfix>. */
static int tilde_map_2(struct http_conn *hc)
{
	static char *temp;
	static size_t maxtemp = 0;
	static char *postfix = TILDE_MAP_2;
	struct passwd *pw;
	size_t len;
	char *rest;
	char *alt;
	char *cp;

	/* Get the username. */
	httpd_realloc_str(&temp, &maxtemp, strlen(hc->expnfilename));
	strlcpy(temp, &hc->expnfilename[1], maxtemp);

	cp = strchr(temp, '/');
	if (cp)
		*cp++ = '\0';
	else
		cp = "";

	/* Get the passwd entry. */
	pw = getpwnam(temp);
	if (!pw)
		return 0;

	/* Set up altdir. */
	len = strlen(pw->pw_dir) + 2 + strlen(postfix);
	httpd_realloc_str(&hc->altdir, &hc->maxaltdir, len);
	strlcpy(hc->altdir, pw->pw_dir, hc->maxaltdir);
	if (postfix[0] != '\0') {
		strlcat(hc->altdir, "/", hc->maxaltdir);
		strlcat(hc->altdir, postfix, hc->maxaltdir);
	}

	alt = expand_symlinks(hc->altdir, &rest, 0, 1);
	if (!alt || rest[0] != '\0')
		return 0;

	httpd_realloc_str(&hc->altdir, &hc->maxaltdir, strlen(alt) + 1);
	strlcpy(hc->altdir, alt, hc->maxaltdir);

	/* And the filename becomes altdir plus the post-~ part of the original. */
	len = strlen(hc->altdir) + 2 + strlen(cp);
	httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, len);
	snprintf(hc->expnfilename, hc->maxexpnfilename, "%s/%s", hc->altdir, cp);

	/* For this type of tilde mapping, we want to defeat vhost mapping. */
	hc->tildemapped = 1;

	return 1;
}
#endif /* TILDE_MAP_2 */


/*
 * Allow vhosts to share top-level icons/ and cgi-bin/
 */
static int is_vhost_shared(char *path)
{
	int i;
	char *shared[] = {
		"icons/",
		"cgi-bin/",
		NULL
	};

	if (!path || path[0] == 0)
		return 0;

	for (i = 0; shared[i]; i++) {
		if (!strncmp(path, shared[i], strlen(shared[i])))
			return 1;
	}

	return 0;
}


/* Prepend dir and a slash to str, in place. */
static void prepend_dir(char **str, size_t *max, const char *dir)
{
	size_t dlen = strlen(dir);
	size_t slen = strlen(*str);

	httpd_realloc_str(str, max, dlen + slen + 1);
	memmove(*str + dlen + 1, *str, slen + 1);
	memcpy(*str, dir, dlen);
	(*str)[dlen] = '/';
}

/* Check that file is dir, or a file in it. */
static int in_dir(const char *file, const char *dir)
{
	char *path = strdup(dir);
	size_t len;
	int rc;

	if (!path)
		return 0;

	de_dotdot(path);
	len = strlen(path);
	while (len > 0 && path[len - 1] == '/')
		len--;

	rc = len == 0 || (!strncmp(file, path, len) && (file[len] == '/' || file[len] == '\0'));
	free(path);

	return rc;
}

/* Virtual host mapping. */
static int vhost_map(struct http_conn *hc)
{
	sockaddr_t sa;
	socklen_t sz;
	char *cp1;
#ifdef VHOST_DIRLEVELS
	int i;
	char *cp2;
#endif

	/* Figure out the virtual hostname. */
	if (hc->reqhost[0] != '\0') {
		hc->hostname = hc->reqhost;
	} else if (hc->hdrhost[0] != '\0') {
		hc->hostname = hc->hdrhost;
	} else {
		sz = sizeof(sa);
		if (getsockname(hc->conn_fd, &sa.sa, &sz) < 0) {
			syslog(LOG_ERR, "getsockname: %s", strerror(errno));
			return 0;
		}
		hc->hostname = httpd_ntoa(&sa);
	}
	/* Pound it to lower case. */
	for (cp1 = hc->hostname; *cp1 != '\0'; ++cp1)
		if (isupper(*cp1))
			*cp1 = tolower(*cp1);

	if (hc->tildemapped)
		return 1;

	/* Figure out the host directory. */
#ifdef VHOST_DIRLEVELS
	httpd_realloc_str(&hc->hostdir, &hc->maxhostdir, strlen(hc->hostname) + 2 * VHOST_DIRLEVELS);
	if (strncmp(hc->hostname, "www.", 4) == 0)
		cp1 = &hc->hostname[4];
	else
		cp1 = hc->hostname;

	for (cp2 = hc->hostdir, i = 0; i < VHOST_DIRLEVELS; ++i) {
		/* Skip dots in the hostname.  If we don't, then we get vhost
		** directories in higher level of filestructure if dot gets
		** involved into path construction.  It's `while' used here instead
		** of `if' for it's possible to have a hostname formed with two
		** dots at the end of it.
		*/
		while (*cp1 == '.')
			++cp1;

		/* Copy a character from the hostname, or '_' if we ran out. */
		if (*cp1 != '\0')
			*cp2++ = *cp1++;
		else
			*cp2++ = '_';

		/* Copy a slash. */
		*cp2++ = '/';
	}
	strcpy(cp2, hc->hostname);
#else /* VHOST_DIRLEVELS */
	httpd_realloc_str(&hc->hostdir, &hc->maxhostdir, strlen(hc->hostname) + 2);
	strlcpy(hc->hostdir, hc->hostname, hc->maxhostdir);
#endif /* VHOST_DIRLEVELS */

	/* Skip any port number */
	cp1 = strrchr(hc->hostdir, ':');
	if (cp1)
		*cp1 = 0;

	/* Without a host directory the request would be for the server root */
	if (hc->hostdir[0] == '\0') {
		syslog(LOG_ERR, "%.80s no virtual host directory for '%.80s'", httpd_client(hc), hc->hostname);
		return 0;
	}

#ifndef VHOST_DIRLEVELS
	/* What the hosts share is not a host, its files are not pages */
	cp1 = hc->hostdir + strlen(hc->hostdir);
	strlcat(hc->hostdir, "/", hc->maxhostdir);
	if (is_vhost_shared(hc->hostdir)) {
		syslog(LOG_ERR, "%.80s shared directory as virtual host '%.80s'", httpd_client(hc), hc->hostname);
		return 0;
	}
	*cp1 = 0;
#endif

	return 1;
}


/* Expands all symlinks in the given filename, eliding ..'s and leading
** /'s.  Returns the expanded path (pointer to static string), or NULL
** on errors.  Also returns, in the string pointed to by trailer, any
** trailing parts of the path that don't exist.
**
** This is a fairly nice little routine.  It handles any size filenames
** without excessive mallocs.
*/
static char *expand_symlinks(char *path, char **trailer, int no_symlink_check, int tildemapped)
{
	static char *checked;
	static char *rest;
	char link[5000];
	static size_t maxchecked = 0, maxrest = 0;
	size_t checkedlen, restlen, prevcheckedlen, prevrestlen;
	ssize_t linklen;
	int nlinks, i;
	char *r;
	char *cp1;
	char *cp2;

	if (no_symlink_check) {
		/* If we are chrooted, we can actually skip the symlink-expansion,
		** since it's impossible to get out of the tree.  However, we still
		** need to do the pathinfo check, and the existing symlink expansion
		** code is a pretty reasonable way to do this.  So, what we do is
		** a single stat() of the whole filename - if it exists, then we
		** return it as is with nothing in trailer.  If it doesn't exist, we
		** fall through to the existing code.
		**
		** One side-effect of this is that users can't symlink to central
		** approved CGIs any more.  The workaround is to use the central
		** URL for the CGI instead of a local symlinked one.
		*/
		struct stat sb;

		if (stat(path, &sb) != -1) {
			checkedlen = strlen(path) + 1;
			httpd_realloc_str(&checked, &maxchecked, checkedlen);
			strlcpy(checked, path, maxchecked);

			/* Trim trailing slashes. */
			while (checkedlen && checked[checkedlen - 1] == '/') {
				checked[checkedlen - 1] = '\0';
				--checkedlen;
			}

			httpd_realloc_str(&rest, &maxrest, 0);
			rest[0] = '\0';
			*trailer = rest;

			return checked;
		}
	}

	/* Start out with nothing in checked and the whole filename in rest. */
	httpd_realloc_str(&checked, &maxchecked, 1);
	checked[0] = '\0';
	checkedlen = 0;
	restlen = strlen(path) + 1;
	httpd_realloc_str(&rest, &maxrest, restlen);
	memset(rest, 0, maxrest);
	strlcpy(rest, path, maxrest);
	if (!tildemapped) {
		/* Remove any leading slashes. */
		while (restlen && rest[0] == '/') {
			/* One more for '\0', one less for the eaten first */
			memmove(rest, &(rest[1]), strlen(rest));
			--restlen;
		}
	}
	r = rest;
	nlinks = 0;

	/* While there are still components to check... */
	while (restlen > 0) {
		/* Save current checkedlen in case we get a symlink.  Save current
		** restlen in case we get a non-existant component.
		*/
		prevcheckedlen = checkedlen;
		prevrestlen = restlen;

		/* Grab one component from r and transfer it to checked. */
		cp1 = strchr(r, '/');
		if (cp1) {
			i = cp1 - r;
			if (i == 0) {
				/* Special case for absolute paths. */
				httpd_realloc_str(&checked, &maxchecked, checkedlen + 1);
				strncpy(&checked[checkedlen], r, 1);
				checkedlen += 1;
			} else if (strncmp(r, "..", MAX(i, 2)) == 0) {
				/* Ignore ..'s that go above the start of the path. */
				if (checkedlen != 0) {
					cp2 = strrchr(checked, '/');
					if (!cp2)
						checkedlen = 0;
					else if (cp2 == checked)
						checkedlen = 1;
					else
						checkedlen = cp2 - checked;
				}
			} else {
				httpd_realloc_str(&checked, &maxchecked, checkedlen + 1 + i);
				if (checkedlen > 0 && checked[checkedlen - 1] != '/')
					checked[checkedlen++] = '/';
				strncpy(&checked[checkedlen], r, i);
				checkedlen += i;
			}
			checked[checkedlen] = '\0';
			r += i + 1;
			restlen -= i + 1;
		} else {
			/* No slashes remaining, r is all one component. */
			if (strcmp(r, "..") == 0) {
				/* Ignore ..'s that go above the start of the path. */
				if (checkedlen != 0) {
					cp2 = strrchr(checked, '/');
					if (!cp2)
						checkedlen = 0;
					else if (cp2 == checked)
						checkedlen = 1;
					else
						checkedlen = cp2 - checked;
					checked[checkedlen] = '\0';
				}
			} else {
				httpd_realloc_str(&checked, &maxchecked, checkedlen + 2 + restlen);
				if (checkedlen > 0 && checked[checkedlen - 1] != '/')
					strlcat(checked, "/", maxchecked);
				strlcat(checked, r, maxchecked);
				checkedlen = strlen(checked);
			}
			r += restlen;
			restlen = 0;
		}

		/* Try reading the current filename as a symlink */
		if (checked[0] == '\0')
			continue;

		linklen = readlink(checked, link, sizeof(link) - 1);
		if (linklen == -1) {
			if (errno == EINVAL)
				continue;	/* not a symlink */

			if (errno == EACCES || errno == ENOENT || errno == ENOTDIR) {
				/* That last component was bogus.  Restore and return. */
				*trailer = r - (prevrestlen - restlen);
				if (prevcheckedlen == 0)
					strcpy(checked, ".");
				else
					checked[prevcheckedlen] = '\0';
				return checked;
			}

			syslog(LOG_ERR, "readlink %s: %s", checked, strerror(errno));
			return NULL;
		}

		++nlinks;
		if (nlinks > MAX_LINKS) {
			syslog(LOG_ERR, "too many symlinks in %s", path);
			return NULL;
		}

		link[linklen] = '\0';
		if (link[linklen - 1] == '/')
			link[--linklen] = '\0';	/* trim trailing slash */

		/* Insert the link contents in front of the rest of the filename. */
		if (restlen != 0) {
			memmove(rest, r, strlen(r) + 1);
			httpd_realloc_str(&rest, &maxrest, restlen + linklen + 1);
			for (i = restlen; i >= 0; --i)
				rest[i + linklen + 1] = rest[i];
			memmove(rest, link, strlen(link) + 1);
			rest[linklen] = '/';
			restlen += linklen + 1;
			r = rest;
		} else {
			/* There's nothing left in the filename, so the link contents
			** becomes the rest.
			*/
			httpd_realloc_str(&rest, &maxrest, linklen);
			memmove(rest, link, strlen(link) + 1);
			restlen = linklen;
			r = rest;
		}

		if (rest[0] == '/') {
			/* There must have been an absolute symlink - zero out checked. */
			checked[0] = '\0';
			checkedlen = 0;
		} else {
			/* Re-check this component. */
			checkedlen = prevcheckedlen;
			checked[checkedlen] = '\0';
		}
	}

	*trailer = r;
	if (checked[0] == '\0')
		strcpy(checked, ".");

	return checked;
}


void httpd_close_conn(struct http_conn *hc, struct timeval *now)
{
	if (hc->file_fd >= 0) {
		close(hc->file_fd);
		hc->file_fd = -1;
	}

	if (hc->file_address) {
		mmc_unmap(hc->file_address, &(hc->sb), now);
		hc->file_address = NULL;
	}

	if (hc->conn_fd >= 0) {
		httpd_ssl_close(hc);
		(void)close(hc->conn_fd);
		hc->conn_fd = -1;
	}
}


void httpd_destroy_conn(struct http_conn *hc)
{
	if (hc->initialized) {
		free(hc->read_buf);
		free(hc->decodedurl);
		free(hc->origfilename);
		free(hc->indexname);
		free(hc->expnfilename);
		free(hc->encodings);
		free(hc->pathinfo);
		free(hc->query);
		free(hc->accept);
		free(hc->accepte);
		free(hc->forwarded);
		free(hc->reqhost);
		free(hc->hostdir);
		free(hc->remoteuser);
		free(hc->response);
#ifdef TILDE_MAP_2
		free(hc->altdir);
#endif
#ifdef ACCESS_FILE
		free(hc->accesspath);
#endif
#ifdef AUTH_FILE
		free(hc->authpath);
#endif
		hc->initialized = 0;
	}
}

void httpd_init_conn_mem(struct http_conn *hc)
{
	if (hc->initialized)
		return;

	hc->read_size = 0;
	httpd_realloc_str(&hc->read_buf, &hc->read_size, 16384);
	hc->maxdecodedurl = hc->maxorigfilename =  hc->maxindexname =
		hc->maxexpnfilename = hc->maxencodings = hc->maxpathinfo = hc->maxquery = hc->maxaccept =
		hc->maxaccepte = hc->maxreqhost = hc->maxhostdir = hc->maxremoteuser = hc->maxresponse = hc->maxforwarded = 0;

	httpd_realloc_str(&hc->decodedurl, &hc->maxdecodedurl, 1);
	httpd_realloc_str(&hc->origfilename, &hc->maxorigfilename, 1);
	httpd_realloc_str(&hc->indexname,  &hc->maxindexname, 1);
	httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, 0);
	httpd_realloc_str(&hc->encodings, &hc->maxencodings, 1);
	httpd_realloc_str(&hc->pathinfo, &hc->maxpathinfo, 0);
	httpd_realloc_str(&hc->query, &hc->maxquery, 0);
	httpd_realloc_str(&hc->accept, &hc->maxaccept, 0);
	httpd_realloc_str(&hc->accepte, &hc->maxaccepte, 0);
	httpd_realloc_str(&hc->forwarded, &hc->maxforwarded, 0);
	httpd_realloc_str(&hc->reqhost, &hc->maxreqhost, 0);
	httpd_realloc_str(&hc->hostdir, &hc->maxhostdir, 0);
	httpd_realloc_str(&hc->remoteuser, &hc->maxremoteuser, 0);
	httpd_realloc_str(&hc->response, &hc->maxresponse, 0);

#ifdef TILDE_MAP_2
	hc->maxaltdir = 0;
	httpd_realloc_str(&hc->altdir, &hc->maxaltdir, 0);
#endif

#ifdef ACCESS_FILE
	hc->maxaccesspath = 0;
	httpd_realloc_str(&hc->accesspath, &hc->maxaccesspath, 0);
#endif
#ifdef AUTH_FILE
	hc->maxauthpath = 0;
	httpd_realloc_str(&hc->authpath, &hc->maxauthpath, 0);
#endif

	hc->initialized = 1;
}


void httpd_init_conn_content(struct http_conn *hc)
{
	hc->skip_redirect = 0;
	hc->location = NULL;
	hc->read_idx = 0;
	hc->checked_idx = 0;
	hc->checked_state = CHST_FIRSTWORD;
	hc->method = METHOD_UNKNOWN;
	hc->status = 0;
	hc->bytes_to_send = 0;
	hc->bytes_sent = 0;
	hc->encodedurl = "";
	hc->decodedurl[0] = '\0';
	hc->protocol = "UNKNOWN";
	hc->origfilename[0] = '\0';
	hc->expnfilename[0] = '\0';
	hc->encodings[0] = '\0';
	hc->pathinfo[0] = '\0';
	hc->query[0] = '\0';
	hc->referer = "";
	hc->useragent = "";
	hc->forwarded[0] = '\0';
	/* A kept connection still has the client of its last request */
	strlcpy(hc->client.address, httpd_ntoa(&hc->client), sizeof(hc->client.address));
	hc->accept[0] = '\0';
	hc->accepte[0] = '\0';
	hc->acceptl = "";
	hc->cookie = "";
	hc->contenttype = "";
	hc->reqhost[0] = '\0';
	hc->hdrhost = "";
	hc->hostdir[0] = '\0';
	hc->authorization = "";
	hc->remoteuser[0] = '\0';
	hc->response[0] = '\0';
#ifdef TILDE_MAP_2
	hc->altdir[0] = '\0';
#endif
	hc->responselen = 0;
	hc->if_modified_since = (time_t)-1;
	hc->range_if = (time_t)-1;
	hc->contentlength = 0;
	hc->type = "";
	hc->hostname = NULL;
	hc->mime_flag = 1;
	hc->one_one = 0;
	hc->got_range = 0;
	hc->tildemapped = 0;
	hc->first_byte_index = 0;
	hc->last_byte_index = -1;
	hc->keep_alive = 0;
	hc->do_keep_alive = 0;
	hc->should_linger = 0;
	hc->file_address = NULL;
	hc->file_fd = -1;
	hc->compression_type = COMPRESSION_NONE;
}


int httpd_get_conn(struct httpd *hs, int listen_fd, struct http_conn *hc)
{
	sockaddr_t sa;
	socklen_t sz;
	char *address;

	httpd_init_conn_mem(hc);

	/* Accept the new connection. */
	sz = sizeof(sa);
#ifdef HAVE_ACCEPT4
	hc->conn_fd = accept4(listen_fd, &sa.sa, &sz, SOCK_CLOEXEC);
#else
	hc->conn_fd = accept(listen_fd, &sa.sa, &sz);
#endif
	if (hc->conn_fd < 0) {
		if (errno == EWOULDBLOCK)
			return GC_NO_MORE;

		syslog(LOG_ERR, "accept: %s", strerror(errno));
		return GC_FAIL;
	}

	if (!sockaddr_check(&sa)) {
		syslog(LOG_ERR, "unknown sockaddr family");
		goto error;
	}

#ifndef HAVE_ACCEPT4
	if (-1 == set_cloexec(hc->conn_fd))
		syslog(LOG_ERR, "failed setting CLOEXEC on client socket: %s",
		       strerror(errno));
#endif

	SETSOCKOPT(hc->conn_fd, IPPROTO_TCP, TCP_NODELAY);

	hc->hs = hs;
	memset(&hc->client, 0, sizeof(hc->client));
	memcpy(&hc->client, &sa, sizeof(sa));

	/*
	 * Slightly ugly workaround to handle X-Forwarded-For better for IPv6
	 * Idea from https://blog.steve.fi/IPv6_and_thttpd.html
	 */
	address = httpd_ntoa(&hc->client);
	memset(hc->client.address, 0, sizeof(hc->client.address));
	strlcpy(hc->client.address, address, sizeof(hc->client.address));

	if (httpd_ssl_open(hc))
		goto error;
	httpd_init_conn_content(hc);

	return GC_OK;
error:
//	httpd_ssl_log_errors();
	(void)close(hc->conn_fd);
	hc->conn_fd = -1;

	return GC_FAIL;
}


/* Checks hc->read_buf to see whether a complete request has been read so far;
** either the first line has two words (an HTTP/0.9 request), or the first
** line has three words and there's a blank line present.
**
** hc->read_idx is how much has been read in; hc->checked_idx is how much we
** have checked so far; and hc->checked_state is the current state of the
** finite state machine.
*/
int httpd_got_request(struct http_conn *hc)
{
	char c;

	for (; hc->checked_idx < hc->read_idx; ++hc->checked_idx) {
		c = hc->read_buf[hc->checked_idx];
		switch (hc->checked_state) {
		case CHST_FIRSTWORD:
			switch (c) {
			case ' ':
			case '\t':
				hc->checked_state = CHST_FIRSTWS;
				break;

			case '\n':
			case '\r':
				hc->checked_state = CHST_BOGUS;
				return GR_BAD_REQUEST;
			}
			break;

		case CHST_FIRSTWS:
			switch (c) {
			case ' ':
			case '\t':
				break;

			case '\n':
			case '\r':
				hc->checked_state = CHST_BOGUS;
				return GR_BAD_REQUEST;

			default:
				hc->checked_state = CHST_SECONDWORD;
				break;
			}
			break;

		case CHST_SECONDWORD:
			switch (c) {
			case ' ':
			case '\t':
				hc->checked_state = CHST_SECONDWS;
				break;

			case '\n':
			case '\r':
				/* The first line has only two words - an HTTP/0.9 request. */
				return GR_GOT_REQUEST;
			}
			break;

		case CHST_SECONDWS:
			switch (c) {
			case ' ':
			case '\t':
				break;

			case '\n':
			case '\r':
				hc->checked_state = CHST_BOGUS;
				return GR_BAD_REQUEST;

			default:
				hc->checked_state = CHST_THIRDWORD;
				break;
			}
			break;

		case CHST_THIRDWORD:
			switch (c) {
			case ' ':
			case '\t':
				hc->checked_state = CHST_THIRDWS;
				break;

			case '\n':
				hc->checked_state = CHST_LF;
				break;

			case '\r':
				hc->checked_state = CHST_CR;
				break;
			}
			break;

		case CHST_THIRDWS:
			switch (c) {
			case ' ':
			case '\t':
				break;

			case '\n':
				hc->checked_state = CHST_LF;
				break;

			case '\r':
				hc->checked_state = CHST_CR;
				break;

			default:
				hc->checked_state = CHST_BOGUS;
				return GR_BAD_REQUEST;
			}
			break;

		case CHST_LINE:
			switch (c) {
			case '\n':
				hc->checked_state = CHST_LF;
				break;

			case '\r':
				hc->checked_state = CHST_CR;
				break;
			}
			break;

		case CHST_LF:
			switch (c) {
			case '\n':
				/* Two newlines in a row - a blank line - end of request. */
				return GR_GOT_REQUEST;

			case '\r':
				hc->checked_state = CHST_CR;
				break;

			default:
				hc->checked_state = CHST_LINE;
				break;
			}
			break;

		case CHST_CR:
			switch (c) {
			case '\n':
				hc->checked_state = CHST_CRLF;
				break;

			case '\r':
				/* Two returns in a row - end of request. */
				return GR_GOT_REQUEST;

			default:
				hc->checked_state = CHST_LINE;
				break;
			}
			break;

		case CHST_CRLF:
			switch (c) {
			case '\n':
				/* Two newlines in a row - end of request. */
				return GR_GOT_REQUEST;

			case '\r':
				hc->checked_state = CHST_CRLFCR;
				break;

			default:
				hc->checked_state = CHST_LINE;
				break;
			}
			break;

		case CHST_CRLFCR:
			switch (c) {
			case '\n':
			case '\r':
				/* Two CRLFs or two CRs in a row - end of request. */
				return GR_GOT_REQUEST;

			default:
				hc->checked_state = CHST_LINE;
				break;
			}
			break;

		case CHST_BOGUS:
			return GR_BAD_REQUEST;
		}
	}

	return GR_NO_REQUEST;
}


/* Proxies that we take the word of, for who their client is */
struct trusted {
	struct trusted *next;
	int             family;
	unsigned char   addr[16];
	int             bits;
};

static struct trusted *trusted_proxies;

/* Address as bytes, IPv4-mapped IPv6 as IPv4.  Returns the length, or 0. */
static int addr_bytes(const char *str, int *family, unsigned char addr[16])
{
	if (inet_pton(AF_INET, str, addr) == 1) {
		*family = AF_INET;
		return 4;
	}

	if (inet_pton(AF_INET6, str, addr) != 1)
		return 0;

	if (IN6_IS_ADDR_V4MAPPED((struct in6_addr *)addr)) {
		memmove(addr, &addr[12], 4);
		*family = AF_INET;
		return 4;
	}
	*family = AF_INET6;

	return 16;
}

/* Trust a proxy, or a network of them, given as ADDRESS[/LEN] */
int httpd_trust_proxy(const char *spec)
{
	struct trusted t = { 0 }, *tp;
	char buf[80], *len;

	if (strlcpy(buf, spec, sizeof(buf)) >= sizeof(buf))
		return -1;

	len = strchr(buf, '/');
	if (len)
		*len++ = 0;

	t.bits = addr_bytes(buf, &t.family, t.addr) * 8;
	if (!t.bits)
		return -1;

	if (len) {
		char *end;
		long val = strtol(len, &end, 10);

		if (!*len || *end || val < 0 || val > t.bits)
			return -1;
		t.bits = val;
	}

	tp = malloc(sizeof(*tp));
	if (!tp)
		return -1;

	*tp = t;
	tp->next = trusted_proxies;
	trusted_proxies = tp;

	return 0;
}

static int is_trusted(int family, const unsigned char *addr)
{
	struct trusted *tp;

	for (tp = trusted_proxies; tp; tp = tp->next) {
		int bytes = tp->bits / 8;
		int rem   = tp->bits % 8;

		if (tp->family != family || memcmp(tp->addr, addr, bytes))
			continue;

		if (!rem || !((tp->addr[bytes] ^ addr[bytes]) >> (8 - rem)))
			return 1;
	}

	return 0;
}

/*
** The client is whoever connected to us.  Only when that is a proxy we
** trust is it the one the proxy says it forwards for.  X-Forwarded-For
** lists the client first and then each proxy on the way.  Anyone can
** write the start of that list, so read it from the end and stop at the
** first address that is not a proxy of ours.
*/
static void forwarded_client(struct http_conn *hc)
{
	const char *list = hc->forwarded;
	const char *end = list + strlen(list);
	unsigned char addr[16];
	int family;

	if (!trusted_proxies || !addr_bytes(hc->client.address, &family, addr))
		return;

	while (end > list && is_trusted(family, addr)) {
		const char *start = end, *tok;
		char buf[80];
		size_t len;

		while (start > list && start[-1] != ',')
			start--;

		tok = start + strspn(start, " \t");
		len = strcspn(tok, ", \t");
		if (len >= sizeof(buf))
			break;
		memcpy(buf, tok, len);
		buf[len] = 0;

		if (!addr_bytes(buf, &family, addr))
			break;

		strlcpy(hc->client.address, buf, sizeof(hc->client.address));
		end = start > list ? start - 1 : list;
	}
}

/*
** The access and password files that go for a path which is not a file
** of ours: one that does not exist, or one for a backend.  They are the
** ones of the nearest directory in the path that does exist.  Returns
** -1 when the reply is a refusal, already made.
*/
static int dir_check(struct http_conn *hc)
{
	struct stat st;
	char *dir, *ptr;
	int rc = 0;

	dir = strdup(hc->expnfilename[0] ? hc->expnfilename : ".");
	if (!dir) {
		httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
		return -1;
	}
	while (stat(dir, &st) || !S_ISDIR(st.st_mode)) {
		ptr = strrchr(dir, '/');
		if (!ptr) {
			strcpy(dir, ".");
			break;
		}
		*ptr = 0;
	}

#ifdef ACCESS_FILE
	rc = access_check(hc, dir);
#endif
#ifdef AUTH_FILE
	if (rc != -1)
		rc = auth_check(hc, dir);
#endif
	free(dir);

	return rc == -1 ? -1 : 0;
}

/*
** What is in a directory is not for everyone to find out, so a file is
** only said to be missing to those who may look.
*/
static int not_found(struct http_conn *hc)
{
	if (!dir_check(hc))
		httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);

	return -1;
}

/*
** What goes to a backend is behind the same access and password files
** as a file with that path would be, from the directory nearest to it
** that exists and up.  Returns -1 when the reply is a refusal, already
** made, and also for a path the backend may read as another, one with
** a .. in it, however it is written.
*/
int httpd_proxy_access(struct http_conn *hc)
{
	const char *cp = hc->encodedurl;
	int dots = 0, other = 0;

	for (;;) {
		int c = (unsigned char)*cp++;

		if (c == '?')
			c = 0;
		if (c == '%' && isxdigit((unsigned char)cp[0]) && isxdigit((unsigned char)cp[1])) {
			c = hexit(cp[0]) * 16 + hexit(cp[1]);
			cp += 2;
		}

		if (c == '/' || c == '\\' || c == 0) {
			if (dots == 2 && !other) {
				hc->do_keep_alive = 0;
				httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "11");
				return -1;
			}
			if (c == 0)
				break;
			dots = other = 0;
		} else if (c == '.') {
			dots++;
		} else {
			other = 1;
		}
	}

	return dir_check(hc);
}

/* The name of a host, and its port, are made up of few characters.
** We show it in pages, look it up as a directory, and pass it on.
*/
static int bad_host(const char *host)
{
	if (host[0] == '.' || host[0] == ':')
		return 1;

	return host[strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:[]%")] != '\0';
}

int httpd_parse_request(struct http_conn *hc)
{
	size_t len;
	char *buf;
	char *method_str;
	char *url, *url_proto;
	char *protocol;
	char *reqhost;
	char *eol;
	char *cp;
	char *pi;
	int got_length = 0;
	int keep = 0;

	hc->checked_idx = 0;	/* reset */
	method_str = bufgets(hc);
	url = strpbrk(method_str, " \t\n\r");
	if (!url) {
		httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "1");
		return -1;
	}

	*url++ = '\0';
	url += strspn(url, " \t\n\r");

	protocol = strpbrk(url, " \t\n\r");
	if (!protocol) {
		protocol = "HTTP/0.9";
		hc->mime_flag = 0;
	} else {
		*protocol++ = '\0';
		protocol += strspn(protocol, " \t\n\r");
		if (*protocol != '\0') {
			eol = strpbrk(protocol, " \t\n\r");
			if (eol)
				*eol = '\0';

			if (strcasecmp(protocol, "HTTP/1.0") != 0)
				hc->one_one = 1;
		}
	}
	hc->protocol = protocol;

	if (hc->ssl)
		url_proto = "https://";
	else
		url_proto = "http://";

	/* Check for HTTP/1.1 absolute URL. */
	if (strncasecmp(url, url_proto, strlen(url_proto)) == 0) {
		if (!hc->one_one) {
			httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "2");
			return -1;
		}

		reqhost = url + strlen(url_proto);
		url = strchr(reqhost, '/');
		if (!url) {
			httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "3");
			return -1;
		}
		*url = '\0';

		if (bad_host(reqhost)) {
			httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "4");
			return -1;
		}

		httpd_realloc_str(&hc->reqhost, &hc->maxreqhost, strlen(reqhost));
		strlcpy(hc->reqhost, reqhost, hc->maxreqhost);
		*url = '/';
	}

	if (*url != '/') {
		httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "5");
		return -1;
	}

	if (strcasecmp(method_str, httpd_method_str(METHOD_GET)) == 0)
		hc->method = METHOD_GET;
	else if (strcasecmp(method_str, httpd_method_str(METHOD_HEAD)) == 0)
		hc->method = METHOD_HEAD;
	else if (strcasecmp(method_str, httpd_method_str(METHOD_POST)) == 0)
		hc->method = METHOD_POST;
	else if (strcasecmp(method_str, httpd_method_str(METHOD_PUT)) == 0)
		hc->method = METHOD_PUT;
	else if (strcasecmp(method_str, httpd_method_str(METHOD_DELETE)) == 0)
		hc->method = METHOD_DELETE;
	else if (strcasecmp(method_str, httpd_method_str(METHOD_CONNECT)) == 0)
		hc->method = METHOD_CONNECT;
	else if (strcasecmp(method_str, httpd_method_str(METHOD_OPTIONS)) == 0)
		hc->method = METHOD_OPTIONS;
	else if (strcasecmp(method_str, httpd_method_str(METHOD_TRACE)) == 0)
		hc->method = METHOD_TRACE;
	else if (strcasecmp(method_str, httpd_method_str(METHOD_PATCH)) == 0)
		hc->method = METHOD_PATCH;
	else {
		httpd_send_err(hc, 501, err501title, "", err501form, method_str);
		return -1;
	}

	if (nul_in_path(url)) {
		httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "9");
		return -1;
	}

	hc->encodedurl = url;
	if (httpd_location(hc, &cp)) {
		hc->skip_redirect = 1;

		httpd_realloc_str(&hc->decodedurl, &hc->maxdecodedurl, strlen(cp) + 1);
		strdecode(hc->decodedurl, cp);

		free(cp);
	} else {
		httpd_realloc_str(&hc->decodedurl, &hc->maxdecodedurl, strlen(hc->encodedurl) + 1);
		strdecode(hc->decodedurl, hc->encodedurl);
	}

	httpd_realloc_str(&hc->origfilename, &hc->maxorigfilename, strlen(hc->decodedurl));
	strlcpy(hc->origfilename, &hc->decodedurl[1], hc->maxorigfilename);
	/* Special case for top-level URL. */
	if (hc->origfilename[0] == '\0')
		strcpy(hc->origfilename, ".");

	/* Extract query string from encoded URL. */
	cp = strchr(hc->encodedurl, '?');
	if (cp) {
		++cp;
		httpd_realloc_str(&hc->query, &hc->maxquery, strlen(cp) + 1);
		strlcpy(hc->query, cp, hc->maxquery);
		/* Remove query from (decoded) origfilename. */
		cp = strchr(hc->origfilename, '?');
		if (cp)
			*cp = '\0';
	}

	de_dotdot(hc->origfilename);
	if (hc->origfilename[0] == '/' ||
	    (hc->origfilename[0] == '.' && hc->origfilename[1] == '.' &&
	     (hc->origfilename[2] == '\0' || hc->origfilename[2] == '/'))) {
		httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "6");
		return -1;
	}

	/* A location only gives access to its own path */
	if (hc->location && !in_dir(hc->origfilename, hc->location)) {
		httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "10");
		return -1;
	}

	if (hc->mime_flag) {
		/* Read the MIME headers. */
		while ((buf = bufgets(hc))) {
			if (buf[0] == '\0')
				break;

			if (strncasecmp(buf, "Referer:", 8) == 0) {
				cp = &buf[8];
				cp += strspn(cp, " \t");
				hc->referer = cp;
			} else if (strncasecmp(buf, "User-Agent:", 11) == 0) {
				cp = &buf[11];
				cp += strspn(cp, " \t");
				hc->useragent = cp;
			} else if (strncasecmp(buf, "Host:", 5) == 0) {
				cp = &buf[5];
				cp += strspn(cp, " \t");
				cp[strcspn(cp, " \t")] = '\0';
				hc->hdrhost = cp;
				if (bad_host(hc->hdrhost)) {
					httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "7");
					return -1;
				}
			} else if (strncasecmp(buf, "Accept:", 7) == 0) {
				cp = &buf[7];
				cp += strspn(cp, " \t");
				if (hc->accept[0] != '\0') {
					if (strlen(hc->accept) > 5000) {
						syslog(LOG_ERR, "%.80s way too much Accept: data", httpd_client(hc));
						continue;
					}
					len = strlen(hc->accept) + 2 + strlen(cp);
					httpd_realloc_str(&hc->accept, &hc->maxaccept, len);
					strlcat(hc->accept, ", ", hc->maxaccept);
				} else
					httpd_realloc_str(&hc->accept, &hc->maxaccept, strlen(cp) + 1);
				strlcat(hc->accept, cp, hc->maxaccept);
			} else if (strncasecmp(buf, "Accept-Encoding:", 16) == 0) {
				cp = &buf[16];
				cp += strspn(cp, " \t");
				if (hc->accepte[0] != '\0') {
					if (strlen(hc->accepte) > 5000) {
						syslog(LOG_ERR, "%.80s way too much Accept-Encoding: data",
						       httpd_client(hc));
						continue;
					}
					len = strlen(hc->accepte) + 2 + strlen(cp);
					httpd_realloc_str(&hc->accepte, &hc->maxaccepte, len);
					strlcat(hc->accepte, ", ", hc->maxaccepte);
				} else {
					httpd_realloc_str(&hc->accepte, &hc->maxaccepte, strlen(cp) + 1);
				}
				strlcpy(hc->accepte, cp, hc->maxaccepte);
			} else if (strncasecmp(buf, "Accept-Language:", 16) == 0) {
				cp = &buf[16];
				cp += strspn(cp, " \t");
				hc->acceptl = cp;
			} else if (strncasecmp(buf, "If-Modified-Since:", 18) == 0) {
				cp = &buf[18];
				hc->if_modified_since = tdate_parse(cp);
				if (hc->if_modified_since == (time_t)-1)
					syslog(LOG_DEBUG, "unparsable time: %s", cp);
			} else if (strncasecmp(buf, "Cookie:", 7) == 0) {
				cp = &buf[7];
				cp += strspn(cp, " \t");
				hc->cookie = cp;
			} else if (strncasecmp(buf, "Range:", 6) == 0) {
				/* Only support %d- and %d-%d, not %d-%d,%d-%d or -%d. */
				if (!strchr(buf, ',')) {
					char *cp_dash;

					cp = strpbrk(buf, "=");
					if (cp) {
						cp_dash = strchr(cp + 1, '-');
						if (cp_dash && cp_dash != cp + 1) {
							*cp_dash = '\0';
							hc->got_range = 1;
							hc->first_byte_index = atoll(cp + 1);
							if (hc->first_byte_index < 0)
								hc->first_byte_index = 0;
							if (isdigit((int)cp_dash[1])) {
								hc->last_byte_index = atoll(cp_dash + 1);
								if (hc->last_byte_index < 0)
									hc->last_byte_index = -1;
							}
						}
					}
				}
			} else if (strncasecmp(buf, "Range-If:", 9) == 0 || strncasecmp(buf, "If-Range:", 9) == 0) {
				cp = &buf[9];
				hc->range_if = tdate_parse(cp);
				if (hc->range_if == (time_t)-1)
					syslog(LOG_DEBUG, "unparsable time: %s", cp);
			} else if (strncasecmp(buf, "Content-Type:", 13) == 0) {
				cp = &buf[13];
				cp += strspn(cp, " \t");
				hc->contenttype = cp;
			} else if (strncasecmp(buf, "Content-Length:", 15) == 0) {
				unsigned long long val;
				char *end;

				/* A length we and the next in line may read differently is no length */
				cp = &buf[15];
				cp += strspn(cp, " \t");
				errno = 0;
				val = strtoull(cp, &end, 10);
				end += strspn(end, " \t");
				if (!isdigit((unsigned char)*cp) || *end || errno || val > SSIZE_MAX ||
				    (got_length && val != hc->contentlength)) {
					httpd_send_err(hc, 400, httpd_err400title, "",
						       httpd_err400form, "Content-Length");
					return -1;
				}
				hc->contentlength = val;
				got_length = 1;
			} else if (strncasecmp(buf, "Transfer-Encoding:", 18) == 0) {
				/* Only a body with a length is understood here */
				httpd_send_err(hc, 400, httpd_err400title, "",
					       httpd_err400form, "Transfer-Encoding");
				return -1;
			} else if (strncasecmp(buf, "Authorization:", 14) == 0) {
				cp = &buf[14];
				cp += strspn(cp, " \t");
				hc->authorization = cp;
			} else if (strncasecmp(buf, "Connection:", 11) == 0) {
				cp = &buf[11];
				cp += strspn(cp, " \t");
				if (strcasecmp(cp, "keep-alive") == 0) {
					hc->keep_alive = 1;     /* Client signaling */
					keep = 10; /* Our intention, which might change later */
				}
			} else if (strncasecmp(buf, "X-Forwarded-For:", 16) == 0) {
				/* A proxy may add a header of its own, they all make one list */
				cp = &buf[16];
				cp += strspn(cp, " \t");
				len = strlen(hc->forwarded) + 2 + strlen(cp);
				if (len > 5000) {
					httpd_send_err(hc, 400, httpd_err400title, "",
						       httpd_err400form, "X-Forwarded-For");
					return -1;
				}
				/* The buffer has room for the NUL after its length */
				httpd_realloc_str(&hc->forwarded, &hc->maxforwarded, len);
				if (hc->forwarded[0] != '\0')
					strlcat(hc->forwarded, ", ", hc->maxforwarded + 1);
				strlcat(hc->forwarded, cp, hc->maxforwarded + 1);
			}
#ifdef LOG_UNKNOWN_HEADERS
			else if (strncasecmp(buf, "Accept-Charset:", 15)   == 0 ||
				 strncasecmp(buf, "Accept-Language:", 16)  == 0 ||
				 strncasecmp(buf, "Agent:", 6)             == 0 ||
				 strncasecmp(buf, "Cache-Control:", 14)    == 0 ||
				 strncasecmp(buf, "Cache-Info:", 11)       == 0 ||
				 strncasecmp(buf, "Charge-To:", 10)        == 0 ||
				 strncasecmp(buf, "Client-IP:", 10)        == 0 ||
				 strncasecmp(buf, "Date:", 5)              == 0 ||
				 strncasecmp(buf, "Extension:", 10)        == 0 ||
				 strncasecmp(buf, "Forwarded:", 10)        == 0 ||
				 strncasecmp(buf, "From:", 5)              == 0 ||
				 strncasecmp(buf, "HTTP-Version:", 13)     == 0 ||
				 strncasecmp(buf, "Max-Forwards:", 13)     == 0 ||
				 strncasecmp(buf, "Message-Id:", 11)       == 0 ||
				 strncasecmp(buf, "MIME-Version:", 13)     == 0 ||
				 strncasecmp(buf, "Negotiate:", 10)        == 0 ||
				 strncasecmp(buf, "Pragma:", 7)            == 0 ||
				 strncasecmp(buf, "Proxy-Agent:", 12)      == 0 ||
				 strncasecmp(buf, "Proxy-Connection:", 17) == 0 ||
				 strncasecmp(buf, "Security-Scheme:", 16)  == 0 ||
				 strncasecmp(buf, "Session-Id:", 11)       == 0 ||
				 strncasecmp(buf, "UA-Color:", 9)          == 0 ||
				 strncasecmp(buf, "UA-CPU:", 7)            == 0 ||
				 strncasecmp(buf, "UA-Disp:", 8)           == 0 ||
				 strncasecmp(buf, "UA-OS:", 6)             == 0 ||
				 strncasecmp(buf, "UA-Pixels:", 10)        == 0 ||
				 strncasecmp(buf, "User:", 5)              == 0 ||
				 strncasecmp(buf, "Via:", 4)               == 0 ||
				 strncasecmp(buf, "X-", 2)                 == 0) {
				; /* ignore */
			} else {
				syslog(LOG_DEBUG, "unknown request header: %s", buf);
			}
#endif /* LOG_UNKNOWN_HEADERS */
		}
	}

	forwarded_client(hc);

	/* The connection is kept only now that the headers made sense, and
	** not for a request with a body.  That is read by a CGI or sent to
	** a backend, if by anyone, so what follows it is not ours to answer.
	*/
	if (hc->contentlength <= 0)
		hc->do_keep_alive = keep;

	if (match(useragent_deny, hc->useragent)) {
		syslog(LOG_INFO, "%s matches pattern, denied!", hc->useragent);
		httpd_send_err(hc, 403, err403title, "",
			       ERROR_FORM(err403form,
					  "The requested URL '%.80s' is denied!"),
			       hc->encodedurl);
		return -1;
	}

	if (!hc->skip_redirect && httpd_redirect(hc))
		return -1;

	if (hc->one_one) {
		/* Check that HTTP/1.1 requests specify a host, as required. */
		if (hc->reqhost[0] == '\0' && hc->hdrhost[0] == '\0') {
			httpd_send_err(hc, 400, httpd_err400title, "", httpd_err400form, "8");
			return -1;
		}

		/* If the client wants to do keep-alives, it might also be doing
		** pipelining.  There's no way for us to tell.  Since we don't
		** implement keep-alives yet, if we close such a connection there
		** might be unread pipelined requests waiting.  So, we have to
		** do a lingering close.
		*/
		if (hc->keep_alive)
			hc->should_linger = 1;
	}

	/* Look for a gzip accept-encoding */
	if (hc->accepte[0] != '\0') {
		char *gz;

		gz = strstr(hc->accepte, "gzip");
		if (gz) {
			char *c, *q;
			float qval = 0.0f;

			c = strstr(gz, ",");
			q = strstr(gz, "q=");
			if (q)
				qval = strtof(q + 2, 0);

			if (!q || c < q || ((!c || q < c) && qval > 0.0f))
				hc->compression_type = COMPRESSION_GZIP;
		}
	}

	/*
	**  Disable keep alive support for bad browsers,
	**    list taken from Apache 1.3.19
	*/
	if (hc->do_keep_alive &&
	    (strstr(hc->useragent, "Mozilla/2")  ||
	     strstr(hc->useragent, "MSIE 4.0b2;")))
		hc->do_keep_alive = 0;

	/* Ok, the request has been parsed.  Now we resolve stuff that
	** may require the entire request.
	*/

	/* Copy original filename to expanded filename. */
	httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, strlen(hc->origfilename) + 1);
	strlcpy(hc->expnfilename, hc->origfilename, hc->maxexpnfilename);

	/* Tilde mapping. */
	if (hc->expnfilename[0] == '~') {
#ifdef TILDE_MAP_1
		if (!tilde_map_1(hc)) {
			httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);
			return -1;
		}
#endif
#ifdef TILDE_MAP_2
		if (!tilde_map_2(hc)) {
			httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);
			return -1;
		}
#endif
	}

	/* Virtual host mapping. */
	if (!hc->skip_redirect && hc->hs->vhost) {
		if (!vhost_map(hc)) {
			/* If we get here vhost_map() has logged the error */
			httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
			return -1;
		}
	}

	/* Serve from the directory of the server, and virtual host, if any */
	if (!hc->skip_redirect && !hc->tildemapped) {
		if (hc->hs->root && hc->hostdir[0] != '\0') {
			prepend_dir(&hc->hostdir, &hc->maxhostdir, hc->hs->root);
		} else if (hc->hs->root) {
			httpd_realloc_str(&hc->hostdir, &hc->maxhostdir, strlen(hc->hs->root));
			strlcpy(hc->hostdir, hc->hs->root, hc->maxhostdir);
		}

		if (hc->hostdir[0] != '\0')
			prepend_dir(&hc->expnfilename, &hc->maxexpnfilename, hc->hostdir);
	}

	/* Expand all symbolic links in the filename.  This also gives us
	** any trailing non-existing components, for pathinfo.
	*/
	cp = expand_symlinks(hc->expnfilename, &pi, hc->hs->no_symlink_check, hc->tildemapped);
	if (!cp) {
		/* If we get here expand_symlinks() has logged the error */
		httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
		return -1;
	}

	/* Fall back to shared (restricted) top-level directory for missing files */
	if (!hc->skip_redirect && hc->hostdir[0] != '\0' && is_vhost_shared(pi)) {
		httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, strlen(pi) + 1);
		strlcpy(hc->expnfilename, pi, hc->maxexpnfilename);

		cp = expand_symlinks(hc->expnfilename, &pi, hc->hs->no_symlink_check, 0);
		if (!cp) {
			httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
			return -1;
		}
	}

	httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, strlen(cp) + 1);
	strlcpy(hc->expnfilename, cp, hc->maxexpnfilename);
	httpd_realloc_str(&hc->pathinfo, &hc->maxpathinfo, strlen(pi) + 1);
	strlcpy(hc->pathinfo, pi, hc->maxpathinfo);

	/* Remove pathinfo stuff from the original filename too. */
	if (hc->pathinfo[0] != '\0') {
		int i;

		i = strlen(hc->origfilename) - strlen(hc->pathinfo);
		if (i >= 0 && strcmp(&hc->origfilename[i], hc->pathinfo) == 0) {
			if (i == 0)
				hc->origfilename[0] = '\0';
			else
				hc->origfilename[i - 1] = '\0';
		}
	}

	/* If the expanded filename is an absolute path, check that it's still
	** within the current directory or the alternate directory.
	*/
	if (hc->expnfilename[0] == '/') {
		if (strncmp(hc->expnfilename, hc->hs->cwd, strlen(hc->hs->cwd)) == 0) {
			/* Elide the current directory. */
			memmove(hc->expnfilename, &hc->expnfilename[strlen(hc->hs->cwd)],
				strlen(hc->expnfilename) - strlen(hc->hs->cwd) + 1);
		}
#ifdef TILDE_MAP_2
		else if (hc->altdir[0] != '\0' &&
			 (strncmp(hc->expnfilename, hc->altdir, strlen(hc->altdir)) == 0 &&
			  (hc->expnfilename[strlen(hc->altdir)] == '\0' ||
			   hc->expnfilename[strlen(hc->altdir)] == '/'))) {
		}
#endif
		else if (hc->hs->no_symlink_check) {
			httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);
			return -1;
		} else {
			syslog(LOG_NOTICE, "%.80s URL \"%s\" goes outside the web tree",
			       httpd_client(hc), hc->encodedurl);
			httpd_send_err(hc, 403, err403title, "",
				       ERROR_FORM(err403form,
						  "The requested URL '%s' resolves to a file outside the permitted web server directory tree.\n"),
				       hc->encodedurl);
			return -1;
		}
	}

	return 0;
}


static char *bufgets(struct http_conn *hc)
{
	int i;
	char c;

	for (i = hc->checked_idx; hc->checked_idx < hc->read_idx; ++hc->checked_idx) {
		c = hc->read_buf[hc->checked_idx];
		if (c == '\n' || c == '\r') {
			hc->read_buf[hc->checked_idx] = '\0';
			++hc->checked_idx;
			if (c == '\r' && hc->checked_idx < hc->read_idx && hc->read_buf[hc->checked_idx] == '\n') {
				hc->read_buf[hc->checked_idx] = '\0';
				++hc->checked_idx;
			}

			return &(hc->read_buf[i]);
		}
	}

	return NULL;
}


static void de_dotdot(char *file)
{
	char *cp;
	char *cp2;
	int l;

	/* Collapse any multiple / sequences. */
	while ((cp = strstr(file, "//"))) {
		for (cp2 = cp + 2; *cp2 == '/'; ++cp2)
			continue;

		memmove(cp + 1, cp2, strlen(cp2) + 1);
	}

	/* Collapse leading // (first one is lost prior to this fn) */
	if (file[0] == '/')
		memmove(file, &file[1], strlen(file));

	/* Remove leading ./ and any /./ sequences. */
	while (strncmp(file, "./", 2) == 0)
		memmove(file, file + 2, strlen(file) - 1);
	while ((cp = strstr(file, "/./")))
		memmove(cp, cp + 2, strlen(cp) - 1);

	/* Alternate between removing leading ../ and removing xxx/../ */
	for (;;) {
		while (strncmp(file, "../", 3) == 0)
			memmove(file, file + 3, strlen(file) - 2);
		cp = strstr(file, "/../");
		if (!cp)
			break;

		for (cp2 = cp - 1; cp2 >= file && *cp2 != '/'; --cp2)
			continue;

		memmove(cp2 + 1, cp + 4, strlen(cp + 3));
	}

	/* Also elide any xxx/.. at the end. */
	while ((l = strlen(file)) > 3 && strcmp((cp = file + l - 3), "/..") == 0) {
		for (cp2 = cp - 1; cp2 >= file && *cp2 != '/'; --cp2)
			continue;
		if (cp2 < file)
			break;
		*cp2 = '\0';
	}
}


struct mime_entry {
	char *ext;
	size_t ext_len;
	char *val;
	size_t val_len;
};

static struct mime_entry enc_tab[] = {
#include "mime_encodings.h"
};

static const int n_enc_tab = sizeof(enc_tab) / sizeof(*enc_tab);

static struct mime_entry typ_tab[] = {
#include "mime_types.h"
};

static const int n_typ_tab = sizeof(typ_tab) / sizeof(*typ_tab);

/* qsort comparison routine */
static int ext_compare(const void *a, const void *b)
{
	return strcmp(((struct mime_entry *)a)->ext, ((struct mime_entry *)b)->ext);
}

static int mime_bsearch(struct http_conn *hc, char *ext, size_t ext_len)
{
	int top, bot, mid;
	int r;

	top = n_typ_tab - 1;
	bot = 0;
	while (top >= bot) {
		mid = (top + bot) / 2;
		r = strncasecmp(ext, typ_tab[mid].ext, ext_len);
		if (r < 0)
			top = mid - 1;
		else if (r > 0)
			bot = mid + 1;
		else if (ext_len < typ_tab[mid].ext_len)
			top = mid - 1;
		else if (ext_len > typ_tab[mid].ext_len)
			bot = mid + 1;
		else {
			hc->type = typ_tab[mid].val;
			return 1; /* found */
		}
	}

	return 0;
}

static void init_mime(void)
{
	int i;

	/* Sort the tables so we can do binary search. */
	qsort(enc_tab, n_enc_tab, sizeof(*enc_tab), ext_compare);
	qsort(typ_tab, n_typ_tab, sizeof(*typ_tab), ext_compare);

	/* Fill in the lengths. */
	for (i = 0; i < n_enc_tab; ++i) {
		enc_tab[i].ext_len = strlen(enc_tab[i].ext);
		enc_tab[i].val_len = strlen(enc_tab[i].val);
	}
	for (i = 0; i < n_typ_tab; ++i) {
		typ_tab[i].ext_len = strlen(typ_tab[i].ext);
		typ_tab[i].val_len = strlen(typ_tab[i].val);
	}
}


/* Figure out MIME encodings and type based on the filename.  Multiple
** encodings are separated by commas, and are listed in the order in
** which they were applied to the file.
*/
static void figure_mime(struct http_conn *hc)
{
	const char *default_type = "text/plain; charset=%s";
	size_t ext_len, n_me_indexes;
	char *prev_dot;
	char *dot;
	char *ext;
	int me_indexes[100];
	int i;

	/* Peel off encoding extensions until there aren't any more. */
	n_me_indexes = 0;
	hc->type = default_type;
	for (prev_dot = &hc->expnfilename[strlen(hc->expnfilename)];; prev_dot = dot) {
		int candidate = 0;

		for (dot = prev_dot - 1; dot >= hc->expnfilename && *dot != '.'; --dot)
			;

		/* No dot found.  No more extensions.  */
		if (dot < hc->expnfilename)
			break;

		ext = dot + 1;
		ext_len = prev_dot - ext;

		/* Search encodings table.  Linear search is fine here,
		** there are only a few entries.
		*/
		for (i = 0; i < n_enc_tab; ++i) {
			if (ext_len == enc_tab[i].ext_len && strncasecmp(ext, enc_tab[i].ext, ext_len) == 0) {
				if (n_me_indexes < NELEMS(me_indexes)) {
					me_indexes[n_me_indexes++] = i;
				}

				if (mime_bsearch(hc, ext, ext_len))
					candidate = 1;
				break;
			}
		}

		/* We have a candidate for Content-Type, no go see if we
		** can do better.  I.e., if encodings mechanism found a
		** .gz we have application/gzip, but the actual file may
		** be a tar.gz that we want to have application/x-tar.
		**
		** If it turns out the file is something like .html.gz
		** we fall back to the candidate Content-Type.
		*/
		if (candidate)
			continue;

		/* Binary search for a matching type extension. */
		if (mime_bsearch(hc, ext, ext_len))
			break;
	}

	/* The last thing we do is actually generate the mime-encoding header. */
	hc->encodings[0] = '\0';
	for (i = n_me_indexes; i-- > 0; ) {
		size_t len;

		len = strlen(hc->encodings) + enc_tab[me_indexes[i]].val_len + 2;
		httpd_realloc_str(&hc->encodings, &hc->maxencodings, len);
		if (hc->encodings[0] != '\0')
			strlcat(hc->encodings, ",", hc->maxencodings);
		strlcat(hc->encodings, enc_tab[me_indexes[i]].val, hc->maxencodings);
	}
}


/*
** The CGI programs we wait for, so the timers that stop a slow one can
** tell if it is still around.  Its pid may be that of someone else by
** then.  Only gone is set from the SIGCHLD handler, the list itself is
** changed with the signal blocked.
*/
struct cgi_proc {
	struct cgi_proc      *next;
	pid_t                 pid;
	volatile sig_atomic_t gone;
};

static struct cgi_proc *cgi_procs;

static void block_sigchld(sigset_t *old)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGCHLD);
	sigprocmask(SIG_BLOCK, &set, old);
}

static struct cgi_proc *cgi_proc_add(pid_t pid)
{
	struct cgi_proc *cp = calloc(1, sizeof(*cp));

	if (cp) {
		cp->pid   = pid;
		cp->next  = cgi_procs;
		cgi_procs = cp;
	}

	return cp;
}

static void cgi_proc_del(struct cgi_proc *cp)
{
	struct cgi_proc **p;
	sigset_t old;

	block_sigchld(&old);
	for (p = &cgi_procs; *p; p = &(*p)->next) {
		if (*p == cp) {
			*p = cp->next;
			break;
		}
	}
	sigprocmask(SIG_SETMASK, &old, NULL);
	free(cp);
}

/* Called from the SIGCHLD handler, for every child it has reaped */
void httpd_cgi_reaped(pid_t pid)
{
	struct cgi_proc *cp;

	for (cp = cgi_procs; cp; cp = cp->next) {
		if (cp->pid == pid && !cp->gone) {
			cp->gone = 1;
			break;
		}
	}
}

#ifdef CGI_TIMELIMIT
/* The program runs in a process group of its own, with its helpers */
static void cgi_kill2(arg_t arg, struct timeval *now)
{
	struct cgi_proc *cp = arg.p;

	/* What the program started may still be there when it is not,
	** and with it the group.
	*/
	if (kill(-cp->pid, SIGKILL) == 0)
		syslog(LOG_ERR, "hard-killed CGI process %d", cp->pid);
	cgi_proc_del(cp);
}

static void cgi_kill(arg_t arg, struct timeval *now)
{
	struct cgi_proc *cp = arg.p;

	if (!cp->gone && kill(-cp->pid, SIGINT) == 0) {
		syslog(LOG_ERR, "killed CGI process %d", cp->pid);
		/* In case this isn't enough, schedule an uncatchable kill. */
		if (!tmr_create(now, cgi_kill2, arg, 5 * 1000L, 0)) {
			syslog(LOG_CRIT, "tmr_create(cgi_kill2) failed");
			exit(1);
		}
		return;
	}
	cgi_proc_del(cp);
}
#endif /* CGI_TIMELIMIT */


#ifdef GENERATE_INDEXES

/* Convert byte size to kiB, MiB, GiB */
static char *humane_size(struct stat *st)
{
	size_t i = 0;
	off_t bytes;
	char *mult[] = { "", "k", "M", "G", "T", "P" };
	static char str[42];

	if (S_ISDIR(st->st_mode)) {
		snprintf(str, sizeof(str), "  - ");
		return str;
	}

	bytes = st->st_size;
	while (bytes > 1000 && i < NELEMS(mult) - 1) {
		bytes /= 1000;
		i++;
	}

	snprintf(str, sizeof(str), "  %ld%s", (long int)bytes, mult[i]);

	return str;
}


static int is_reserved_htfile(const char *fn)
{
	int i;
	const char *res[] = {
#ifdef AUTH_FILE
		AUTH_FILE,
#else
		".htpasswd",
#endif
#ifdef ACCESS_FILE
		ACCESS_FILE,
#else
		".htaccess",
#endif
		NULL
	};

	for (i = 0; res[i]; i++) {
		if (!strcmp(res[i], fn))
			return 1;
	}

	return 0;
}

/* qsort comparison routine */
static int name_compare(const void *a, const void *b)
{
	return strcmp(*(char **)a, *(char **)b);
}

static int child_ls_read_names(struct http_conn *hc, DIR *dirp, FILE *fp, int onlydir)
{
	int i, nnames = 0;
	static int maxnames = 0;
	struct dirent *de;
	static char *names;
	static char **nameptrs;
	static char *name;
	static size_t maxname = 0;
	static char *rname;
	static size_t maxrname = 0;
	static char *encrname;
	static size_t maxencrname = 0;

	while ((de = readdir(dirp))) {
		char *path;

		if (!strcmp(".", de->d_name))
			continue;
		if (!strcmp("..", de->d_name))
			continue;

		path = realpath(de->d_name, NULL);
		if (!path) {
			struct stat st;

			httpd_realloc_str(&name, &maxname, strlen(hc->expnfilename) + 1 + strlen(de->d_name));
			snprintf(name, maxname, "%s/%s", hc->expnfilename, de->d_name);

			if (stat(name, &st))
				continue;
			if (!(st.st_mode & (S_IROTH | S_IXOTH)))
				continue;

		fallback:
			if (onlydir && de->d_type != DT_DIR)
				continue;
			if (!onlydir && de->d_type == DT_DIR)
				continue;
		} else {
			struct stat st;

			if (stat(path, &st)) {
				free(path);
				goto fallback;
			}

			free(path);
			if (!(st.st_mode & (S_IROTH | S_IXOTH)))
				continue;

			if (onlydir && !S_ISDIR(st.st_mode))
				continue;
			if (!onlydir && S_ISDIR(st.st_mode))
				continue;
		}
			
		if (nnames >= maxnames) {
			if (maxnames == 0) {
				maxnames = 100;
				names = NEW(char, maxnames * (MAXPATHLEN + 1));
				nameptrs = NEW(char *, maxnames);
			} else {
				maxnames *= 2;
				names = RENEW(names, char, maxnames * (MAXPATHLEN + 1));
				nameptrs = RENEW(nameptrs, char *, maxnames);
			}

			if (!names || !nameptrs) {
				syslog(LOG_ERR, "out of memory reallocating directory names");
				return 1;
			}

			for (i = 0; i < maxnames; ++i)
				nameptrs[i] = &names[i * (MAXPATHLEN + 1)];
		}

		if (nameptrs && nnames < maxnames)
			strlcpy(nameptrs[nnames++], de->d_name, MAXPATHLEN + 1);
	}

	/* Sort the names. */
	if (nameptrs)
		qsort(nameptrs, nnames, sizeof(*nameptrs), name_compare);

	/* Generate output. */
	for (i = 0; i < nnames; ++i) {
		struct stat sb;
		struct stat lsb;
		char buf[256];
		char timestr[42];
		char *icon, *alt;

		if (!strcmp(nameptrs[i], "."))
			continue;
		if (!strcmp(nameptrs[i], "..")) {
			if (!strcmp(hc->encodedurl, "/"))
				continue;

			fprintf(fp,
				" <tr>\n"
				"  <td class=\"icon\"><img src=\"/icons/back.gif\" alt=\"&#8617;\" width=\"20\" height=\"22\"></td>\n"
				"  <td><a href=\"..\">Parent Directory</a></td>\n"
				"  <td class=\"right\">&nbsp;</td>\n"
				"  <td>&nbsp;</td>\n"
				" </tr>\n");
			continue;
		}

		/* Skip listing dotfiles unless enabled in .conf file */
		if (!hc->hs->list_dotfiles && nameptrs[i][0] == '.' && strlen(nameptrs[i]) > 2)
			continue;

		/* Do not show .htpasswd and .htaccess files */
		if (is_reserved_htfile(nameptrs[i]))
			continue;

		httpd_realloc_str(&name, &maxname, strlen(hc->expnfilename) + 2 + strlen(nameptrs[i]));
		httpd_realloc_str(&rname, &maxrname, strlen(hc->origfilename) + 2 + strlen(nameptrs[i]));
		if (hc->expnfilename[0] == '\0' || strcmp(hc->expnfilename, ".") == 0) {
			strlcpy(name, nameptrs[i], maxname);
			strlcpy(rname, nameptrs[i], maxrname);
		} else {
			snprintf(name, maxname, "%s/%s", hc->expnfilename, nameptrs[i]);
			if (strcmp(hc->origfilename, ".") == 0)
				snprintf(rname, maxrname, "%s", nameptrs[i]);
			else
				snprintf(rname, maxrname, "%s%s", hc->origfilename, nameptrs[i]);
		}
		httpd_realloc_str(&encrname, &maxencrname, 3 * strlen(rname) + 1);
		strencode(encrname, maxencrname, rname);

		if (stat(name, &sb) < 0 || lstat(name, &lsb) < 0)
			continue;

		/* Get time string. */
		strftime(timestr, sizeof(timestr), "%F&nbsp;&nbsp;%R", localtime(&lsb.st_mtime));

		/* The ls -F file class. */
		switch (sb.st_mode & S_IFMT) {
		case S_IFDIR:
			icon = "/icons/folder.gif";
			alt  = "&#128193;";
			break;

		default:
			icon = "/icons/generic.gif";
			alt  = "&#128196;";
			break;
		}

		defang(nameptrs[i], buf, sizeof(buf));
		fprintf(fp,
			" <tr>\n"
			"  <td class=\"icon\"><img src=\"%s\" alt=\"%s\" width=\"20\" height=\"22\"></td>\n"
			"  <td><a href=\"/%s%s\">%s</a></td>\n"
			"  <td class=\"right\">%s</td>\n"
			"  <td>%s</td>\n"
			" </tr>\n", icon, alt,
			encrname, S_ISDIR(sb.st_mode) ? "/" : "", buf,
			humane_size(&lsb), timestr);
	}

	return 0;
}

/* Forked child process from ls() */
static int child_ls(struct http_conn *hc, DIR *dirp)
{
	FILE *fp = NULL;
	long len;
	char *proto;
	char *url;
	size_t urlsz;
	int rc = 1;

	/* The URL is as the client wrote it, the page shows it */
	urlsz = strlen(hc->encodedurl) * 6 + 9;
	url = malloc(urlsz);
	if (!url) {
		syslog(LOG_ERR, "out of memory listing %s", hc->expnfilename);
		goto done;
	}
	defang(hc->encodedurl, url, urlsz);

	fp = tempfile();
	if (!fp) {
		syslog(LOG_ERR, "tmpfile: %s", strerror(errno));
		goto done;
	}

	if (hc->ssl)
		proto = "https";
	else
		proto = "http";

	fprintf(fp, "<!DOCTYPE html>\n"
		"<html>\n"
		" <head>\n"
		"  <title>Index of %s://%s%s</title>\n"
		"  <link rel=\"icon\" type=\"image/x-icon\" href=\"/icons/favicon.ico\">\n"
		"  <script type=\"text/javascript\">window.onload = function() { document.getElementById('table').focus();} </script>\n"
		"%s"
		" </head>\n"
		" <body>\n"
		"<div id=\"wrapper\" tabindex=\"-1\">\n"
		"<h2>Index of %s://%s%s</h2>\n"
		"<input type=\"hidden\" autofocus />\n"
		"<div id=\"table\">"
		"<table width=\"100%%\">\n"
		" <tr>"
		"  <th class=\"icon\" style=\"width:20px;\"><img src=\"/icons/blank.gif\" alt=\"&#8195;\" width=\"20\" height=\"22\"></th>\n"
		"  <th style=\"width:35em;\">Name</th>\n"
		"  <th class=\"right\" style=\"width: 3em;\">Size</th>\n"
		"  <th style=\"width: 7em;\">Last modified</th>\n"
		" </tr>\n",
		proto, get_hostname(hc), url,
		httpd_css_default(),
		proto, get_hostname(hc), url);

	/* Read in names. */
	child_ls_read_names(hc, dirp, fp, 1);
	rewinddir(dirp);
	child_ls_read_names(hc, dirp, fp, 0);

	fprintf(fp, " </table></div>\n");
	fprintf(fp, " <address>%s httpd at %s port %d</address>\n", EXPOSED_SERVER_SOFTWARE, get_hostname(hc), (int)hc->hs->port);
	fprintf(fp, "</div></body>\n</html>\n");

	len = ftell(fp);
	if (len == -1) {
		syslog(LOG_ERR, "ftell: %s", strerror(errno));
		goto done;
	}

	/* The listing goes out with the headers, when the client takes it */
	send_mime(hc, 200, ok200title, "", "", "text/html; charset=%s", (off_t) - 1, hc->sb.st_mtime);
	httpd_realloc_str(&hc->response, &hc->maxresponse, hc->responselen + len);
	rewind(fp);
	if (fread(&hc->response[hc->responselen], (size_t)len, 1, fp) != 1) {
		syslog(LOG_ERR, "Failed reading dirlisting tempfile: %s", strerror(errno));
		hc->responselen = 0;
		goto done;
	}
	hc->responselen += len;
	hc->response[hc->responselen] = '\0';
	rc = 0;
done:
	if (fp)
		(void)fclose(fp);
	free(url);
	if (rc)
		httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);

	return rc;
}

static int ls(struct http_conn *hc)
{
	DIR *dirp;

	hc->compression_type = COMPRESSION_NONE;

	dirp = opendir(hc->expnfilename);
	if (!dirp) {
		syslog(LOG_ERR, "opendir %s: %s", hc->expnfilename, strerror(errno));
		httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);
		return -1;
	}

	if (hc->method == METHOD_HEAD) {
		closedir(dirp);
		send_mime(hc, 200, ok200title, "", "", "text/html; charset=%s", (off_t) - 1, hc->sb.st_mtime);
	} else if (hc->method == METHOD_GET) {
		child_ls(hc, dirp);

		closedir(dirp);
		syslog(LOG_INFO, "%.80s: LST /%.200s \"%s\" \"%s\"",
		       httpd_client(hc), hc->expnfilename, hc->referer, hc->useragent);

		hc->status = 200;
		hc->bytes_sent = CGI_BYTECOUNT;
		hc->should_linger = 0;
	} else {
		closedir(dirp);
		httpd_send_err(hc, 501, err501title, "", err501form, httpd_method_str(hc->method));
		return -1;
	}

	return 0;
}

#endif /* GENERATE_INDEXES */

static int is_php(struct http_conn *hc, char *fn)
{
	assert(hc);
	assert(hc->hs);

	if (!fn)
		fn = hc->expnfilename;

	if (hc->hs->php_pattern && match(hc->hs->php_pattern, fn))
		return 1;

	return 0;
}

static int is_ssi(struct http_conn *hc, char *fn)
{
	assert(hc);
	assert(hc->hs);

	if (!fn)
		fn = hc->expnfilename;

	if (hc->hs->ssi_pattern && match(hc->hs->ssi_pattern, fn))
		return 1;

	return 0;
}

static char *build_env(char *fmt, char *arg)
{
	char *cp;
	size_t size;
	static char *buf;
	static size_t maxbuf = 0;

	size = strlen(fmt) + strlen(arg);
	if (size > maxbuf)
		httpd_realloc_str(&buf, &maxbuf, size);
	snprintf(buf, maxbuf, fmt, arg);

	cp = strdup(buf);
	if (!cp) {
		syslog(LOG_ERR, "out of memory copying environment variable");
		exit(1);
	}

	return cp;
}


#ifdef SERVER_NAME_LIST
static char *hostname_map(char *hostname)
{
	int len, n;
	static char *list[] = { SERVER_NAME_LIST };

	len = strlen(hostname);
	for (n = sizeof(list) / sizeof(*list) - 1; n >= 0; --n) {
		if (strncasecmp(hostname, list[n], len) == 0) {
			if (list[n][len] == '/')	/* check in case of a substring match */
				return &list[n][len + 1];
		}
	}

	return NULL;
}
#endif /* SERVER_NAME_LIST */


/* Set up environment variables. Be real careful here to avoid
** letting malicious clients overrun a buffer.  We don't have
** to worry about freeing stuff since we're a sub-process.
*/
static char **make_envp(struct http_conn *hc)
{
	/* 60 standard vars + user-defined setenv vars + NULL terminator */
	int    maxenv = 60 + hc->hs->cgi_setenv_len + 1;
	char **envp   = malloc(maxenv * sizeof(char *));
	int envn;
	char *cp;
	char buf[256];

	if (!envp) {
		syslog(LOG_ERR, "make_envp: out of memory");
		return NULL;
	}

	envn = 0;
	envp[envn++] = build_env("PATH=%s", CGI_PATH);
#ifdef CGI_LD_LIBRARY_PATH
	envp[envn++] = build_env("LD_LIBRARY_PATH=%s", CGI_LD_LIBRARY_PATH);
#endif
	envp[envn++] = build_env("SERVER_SOFTWARE=%s", SERVER_SOFTWARE);
	/* If vhosting, use that server-name here. */
	cp = get_hostname(hc);
	if (cp[0])
		envp[envn++] = build_env("SERVER_NAME=%s", cp);
	envp[envn++] = "GATEWAY_INTERFACE=CGI/1.1";
	envp[envn++] = build_env("SERVER_PROTOCOL=%s", hc->protocol);
	if (hc->ssl)
		envp[envn++] = build_env("HTTPS=%s", "on");
	snprintf(buf, sizeof(buf), "%d", (int)hc->hs->port);
	envp[envn++] = build_env("SERVER_PORT=%s", buf);
	envp[envn++] = build_env("REQUEST_METHOD=%s", httpd_method_str(hc->method));
	envp[envn++] = build_env("REQUEST_URI=%s", hc->encodedurl);
	if (hc->pathinfo[0] != '\0') {
		char *cp2;
		size_t l;

		envp[envn++] = build_env("PATH_INFO=/%s", hc->pathinfo);

		l = strlen(hc->hs->cwd) + strlen(hc->pathinfo) + 1;
		cp2 = NEW(char, l);
		if (cp2) {
			snprintf(cp2, l, "%s%s", hc->hs->cwd, hc->pathinfo);
			envp[envn++] = build_env("PATH_TRANSLATED=%s", cp2);
			free(cp2);
		}
	}

	/* Only set here, cgi-bin/ssi refuses to run without them */
	if (is_ssi(hc, NULL)) {
		snprintf(buf, sizeof(buf), "%d", loglevel);
		envp[envn++] = build_env("IDENT=%s", ident);
		envp[envn++] = build_env("LOG_LEVEL=%s", buf);
		envp[envn++] = build_env("SSI_FILE=%s", hc->expnfilename);
		envp[envn++] = build_env("SSI_ROOT=%s", hc->hostdir[0] ? hc->hostdir : ".");
		envp[envn++] = build_env("CHARSET=%s", hc->hs->charset);
		if (hc->hs->php_pattern)
			envp[envn++] = build_env("PHP_PATTERN=%s", hc->hs->php_pattern);
		if (hc->hs->no_symlink_check)
			envp[envn++] = build_env("FOLLOW_SYMLINKS=%s", "true");
		if (hc->tildemapped)
			envp[envn++] = build_env("SSI_HOME=%s", hc->altdir);

		/* The pages of users never run programs */
		if (ssi_exec && !hc->tildemapped) {
			envp[envn++] = build_env("SSI_EXEC=%s", "true");
			envp[envn++] = build_env("SSI_PATTERN=%s", hc->hs->ssi_pattern);
		}
		if (hc->hs->cgi_enabled && !hc->tildemapped)
			envp[envn++] = build_env("SSI_CGI=%s", "true");

		snprintf(buf, sizeof(buf), "%d", ssi_depth);
		envp[envn++] = build_env("SSI_MAX_DEPTH=%s", buf);
		if (ssi_timefmt)
			envp[envn++] = build_env("SSI_TIMEFMT=%s", ssi_timefmt);
		if (ssi_sizefmt)
			envp[envn++] = build_env("SSI_SIZEFMT=%s", ssi_sizefmt);
		if (ssi_silent)
			envp[envn++] = build_env("SILENT_ERRORS=%s", "true");
		else if (ssi_errmsg)
			envp[envn++] = build_env("SSI_ERRMSG=%s", ssi_errmsg);
	}

	envp[envn++] = build_env("SCRIPT_NAME=/%s", strcmp(hc->origfilename, ".") == 0 ? "" : hc->origfilename);

	/* php-cgi needs non-std SCRIPT_FILENAME to be defined to detect
	** it was invoked as CGI script.
	*/
	if (is_php(hc, NULL)) {
		char *dedot;

		if (strcmp(hc->expnfilename, ".") == 0)
			dedot = "";
		else
			dedot = hc->expnfilename;

		if (hc->expnfilename[0] == '/') {
			envp[envn++] = build_env("SCRIPT_FILENAME=%s", dedot);
		} else {
			char path[strlen(hc->hs->cwd) + strlen(dedot) + 1];

			snprintf(path, sizeof(path), "%s%s", hc->hs->cwd, dedot);
			envp[envn++] = build_env("SCRIPT_FILENAME=%s", path);
		}

		/* See more about this at https://php.net/security.cgi-bin */
		envp[envn++] = build_env("REDIRECT_STATUS=%s", "1");
	}

	if (hc->query[0] != '\0')
		envp[envn++] = build_env("QUERY_STRING=%s", hc->query);
	envp[envn++] = build_env("REMOTE_ADDR=%s", httpd_client(hc));
	/* RFC 3875, section 4.1.9, states the server *should* set this,
	** but that it *may* susbstitute it with the IP address for
	** performance reasons.
	*/
	envp[envn++] = build_env("REMOTE_HOST=%s", httpd_client(hc));
	/* Non-standard, but common, client's port */
	snprintf(buf, sizeof(buf), "%hu", httpd_client_port(hc));
	envp[envn++] = build_env("REMOTE_PORT=%s", buf);

	if (hc->referer[0] != '\0')
		envp[envn++] = build_env("HTTP_REFERER=%s", hc->referer);
	if (hc->useragent[0] != '\0')
		envp[envn++] = build_env("HTTP_USER_AGENT=%s", hc->useragent);
	if (hc->forwarded[0] != '\0')
		envp[envn++] = build_env("HTTP_X_FORWARDED_FOR=%s", hc->forwarded);
	if (hc->accept[0] != '\0')
		envp[envn++] = build_env("HTTP_ACCEPT=%s", hc->accept);
	if (hc->accepte[0] != '\0')
		envp[envn++] = build_env("HTTP_ACCEPT_ENCODING=%s", hc->accepte);
	if (hc->acceptl[0] != '\0')
		envp[envn++] = build_env("HTTP_ACCEPT_LANGUAGE=%s", hc->acceptl);
	if (hc->cookie[0] != '\0')
		envp[envn++] = build_env("HTTP_COOKIE=%s", hc->cookie);
	if (hc->contenttype[0] != '\0')
		envp[envn++] = build_env("CONTENT_TYPE=%s", hc->contenttype);
	if (hc->hdrhost[0] != '\0')
		envp[envn++] = build_env("HTTP_HOST=%s", hc->hdrhost);
	if (hc->contentlength > 0) {
		snprintf(buf, sizeof(buf), "%lu", (unsigned long)hc->contentlength);
		envp[envn++] = build_env("CONTENT_LENGTH=%s", buf);
	}
	if (hc->remoteuser[0] != '\0')
		envp[envn++] = build_env("REMOTE_USER=%s", hc->remoteuser);
	if (hc->authorization[0] != '\0') {
		/* We only support Basic auth at the moment. */
		envp[envn++] = build_env("AUTH_TYPE=%s", "Basic");
		/* known workaround for Apache & php5-cgi, now it works in Merecat too */
		envp[envn++] = build_env("HTTP_AUTHORIZATION=%s", hc->authorization);
	}

	if (getenv("TZ"))
		envp[envn++] = build_env("TZ=%s", getenv("TZ"));
	envp[envn++] = build_env("CGI_PATTERN=%s", hc->hs->cgi_pattern);

	for (int i = 0; i < hc->hs->cgi_setenv_len; i++)
		envp[envn++] = hc->hs->cgi_setenv[i];

	envp[envn] = NULL;

	return envp;
}


/* Set up argument vector.  Again, we don't have to worry about freeing stuff
** since we're a sub-process.  This gets done after make_envp() because we
** scribble on hc->query.
*/
static char **make_argp(struct http_conn *hc)
{
	char **argp;
	char *cgi = NULL;
	char *cp1;
	char *cp2;
	int argn = 0;
	int num = 2;

	if (is_php(hc, NULL)) {
		cgi = hc->hs->php_cgi;
		num++;
	}
	if (is_ssi(hc, NULL)) {
		cgi = hc->hs->ssi_cgi;
		num++;
	}

	/* By allocating an arg slot for every character in the query, plus
	** one for the filename and one for the NULL, we are guaranteed to
	** have enough.  We could actually use strlen/2.
	*/
	argp = NEW(char *, strlen(hc->query) + num);
	if (!argp)
		return NULL;

	if (cgi) {
		cp1 = strrchr(cgi, '/');
		if (cp1)
			argp[argn++] = ++cp1;
		else
			argp[argn++] = cgi;
	}

	argp[argn] = strrchr(hc->expnfilename, '/');
	if (argp[argn])
		++argp[argn++];
	else
		argp[argn++] = hc->expnfilename;

	/* According to the CGI spec at http://hoohoo.ncsa.uiuc.edu/cgi/cl.html,
	** "The server should search the query information for a non-encoded =
	** character to determine if the command line is to be used, if it finds
	** one, the command line is not to be used."
	*/
	if (!strchr(hc->query, '=')) {
		for (cp1 = cp2 = hc->query; *cp2 != '\0'; ++cp2) {
			if (*cp2 == '+') {
				*cp2 = '\0';
				strdecode(cp1, cp1);
				argp[argn++] = cp1;
				cp1 = cp2 + 1;
			}
		}
		if (cp2 != cp1) {
			strdecode(cp1, cp1);
			argp[argn++] = cp1;
		}
	}

	argp[argn] = NULL;

	return argp;
}


/* Nobody waits for the children that sit between a CGI program and its
** client, so they must not wait forever themselves.  Called before each
** read and write, a client or program that is silent for this long is
** the end of them.
*/
static void interpose_timeout(int secs)
{
	signal(SIGALRM, SIG_DFL);
	alarm(secs);
}

/* A forked child has every descriptor of the server, the connections
** of other clients too, and those stay open for as long as the child
** lives.  Keep only the one to our client.
*/
static void close_others(int keep)
{
	int fd, max;

	/* The descriptor of syslog is one of them, it opens again when needed */
	closelog();
#ifdef HAVE_CLOSE_RANGE
	if (!close_range(keep + 1, ~0U, 0) && (keep <= 3 || !close_range(3, keep - 1, 0)))
		return;
#endif
	max = sysconf(_SC_OPEN_MAX);
	for (fd = 3; fd < max; fd++) {
		if (fd != keep)
			(void)close(fd);
	}
}

/* This routine is used only for POST requests.  It reads the data
** from the request and sends it to the child process.  The only reason
** we need to do it this way instead of just letting the child read
** directly is that we have already read part of the data into our
** buffer.
*/
static void cgi_interpose_input(struct http_conn *hc, int wfd)
{
	size_t c;
	ssize_t r;
	char buf[1024];

	/* What we have read already, but no more than the body */
	c = MIN(hc->read_idx - hc->checked_idx, hc->contentlength);
	if (c > 0) {
		r = file_write(wfd, &(hc->read_buf[hc->checked_idx]), c);
		if ((size_t)r != c)
			return;
	}

	while (c < hc->contentlength) {
		interpose_timeout(IDLE_READ_TIMELIMIT);
		r = httpd_read(hc, buf, MIN(sizeof(buf), hc->contentlength - c));
		if (r < 0 && (errno == EINTR || errno == EAGAIN)) {
			sleep(1);
			continue;
		}

		if (r <= 0)
			return;

		/* The program reads when it likes, it has a time limit of its own */
		alarm(0);
		if (file_write(wfd, buf, r) != r)
			return;
		c += r;
	}
	post_post_garbage_hack(hc);
}


/* Special hack to deal with broken browsers that send a LF or CRLF
** after POST data, causing TCP resets - we just read and discard up
** to 2 bytes.  Unfortunately this doesn't fix the problem for CGIs
** which avoid the interposer process due to their POST data being
** short.  Creating an interposer process for all POST CGIs is
** unacceptably expensive.  The eventual fix will come when interposing
** gets integrated into the main loop as a tasklet instead of a process.
*/
static void post_post_garbage_hack(struct http_conn *hc)
{
	char buf[2];

	/* A sub-process reads only what is there already.  It must not
	** make the socket non-blocking to find out, the process that
	** writes the reply has the same socket.
	*/
	if (sub_process) {
		struct pollfd pfd = { .fd = hc->conn_fd, .events = POLLIN };

		if (poll(&pfd, 1, 0) <= 0)
			return;
	}

	/* And read up to 2 bytes. */
	(void)httpd_read(hc, buf, sizeof(buf));
}

/* Normalize newlines from CGI to RFC3875 \r\n format, for details see
** https://datatracker.ietf.org/doc/html/rfc3875#section-6.3.4
*/
static void cgi_normalize_newline(char **headers, size_t *headers_len, size_t *headers_size, size_t len)
{
	size_t i, j, buf_size;
	int lf_count, was_cr;
	char *buf;

	/* If newline separating headers and body is "\n\n" correct it to. */
	if (strncmp(&((*headers)[len]), "\n\n", 2) == 0)
		len += 2;

	/* Count \n without preceding \r in headers section */
	was_cr = 0;
	lf_count = 0;
	for (i = 0; i < len; i++) {
		switch ((*headers)[i]) {
		case '\r':
			was_cr = 1;
			break;
		case '\n':
			if (!was_cr)
				lf_count++;
			/* fallthrough */
		default:
			was_cr = 0;
			break;
		}
	}

	if (lf_count == 0)
		return;

	/* Allocate memory accounting for newly inserted '\r'. */
	buf_size = 0;
	httpd_realloc_str(&buf, &buf_size, *headers_len + lf_count);

	/* Copy headers and normalize all line endings as \r\n */
	was_cr = 0;
	for (i = 0, j = 0; i < len; i++, j++) {
		switch ((*headers)[i]) {
		case '\r':
			buf[j] = (*headers)[i];
			was_cr = 1;
			break;
		case '\n':
			if (!was_cr)
				buf[j++] = '\r';
			/* fallthrough */
		default:
			buf[j] = (*headers)[i];
			was_cr = 0;
			break;
		}
	}

	/* Copy rest of buffer after http headers. */
	memcpy(&(buf[j]), &((*headers)[i]), *headers_len - len);

	/* Replace old buffer with processed one and update sizes. */
	free(*headers);
	*headers_len += lf_count;
	*headers_size = buf_size;
	*headers = buf;
}

/* What the program has written so far, without waiting for more */
static ssize_t cgi_read(int rfd, char *buf, size_t len)
{
	ssize_t r;

	do {
		r = read(rfd, buf, len);
	} while (r < 0 && errno == EINTR);

	return r;
}

/* This routine is used for parsed-header CGIs.  The idea here is that the
** CGI can return special headers such as "Status:" and "Location:" which
** change the return status of the response.  Since the return status has to
** be the very first line written out, we have to accumulate all the headers
** and check for the special ones before writing the status.  Then we write
** out the saved headers and proceed to echo the rest of the response.
** Returns zero if the program wrote nothing at all.
*/
static int cgi_relay_headers(struct http_conn *hc, int rfd)
{
	ssize_t r;
	char buf[1024];
	size_t headers_size, headers_len;
	char *headers;
	char *br;
	int status;
	char *title;
	char *cp;

	/* Slurp in all headers. */
	headers_size = 0;
	httpd_realloc_str(&headers, &headers_size, 500);
	headers_len = 0;
	headers[0] = '\0';
	for (;;) {
		r = cgi_read(rfd, buf, sizeof(buf));
		if (r <= 0) {
			br = &(headers[headers_len]);
			break;
		}

		httpd_realloc_str(&headers, &headers_size, headers_len + r);
		memmove(&(headers[headers_len]), buf, r);
		headers_len += r;
		headers[headers_len] = '\0';
		if ((br = strstr(headers, "\r\n\r\n")) || (br = strstr(headers, "\n\n")))
			break;
	}

	/* If there were no headers, bail. */
	if (headers[0] == '\0') {
		free(headers);
		return 0;
	}

	/* Figure out the status.  Look for a Status: or Location: header;
	** else if there's an HTTP header line, get it from there; else
	** default to 200.
	*/
	status = 200;
	if (strncmp(headers, "HTTP/", 5) == 0) {
		cp = headers;
		cp += strcspn(cp, " \t");
		status = atoi(cp);
	}
	if ((cp = strstr(headers, "Status:")) && cp < br && (cp == headers || *(cp - 1) == '\n')) {
		cp += 7;
		cp += strspn(cp, " \t");
		status = atoi(cp);
	} else if ((cp = strstr(headers, "Location:")) && cp < br && (cp == headers || *(cp - 1) == '\n')) {
		status = 302;
	}

	/* Ensure newlines are RFC style \r\n, not just UNIX \n */
	cgi_normalize_newline(&headers, &headers_len, &headers_size, br - headers);

	/* Write the status line. */
	switch (status) {
	case 200:
		title = ok200title;
		break;
	case 302:
		title = err302title;
		break;
	case 304:
		title = err304title;
		break;
	case 400:
		title = httpd_err400title;
		break;
#ifdef AUTH_FILE
	case 401:
		title = err401title;
		break;
#endif
	case 403:
		title = err403title;
		break;
	case 404:
		title = err404title;
		break;
	case 408:
		title = httpd_err408title;
		break;
	case 413:
		title = httpd_err413title;
		break;
	case 500:
		title = err500title;
		break;
	case 501:
		title = err501title;
		break;
	case 503:
		title = httpd_err503title;
		break;
	default:
		title = "Something";
		break;
	}

	snprintf(buf, sizeof(buf), "HTTP/1.0 %d %s\r\n", status, title);
	httpd_write(hc, buf, strlen(buf));

	/* Write the saved headers. */
	httpd_write(hc, headers, headers_len);
	free(headers);

	return 1;
}

/* What a CGI program writes goes through here on its way to the client
** when it has headers for us to parse, or when it is to be encrypted.
*/
static void cgi_interpose_output(struct http_conn *hc, int rfd, int parse)
{
	ssize_t r;
	char buf[1024];

	/* Make sure the connection is in blocking mode.  It should already
	** be blocking, but we might as well be sure.
	*/
	(void)httpd_clear_ndelay(hc->conn_fd);

	interpose_timeout(IDLE_SEND_TIMELIMIT);
	if (!parse || cgi_relay_headers(hc, rfd)) {
		/* Echo the rest of the output. */
		for (;;) {
			interpose_timeout(IDLE_SEND_TIMELIMIT);
			r = cgi_read(rfd, buf, sizeof(buf));
			if (r <= 0)
				break;

			if (httpd_write(hc, buf, r) != r)
				break;
		}
	}

	httpd_ssl_close(hc);
	shutdown(hc->conn_fd, SHUT_WR);
}


/* CGI child process. */
static void cgi_child(struct http_conn *hc)
{
	int r, parse, p[2];
	char **argp;
	char **envp;
	char *binary;
	char *directory;

	/* A group of our own, for the program and its helpers, so the
	** server can stop all of it when it takes too long.  They are
	** to die from that, not note it like the server does.
	*/
	setpgid(0, 0);
	signal(SIGINT, SIG_DFL);
	signal(SIGTERM, SIG_DFL);

	/* Unset close-on-exec flag for this socket.  This actually shouldn't
	** be necessary, according to POSIX a dup()'d file descriptor does
	** *not* inherit the close-on-exec flag, its flag is always clear.
	** However, Linux messes this up and does copy the flag to the
	** dup()'d descriptor, so we have to clear it.  This could be
	** ifdeffed for Linux only.
	*/
	(void)clear_cloexec(hc->conn_fd);

	/* If the connection happens to be using one of the stdio
	** descriptors move it to another descriptor so that the
	** dup2() calls below don't screw things up.
	*/
	if (hc->conn_fd == STDIN_FILENO || hc->conn_fd == STDOUT_FILENO || hc->conn_fd == STDERR_FILENO) {
		int newfd = dup(hc->conn_fd);

		if (newfd >= 0)
			hc->conn_fd = newfd;
		/* If the dup() fails, shrug.  We'll just take our
		** chances.  Shouldn't happen though.
		*/
	}

	close_others(hc->conn_fd);

	/* Make the environment vector. */
	envp = make_envp(hc);

	/* Make the argument vector. */
	argp = make_argp(hc);

	/* Set up stdin.  For POSTs we may have to set up a pipe from an
	** interposer process, depending on if we've read some of the data
	** into our buffer.  Otherwise there is nothing to read, and a pipe
	** that nobody writes to says so also where there is no /dev/null.
	*/
	if (pipe(p) < 0) {
		syslog(LOG_ERR, "pipe: %s", strerror(errno));
		httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
		httpd_send_response(hc);
		exit(1);
	}
	if ((hc->method == METHOD_POST || hc->method == METHOD_PUT || hc->method == METHOD_PATCH) &&
	    hc->read_idx >= hc->checked_idx) {
		r = fork();
		if (r < 0) {
			syslog(LOG_ERR, "fork: %s", strerror(errno));
			httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
			httpd_send_response(hc);
			exit(1);
		}
		if (r == 0) {
			/* Interposer process. */
			sub_process = 1;
			(void)close(p[0]);
			cgi_interpose_input(hc, p[1]);
			exit(0);
		}
		/* Need to schedule a kill for process r; but in the main process! */
	}
	(void)close(p[1]);
	if (p[0] != STDIN_FILENO) {
		dup2(p[0], STDIN_FILENO);
		(void)close(p[0]);
	}

	/* Set up stdout/stderr.  If we're doing CGI header parsing,
	** we need an output interposer too.  Also when the program
	** does that itself, if what it writes is to be encrypted.
	*/
	parse = strncmp(argp[0], "nph-", 4) != 0 && hc->mime_flag;
	if (parse || hc->ssl) {
		if (pipe(p) < 0) {
			syslog(LOG_ERR, "pipe: %s", strerror(errno));
			httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
			httpd_send_response(hc);
			exit(1);
		}
		r = fork();
		if (r < 0) {
			syslog(LOG_ERR, "fork: %s", strerror(errno));
			httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
			httpd_send_response(hc);
			exit(1);
		}
		if (r == 0) {
			/* Interposer process. */
			sub_process = 1;
			(void)close(p[1]);
			cgi_interpose_output(hc, p[0], parse);
			exit(0);
		}
		/* Need to schedule a kill for process r; but in the main process! */
		(void)close(p[0]);
		if (p[1] != STDOUT_FILENO)
			dup2(p[1], STDOUT_FILENO);
		if (p[1] != STDERR_FILENO)
			dup2(p[1], STDERR_FILENO);
		if (p[1] != STDOUT_FILENO && p[1] != STDERR_FILENO)
			(void)close(p[1]);
	} else {
		/* Otherwise, the request socket is stdout/stderr. */
		if (hc->conn_fd != STDOUT_FILENO)
			dup2(hc->conn_fd, STDOUT_FILENO);
		if (hc->conn_fd != STDERR_FILENO)
			dup2(hc->conn_fd, STDERR_FILENO);
	}

	/* At this point we would like to set close-on-exec again for hc->conn_fd
	** (see previous comments on Linux's broken behavior re: close-on-exec
	** and dup.)  Unfortunately there seems to be another Linux problem, or
	** perhaps a different aspect of the same problem - if we do this
	** close-on-exec in Linux, the socket stays open but stderr gets
	** closed - the last fd duped from the socket.  What a mess.  So we'll
	** just leave the socket as is, which under other OSs means an extra
	** file descriptor gets passed to the child process.  Since the child
	** probably already has that file open via stdin stdout and/or stderr,
	** this is not a problem.
	*/
	/* (void)set_cloexec(hc->conn_fd); */

#ifdef CGI_NICE
	/* Set priority. */
	nice(CGI_NICE);
#endif

	/* argp[0] is already set up with the basename of php_cgi */
	if (is_php(hc, NULL))
		binary = hc->hs->php_cgi;
	else if (is_ssi(hc, NULL))
		binary = hc->hs->ssi_cgi;
	else {
		/* Split the program into directory and binary, so we can chdir()
		** to the program's own directory.  This isn't in the CGI 1.1
		** spec, but it's what other HTTP servers do.
		*/
		directory = strdup(hc->expnfilename);
		if (!directory) {
			binary = hc->expnfilename;	/* ignore errors */
		} else {
			binary = strrchr(directory, '/');
			if (!binary) {
				binary = hc->expnfilename;
			} else {
				char *ptr;

				ptr = strstr(directory, "/./");
				if (ptr && (ptr + 2) == binary)
					binary = ptr;

				*binary++ = '\0';
				chdir(directory);	/* ignore errors */
			}
		}
	}

	/* Default behavior for SIGPIPE. */
	signal(SIGPIPE, SIG_DFL);

	/* Close the syslog descriptor so that the CGI program can't
	** mess with it.  All other open descriptors should be either
	** the listen socket(s), sockets from accept(), or the file-logging
	** fd, and all of those are set to close-on-exec, so we don't
	** have to close anything else.
	*/
	closelog();

	/* Run the program. */
	execve(binary, argp, envp);

	/* Something went wrong, in a chroot() we may not get this syslog() msg. */
	r = errno;
	if (parse || hc->ssl) {
		/* The reply is for the other end of stdout to send, it
		** may be encrypted.  Our stderr leads there too, and
		** the log message is not for the client.
		*/
		dprintf(STDOUT_FILENO, "%s 500 %s\r\nContent-Type: text/plain\r\n\r\n500 %s\r\n",
			parse ? "Status:" : "HTTP/1.0", err500title, err500title);
		dup2(STDIN_FILENO, STDERR_FILENO);
	} else {
		httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
		httpd_send_response(hc);
	}
	syslog(LOG_ERR, "execve %s(%s): %s", binary, hc->expnfilename, strerror(r));
	exit(1);
}

int httpd_cgi_track(struct httpd *hs, pid_t pid)
{
	int i;

	for (i = 0; i < hs->cgi_limit; i++) {
		if (hs->cgi_tracker[i] != 0)
			continue;

		hs->cgi_tracker[i] = pid;
		hs->cgi_count++;

		return 0;
	}

	return 1;		/* Error, no space? */
}

int httpd_cgi_untrack(struct httpd *hs, pid_t pid)
{
	int i;

	for (i = 0; i < hs->cgi_limit; i++) {
		if (hs->cgi_tracker[i] != pid)
			continue;

		hs->cgi_tracker[i] = 0;
		hs->cgi_count--;

		return 0;
	}

	return 1;		/* Not found in this server */
}

static int cgi(struct http_conn *hc)
{
	sigset_t mask;
	arg_t arg;
	int pid;

	/*
	** We are not going to leave the socket open after a CGI ... too difficult
	*/
	hc->do_keep_alive = 0;

	if (hc->hs->cgi_limit != 0 && hc->hs->cgi_count >= hc->hs->cgi_limit) {
		httpd_send_err(hc, 503, httpd_err503title, "", httpd_err503form, hc->encodedurl);
		return -1;
	}

	(void)httpd_clear_ndelay(hc->conn_fd);

	/* A program that is done at once must not be reaped before we
	** have it in our books, it would stay there forever.
	*/
	block_sigchld(&mask);
	pid = fork();
	if (pid < 0) {
		sigprocmask(SIG_SETMASK, &mask, NULL);
		syslog(LOG_ERR, "fork: %s", strerror(errno));
		httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
		return -1;
	}
	if (pid == 0) {
		/* Child process. */
		sub_process = 1;
		sigprocmask(SIG_SETMASK, &mask, NULL);
		httpd_unlisten(hc->hs);
		cgi_child(hc);
	}

	/* The child does the same, whoever gets there first */
	setpgid(pid, pid);

	httpd_cgi_track(hc->hs, pid);
	arg.p = cgi_proc_add(pid);
	sigprocmask(SIG_SETMASK, &mask, NULL);

	/* Parent process spawned CGI process PID. */
	syslog(LOG_INFO, "%.80s: CGI[%d] /%.200s%s \"%s\" \"%s\"",
	       httpd_client(hc), pid, hc->expnfilename, hc->encodedurl, hc->referer, hc->useragent);

#ifdef CGI_TIMELIMIT
	/* Schedule a kill for the child process, in case it runs too long */
	if (arg.p && !tmr_create(NULL, cgi_kill, arg, CGI_TIMELIMIT * 1000L, 0)) {
		syslog(LOG_CRIT, "tmr_create(cgi_kill child) failed");
		exit(1);
	}
#else
	if (arg.p)
		cgi_proc_del(arg.p);
#endif

	/* The child writes the response, and says when it is done */
	httpd_ssl_abandon(hc);

	hc->status = 200;
	hc->bytes_sent = CGI_BYTECOUNT;
	hc->should_linger = 0;

	return 0;
}


/*
 * This function checks the requested (expanded) filename against the
 * CGI pattern, taking into account if the filename is prefixed with
 * a VHOST.
 */
/* The file we are to send, without the directory of its host.  That is
** how patterns are written, for the URL.
*/
static char *skip_hostdir(struct http_conn *hc)
{
	size_t len = strlen(hc->hostdir);
	char *fn = hc->expnfilename;

	if (len > 0 && !strncmp(fn, hc->hostdir, len) && fn[len] == '/')
		return &fn[len + 1];

	return fn;
}

static int is_cgi(struct http_conn *hc)
{
	char *fn;

	assert(hc);
	assert(hc->hs);

	/* With the hostdir prefix out of the way we can match CGI patterns */
	fn = skip_hostdir(hc);
	if (hc->hs->cgi_pattern && match(hc->hs->cgi_pattern, fn))
		return 1;

	if (is_php(hc, fn))
		return 1;

	if (is_ssi(hc, fn))
		return 1;

	return 0;
}

/*
** Open path and stat what was opened, so the checks that follow and
** the reply are about the same file.  A file we may not read, e.g. an
** execute-only CGI, is only stat()ed and *fd is set to -1.
*/
static int open_file(const char *path, struct stat *st, int *fd)
{
	*fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (*fd < 0) {
		if (errno != EACCES)
			return -1;

		return stat(path, st);
	}

	if (fstat(*fd, st) < 0) {
		close(*fd);
		*fd = -1;
		return -1;
	}

	return 0;
}

/*
** Adds Vary: Accept-Encoding to relevant files.  For details, see
** https://www.maxcdn.com/blog/accept-encoding-its-vary-important/
** TODO: Refactor, too much focus on finding .gz files
*/
static char *mod_headers(struct http_conn *hc)
{
	int serve_dotgz = 0;
	char *fn = NULL;
	char *header = "";
	char *match[] = { ".js", ".css", ".xml", ".gz", ".html" };
	size_t i, len;
	struct stat st;
	int fd;

	if (hc->compression_type != COMPRESSION_GZIP)
		goto done;

	/* construct .gz filename, remember NUL */
	len = strlen(hc->expnfilename) + 4;
	fn = malloc(len);
	snprintf(fn, len, "%s.gz", hc->expnfilename);

	/* Is there a .gz file?  It is sent on the merits of the original,
	** so it has to be a file of its own, right next to it.  A link
	** may lead anywhere, to what no request for it would be given.
	*/
	fd = open(fn, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
	if (fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode)) {
		/* Is it world-readable or world-executable? and newer than original */
		if (st.st_mode & (S_IROTH | S_IXOTH) && st.st_mtime >= hc->sb.st_mtime)
			serve_dotgz = 1;
	}

	/* can serve .gz file and there is no previous encodings */
	if (serve_dotgz && hc->encodings[0] == 0) {
		httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, strlen(fn) + 2);
		strlcpy(hc->expnfilename, fn, hc->maxexpnfilename);

		if (hc->file_fd >= 0)
			close(hc->file_fd);
		hc->file_fd = fd;

		/* Last-Modified is that of the original */
		st.st_mtime = hc->sb.st_mtime;
		hc->sb = st;
		hc->compression_type = COMPRESSION_NONE; /* Compressed already, do not call zlib */
		httpd_realloc_str(&hc->encodings, &hc->maxencodings, 5);
		strncpy(hc->encodings, "gzip", hc->maxencodings);
	} else if (fd >= 0) {
		close(fd);
	}

	free(fn);
done:
	/* no zlib */
	if (!hc->has_deflate)
		hc->compression_type = COMPRESSION_NONE;
	/* don't try to compress non-text files unless it's javascript */
	else if (strncmp(hc->type, "text/", 5) && strcmp(hc->type, "application/javascript"))
		hc->compression_type = COMPRESSION_NONE;
        /* don't try to compress really small things */
	else if (hc->sb.st_size < 256)
		hc->compression_type = COMPRESSION_NONE;

	fn = strrchr(hc->expnfilename, '.');
	if (strstr(hc->encodings, "gzip")) {
		header = "Vary: Accept-Encoding\r\n";
	} else if (fn) {
		for (i = 0; i < NELEMS(match); i++) {
			if (strcmp(fn, match[i]))
				continue;

			header = "Vary: Accept-Encoding\r\n";
			break;
		}
	}

	return header;
}

int httpd_start_request(struct http_conn *hc, struct timeval *now)
{
	static const char *index_names[] = { INDEX_NAMES };
	size_t expnlen, indxlen, i;
	char *cp, *pi;
	int is_icon;

	is_icon = mmc_icon_check(hc->decodedurl, &hc->sb);
	if (is_icon) {
		httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, strlen(hc->decodedurl) + 1);
		strlcpy(hc->expnfilename, hc->decodedurl, hc->maxexpnfilename);
		strcpy(hc->pathinfo, "");
		goto sneaky;
	}

	/* Open and stat the file. */
	if (open_file(hc->expnfilename, &hc->sb, &hc->file_fd) < 0) {
		if (ENOENT == errno || ENOTDIR == errno)
			return not_found(hc);

		if (!dir_check(hc))
			httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
		return -1;
	}

	/* Is it world-readable or world-executable?  We check explicitly instead
	** of just trying to open it, so that no one ever gets surprised by
	** a file that's not set world-readable and yet somehow is
	** readable by the HTTP server and therefore the *whole* world.
	*/
	if (!(hc->sb.st_mode & (S_IROTH | S_IXOTH))) {
		syslog(LOG_INFO, "%.80s URL \"%s\" resolves to a non world-readable file",
		       httpd_client(hc), hc->encodedurl);
		httpd_send_err(hc, 403, err403title, "",
			       ERROR_FORM(err403form, "The requested URL '%s' resolves to a file that is not world-readable.\n"),
			       hc->encodedurl);
		return -1;
	}

	expnlen = strlen(hc->expnfilename);

	/* Is it a directory? */
	if (S_ISDIR(hc->sb.st_mode)) {
		/* If there's pathinfo, it's just a non-existent file. */
		if (hc->pathinfo[0] != '\0')
			return not_found(hc);

		/* Special handling for directory URLs that don't end in a slash.
		** We send back an explicit redirect with the slash, because
		** otherwise many clients can't build relative URLs properly.
		*/
		if (strcmp(hc->origfilename, "") != 0 &&
		    strcmp(hc->origfilename, ".") != 0 && hc->origfilename[strlen(hc->origfilename) - 1] != '/') {
			send_dirredirect(hc);
			return -1;
		}

		/* Check for an index file, on failure hc->sb is still the directory. */
		if (hc->file_fd >= 0) {
			close(hc->file_fd);
			hc->file_fd = -1;
		}

		for (i = 0; i < NELEMS(index_names); ++i) {
			/* +2 = extra slash plus \0, strlen() returns length without \0 */
			httpd_realloc_str(&hc->indexname, &hc->maxindexname, expnlen + 2 + strlen(index_names[i]));
			strcpy(hc->indexname, hc->expnfilename);
			indxlen = strlen(hc->indexname);
			if (indxlen == 0 || hc->indexname[indxlen - 1] != '/')
				strcat(hc->indexname, "/");
			if (strcmp(hc->indexname, "./") == 0)
				hc->indexname[0] = '\0';
			strcat(hc->indexname, index_names[i]);
			if (open_file(hc->indexname, &hc->sb, &hc->file_fd) >= 0)
				goto got_one;
		}

		/* Nope, no index file, so it's an actual directory request. */
#ifdef GENERATE_INDEXES
		/* Directories must be readable for indexing. */
		if (!(hc->sb.st_mode & S_IROTH)) {
			syslog(LOG_INFO, "%.80s URL \"%s\" tried to index a directory with indexing disabled",
			       httpd_client(hc), hc->encodedurl);
			httpd_send_err(hc, 403, err403title, "",
				       ERROR_FORM(err403form,
						  "The requested URL '%s' resolves to a directory that has indexing disabled.\n"),
				       hc->encodedurl);
			return -1;
		}

#ifdef ACCESS_FILE
		/* Check access file for this directory. */
		if (access_check(hc, hc->expnfilename) == -1)
			return -1;
#endif

#ifdef AUTH_FILE
		/* Check authorization for this directory. */
		if (auth_check(hc, hc->expnfilename) == -1)
			return -1;
#endif

		/* Referer check. */
		if (!check_referer(hc))
			return -1;
		/* Ok, generate an index. */
		return ls(hc);
#else /* GENERATE_INDEXES */
		syslog(LOG_INFO, "%.80s URL \"%s\" tried to index a directory",
		       httpd_client(hc), hc->encodedurl);
		httpd_send_err(hc, 403, err403title, "",
			       ERROR_FORM(err403form,
					  "The requested URL '%s' is a directory, and directory indexing is disabled on this server.\n"),
			       hc->encodedurl);
		return -1;
#endif /* GENERATE_INDEXES */

	got_one:
		/* Got an index file.  Expand symlinks again.
		** More pathinfo means something went wrong.
		*/
		cp = expand_symlinks(hc->indexname, &pi, hc->hs->no_symlink_check, hc->tildemapped);
		if (!cp || pi[0] != '\0') {
			httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
			return -1;
		}

		expnlen = strlen(cp);
		httpd_realloc_str(&hc->expnfilename, &hc->maxexpnfilename, expnlen + 1);
		strlcpy(hc->expnfilename, cp, hc->maxexpnfilename);

		/* Now, is the index version world-readable or world-executable? */
		if (!(hc->sb.st_mode & (S_IROTH | S_IXOTH))) {
			syslog(LOG_INFO, "%.80s URL \"%s\" resolves to a non-world-readable index file",
			       httpd_client(hc), hc->encodedurl);
			httpd_send_err(hc, 403, err403title, "",
				       ERROR_FORM(err403form,
						  "The requested URL '%s' resolves to an index file that is not world-readable.\n"),
				       hc->encodedurl);
			return -1;
		}
	} else if (!S_ISREG(hc->sb.st_mode)) {
		/* Err, not a regular file and not a directory? */
		return not_found(hc);
	}

#ifdef ACCESS_FILE
	/* Check access for this directory. */
	if (access_check(hc, NULL) == -1)
		return -1;
#endif /* ACCESS_FILE */

#ifdef AUTH_FILE
	/* Check authorization for this directory. */
	if (auth_check(hc, NULL) == -1)
		return -1;
#endif /* AUTH_FILE */

sneaky:
	/* Referer check. */
	if (!check_referer(hc))
		return -1;

	if (hc->method == METHOD_OPTIONS) {
		time_t now;
		char buf[1000];
		char nowbuf[100];
		const char *rfc1123fmt = "%a, %d %b %Y %H:%M:%S GMT";

		now = time(NULL);
		strftime(nowbuf, sizeof(nowbuf), rfc1123fmt, gmtime(&now));

		snprintf(buf, sizeof(buf),
			 "%.20s %d %s\r\n"
			 "Date: %s\r\n"
			 "Server: %s\r\n"
			 "Allow: %sOPTIONS,GET,HEAD\r\n",
			 hc->protocol, 200, "OK", nowbuf,
			 EXPOSED_SERVER_SOFTWARE,
			 is_cgi(hc) ? "POST," : "");
		add_response(hc, buf);

		if (hc->hs->max_age >= 0) {
			if (hc->hs->max_age == 0)
				snprintf(buf, sizeof(buf),
					 "Cache-control: no-cache,no-store\r\n");
			else
				snprintf(buf, sizeof(buf),
					 "Cache-control: max-age=%d\r\n",
					 hc->hs->max_age);
			add_response(hc, buf);
		}

		add_hsts(hc);

		snprintf(buf, sizeof(buf),
			 "Content-Length: 0\r\n"
			 "Content-Type: text/html\r\n"
			 "\r\n");
		add_response(hc, buf);

		return 0;
	}

	/* Is it world-executable and in the CGI area? */
	if (is_cgi(hc)) {
		/* SSI pages take no path info, cgi-bin/ssi is only told of the page */
		if (is_ssi(hc, NULL) && hc->pathinfo[0] != '\0') {
			httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);
			return -1;
		}

		/* A program in the home directory of a user would run as
		** the user of the server, not as its owner.  Only SSI
		** pages are let through, those never run programs.
		*/
		if (hc->tildemapped && (is_php(hc, NULL) || !is_ssi(hc, NULL))) {
			syslog(LOG_INFO, "%.80s URL \"%s\" is a program of a user, rejecting.",
			       httpd_client(hc), hc->encodedurl);
			httpd_send_err(hc, 403, err403title, "",
				       ERROR_FORM(err403form, "The requested URL '%s' "
						  "is forbidden.\n"), hc->encodedurl);
			return -1;
		}

		if (hc->sb.st_mode & S_IXOTH && hc->hs->cgi_enabled)
			return cgi(hc);

		if (is_php(hc, NULL) || is_ssi(hc, NULL))
			return cgi(hc);

		syslog(LOG_DEBUG, "%.80s URL \"%s\" is a CGI but not executable, "
		       "or CGI is disabled, rejecting.",
		       httpd_client(hc), hc->encodedurl);
		httpd_send_err(hc, 403, err403title, "",
			       ERROR_FORM(err403form, "The requested URL '%s' "
					  "is forbidden.\n"), hc->encodedurl);
		return -1;
	}

	if (hc->pathinfo[0] != '\0') {
		syslog(LOG_INFO, "%.80s URL \"%s\" has pathinfo but isn't CGI", httpd_client(hc), hc->encodedurl);
		httpd_send_err(hc, 403, err403title, "",
			       ERROR_FORM(err403form,
					  "The requested URL '%s' is not a valid CGI.\n"), hc->encodedurl);
		return -1;
	}

	if (hc->method != METHOD_GET && hc->method != METHOD_HEAD) {
		httpd_send_err(hc, 501, err501title, "", err501form, httpd_method_str(hc->method));
		return -1;
	}

	figure_mime(hc);

	if (hc->method == METHOD_HEAD) {
		char *extra = mod_headers(hc);

		send_mime(hc, 200, ok200title, hc->encodings, extra, hc->type, hc->sb.st_size, hc->sb.st_mtime);
	} else if (hc->if_modified_since != (time_t)-1 && hc->if_modified_since >= hc->sb.st_mtime) {
		send_mime(hc, 304, err304title, hc->encodings, "", hc->type, (off_t) - 1, hc->sb.st_mtime);
	} else {
		char *extra = mod_headers(hc);

		hc->file_address = mmc_map(hc->file_fd, hc->expnfilename, &(hc->sb), now);
		if (!hc->file_address) {
			syslog(LOG_ERR, "mmc_map(%s): cannot find %s", hc->expnfilename, is_icon ? "icon" : "file");
			if (is_icon)
				httpd_send_err(hc, 404, err404title, "", err404form, hc->encodedurl);
			else
				httpd_send_err(hc, 500, err500title, "", err500form, hc->encodedurl);
			return -1;
		}

		send_mime(hc, 200, ok200title, hc->encodings, extra, hc->type, hc->sb.st_size, hc->sb.st_mtime);
	}

	return 0;
}


static void make_log_entry(struct http_conn *hc)
{
	char *ru;
	char url[305];
	char bytes[40];

	if (hc->hs->no_log)
		return;

	/* This is straight CERN Combined Log Format - the only tweak
	** being that if we're using syslog() we leave out the date, because
	** syslogd puts it in.  The included syslogtocern script turns the
	** results into true CERN format.
	*/

	/* Format remote user. */
	if (hc->remoteuser[0] != '\0')
		ru = hc->remoteuser;
	else
		ru = "-";

	/* If we're vhosting, prepend the hostname to the url.  This is
	** a little weird, perhaps writing separate log files for
	** each vhost would make more sense.
	*/
	if (hc->hs->vhost && !hc->tildemapped)
		snprintf(url, sizeof(url), "/%.100s%.200s", get_hostname(hc), hc->encodedurl);
	else
		snprintf(url, sizeof(url), "%.200s", hc->encodedurl);

	/* Format the bytes. */
	if (hc->bytes_sent >= 0)
		snprintf(bytes, sizeof(bytes), "%" PRId64, (int64_t)hc->bytes_sent);
	else
		strcpy(bytes, "-");

	syslog(LOG_INFO, "%.80s: %s \"%s %.200s %s\" %d %s \"%.200s\" \"%.200s\"",
	       httpd_client(hc), ru, httpd_method_str(hc->method), url, hc->protocol,
	       hc->status, bytes, hc->referer, hc->useragent);
}


/* Returns 1 if ok to serve the url, 0 if not. */
static int check_referer(struct http_conn *hc)
{
	int r;

	/* Are we doing referer checking at all? */
	if (!hc->hs->url_pattern)
		return 1;

	r = really_check_referer(hc);
	if (!r) {
		syslog(LOG_INFO, "%.80s non-local referer \"%s%s\" \"%s\"",
		       httpd_client(hc), get_hostname(hc), hc->encodedurl, hc->referer);
		httpd_send_err(hc, 403, err403title, "",
			       ERROR_FORM(err403form, "You must supply a local referer to get URL '%s' from this server.\n"),
			       hc->encodedurl);
	}

	return r;
}


/* The URL may be for what it names, or for what it led us to: the
** index file of a directory, say.
*/
static int referer_url(struct http_conn *hc)
{
	return match(hc->hs->url_pattern, hc->origfilename) ||
	       match(hc->hs->url_pattern, hc->expnfilename) ||
	       match(hc->hs->url_pattern, skip_hostdir(hc));
}

/* Returns 1 if ok to serve the url, 0 if not. */
static int really_check_referer(struct http_conn *hc)
{
	struct httpd *hs;
	char *cp1;
	char *cp2;
	char *cp3;
	static char *refhost = NULL;
	static size_t refhost_size = 0;
	char *lp;

	hs = hc->hs;

	/* Check for an empty referer. */
	if (!hc->referer || hc->referer[0] == '\0' || (cp1 = strstr(hc->referer, "//")) == NULL) {
		/* Disallow if we require a referer and the url matches. */
		if (hs->no_empty_referers && referer_url(hc))
			return 0;

		/* Otherwise ok. */
		return 1;
	}

	/* Extract referer host. */
	cp1 += 2;
	for (cp2 = cp1; *cp2 != '/' && *cp2 != ':' && *cp2 != '\0'; ++cp2)
		continue;
	httpd_realloc_str(&refhost, &refhost_size, cp2 - cp1);
	for (cp3 = refhost; cp1 < cp2; ++cp1, ++cp3)
		if (isupper(*cp1))
			*cp3 = tolower(*cp1);
		else
			*cp3 = *cp1;
	*cp3 = '\0';

	/* Local pattern? */
	if (hs->local_pattern) {
		lp = hs->local_pattern;
	} else {
		/* No local pattern.  What's our hostname? */
		if (!hs->vhost) {
			/* Not vhosting, use the server name. */
			lp = hs->server_hostname;
			if (!lp)
				/* Couldn't figure out local hostname - give up. */
				return 1;
		} else {
			/* We are vhosting, use the hostname on this connection. */
			lp = hc->hostname;
			if (!lp)
				/* Oops, no hostname.  Maybe it's an old browser that
				** doesn't send a Host: header.  We could figure out
				** the default hostname for this IP address, but it's
				** not worth it for the few requests like this.
				*/
				return 1;
		}
	}

	/* If the referer host doesn't match the local host pattern, and
	** the filename does match the url pattern, it's an illegal reference.
	*/
	if (!match(lp, refhost) && referer_url(hc))
		return 0;

	/* Otherwise ok. */
	return 1;
}


char *httpd_ntoa(sockaddr_t *sa)
{
#ifdef USE_IPV6
	static char str[200];

	if (getnameinfo(&sa->sa, sockaddr_len(sa), str, sizeof(str), 0, 0, NI_NUMERICHOST) != 0) {
		str[0] = '?';
		str[1] = '\0';
	} else if (IN6_IS_ADDR_V4MAPPED(&sa->sin6.sin6_addr) && strncmp(str, "::ffff:", 7) == 0) {
		/* Elide IPv6ish prefix for IPv4 addresses. */
		memmove(str, &str[7], strlen(str) - 6);
	}

	return str;
#else
	return inet_ntoa(sa->sin.sin_addr);
#endif
}

short httpd_port(sockaddr_t *sa)
{
#ifdef USE_IPV6
    if (sa->sa.sa_family == AF_INET6)
	    return htons(sa->sin6.sin6_port);
#endif
    return ntohs(sa->sin.sin_port);
}

char *httpd_client(struct http_conn *hc)
{
	return hc->client.address;
}

unsigned short httpd_client_port(struct http_conn *hc)
{
	return httpd_port(&hc->client);
}

static int sockaddr_check(sockaddr_t *sa)
{
	switch (sa->sa.sa_family) {
	case AF_INET:
		return 1;

#ifdef USE_IPV6
	case AF_INET6:
		return 1;
#endif

	default:
		return 0;
	}
}


static size_t sockaddr_len(sockaddr_t *sa)
{
	switch (sa->sa.sa_family) {
	case AF_INET:
		return sizeof(struct sockaddr_in);

#ifdef USE_IPV6
	case AF_INET6:
		return sizeof(struct sockaddr_in6);
#endif

	default:
		return 0;	/* shouldn't happen */
	}
}


#ifndef HAVE_ATOLL
static long long atoll(const char *str)
{
	long long value;
	long long sign;

	while (isspace(*str))
		++str;

	switch (*str) {
	case '-':
		sign = -1;
		++str;
		break;

	case '+':
		sign = 1;
		++str;
		break;

	default:
		sign = 1;
		break;
	}

	value = 0;
	while (isdigit(*str)) {
		value = value * 10 + (*str - '0');
		++str;
	}

	return sign * value;
}
#endif /* HAVE_ATOLL */


/* Read the requested buffer completely, accounting for interruptions. */
ssize_t httpd_read(struct http_conn *hc, void *buf, size_t len)
{
	ssize_t rc;

	if (hc->ssl)
		return httpd_ssl_read(hc, buf, len);

	/* Yes, it's a regular read() here, not file_read() */
	rc = read(hc->conn_fd, buf, len);
	if (rc == -1)
		hc->errmsg = strerror(errno);

	return rc;
}


/* In a sub-process, write the requested buffer completely.  The main
** process never waits for a client, it writes what the socket takes
** and the caller comes back with the rest when there is room again.
*/
ssize_t httpd_write(struct http_conn *hc, void *buf, size_t len)
{
	ssize_t rc;

	if (hc->ssl)
		return httpd_ssl_write(hc, buf, len);

	if (sub_process) {
		rc = file_write(hc->conn_fd, buf, len);
	} else {
		do {
			rc = write(hc->conn_fd, buf, len);
		} while (rc < 0 && errno == EINTR);
	}
	if (rc == -1)
		hc->errmsg = strerror(errno);

	return rc;
}

ssize_t httpd_writev(struct http_conn *hc, struct iovec *iov, int num)
{
	ssize_t rc;

	if (hc->ssl)
		return httpd_ssl_writev(hc, iov, num);

	rc = writev(hc->conn_fd, iov, num);
	if (rc == -1)
		hc->errmsg = strerror(errno);

	return rc;
}


/* Generate debugging statistics syslog message. */
void httpd_logstats(long secs)
{
	if (str_alloc_count <= 0)
		return;

	syslog(LOG_INFO, "  libhttpd - %d strings allocated, %lu bytes (%g bytes/str)",
	       str_alloc_count, (unsigned long)str_alloc_size, (float)str_alloc_size / str_alloc_count);
}
