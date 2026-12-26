/* ssi - server-side-includes CGI program
**
** Copyright (C) 1995  Jef Poskanzer <jef@mail.acme.com>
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

/* System headers */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <regex.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

/* Local headers */
#include "libhttpd.h"
#include "merecat.h"
#include "match.h"
#include "htfile.h"


#define ST_GROUND 0
#define ST_MINUS1 1
#define ST_MINUS2 2

#define ERRMSG_DEFAULT "[an error occurred while processing this directive]"
#define MAX_DEPTH 16
#define MAX_IF 16
#define MAX_VARS 64
#define MAX_VALUE 1024
#define MAX_NAME 64

static char *doc_file;		/* The page, relative to the server directory */
static char *doc_root;		/* Its web root, which differs with virtual hosts */
static char *doc_uri;
static char *doc_home;		/* For the page of a user, their directory */
static char *pattern_cgi;
static char *pattern_php;
static char *pattern_ssi;
static int follow;			/* Symlinks, also out of the server directory */
static int allow_exec;			/* The exec directive, never for the page of a user */
static int allow_cgi;			/* The server runs CGI programs, never for a user */
static int max_depth = 8;
static pid_t child;			/* The program a directive is waiting for */
static char *errmsg = NULL;
static char timefmt[100];
static char timefmt_page[100];		/* Without what files that are not pages say */
static int sizefmt;

/* The page and the files it is in the middle of including */
static struct stat stack[MAX_DEPTH];
static int depth;

/* Variables of the set directive */
static struct {
	char *name;
	char *value;
	int page;		/* Set by a page, not by another file it includes */
} vars[MAX_VARS];
static int nvars;

/* Open if directives, and if the page is printed where we are */
static struct {
	int outer;		/* Was printing when the if started */
	int done;		/* A branch has been taken */
} ifs[MAX_IF];
static int nif;			/* Counts on past MAX_IF, to tell their endif */
static int if_base;		/* Those below belong to an including file */
static int printing = 1;

/* How echo prints, and the variable of set, for the tags that follow */
enum { ENC_ENTITY, ENC_URL, ENC_NONE };
static int encoding;
static char *set_name;

extern char **environ;

#define SF_BYTES 0
#define SF_ABBREV 1

static void read_file(char *filename, FILE *fp);
static const char *fmt_time(time_t t, int gmt);


/* Request headers and the query end up in the page, keep them text */
static void html_puts(const char *str)
{
	for (; *str; str++) {
		switch (*str) {
		case '<':
			fputs("&lt;", stdout);
			break;
		case '>':
			fputs("&gt;", stdout);
			break;
		case '&':
			fputs("&amp;", stdout);
			break;
		case '"':
			fputs("&quot;", stdout);
			break;
		case '\'':
			fputs("&#39;", stdout);
			break;
		default:
			putchar(*str);
			break;
		}
	}
}

/* For errors before any of the page is sent, these get their own status */
static void send_error(char *status, char *reason)
{
	char *srv = getenv("SERVER_SOFTWARE");

	printf("Status: %s\n"
	       "Content-Type: text/html\n\n"
	       "<!DOCTYPE html>\n"
	       "<html>\n"
	       " <head>\n"
	       "  <title>%s</title>\n"
	       "  <link rel=\"icon\" type=\"image/x-icon\" href=\"/icons/favicon.ico\">\n"
	       "%s"
	       " </head>\n"
	       " <body>\n"
	       "<div id=\"wrapper\" tabindex=\"-1\">\n"
	       "<h2>%s</h2>\n"
	       "<p>%s</p>\n"
	       "<address>", status, status, httpd_css_default(), status, reason);
	html_puts(srv ? srv : PACKAGE_NAME);
	printf(" httpd</address>\n"
	       "</div>\n"
	       "</body></html>\n");
}

static void show_errmsg(void)
{
	if (!errmsg)
		return;

	fputs(errmsg, stdout);
}

static void not_found2(char *directive, char *tag, char *filename2)
{
	syslog(LOG_NOTICE, "The filename requested in a %s %s directive; %s, "
	       "does not seem to exist.", directive, tag, filename2);
	show_errmsg();
}


static void not_permitted(char *directive, char *tag, char *val)
{
	syslog(LOG_NOTICE, "The filename requested in the %s %s=%.256s directive, "
	       "is not allowed.", directive, tag, val);
	show_errmsg();
}


static void not_nested(char *filename, char *val)
{
	syslog(LOG_NOTICE, "The file %s includes %s, which includes itself or "
	       "is nested more than %d levels deep.", filename, val, max_depth);
	show_errmsg();
}


static void too_long(char *filename)
{
	syslog(LOG_NOTICE, "The requested server-side-includes filename, %s, "
	       "has a directive that is too long.", filename);
	show_errmsg();
}


static void unknown_directive(char *filename, char *directive)
{
	syslog(LOG_NOTICE, "The requested server-side-includes filename, %s, "
	       "tried to use an unknown directive, %s.", filename, directive);
	show_errmsg();
}


static void unknown_tag(char *filename, char *directive, char *tag)
{
	syslog(LOG_NOTICE, "The requested server-side-includes filename, %s, "
	       "tried to use directive %s with an unknown tag, %s.", filename,
	       directive, tag);
	show_errmsg();
}


static void unknown_value(char *filename, char *directive, char *tag, char *val)
{
	syslog(LOG_NOTICE, "The requested server-side-includes filename, %s, "
	       "tried to use directive %s %s with an unknown value, %s.",
	       filename, directive, tag, val);
	show_errmsg();
}

/* Is any component of path a .. */
static int has_dotdot(const char *path)
{
	const char *cp;

	for (cp = path; (cp = strstr(cp, "..")); cp += 2) {
		if ((cp == path || cp[-1] == '/') && (cp[2] == '/' || cp[2] == '\0'))
			return 1;
	}

	return 0;
}

/* Decodes the %XX of a URL, in place */
static void unescape(char *str)
{
	char *dst = str;
	char hex[3] = "";

	for (; *str; str++) {
		if (str[0] == '%' && isxdigit((unsigned char)str[1]) && isxdigit((unsigned char)str[2])) {
			hex[0] = str[1];
			hex[1] = str[2];
			*dst = (char)strtol(hex, NULL, 16);
			if (*dst) {
				str += 2;
				dst++;
				continue;
			}
		}
		*dst++ = *str;
	}
	*dst = '\0';
}

/* The include variables, those that are not in the environment */
static const char *special[] = {
	"DATE_GMT", "DATE_LOCAL", "DOCUMENT_NAME", "DOCUMENT_URI",
	"LAST_MODIFIED", "QUERY_STRING_UNESCAPED",
};

static const char *get_special(const char *name)
{
	static char *query;
	const char *cp;

	if (!strcmp(name, "DATE_GMT"))
		return fmt_time(time(NULL), 1);
	if (!strcmp(name, "DATE_LOCAL"))
		return fmt_time(time(NULL), 0);
	if (!strcmp(name, "DOCUMENT_NAME")) {
		/* The name of the page, without its directory. */
		cp = strrchr(doc_file, '/');
		return cp ? cp + 1 : doc_file;
	}
	if (!strcmp(name, "DOCUMENT_URI"))
		return doc_uri;
	if (!strcmp(name, "LAST_MODIFIED"))
		return fmt_time(stack[0].st_mtime, 0);
	if (!strcmp(name, "QUERY_STRING_UNESCAPED")) {
		cp = getenv("QUERY_STRING");
		if (!query && cp) {
			query = strdup(cp);
			if (query)
				unescape(query);
		}
		return query ? query : "";
	}

	return NULL;
}

static int find_var(const char *name)
{
	int i;

	for (i = 0; i < nvars; i++) {
		if (!strcmp(vars[i].name, name))
			break;
	}

	return i;
}

/* What the page has set comes first, then our own, then the environment */
static const char *get_var(const char *name)
{
	const char *val;
	int i;

	i = find_var(name);
	if (i < nvars)
		return vars[i].value;

	val = get_special(name);
	if (val)
		return val;

	return getenv(name);
}

static int set_var(const char *name, const char *value, int page)
{
	char *val;
	int i;

	i = find_var(name);
	if (i == MAX_VARS)
		return -1;

	val = strdup(value);
	if (!val)
		return -1;

	if (i == nvars) {
		vars[i].name = strdup(name);
		if (!vars[i].name) {
			free(val);
			return -1;
		}
		nvars++;
	}
	free(vars[i].value);
	vars[i].value = val;
	vars[i].page = page;

	return 0;
}

/*
** Copies str with every $NAME and ${NAME} replaced by the value of that
** variable, nothing if it is not set.  A \$ is a plain dollar sign.
*/
static void expand(const char *str, char *buf, size_t len)
{
	const char *val, *cp;
	char name[MAX_NAME];
	size_t n = 0;
	size_t i;
	int brace;

	while (*str && n < len - 1) {
		if (str[0] == '\\' && str[1] == '$') {
			buf[n++] = '$';
			str += 2;
			continue;
		}

		if (str[0] != '$') {
			buf[n++] = *str++;
			continue;
		}

		brace = str[1] == '{';
		cp = &str[1 + brace];
		for (i = 0; (isalnum((unsigned char)*cp) || *cp == '_') && i < sizeof(name) - 1; i++)
			name[i] = *cp++;
		name[i] = '\0';

		/* Not the name of a variable, a dollar sign like any other */
		if (i == 0 || (brace && *cp != '}')) {
			buf[n++] = *str++;
			continue;
		}
		str = cp + brace;

		val = get_var(name);
		buf[n] = '\0';
		n = strlcat(buf, val ? val : "", len);
		if (n >= len)
			n = len - 1;
	}
	buf[n] = '\0';
}

/*
** Drops empty and . components, in place.  A name can then be written
** in one way only, the one the patterns of the server are written for.
** The page of a user, in their home, has an absolute name that stays so.
*/
static void clean_path(char *path)
{
	char *src = path, *dst = path;

	if (*path == '/')
		path = ++dst;

	while (*src) {
		if (*src == '/' || (*src == '.' && (src[1] == '/' || src[1] == '\0'))) {
			src++;
			continue;
		}

		if (dst != path)
			*dst++ = '/';
		while (*src && *src != '/')
			*dst++ = *src++;
	}
	*dst = '\0';
}

/* Used for the various commands that accept a file name.
** These commands accept two tags:
**   virtual
**     Gives a virtual path to a document on the server, from the web
**     root if it starts with a slash.
**   file
**     Gives a pathname relative to the current directory.
** Neither can use .. in the path, so fn is always below the web root.
*/
static int is_file_tag(char *filename, char *directive, char *tag)
{
	if (strcmp(tag, "virtual") && strcmp(tag, "file")) {
		unknown_tag(filename, directive, tag);
		return 0;
	}

	return 1;
}

/* The file of such a tag.  Any tag but file is a virtual path. */
static int get_filename(char *filename, char *directive, char *tag, char *val, char *fn, size_t fnsize)
{
	char *cp;

	if (val[0] == '\0' || has_dotdot(val) || (val[0] == '/' && !strcmp(tag, "file"))) {
		not_permitted(directive, tag, val);
		return -1;
	}

	if (val[0] == '/') {
		/* File names are relative to the server directory, like doc_file */
		strlcpy(fn, doc_root, fnsize);
	} else {
		strlcpy(fn, filename, fnsize);
		cp = strrchr(fn, '/');
		if (cp)
			cp[1] = '\0';
		else
			fn[0] = '\0';
	}

	if (strlcat(fn, val, fnsize) >= fnsize) {
		not_permitted(directive, tag, val);
		return -1;
	}
	clean_path(fn);

	return 0;
}

/* Is path in dir, or dir itself */
static int in_dir(const char *path, const char *dir)
{
	size_t len = strlen(dir);

	return !strncmp(path, dir, len) && (path[len] == '/' || path[len] == '\0');
}

/*
** With symlink checking the server only serves what is, with all links
** followed, in its own directory, or for the page of a user in theirs.
** Replaces fn with where it leads.
*/
static int follow_symlinks(char *fn, size_t fnsize)
{
	static char cwd[PATH_MAX];
	char real[PATH_MAX];
	size_t len;

	if (follow)
		return 0;

	if (!realpath(fn, real) || (!cwd[0] && !getcwd(cwd, sizeof(cwd))))
		return -1;

	/* Names in the server directory are relative to it, also in a chroot */
	len = strlen(cwd);
	if (len == 1)
		len = 0;
	if (len == 0 || (in_dir(real, cwd) && real[len]))
		return strlcpy(fn, &real[len + 1], fnsize) >= fnsize ? -1 : 0;

	if (doc_home && in_dir(real, doc_home))
		return strlcpy(fn, real, fnsize) >= fnsize ? -1 : 0;

	return -1;
}

/* The directory of the access file that applies to path, if any */
static char *htfile_dir(const char *path, const char *htfile)
{
	char dir[PATH_MAX];
	char *cp;

	strlcpy(dir, path, sizeof(dir));
	cp = strrchr(dir, '/');
	if (!cp)
		strlcpy(dir, ".", sizeof(dir));
	else
		cp[cp == dir] = '\0';

	return find_htfile(doc_root, dir, htfile);
}

/*
** The client got the page, so it passed the access file that applies
** to the page, if any.  That says nothing about another access file.
** Ours is that of the page, looked up once for each kind of file.
*/
static int may_access(const char *filename, const char *htfile, char **ours)
{
	char *theirs;
	int rc;

	if (strstr(filename, htfile))
		return 0;

	theirs = htfile_dir(filename, htfile);
	if (!theirs)
		return 1;

	if (!*ours)
		*ours = htfile_dir(doc_file, htfile);

	rc = *ours && !strcmp(*ours, theirs);
	free(theirs);

	return rc;
}

/* The name of a file in its web root, as in a URL without the first slash */
static const char *web_name(const char *filename)
{
	size_t len = strlen(doc_root);

	if (strcmp(doc_root, ".") && !strncmp(filename, doc_root, len) && filename[len] == '/')
		filename += len + 1;

	return filename;
}

/* Would the server run filename, as CGI or PHP, instead of sending it */
static int is_script(const char *filename, const char *pattern)
{
	return match(pattern, web_name(filename));
}

/*
** Where the name of a file or virtual tag leads, in fn, if the server
** would let this client have it.  Returns -1, with the error message
** for the page written, if not.
*/
static int find_file(char *filename, char *directive, char *tag, char *name, char *fn, size_t fnsize)
{
	static char *auth_dir, *access_dir;

	if (get_filename(filename, directive, tag, name, fn, fnsize) < 0)
		return -1;

	if (follow_symlinks(fn, fnsize)
#ifdef AUTH_FILE
	    || !may_access(fn, AUTH_FILE, &auth_dir)
#endif
#ifdef ACCESS_FILE
	    || !may_access(fn, ACCESS_FILE, &access_dir)
#endif
		) {
		not_permitted(directive, tag, fn);
		return -1;
	}

	return 0;
}

/* Opens what find_file() found, to be sent as it is */
static int open_found(char *directive, char *tag, char *fn, struct stat *st)
{
	int fd;

	if (is_script(fn, pattern_cgi) || is_script(fn, pattern_php)) {
		not_permitted(directive, tag, fn);
		return -1;
	}

	fd = open(fn, O_RDONLY | O_NONBLOCK);
	if (fd < 0) {
		not_found2(directive, tag, fn);
		return -1;
	}

	/* Regular and world readable, like any file the server sends */
	if (fstat(fd, st) || !S_ISREG(st->st_mode) || !(st->st_mode & S_IROTH)) {
		not_permitted(directive, tag, fn);
		close(fd);
		return -1;
	}

	return fd;
}

static int open_file(char *filename, char *directive, char *tag, char *val, char *fn, size_t fnsize, struct stat *st)
{
	char name[MAX_VALUE];

	if (!is_file_tag(filename, directive, tag))
		return -1;

	expand(val, name, sizeof(name));
	if (find_file(filename, directive, tag, name, fn, fnsize) < 0)
		return -1;

	return open_found(directive, tag, fn, st);
}


/* A time in the timefmt of the page, good until the next call */
static const char *fmt_time(time_t t, int gmt)
{
	static char buf[500];
	struct tm *tm;

	if (gmt)
		tm = gmtime(&t);
	else
		tm = localtime(&t);

	if (!tm || !strftime(buf, sizeof(buf), timefmt, tm))
		buf[0] = '\0';

	return buf;
}


/* A byte count formatted as 1,234,567 */
static void show_bytes(long long size)
{
	if (size < 1000) {
		printf("%lld", size);
		return;
	}

	show_bytes(size / 1000);
	printf(",%03lld", size % 1000);
}

static void show_size(long long size)
{
	const char *unit = "KMG";

	if (sizefmt == SF_BYTES || size < 1024) {
		show_bytes(size);
		return;
	}

	for (size /= 1024; size >= 1024 && unit[1]; size /= 1024)
		unit++;
	printf("%lld%c", size, *unit);
}

/* The config directive controls various aspects of the file parsing.
** There are two valid tags:
**   timefmt
**     Gives the server a new format to use when providing dates.  This
**     is a string compatible with the strftime library call.
**   sizefmt
**     Determines the formatting to be used when displaying the size of
**     a file.  Valid choices are bytes, for a formatted byte count
**     (formatted as 1,234,567), or abbrev for an abbreviated version
**     displaying the number of kilobytes or megabytes the file occupies.
*/
static void do_config(char *filename, char *directive, char *tag, char *val)
{
	if (strcmp(tag, "timefmt") == 0) {
		strlcpy(timefmt, val, sizeof(timefmt));
		if (is_script(filename, pattern_ssi))
			strlcpy(timefmt_page, val, sizeof(timefmt_page));
	} else if (strcmp(tag, "sizefmt") == 0) {
		if (strcmp(val, "bytes") == 0)
			sizefmt = SF_BYTES;
		else if (strcmp(val, "abbrev") == 0)
			sizefmt = SF_ABBREV;
		else
			unknown_value(filename, directive, tag, val);
	} else if (strcmp(tag, "errmsg") == 0) {
		free(errmsg);
		errmsg = strdup(val);
	} else
		unknown_tag(filename, directive, tag);
}

/* Fails for a file that is being included already, and when too deep */
static int enter_file(struct stat *st)
{
	int i;

	if (depth >= max_depth)
		return -1;

	for (i = 0; i < depth; i++) {
		if (stack[i].st_dev == st->st_dev && stack[i].st_ino == st->st_ino)
			return -1;
	}
	stack[depth++] = *st;

	return 0;
}

/*
** Stops the program we wait for with us, the server gives up on slow
** pages.  Its own SIGKILL, five seconds later, only reaches us, so one
** that does not stop when asked is killed from here, before that.
*/
static void on_signal(int signo)
{
	struct timespec ts = { 0, 100000000 };
	int i;

	if (child > 0 && kill(-child, SIGTERM) == 0) {
		for (i = 0; i < 20; i++) {
			waitpid(child, NULL, WNOHANG);
			if (kill(-child, 0))
				break;
			nanosleep(&ts, NULL);
		}
		kill(-child, SIGKILL);
	}
	_exit(1);
}

/* Holds back on_signal() while child is not yet the group to stop */
static void hold_signals(int how)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGPIPE);
	sigprocmask(how, &set, NULL);
}

/*
** Copies what the child prints into the page and waits for it to exit.
** A CGI program starts with its headers, they end at the first empty
** line and are not for the page.
*/
static void collect(int fd, int headers)
{
	FILE *fp = fdopen(fd, "r");
	int col = 0;
	int ich;

	if (!fp) {
		close(fd);
	} else {
		while ((ich = getc(fp)) != EOF) {
			if (!headers) {
				putchar(ich);
			} else if (ich == '\n') {
				headers = col != 0;
				col = 0;
			} else if (ich != '\r') {
				col++;
			}
		}
		fclose(fp);
	}

	while (waitpid(child, NULL, 0) < 0 && errno == EINTR)
		;
	child = 0;
}

/*
** Starts a child for a directive and returns 1 in it, for the caller to
** run a program there.  Returns 0 to the caller itself, when what that
** program printed is in the page.  The child has nothing to read: a
** posted form is for the page.
*/
static int run_child(char *directive, char *tag, char *val, int headers)
{
	int p[2];
	int nul;

	if (pipe(p)) {
		not_permitted(directive, tag, val);
		return 0;
	}

	fflush(stdout);
	hold_signals(SIG_BLOCK);
	child = fork();
	if (child) {
		/* Its own group, here too in case we get to run first */
		if (child > 0)
			setpgid(child, child);
		hold_signals(SIG_UNBLOCK);
		close(p[1]);
		if (child < 0) {
			close(p[0]);
			not_permitted(directive, tag, val);
		} else {
			collect(p[0], headers);
		}

		return 0;
	}

	/* Its own group, to take what it starts with it in on_signal() */
	setpgid(0, 0);
	signal(SIGINT, SIG_DFL);
	signal(SIGTERM, SIG_DFL);
	signal(SIGPIPE, SIG_DFL);
	hold_signals(SIG_UNBLOCK);

	nul = open("/dev/null", O_RDONLY);
	if (nul < 0 || dup2(nul, STDIN_FILENO) < 0 || dup2(p[1], STDOUT_FILENO) < 0)
		_exit(127);
	close(nul);
	close(p[0]);
	close(p[1]);

	return 1;
}

/* The directory of a file is where a program for it runs */
static char *enter_dir(char *path)
{
	char *cp = strrchr(path, '/');

	if (!cp)
		return path;

	*cp = '\0';
	if (chdir(cp == path ? "/" : path))
		_exit(127);

	return cp + 1;
}

/* Cuts name off at its query, if any, and returns that */
static char *split_query(char *name)
{
	char *query = strchr(name, '?');

	if (query)
		*query++ = '\0';

	return query;
}

/*
** Runs the CGI program fn, which is one the server runs for the client
** when asked, and inserts what it prints.  It gets the request of the
** page, as a GET, with its own name and query.
*/
static void run_cgi(char *directive, char *tag, char *fn, char *query)
{
	char script[PATH_MAX];
	struct stat st;
	char *prog;

	if (!allow_cgi || !is_script(fn, pattern_cgi) || stat(fn, &st)
	    || !S_ISREG(st.st_mode) || !(st.st_mode & S_IXOTH)) {
		not_permitted(directive, tag, fn);
		return;
	}

	if (!run_child(directive, tag, fn, 1))
		return;

	snprintf(script, sizeof(script), "/%s", web_name(fn));
	setenv("SCRIPT_NAME", script, 1);
	setenv("REQUEST_METHOD", "GET", 1);
	unsetenv("CONTENT_LENGTH");
	unsetenv("CONTENT_TYPE");
	if (query)
		setenv("QUERY_STRING", query, 1);

	prog = enter_dir(fn);
	execl(prog, prog, NULL);
	syslog(LOG_ERR, "Failed starting %s for a %s %s directive: %s", script, directive, tag, strerror(errno));
	_exit(127);
}

/*
** Inserts the text of another document into the parsed document, or
** with the virtual tag what a CGI program prints.
*/
static void do_include(char *filename, char *directive, char *tag, char *val)
{
	char filename2[PATH_MAX];
	char name[MAX_VALUE];
	int is_virtual = strcmp(tag, "virtual") == 0;
	char *query = NULL;
	struct stat st;
	FILE *fp2;
	int fd;

	if (!is_file_tag(filename, directive, tag))
		return;

	expand(val, name, sizeof(name));
	if (is_virtual)
		query = split_query(name);

	if (find_file(filename, directive, tag, name, filename2, sizeof(filename2)) < 0)
		return;

	if (is_virtual && is_script(filename2, pattern_cgi)) {
		run_cgi(directive, tag, filename2, query);
		return;
	}

	fd = open_found(directive, tag, filename2, &st);
	if (fd < 0)
		return;

	fp2 = fdopen(fd, "r");
	if (!fp2) {
		close(fd);
		return;
	}

	if (enter_file(&st)) {
		not_nested(filename, val);
	} else {
		/* An included file can itself include files next to it */
		read_file(filename2, fp2);
		depth--;
	}

	fclose(fp2);
}

/*
** Runs a program and inserts what it prints, when the server is set up
** to allow that.  There are two tags:
**   cmd
**     A command for /bin/sh, run in the directory of the file.  We do
**     not expand variables in it.  They are in the environment for the
**     shell to expand, which keeps their values from becoming commands.
**   cgi
**     A CGI program, named like the virtual tag of include names it.
*/
static void do_exec(char *filename, char *directive, char *tag, char *val)
{
	char path[PATH_MAX];
	char name[MAX_VALUE];
	char *query;
	size_t i;

	if (strcmp(tag, "cmd") && strcmp(tag, "cgi")) {
		unknown_tag(filename, directive, tag);
		return;
	}

	/*
	** Only in pages.  Other files are parsed when a page includes
	** them, and may hold text from people who should not run commands.
	*/
	if (!allow_exec || !is_script(filename, pattern_ssi)) {
		syslog(LOG_NOTICE, "The file %s has an exec directive, which is not enabled.", filename);
		show_errmsg();
		return;
	}

	if (strcmp(tag, "cgi") == 0) {
		expand(val, name, sizeof(name));
		query = split_query(name);
		if (find_file(filename, directive, tag, name, path, sizeof(path)) == 0)
			run_cgi(directive, tag, path, query);
		return;
	}

	if (!run_child(directive, tag, val, 0))
		return;

	/*
	** Not what files other than pages have set, also not their format
	** for the dates.  They cannot run commands, and should not get to
	** change one with, say, a PATH of their own.
	*/
	strlcpy(timefmt, timefmt_page, sizeof(timefmt));
	for (i = 0; i < NELEMS(special); i++)
		setenv(special[i], get_special(special[i]), 1);

	for (i = 0; i < (size_t)nvars; i++) {
		if (vars[i].page)
			setenv(vars[i].name, vars[i].value, 1);
	}

	strlcpy(path, filename, sizeof(path));
	enter_dir(path);
	execl("/bin/sh", "sh", "-c", val, NULL);
	syslog(LOG_ERR, "Failed starting /bin/sh for an exec cmd directive: %s", strerror(errno));
	_exit(127);
}

/* For a value that goes into a URL, all but the unreserved and / */
static void url_puts(const char *str)
{
	for (; *str; str++) {
		if (isalnum((unsigned char)*str) || strchr("-_.~/", *str))
			putchar(*str);
		else
			printf("%%%02X", (unsigned char)*str);
	}
}

/* Prints the value of one of the include variables.  Any dates are
** printed subject to the currently configured timefmt.  The var tag
** has the name of the variable, and the encoding tag says how to
** print the variables after it in the same directive.
*/
static void do_echo(char *filename, char *directive, char *tag, char *val)
{
	const char *str;

	if (strcmp(tag, "encoding") == 0) {
		if (strcmp(val, "none") == 0)
			encoding = ENC_NONE;
		else if (strcmp(val, "url") == 0)
			encoding = ENC_URL;
		else if (strcmp(val, "entity") == 0)
			encoding = ENC_ENTITY;
		else
			unknown_value(filename, directive, tag, val);
		return;
	}

	if (strcmp(tag, "var") != 0) {
		unknown_tag(filename, directive, tag);
		return;
	}

	str = get_var(val);
	if (!str)
		str = "(none)";

	switch (encoding) {
	case ENC_NONE:
		fputs(str, stdout);
		break;
	case ENC_URL:
		url_puts(str);
		break;
	default:
		html_puts(str);
		break;
	}
}

/* Prints the size of the specified file. */
static void do_fsize(char *filename, char *directive, char *tag, char *val)
{
	char filename2[PATH_MAX];
	struct stat st;
	int fd;

	fd = open_file(filename, directive, tag, val, filename2, sizeof(filename2), &st);
	if (fd < 0)
		return;

	close(fd);
	show_size(st.st_size);
}

/* Prints the last modification date of the specified file. */
static void do_flastmod(char *filename, char *directive, char *tag, char *val)
{
	char filename2[PATH_MAX];
	struct stat st;
	int fd;

	fd = open_file(filename, directive, tag, val, filename2, sizeof(filename2), &st);
	if (fd < 0)
		return;

	close(fd);
	fputs(fmt_time(st.st_mtime, 0), stdout);
}

/* Sets the variable of the var tag to the value of the value tag. */
static void do_set(char *filename, char *directive, char *tag, char *val)
{
	char value[MAX_VALUE];

	if (strcmp(tag, "var") == 0) {
		set_name = val;
	} else if (strcmp(tag, "value") != 0) {
		unknown_tag(filename, directive, tag);
	} else if (!set_name || !set_name[0]) {
		unknown_value(filename, directive, tag, val);
	} else {
		expand(val, value, sizeof(value));
		if (set_var(set_name, value, is_script(filename, pattern_ssi)))
			unknown_value(filename, directive, "var", set_name);
	}
}

static void show_var(const char *name, const char *value)
{
	html_puts(name);
	putchar('=');
	html_puts(value);
	putchar('\n');
}

/* Prints all variables, one per line.  What the page has set comes first. */
static void do_printenv(char *filename, char *directive, char *tag, char *val)
{
	char name[MAX_NAME];
	size_t len;
	char **env;
	int i;

	if (tag[0]) {
		unknown_tag(filename, directive, tag);
		return;
	}

	for (i = 0; i < nvars; i++)
		show_var(vars[i].name, vars[i].value);

	for (i = 0; i < (int)NELEMS(special); i++) {
		if (find_var(special[i]) == nvars)
			show_var(special[i], get_special(special[i]));
	}

	for (env = environ; *env; env++) {
		len = strcspn(*env, "=");
		if (len >= sizeof(name) || (*env)[len] != '=')
			continue;

		memcpy(name, *env, len);
		name[len] = '\0';
		if (find_var(name) == nvars)
			show_var(name, &(*env)[len + 1]);
	}
}

/*
** The expr of if and elif.  Variables are expanded one string at a
** time, after the expression is split up, so that a value from the
** client is never read as an operator.
**
**   expr    := and { "||" and }
**   and     := not { "&&" not }
**   not     := "!" not | "(" expr ")" | test
**   test    := string [ op string ] | string ( "=" | "!=" ) "/" regex "/"
**   op      := "=" | "==" | "!=" | "<" | "<=" | ">" | ">="
**   string  := word | "'" any text "'"
**
** A string by itself is true if it is not empty.
*/
enum {
	T_END, T_STR, T_LPAREN, T_RPAREN, T_NOT, T_AND, T_OR,
	T_EQ, T_NE, T_LT, T_LE, T_GT, T_GE,		/* Compare, keep last */
};

#define EXPR_SPACE " \t\r\n"
#define EXPR_NEST  32

static const char *expr;		/* What is left to read */
static char expr_str[MAX_VALUE];	/* The string of a T_STR */
static int expr_tok;
static int expr_err;
static int expr_nest;

static int expr_or(void);

/* The next len characters are a string, plus a closing quote if quoted */
static void expr_string(size_t len, int quoted)
{
	char raw[MAX_VALUE];

	if (len >= sizeof(raw) || (quoted && expr[len] != '\'')) {
		expr_tok = T_END;
		expr_err = 1;
		return;
	}

	memcpy(raw, expr, len);
	raw[len] = '\0';
	expr += len + quoted;
	expand(raw, expr_str, sizeof(expr_str));
	expr_tok = T_STR;
}

static void expr_next(void)
{
	size_t len;

	expr += strspn(expr, EXPR_SPACE);
	len = 1 + (expr[0] && expr[1] == '=');
	switch (expr[0]) {
	case '\0':
		expr_tok = T_END;
		return;
	case '(':
		expr_tok = T_LPAREN;
		len = 1;
		break;
	case ')':
		expr_tok = T_RPAREN;
		len = 1;
		break;
	case '!':
		expr_tok = len == 2 ? T_NE : T_NOT;
		break;
	case '=':
		expr_tok = T_EQ;
		break;
	case '<':
		expr_tok = len == 2 ? T_LE : T_LT;
		break;
	case '>':
		expr_tok = len == 2 ? T_GE : T_GT;
		break;
	case '&':
	case '|':
		if (expr[1] != expr[0]) {
			expr_tok = T_END;
			expr_err = 1;
			return;
		}
		expr_tok = expr[0] == '&' ? T_AND : T_OR;
		len = 2;
		break;
	case '\'':
		expr++;
		expr_string(strcspn(expr, "'"), 1);
		return;
	default:
		expr_string(strcspn(expr, EXPR_SPACE "()!=<>&|"), 0);
		return;
	}
	expr += len;
}

/*
** A /regex/ next in the expression, copied to buf without the slashes.
** It ends with the expression, a space, or one of ) & and |, to tell
** it from a path like /dir/file.
*/
static int expr_regex(char *buf, size_t len)
{
	const char *cp = expr + strspn(expr, EXPR_SPACE);
	size_t n = 0;

	if (*cp != '/')
		return 0;

	for (cp++; *cp && *cp != '/'; cp++) {
		if (cp[0] == '\\' && cp[1] == '/')
			cp++;
		if (n < len - 1)
			buf[n++] = *cp;
	}
	buf[n] = '\0';

	if (*cp != '/' || !strchr(EXPR_SPACE ")&|", cp[1]))
		return 0;
	expr = cp + 1;

	return 1;
}

static int expr_test(void)
{
	char lhs[MAX_VALUE];
	regex_t re;
	int op, rc;

	if (expr_tok != T_STR) {
		expr_err = 1;
		return 0;
	}
	strlcpy(lhs, expr_str, sizeof(lhs));
	expr_next();

	op = expr_tok;
	if (op < T_EQ)
		return lhs[0] != '\0';

	if ((op == T_EQ || op == T_NE) && expr_regex(expr_str, sizeof(expr_str))) {
		if (regcomp(&re, expr_str, REG_EXTENDED | REG_NOSUB)) {
			expr_err = 1;
			return 0;
		}
		rc = regexec(&re, lhs, 0, NULL, 0);
		regfree(&re);
		expr_next();

		return (op == T_EQ) == (rc == 0);
	}

	expr_next();
	if (expr_tok != T_STR) {
		expr_err = 1;
		return 0;
	}
	rc = strcmp(lhs, expr_str);
	expr_next();

	switch (op) {
	case T_EQ:
		return rc == 0;
	case T_NE:
		return rc != 0;
	case T_LT:
		return rc < 0;
	case T_LE:
		return rc <= 0;
	case T_GT:
		return rc > 0;
	default:
		return rc >= 0;
	}
}

static int expr_not(void)
{
	int rc;

	if (expr_tok != T_NOT && expr_tok != T_LPAREN)
		return expr_test();

	/* A long row of ( or ! would otherwise run us out of stack */
	if (++expr_nest > EXPR_NEST) {
		expr_err = 1;
		return 0;
	}

	if (expr_tok == T_NOT) {
		expr_next();
		rc = !expr_not();
	} else {
		expr_next();
		rc = expr_or();
		if (expr_tok != T_RPAREN)
			expr_err = 1;
		expr_next();
	}
	expr_nest--;

	return rc;
}

static int expr_and(void)
{
	int rc = expr_not();

	while (expr_tok == T_AND) {
		expr_next();
		rc &= expr_not();
	}

	return rc;
}

static int expr_or(void)
{
	int rc = expr_and();

	while (expr_tok == T_OR) {
		expr_next();
		rc |= expr_and();
	}

	return rc;
}

/* An expression that cannot be read is false, with the error message */
static int eval(char *filename, char *directive, char *tag, char *val)
{
	int rc;

	if (strcmp(tag, "expr") != 0) {
		unknown_tag(filename, directive, tag);
		return 0;
	}

	expr = val;
	expr_err = 0;
	expr_nest = 0;
	expr_next();
	rc = expr_or();
	if (expr_err || expr_tok != T_END) {
		unknown_value(filename, directive, tag, val);
		return 0;
	}

	return rc;
}

/* The next part of an if is printed when no part before it was */
static void if_branch(int cond)
{
	printing = !ifs[nif - 1].done && cond;
	ifs[nif - 1].done |= printing;
}

/*
** Prints what follows, up to the next elif, else, or endif, when expr
** is true.  An if started in another file is not ours to continue.
*/
static void do_if(char *filename, char *directive, char *tag, char *val)
{
	if (strcmp(directive, "if") == 0) {
		if (nif++ >= MAX_IF) {
			unknown_directive(filename, "if, too many levels of");
			return;
		}

		/* Nothing in an if that is not printed is, mark it as done */
		ifs[nif - 1].outer = printing;
		ifs[nif - 1].done = !printing;
	} else if (nif > MAX_IF) {
		nif -= strcmp(directive, "endif") == 0;
		return;
	} else if (nif == if_base) {
		unknown_directive(filename, directive);
		return;
	}

	if (strcmp(directive, "endif") == 0)
		printing = ifs[--nif].outer;
	else if (strcmp(directive, "else") == 0)
		if_branch(1);
	else if (ifs[nif - 1].done)
		printing = 0;
	else
		if_branch(eval(filename, directive, tag, val));
}

#define D_ALWAYS 1		/* Also where an if has turned printing off */
#define D_ONCE   2		/* Not once per tag, there may be none */

static const struct {
	const char *name;
	void (*run)(char *filename, char *directive, char *tag, char *val);
	int flags;
} directives[] = {
	{ "config",   do_config,   0 },
	{ "include",  do_include,  0 },
	{ "exec",     do_exec,     0 },
	{ "echo",     do_echo,     0 },
	{ "fsize",    do_fsize,    0 },
	{ "flastmod", do_flastmod, 0 },
	{ "set",      do_set,      0 },
	{ "printenv", do_printenv, D_ONCE },
	{ "if",       do_if,       D_ONCE | D_ALWAYS },
	{ "elif",     do_if,       D_ONCE | D_ALWAYS },
	{ "else",     do_if,       D_ONCE | D_ALWAYS },
	{ "endif",    do_if,       D_ONCE | D_ALWAYS },
};

static void parse(char *filename, char *str)
{
	char *directive;
	char *cp;
	int ntags;
	char *tags[200];
	size_t dirn;
	int i;

	directive = str;
	directive += strspn(directive, " \t\n\r");

	ntags = 0;
	cp = directive;
	for (;;) {
		cp = strpbrk(cp, " \t\n\r\"'");
		if (!cp)
			break;
		if (*cp == '"' || *cp == '\'') {
			cp = strchr(cp + 1, *cp);
			if (!cp)
				break;
			++cp;
			if (*cp == '\0')
				break;
		}
		*cp++ = '\0';
		cp += strspn(cp, " \t\n\r");
		if (*cp == '\0')
			break;
		if (ntags < (int)NELEMS(tags))
			tags[ntags++] = cp;
	}

	for (dirn = 0; dirn < NELEMS(directives); dirn++) {
		if (strcmp(directive, directives[dirn].name) == 0)
			break;
	}

	if (dirn == NELEMS(directives)) {
		if (printing)
			unknown_directive(filename, directive);
		return;
	}

	if (!printing && !(directives[dirn].flags & D_ALWAYS))
		return;

	if (directives[dirn].flags & D_ONCE) {
		if (ntags == 0)
			tags[0] = "";
		ntags = 1;
	}

	/* The tags of a directive are read in order, these last for one */
	encoding = ENC_ENTITY;
	set_name = NULL;

	for (i = 0; i < ntags; ++i) {
		char *val;

		val = strchr(tags[i], '=');
		if (!val)
			val = "";
		else
			*val++ = '\0';
		if ((*val == '"' || *val == '\'') && val[strlen(val) - 1] == *val) {
			val[strlen(val) - 1] = '\0';
			++val;
		}

		directives[dirn].run(filename, directive, tags[i], val);
	}
}

/* Now slurp in the rest of the comment from the input file. */
static void slurp(char *filename, FILE *fp)
{
	char buf[4096];
	int toolong = 0;
	int i;
	int state;
	int ich;

	i = 0;
	state = ST_GROUND;
	while ((ich = getc(fp)) != EOF) {
		switch (state) {
		case ST_GROUND:
			if (ich == '-')
				state = ST_MINUS1;
			break;
		case ST_MINUS1:
			if (ich == '-')
				state = ST_MINUS2;
			else
				state = ST_GROUND;
			break;
		case ST_MINUS2:
			if (ich == '>') {
				buf[i - 2] = '\0';
				if (toolong)
					too_long(filename);
				else
					parse(filename, buf);
				return;
			} else if (ich != '-')
				state = ST_GROUND;
			break;
		}
		if (i < sizeof(buf) - 1)
			buf[i++] = (char)ich;
		else
			toolong = 1;
	}
}

/* Copy it to output, while looking for the start of SSI directives. */
static void read_file(char *filename, FILE *fp)
{
	static const char start[] = "<!--#";
	int base = if_base;
	size_t n = 0;		/* How much of start we have seen */
	int ich;

	if_base = nif;
	while ((ich = getc(fp)) != EOF) {
		if (ich == start[n]) {
			if (start[++n] == '\0') {
				slurp(filename, fp);
				n = 0;
			}
			continue;
		}

		/* Not a directive after all, but this may start one */
		if (n && printing)
			fwrite(start, 1, n, stdout);
		n = ich == start[0];
		if (!n && printing)
			putchar(ich);
	}
	if (printing)
		fwrite(start, 1, n, stdout);

	/* An if without endif ends with its file */
	while (nif > if_base) {
		if (--nif < MAX_IF)
			printing = ifs[nif].outer;
	}
	if_base = base;
}


/*
** For what the server tells us and a page has no use for, or should
** not see.  Takes it out of the environment, away from echo and
** printenv.
*/
static char *env_take(const char *name)
{
	char *val = getenv(name);

	if (val)
		val = strdup(val);
	unsetenv(name);

	return val;
}

int main(int argc, char **argv)
{
	char *charset;
	char *log_level;
	char *ident;
	char *val;
	FILE *fp;
	int loglevel = LOG_NOTICE;

	ident = getenv("IDENT");
	if (!ident)
		ident = PACKAGE_NAME;
	log_level = getenv("LOG_LEVEL");
	if (log_level)
		loglevel = atoi(log_level);

	openlog(ident, LOG_PID, LOG_FACILITY);
	setlogmask(LOG_UPTO(loglevel));

	unsetenv("IDENT");
	unsetenv("LOG_LEVEL");

	/* Default formats. */
	strlcpy(timefmt, "%a %b %e %T %Z %Y", sizeof(timefmt));
	sizefmt = SF_BYTES;

	/* What the ssi section of merecat.conf says */
	val = env_take("SSI_TIMEFMT");
	if (val)
		strlcpy(timefmt, val, sizeof(timefmt));
	free(val);

	strlcpy(timefmt_page, timefmt, sizeof(timefmt_page));

	val = env_take("SSI_SIZEFMT");
	if (val && !strcmp(val, "abbrev"))
		sizefmt = SF_ABBREV;
	free(val);

	/* The server has checked it, this is for the size of stack[] */
	val = env_take("SSI_MAX_DEPTH");
	if (val && atoi(val) >= 1 && atoi(val) <= MAX_DEPTH)
		max_depth = atoi(val);
	free(val);

	errmsg = env_take("SSI_ERRMSG");
	if (!errmsg && !getenv("SILENT_ERRORS"))
		errmsg = strdup(ERRMSG_DEFAULT);
	unsetenv("SILENT_ERRORS");

	/*
	** The server sets these, from its own working directory, for a
	** page it has matched and checked.  A request for this program
	** as a plain CGI comes without them: it would have us read any
	** file the client names in the URL.
	*/
	doc_file       = env_take("SSI_FILE");
	doc_root       = env_take("SSI_ROOT");
	doc_home       = env_take("SSI_HOME");
	pattern_cgi    = env_take("CGI_PATTERN");
	pattern_php    = env_take("PHP_PATTERN");
	pattern_ssi    = env_take("SSI_PATTERN");
	charset        = env_take("CHARSET");
	follow         = getenv("FOLLOW_SYMLINKS") != NULL;
	doc_uri        = getenv("SCRIPT_NAME");
	allow_exec     = getenv("SSI_EXEC") && !doc_home;
	allow_cgi      = getenv("SSI_CGI") && !doc_home;
	unsetenv("FOLLOW_SYMLINKS");
	unsetenv("SSI_EXEC");
	unsetenv("SSI_CGI");
	unsetenv("HTTP_AUTHORIZATION");
	if (!doc_file || !doc_root || !doc_uri) {
		send_error("403 Forbidden", "This program only runs when the web server starts it for a page.");
		exit(1);
	}

	/* Open it. */
	fp = fopen(doc_file, "r");
	if (!fp || fstat(fileno(fp), &stack[depth++])) {
		send_error("404 Not Found", "The requested page does not seem to exist.");
		exit(1);
	}

	/* The MIME type has to be text/html. */
	if (charset)
		printf("Content-Type: text/html; charset=%s\n\n", charset);
	else
		fputs("Content-Type: text/html\n\n", stdout);

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGPIPE, on_signal);

	/* Read and handle the file. */
	read_file(doc_file, fp);

	fclose(fp);
	exit(0);
}
