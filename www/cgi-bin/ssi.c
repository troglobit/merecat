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
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Local headers */
#include "libhttpd.h"
#include "merecat.h"
#include "match.h"


#define ST_GROUND 0
#define ST_LESSTHAN 1
#define ST_BANG 2
#define ST_MINUS1 3
#define ST_MINUS2 4

#define ERRMSG_DEFAULT "[an error occurred while processing this directive]"
#define MAX_DEPTH 8

static char *doc_file;		/* The page, relative to the server directory */
static char *doc_root;		/* Its web root, which differs with virtual hosts */
static char *doc_uri;
static char *errmsg = NULL;
static char timefmt[100];
static int sizefmt;

/* The page and the files it is in the middle of including */
static struct stat stack[MAX_DEPTH];
static int depth;

#define SF_BYTES 0
#define SF_ABBREV 1

static void read_file(char *filename, FILE *fp);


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
	       "is nested more than %d levels deep.", filename, val, MAX_DEPTH);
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

/*
** Drops empty and . components, in place.  A name can then be written
** in one way only, the one the patterns of the server are written for.
*/
static void clean_path(char *path)
{
	char *src = path, *dst = path;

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
static int get_filename(char *filename, char *directive, char *tag, char *val, char *fn, size_t fnsize)
{
	char *cp;

	if (strcmp(tag, "virtual") && strcmp(tag, "file")) {
		unknown_tag(filename, directive, tag);
		return -1;
	}

	if (val[0] == '\0' || has_dotdot(val) || (val[0] == '/' && tag[0] == 'f')) {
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

/*
** With symlink checking the server only serves what is, with all links
** followed, in its own directory.  Replaces fn with where it leads.
*/
static int follow_symlinks(char *fn, size_t fnsize)
{
	char real[PATH_MAX];
	char cwd[PATH_MAX];
	size_t len;

	if (!getenv("CHECK_SYMLINKS"))
		return 0;

	if (!realpath(fn, real) || !getcwd(cwd, sizeof(cwd)))
		return -1;

	len = strlen(cwd);
	if (len == 1)
		len = 0;	/* Server directory is / in a chroot */
	else if (strncmp(real, cwd, len) || real[len] != '/')
		return -1;

	if (strlcpy(fn, &real[len + 1], fnsize) >= fnsize)
		return -1;

	return 0;
}

/*
** The directory of the access file that applies to path, if any.  It
** is the closest one from the directory of path up to the web root.
*/
static void htfile_dir(const char *path, const char *htfile, char *dir, size_t len)
{
	char file[PATH_MAX];
	struct stat st;
	char *cp;

	strlcpy(dir, path, len);
	do {
		cp = strrchr(dir, '/');
		if (cp)
			*cp = '\0';
		else
			strlcpy(dir, ".", len);

		snprintf(file, sizeof(file), "%s/%s", dir, htfile);
		if (!lstat(file, &st))
			return;
	} while (cp && strcmp(dir, doc_root));

	dir[0] = '\0';
}

/*
** The client got the page, so it passed the access file that applies
** to the page, if any.  That says nothing about another access file.
*/
static int may_access(const char *filename, const char *htfile)
{
	char theirs[PATH_MAX];
	char ours[PATH_MAX];

	if (strstr(filename, htfile))
		return 0;

	htfile_dir(filename, htfile, theirs, sizeof(theirs));
	if (!theirs[0])
		return 1;

	htfile_dir(doc_file, htfile, ours, sizeof(ours));

	return !strcmp(ours, theirs);
}

/* Would the server run filename, instead of sending it */
static int is_script(const char *filename)
{
	size_t len = strlen(doc_root);

	/* Patterns are for names in the web root */
	if (strcmp(doc_root, ".") && !strncmp(filename, doc_root, len) && filename[len] == '/')
		filename += len + 1;

	return match(getenv("CGI_PATTERN"), filename) || match(getenv("PHP_PATTERN"), filename);
}

/*
** Opens the file of a file or virtual tag, if the server would send
** that file to this client.  Returns -1, with the error message for
** the page written, if not.
*/
static int open_file(char *filename, char *directive, char *tag, char *val, char *fn, size_t fnsize, struct stat *st)
{
	int fd;

	if (get_filename(filename, directive, tag, val, fn, fnsize) < 0)
		return -1;

	if (follow_symlinks(fn, fnsize) || is_script(fn)
#ifdef AUTH_FILE
	    || !may_access(fn, AUTH_FILE)
#endif
#ifdef ACCESS_FILE
	    || !may_access(fn, ACCESS_FILE)
#endif
		) {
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


static void show_time(time_t t, int gmt)
{
	struct tm *tm;
	char tbuf[500];

	if (gmt)
		tm = gmtime(&t);
	else
		tm = localtime(&t);

	if (strftime(tbuf, sizeof(tbuf), timefmt, tm) > 0)
		fputs(tbuf, stdout);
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
static void do_config(char *filename, FILE *fp, char *directive, char *tag, char *val)
{
	if (strcmp(tag, "timefmt") == 0) {
		strlcpy(timefmt, val, sizeof(timefmt));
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

	if (depth >= MAX_DEPTH)
		return -1;

	for (i = 0; i < depth; i++) {
		if (stack[i].st_dev == st->st_dev && stack[i].st_ino == st->st_ino)
			return -1;
	}
	stack[depth++] = *st;

	return 0;
}

/* Inserts the text of another document into the parsed document. */
static void do_include(char *filename, FILE *fp, char *directive, char *tag, char *val)
{
	char filename2[PATH_MAX];
	struct stat st;
	FILE *fp2;
	int fd;

	fd = open_file(filename, directive, tag, val, filename2, sizeof(filename2), &st);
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

/* Prints the value of one of the include variables.  Any dates are
** printed subject to the currently configured timefmt.  The only valid
** tag is var, whose value is the name of the variable you wish to echo.
*/
static void do_echo(char *filename, FILE *fp, char *directive, char *tag, char *val)
{
	struct stat sb;
	char *cp;
	time_t t;

	if (strcmp(tag, "var") != 0)
		unknown_tag(filename, directive, tag);
	else {
		if (strcmp(val, "DOCUMENT_NAME") == 0) {
			/* The name of the page, without its directory. */
			cp = strrchr(doc_file, '/');
			html_puts(cp ? cp + 1 : doc_file);
		} else if (strcmp(val, "DOCUMENT_URI") == 0) {
			/* The virtual path to the page (such as /~robm/foo.shtml). */
			html_puts(doc_uri);
		} else if (strcmp(val, "QUERY_STRING_UNESCAPED") == 0) {
			/* The unescaped version of any search query the client sent. */
			cp = getenv("QUERY_STRING");
			if (cp)
				cp = strdup(cp);
			if (cp) {
				unescape(cp);
				html_puts(cp);
				free(cp);
			}
		} else if (strcmp(val, "DATE_LOCAL") == 0) {
			/* The current date, local time zone. */
			t = time(NULL);
			show_time(t, 0);
		} else if (strcmp(val, "DATE_GMT") == 0) {
			/* Same as DATE_LOCAL but in Greenwich mean time. */
			t = time(NULL);
			show_time(t, 1);
		} else if (strcmp(val, "LAST_MODIFIED") == 0) {
			/* The last modification date of the current document. */
			if (fstat(fileno(fp), &sb) >= 0)
				show_time(sb.st_mtime, 0);
		} else {
			/* Try an environment variable. */
			cp = getenv(val);
			if (!cp)
				unknown_value(filename, directive, tag, val);
			else
				html_puts(cp);
		}
	}
}

/* Prints the size of the specified file. */
static void do_fsize(char *filename, FILE *fp, char *directive, char *tag, char *val)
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
static void do_flastmod(char *filename, FILE *fp, char *directive, char *tag, char *val)
{
	char filename2[PATH_MAX];
	struct stat st;
	int fd;

	fd = open_file(filename, directive, tag, val, filename2, sizeof(filename2), &st);
	if (fd < 0)
		return;

	close(fd);
	show_time(st.st_mtime, 0);
}


static void parse(char *filename, FILE *fp, char *str)
{
	char *directive;
	char *cp;
	int ntags;
	char *tags[200];
	int dirn;

#define DI_CONFIG 0
#define DI_INCLUDE 1
#define DI_ECHO 2
#define DI_FSIZE 3
#define DI_FLASTMOD 4
	int i;

	directive = str;
	directive += strspn(directive, " \t\n\r");

	ntags = 0;
	cp = directive;
	for (;;) {
		cp = strpbrk(cp, " \t\n\r\"");
		if (!cp)
			break;
		if (*cp == '"') {
			cp = strpbrk(cp + 1, "\"");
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
		if (ntags < sizeof(tags) / sizeof(*tags))
			tags[ntags++] = cp;
	}

	if (strcmp(directive, "config") == 0)
		dirn = DI_CONFIG;
	else if (strcmp(directive, "include") == 0)
		dirn = DI_INCLUDE;
	else if (strcmp(directive, "echo") == 0)
		dirn = DI_ECHO;
	else if (strcmp(directive, "fsize") == 0)
		dirn = DI_FSIZE;
	else if (strcmp(directive, "flastmod") == 0)
		dirn = DI_FLASTMOD;
	else {
		unknown_directive(filename, directive);
		return;
	}

	for (i = 0; i < ntags; ++i) {
		char *val;

		val = strchr(tags[i], '=');
		if (!val)
			val = "";
		else
			*val++ = '\0';
		if (*val == '"' && val[strlen(val) - 1] == '"') {
			val[strlen(val) - 1] = '\0';
			++val;
		}
		switch (dirn) {
		case DI_CONFIG:
			do_config(filename, fp, directive, tags[i], val);
			break;
		case DI_INCLUDE:
			do_include(filename, fp, directive, tags[i], val);
			break;
		case DI_ECHO:
			do_echo(filename, fp, directive, tags[i], val);
			break;
		case DI_FSIZE:
			do_fsize(filename, fp, directive, tags[i], val);
			break;
		case DI_FLASTMOD:
			do_flastmod(filename, fp, directive, tags[i], val);
			break;
		}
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
					parse(filename, fp, buf);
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

/* Copy it to output, while running a state-machine to look for
** SSI directives.
*/
static void read_file(char *filename, FILE *fp)
{
	int ich;
	int state;

	state = ST_GROUND;
	while ((ich = getc(fp)) != EOF) {
		switch (state) {
		case ST_GROUND:
			if (ich == '<') {
				state = ST_LESSTHAN;
				continue;
			}
			break;
		case ST_LESSTHAN:
			if (ich == '!') {
				state = ST_BANG;
				continue;
			} else {
				state = ST_GROUND;
				putchar('<');
			}
			break;
		case ST_BANG:
			if (ich == '-') {
				state = ST_MINUS1;
				continue;
			} else {
				state = ST_GROUND;
				fputs("<!", stdout);
			}
			break;
		case ST_MINUS1:
			if (ich == '-') {
				state = ST_MINUS2;
				continue;
			} else {
				state = ST_GROUND;
				fputs("<!-", stdout);
			}
			break;
		case ST_MINUS2:
			if (ich == '#') {
				slurp(filename, fp);
				state = ST_GROUND;
				continue;
			} else {
				state = ST_GROUND;
				fputs("<!--", stdout);
			}
			break;
		}
		putchar((char)ich);
	}
}


int main(int argc, char **argv)
{
	char *charset;
	char *log_level;
	char *ident;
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

	if (!getenv("SILENT_ERRORS"))
		errmsg = strdup(ERRMSG_DEFAULT);
	else
		unsetenv("SILENT_ERRORS");

	/*
	** The server sets these, from its own working directory, for a
	** page it has matched and checked.  A request for this program
	** as a plain CGI comes without them: it would have us read any
	** file the client names in the URL.
	*/
	doc_file = getenv("SSI_FILE");
	doc_root = getenv("SSI_ROOT");
	doc_uri  = getenv("SCRIPT_NAME");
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
	charset = getenv("CHARSET");
	if (charset)
		printf("Content-Type: text/html; charset=%s\n\n", charset);
	else
		fputs("Content-Type: text/html\n\n", stdout);

	/* Read and handle the file. */
	read_file(doc_file, fp);

	fclose(fp);
	exit(0);
}
