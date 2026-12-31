/*
 * htpasswd.c: simple program for manipulating password file for NCSA httpd
 * 
 * Rob McCool
 */

/* Modified 29aug97 by Jef Poskanzer to accept new password on stdin,
** if stdin is a pipe or file.  This is necessary for use from CGI.
*/

#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef HAVE_SYS_RANDOM_H
#include <sys/random.h>		/* getentropy() on macOS */
#endif
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

extern char *crypt(const char *key, const char *setting);

#define LF 10
#define CR 13

#define MAX_STRING_LEN 256

/* Exit codes, 3 as in Apache htpasswd */
#define ERR_VERIFY     3

enum alg {
	ALG_DEFAULT = -1,
	ALG_SHA512,
	ALG_SHA256,
	ALG_BCRYPT,
	ALG_MD5,
};

static const struct {
	const char *name;
	const char *prefix;
} algs[] = {
	[ALG_SHA512] = { "SHA-512", "$6$"  },
	[ALG_SHA256] = { "SHA-256", "$5$"  },
	[ALG_BCRYPT] = { "bcrypt",  "$2b$" },
	[ALG_MD5]    = { "MD5",     "$1$"  },
};

/* What to use, in order, when the system lacks the default */
static const enum alg fallback[] = { ALG_SHA512, ALG_SHA256, ALG_MD5 };

static int algo   = ALG_DEFAULT;
static int cost   = 5;		/* bcrypt, 2^cost rounds */
static int rounds = 0;		/* SHA-2, 0: the default of crypt(), 5000 */

int tfd;
char tmp[] = "/tmp/htp.XXXXXX";
struct termios saved;

/* Returns the rest of line, after the colon, if it is the line of user */
static char *user_entry(char *line, const char *user)
{
	size_t len = strlen(user);

	if (line[0] == '#' || strncmp(line, user, len) || line[len] != ':')
		return NULL;

	return &line[len + 1];
}

static int get_line(char *s, int n, FILE *f)
{
	int i = 0;
	int c;

	while (1) {
		c = fgetc(f);
		if (c == CR)
			c = fgetc(f);

		if (c == EOF || c == 0x4 || c == LF || i == n - 1) {
			s[i] = '\0';
			/* A final line without newline is still a line;
			** end-of-input is signalled on the next call
			*/
			if (c == EOF)
				return (i == 0 || ferror(f)) ? 1 : 0;
			return 0;
		}
		s[i++] = (char)c;
	}
}

static void putline(FILE *f, char *l)
{
	int x;

	for (x = 0; l[x]; x++)
		fputc(l[x], f);
	fputc('\n', f);
}


/* From local_passwd.c (C) Regents of Univ. of California blah blah */
static unsigned char itoa64[] =	/* 0 ... 63 => ascii - 64 */
    "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";


/* getentropy(), then arc4random_buf() which cannot fail, and as a
** last resort for systems with neither, /dev/urandom
*/
static int get_random(void *dst, size_t len)
{
#ifdef HAVE_GETENTROPY
	if (getentropy(dst, len) == 0)
		return 0;
#endif
#ifdef HAVE_ARC4RANDOM_BUF
	arc4random_buf(dst, len);
	return 0;
#else
	FILE *fp;
	size_t n = 0;

	fp = fopen("/dev/urandom", "r");
	if (fp) {
		n = fread(dst, 1, len, fp);
		fclose(fp);
	}

	return n == len ? 0 : -1;
#endif
}

static char *get_password(const char *prompt, char *password, size_t len)
{
	int c;
	char *pwd = NULL;
	size_t pos;
	struct termios term = saved;

	/* Disable XON/XOFF and ECHO while reading password string */
	term.c_iflag &= ~(IXON|IXOFF);
	term.c_lflag &= ~ECHO;
	tcsetattr(STDIN_FILENO, TCSANOW, &term);

	fputs(prompt, stderr);

	pos = 0;
	do {
		c = fgetc(stdin);
		if (c == EOF)
			break;
		if ('\r' != c && '\n' != c)
			password[pos++] = c;
	} while (c != '\n' && pos < len - 1);
	fputs("\n", stderr);
	password[pos] = 0;
	pwd = c == EOF ? NULL : password;

	/* Restore TTY */
	tcsetattr(STDIN_FILENO, TCSANOW, &saved);
	return pwd;
}

/*
** Read the password from the terminal, asking twice if it is a new
** one, or one line from stdin if that is a pipe or a file.
*/
static int read_password(char *pass, size_t len, int confirm)
{
	char again[MAX_STRING_LEN];

	if (!isatty(STDIN_FILENO)) {
		if (!fgets(pass, len, stdin)) {
			fprintf(stderr, "Failed reading password from stdin.\n");
			return -1;
		}

		pass[strcspn(pass, "\r\n")] = '\0';
		return 0;
	}

	if (!get_password(confirm ? "New password: " : "Password: ", pass, len)) {
		fprintf(stderr, "Failed reading password.\n");
		return -1;
	}

	if (!confirm)
		return 0;

	if (!get_password("Re-type password: ", again, sizeof(again))) {
		fprintf(stderr, "Failed reading password.\n");
		return -1;
	}

	if (strcmp(pass, again)) {
		fprintf(stderr, "Passwords do not match, aborting.\n");
		return -1;
	}

	return 0;
}

/* The setting for crypt(): what to use and a new random salt */
static int make_salt(enum alg alg, char *salt, size_t len)
{
	unsigned char rnd[22];
	char str[sizeof(rnd) + 1];
	size_t i;

	if (get_random(rnd, sizeof(rnd)) < 0) {
		fprintf(stderr, "Failed to gather random data for salt.\n");
		return -1;
	}

	for (i = 0; i < sizeof(rnd); i++)
		str[i] = itoa64[rnd[i] & 0x3f];
	str[i] = '\0';

	switch (alg) {
	case ALG_SHA512:
	case ALG_SHA256:
		if (rounds)
			snprintf(salt, len, "%srounds=%d$%.16s", algs[alg].prefix, rounds, str);
		else
			snprintf(salt, len, "%s%.16s", algs[alg].prefix, str);
		break;

	case ALG_BCRYPT:
		/* 128 bits in 22 characters, the last one holds only two */
		str[21] = ".Oeu"[rnd[21] & 3];
		snprintf(salt, len, "%s%02d$%.22s", algs[alg].prefix, cost, str);
		break;

	default:
		snprintf(salt, len, "%s%.8s", algs[alg].prefix, str);
		break;
	}

	return 0;
}

/* Returns NULL if crypt() on this system does not know alg */
static char *hash_password(const char *pw, enum alg alg)
{
	char salt[64];
	char *cpw;

	if (make_salt(alg, salt, sizeof(salt)))
		exit(1);

	/* On failure crypt() returns NULL, or a string starting with '*' */
	cpw = crypt(pw, salt);
	if (!cpw || strlen(cpw) <= strlen(salt))
		return NULL;
	if (strncmp(cpw, algs[alg].prefix, strlen(algs[alg].prefix)))
		return NULL;

	return cpw;
}

static char *new_hash(const char *pw)
{
	struct timespec start, end;
	char *cpw = NULL;
	size_t i;
	long ms;

	clock_gettime(CLOCK_MONOTONIC, &start);

	if (algo != ALG_DEFAULT) {
		if (algo == ALG_BCRYPT && strlen(pw) > 72)
			fprintf(stderr, "Warning: bcrypt only uses the first 72 bytes of the password.\n");

		cpw = hash_password(pw, algo);
		if (!cpw) {
			fprintf(stderr, "%s is not supported by crypt() on this system.\n", algs[algo].name);
			return NULL;
		}
	}

	for (i = 0; !cpw && i < sizeof(fallback) / sizeof(fallback[0]); i++) {
		cpw = hash_password(pw, fallback[i]);
		if (cpw && i > 0)
			fprintf(stderr, "Warning: crypt() on this system lacks SHA-512, using %s.\n",
				algs[fallback[i]].name);
	}

	if (!cpw) {
		fprintf(stderr, "crypt() on this system lacks SHA-512, SHA-256, and MD5, try -B\n");
		return NULL;
	}

	/* The server does the same work for every request */
	clock_gettime(CLOCK_MONOTONIC, &end);
	ms = (end.tv_sec - start.tv_sec) * 1000 + (end.tv_nsec - start.tv_nsec) / 1000000;
	if (ms >= 100)
		fprintf(stderr, "Warning: checking this password takes %ld ms, for every request.\n", ms);

	return cpw;
}

static int check_hash(const char *pw, const char *hash)
{
	char *cpw = crypt(pw, hash);

	return cpw && !strcmp(cpw, hash);
}

/* Look up the hash of user, returns 0 if found */
static int find_user(FILE *f, const char *user, char *hash, size_t len)
{
	char line[MAX_STRING_LEN];
	char *entry;

	while (!get_line(line, sizeof(line), f)) {
		entry = user_entry(line, user);
		if (!entry)
			continue;

		snprintf(hash, len, "%s", entry);
		return 0;
	}

	return -1;
}

static int activate_template(char *template, char *file)
{
	char *buf;
	FILE *in, *out;
	int rc;

	in = fopen(template, "r");
	if (!in)
		return 1;

	out = fopen(file, "w");
	if (!out) {
		fclose(in);
		return 1;
	}

	buf = malloc(BUFSIZ);
	if (!buf) {
		fclose(in);
		fclose(out);
		return 1;
	}

	while (fgets(buf, BUFSIZ, in))
		fputs(buf, out);

	/* A disk that is full is first known for sure when we close */
	rc = ferror(in) || ferror(out);
	free(buf);
	fclose(in);
	if (fclose(out))
		rc = 1;

	return rc;
}

/*
** Write a copy of file to a temp file, with the line for user replaced
** by entry, or removed if entry is NULL, then copy it back.  This way
** the file keeps its owner and mode, also when it is a symlink.
*/
static int update_file(char *file, int create, const char *user, const char *entry)
{
	char line[MAX_STRING_LEN];
	FILE *tfp, *f = NULL;
	int found = 0, rc;
	mode_t um;

	if (!create) {
		f = fopen(file, "r");
		if (!f) {
			fprintf(stderr, "Could not open passwd file %s for reading.\n", file);
			fprintf(stderr, "Use -c option to create new one.\n");
			return 1;
		}
	}

	/* Restrict temp file to owner; restore umask for the password
	** file created later so it keeps its regular permissions
	*/
	um = umask(077);
	tfd = mkstemp(tmp);
	umask(um);
	if (tfd < 0) {
		fprintf(stderr, "Could not create temp file: %s\n", strerror(errno));
		goto err;
	}

	tfp = fdopen(tfd, "w");
	if (!tfp) {
		fprintf(stderr, "Could not open temp file.\n");
		close(tfd);
		unlink(tmp);
		goto err;
	}

	while (f && !get_line(line, sizeof(line), f)) {
		if (!user_entry(line, user)) {
			putline(tfp, line);
			continue;
		}

		/* The server uses the first line of a user, drop any other */
		if (found++)
			continue;

		if (entry) {
			printf("Changing password for user %s.\n", user);
			fprintf(tfp, "%s:%s\n", user, entry);
		} else {
			printf("Deleting user %s.\n", user);
		}
	}

	if (!found && entry) {
		printf("Adding user %s.\n", user);
		fprintf(tfp, "%s:%s\n", user, entry);
	} else if (!found) {
		printf("User %s not found.\n", user);
	}

	if (f)
		fclose(f);

	/* The file is not touched until all of its new content is safe */
	rc = ferror(tfp);
	if (fclose(tfp) || rc) {
		fprintf(stderr, "Failed writing temp file, %s is unchanged.\n", file);
		unlink(tmp);
		return 1;
	}

	if (found || entry) {
		if (activate_template(tmp, file)) {
			fprintf(stderr, "Failed writing to %s: %s\n", file, strerror(errno));
			fprintf(stderr, "It may be incomplete, its new content is in %s\n", tmp);
			return 1;
		}
	}
	unlink(tmp);

	return 0;
err:
	if (f)
		fclose(f);
	return 1;
}

static int usage(int code)
{
	fprintf(stderr,
		"Usage: htpasswd [-c] [-25Bm] [-C COST] [-r ROUNDS] FILE USER\n"
		"       htpasswd -b [-c] [-25Bm] [-C COST] [-r ROUNDS] FILE USER PASSWORD\n"
		"       htpasswd -n [-b] [-25Bm] [-C COST] [-r ROUNDS] USER [PASSWORD]\n"
		"       htpasswd -D FILE USER\n"
		"       htpasswd -v [-b] FILE USER [PASSWORD]\n"
		"\n"
		"  -2         Use SHA-256\n"
		"  -5         Use SHA-512, default\n"
		"  -B         Use bcrypt\n"
		"  -b         Read password from the command line, instead of asking for it\n"
		"  -C COST    Cost of bcrypt, 4-17, default: 5\n"
		"  -c         Create FILE, an existing file is overwritten\n"
		"  -D         Delete USER from FILE\n"
		"  -h         This help text\n"
		"  -i         Read password from stdin, default when stdin is not a terminal\n"
		"  -m         Use MD5, for old systems only\n"
		"  -n         Show the result on stdout, do not update any file\n"
		"  -r ROUNDS  Rounds of SHA-256 and SHA-512, 1000-999999999, default: 5000\n"
		"  -v         Verify the password of USER in FILE\n");

	return code;
}

static void interrupted(int signo)
{
	fprintf(stderr, "Interrupted.\n");

	if (isatty(STDIN_FILENO))
		tcsetattr(STDIN_FILENO, TCSANOW, &saved);

	if (tfd != -1)
		unlink(tmp);
	exit(1);
}

int main(int argc, char *argv[])
{
	int create = 0, batch = 0, show = 0, delete = 0, verify = 0;
	char *file = NULL, *user, *cpw;
	char hash[MAX_STRING_LEN];
	char pass[MAX_STRING_LEN];
	char *pw = pass;
	int c, found, i, bad = 0;
	FILE *f;

	while ((c = getopt(argc, argv, "25BbC:cDhimnr:v")) != EOF) {
		switch (c) {
		case '2':
			algo = ALG_SHA256;
			break;

		case '5':
			algo = ALG_SHA512;
			break;

		case 'B':
			algo = ALG_BCRYPT;
			break;

		case 'b':
			batch = 1;
			break;

		case 'C':
			cost = atoi(optarg);
			if (cost < 4 || cost > 17) {
				fprintf(stderr, "%s: the cost must be 4-17\n", argv[0]);
				return 1;
			}
			break;

		case 'c':
			create = 1;
			break;

		case 'D':
			delete = 1;
			break;

		case 'h':
			return usage(0);

		case 'i':
			/* Compat, stdin is read when it is not a terminal */
			break;

		case 'm':
			algo = ALG_MD5;
			break;

		case 'n':
			show = 1;
			break;

		case 'r':
			rounds = atoi(optarg);
			if (rounds < 1000 || rounds > 999999999) {
				fprintf(stderr, "%s: the number of rounds must be 1000-999999999\n", argv[0]);
				return 1;
			}
			break;

		case 'v':
			verify = 1;
			break;

		default:
			return usage(1);
		}
	}

	if (create + show + delete + verify > 1 || (batch && delete))
		return usage(1);

	/* FILE USER [PASSWORD], no FILE with -n */
	if (argc - optind != 2 - show + batch)
		return usage(1);

	if (!show)
		file = argv[optind++];
	user = argv[optind++];

	if (file && (strchr(file, ';') || strchr(file, '>'))) {
		fprintf(stderr, "%s: filename contains an illegal character\n", argv[0]);
		return 1;
	}

	/* The line for a user must fit when the file is read back */
	if (strlen(user) > 64) {
		fprintf(stderr, "%s: username is too long\n", argv[0]);
		return 1;
	}

	if (strchr(user, ':') || user[0] == '#' || !user[0])
		bad = 1;

	/* A newline in the name would start a line of its own in the file */
	for (i = 0; user[i]; i++) {
		if (iscntrl((unsigned char)user[i]))
			bad = 1;
	}

	if (bad) {
		fprintf(stderr, "%s: username contains an illegal character\n", argv[0]);
		return 1;
	}

	if (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved)) {
		fprintf(stderr, "Cannot query TTY status, sorry: %s\n", strerror(errno));
		return 1;
	}

	tfd = -1;
	signal(SIGINT, interrupted);

	if (delete)
		return update_file(file, 0, user, NULL);

	if (batch)
		pw = argv[optind];
	else if (read_password(pass, sizeof(pass), !verify))
		return 1;

	if (verify) {
		f = fopen(file, "r");
		if (!f) {
			fprintf(stderr, "Could not open passwd file %s for reading.\n", file);
			return 1;
		}

		found = !find_user(f, user, hash, sizeof(hash));
		fclose(f);
		if (!found) {
			fprintf(stderr, "User %s not found.\n", user);
			return 1;
		}

		if (!check_hash(pw, hash)) {
			fprintf(stderr, "Password verification failed.\n");
			return ERR_VERIFY;
		}

		printf("Password for user %s correct.\n", user);
		return 0;
	}

	cpw = new_hash(pw);
	if (!cpw)
		return 1;

	if (show) {
		printf("%s:%s\n", user, cpw);
		return 0;
	}

	return update_file(file, create, user, cpw);
}
