/* htfile - find the access file of a directory
**
** Copyright (C) 2016-2026  Joachim Wiberg <troglobit@gmail.com>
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "htfile.h"

/*
** Returns the directory of the access file, an .htaccess or .htpasswd,
** that applies to dir.  It is the closest one, from dir up to topdir.
** Returns NULL if there is none.  The caller frees the directory.
*/
char *find_htfile(const char *topdir, const char *dir, const char *htfile)
{
	size_t len = strlen(dir) + strlen(htfile) + 3;
	struct stat st;
	char *path, *file, *cp;

	path = malloc(2 * len);
	if (!path)
		return NULL;
	file = &path[len];

	strcpy(path, dir[0] ? dir : ".");
	for (cp = &path[strlen(path) - 1]; cp > path && *cp == '/'; cp--)
		*cp = '\0';

	for (;;) {
		snprintf(file, len, "%s/%s", path, htfile);
		if (!lstat(file, &st))
			return path;

		if (!strcmp(path, topdir))
			break;

		/* Up a level, the last one has no slash but is in topdir . */
		cp = strrchr(path, '/');
		if (cp > path)
			*cp = '\0';
		else if (!cp && !strcmp(topdir, "."))
			strcpy(path, ".");
		else
			break;
	}
	free(path);

	return NULL;
}
