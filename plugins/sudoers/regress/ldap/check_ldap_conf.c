/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2027 Manoj Kumar <manoj7ar@gmail.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef HAVE_LBER_H
# include <lber.h>
#endif
#include <ldap.h>

#define SUDO_ERROR_WRAP 0

#include <sudoers.h>
#include <sudo_ldap_conf.h>

sudo_dso_public int main(int argc, char *argv[]);

/* All passwords below are made up, the base64 ones decode to "bind-secret". */
static const struct ldap_conf_test {
    const char *conf;		/* contents of ldap.conf */
    const char *secret;		/* contents of ldap.secret */
    const char *bindpw;		/* expected bind password */
    const char *cleared;	/* other value that must have been cleared */
} tests[] = {
    /* plain text */
    { "bindpw bind-secret\n", "", "bind-secret", NULL },
    /* base64, the encoded form is replaced */
    { "bindpw base64:YmluZC1zZWNyZXQ=\n", "", "bind-secret",
	"base64:YmluZC1zZWNyZXQ=" },
    /* invalid base64 is used as-is, the partly decoded copy is dropped */
    { "bindpw base64:YmluZC1zZWNy*\n", "", "base64:YmluZC1zZWNy*",
	"bind-sec" },
    /* the last bindpw wins */
    { "bindpw old-secret\nbindpw bind-secret\n", "", "bind-secret",
	"old-secret" },
    /* ldap.secret overrides bindpw if there is a rootbinddn */
    { "bindpw old-secret\nrootbinddn cn=root\n", "bind-secret\n",
	"bind-secret", "old-secret" },
    { "rootbinddn cn=root\n", "base64:YmluZC1zZWNyZXQ=\n", "bind-secret",
	"base64:YmluZC1zZWNyZXQ=" },
};

/* Values that must be passed to freezero() and whether they have been. */
static struct watch {
    const char *value;
    bool cleared;
} watch[2];

static void
watch_values(const char *v1, const char *v2)
{
    watch[0].value = v1;
    watch[0].cleared = false;
    watch[1].value = v2;
    watch[1].cleared = false;
}

#ifdef HAVE_FREEZERO
/* We can only observe calls to sudo's own freezero(). */
static bool
watch_cleared(void)
{
    return true;
}
#else
/* Replaces the version in libsudo_util. */
void
sudo_freezero(void *p, size_t n)
{
    size_t i, len;

    for (i = 0; i < nitems(watch); i++) {
	if (watch[i].value == NULL)
	    continue;
	len = strlen(watch[i].value);
	if (n >= len && memcmp(p, watch[i].value, len) == 0)
	    watch[i].cleared = true;
    }
    explicit_bzero(p, n);
    free(p);
}

static bool
watch_cleared(void)
{
    size_t i;

    for (i = 0; i < nitems(watch); i++) {
	if (watch[i].value != NULL && !watch[i].cleared)
	    return false;
    }
    return true;
}
#endif /* HAVE_FREEZERO */

static void
write_file(const char *path, const char *s1, const char *s2)
{
    FILE *fp;

    if ((fp = fopen(path, "w")) == NULL)
	sudo_fatal_nodebug("%s", path);
    if (fputs(s1, fp) == EOF || fputs(s2, fp) == EOF)
	sudo_fatal_nodebug("%s", path);
    if (fclose(fp) == EOF)
	sudo_fatal_nodebug("%s", path);
}

/* Free the settings used by the tests. */
static void
reset_config(void)
{
    struct ldap_config_str *str;

    sudo_ldap_conf_clear_secrets();
    while ((str = STAILQ_FIRST(&ldap_conf.base)) != NULL) {
	STAILQ_REMOVE_HEAD(&ldap_conf.base, entries);
	free(str);
    }
    free(ldap_conf.host);
    free(ldap_conf.binddn);
    free(ldap_conf.rootbinddn);
    free(ldap_conf.search_filter);
    free(ldap_conf.netgroup_search_filter);
    memset(&ldap_conf, 0, sizeof(ldap_conf));
}

static bool
check_bindpw(const char *expected)
{
    return ldap_conf.bindpw != NULL && strcmp(ldap_conf.bindpw, expected) == 0;
}

int
main(int argc, char *argv[])
{
    struct sudoers_context ctx = SUDOERS_CONTEXT_INITIALIZER;
    char conf_file[] = "ldap_conf.XXXXXX";
    char secret_file[] = "ldap_secret.XXXXXX";
    int ch, fd, ntests = 0, errors = 0;
    size_t i;

    initprogname(argc > 0 ? argv[0] : "check_ldap_conf");

    while ((ch = getopt(argc, argv, "v")) != -1) {
	switch (ch) {
	case 'v':
	    /* ignored */
	    break;
	default:
	    fprintf(stderr, "usage: %s [-v]\n", getprogname());
	    return EXIT_FAILURE;
	}
    }
    argc -= optind;
    argv += optind;

    if ((fd = mkstemp(conf_file)) == -1)
	sudo_fatal_nodebug("mkstemp");
    close(fd);
    if ((fd = mkstemp(secret_file)) == -1)
	sudo_fatal_nodebug("mkstemp");
    close(fd);
    ctx.settings.ldap_conf = conf_file;
    ctx.settings.ldap_secret = secret_file;

    for (i = 0; i < nitems(tests); i++) {
	const struct ldap_conf_test *test = &tests[i];

	write_file(conf_file, "sudoers_base dc=example\n", test->conf);
	write_file(secret_file, test->secret, "");

	/* Values that are replaced while reading the config are cleared. */
	ntests++;
	watch_values(test->cleared, NULL);
	if (!sudo_ldap_read_config(&ctx) || !check_bindpw(test->bindpw)) {
	    sudo_warnx_nodebug("test %zu: wrong bindpw: %s", i + 1,
		ldap_conf.bindpw ? ldap_conf.bindpw : "(none)");
	    errors++;
	} else if (!watch_cleared()) {
	    sudo_warnx_nodebug("test %zu: %s not cleared", i + 1,
		test->cleared);
	    errors++;
	}

	/* The passwords in use are cleared on request. */
	ntests++;
	watch_values(test->bindpw, "key-secret");
	free(ldap_conf.tls_keypw);
	if ((ldap_conf.tls_keypw = strdup("key-secret")) == NULL)
	    sudo_fatalx_nodebug("unable to allocate memory");
	sudo_ldap_conf_clear_secrets();
	if (ldap_conf.bindpw != NULL || ldap_conf.tls_keypw != NULL ||
		!watch_cleared()) {
	    sudo_warnx_nodebug("test %zu: passwords in use not cleared", i + 1);
	    errors++;
	}

	/* Reading the config again restores the password. */
	ntests++;
	watch_values(NULL, NULL);
	reset_config();
	if (!sudo_ldap_read_config(&ctx) || !check_bindpw(test->bindpw)) {
	    sudo_warnx_nodebug("test %zu: bindpw not restored", i + 1);
	    errors++;
	}
	reset_config();
    }

    unlink(conf_file);
    unlink(secret_file);

    if (ntests != 0) {
	printf("%s: %d tests run, %d errors, %d%% success rate\n",
	    getprogname(), ntests, errors, (ntests - errors) * 100 / ntests);
    }

    return errors;
}
