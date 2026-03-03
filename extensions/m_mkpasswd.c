/*
 * ophion: an advanced internet relay chat daemon.
 * m_mkpasswd.c: hashes a password for use in ircd.conf.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301
 * USA
 */

#include "stdinc.h"
#include "client.h"
#include "numeric.h"
#include "s_conf.h"
#include "modules.h"
#include "messages.h"
#include "send.h"

#include <string.h>

const char mkpasswd_desc[] = "Hash a password for use in ircd.conf";

static void m_mkpasswd(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[]);
static void mo_mkpasswd(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[]);

static char *make_md5_salt(int);
static char *make_sha256_salt(int);
static char *make_sha512_salt(int);
static char *generate_random_salt(char *, int);
static char *generate_poor_salt(char *, int);

static char saltChars[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/* 0 .. 63, ascii - 64 */

struct Message mkpasswd_msgtab = {
	"MKPASSWD", 0, 0, 0, 0,
	{mg_unreg, {m_mkpasswd, 2}, mg_ignore, mg_ignore, mg_ignore, {mo_mkpasswd, 2}}
};

mapi_clist_av1 mkpasswd_clist[] = { &mkpasswd_msgtab, NULL };

DECLARE_MODULE_AV2(mkpasswd, NULL, NULL, mkpasswd_clist, NULL, NULL, NULL, NULL, mkpasswd_desc);

static void
do_mkpasswd(struct Client *source_p, int parc, const char *parv[], bool rate_limit)
{
	static time_t last_used = 0;
	const char hashdefault[] = "SHA512";

	if (EmptyString(parv[1]))
	{
		sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS), me.name, source_p->name, "MKPASSWD");
		return;
	}

	const char *hashtype = (parc < 3) ? hashdefault : parv[2];

	if (rate_limit && (last_used + ConfigFileEntry.pace_wait) > op_current_time())
	{
		sendto_one(source_p, form_str(RPL_LOAD2HI), me.name, source_p->name, "MKPASSWD");
		return;
	}

	if (rate_limit)
		last_used = op_current_time();

	char *salt;
	if (!irccmp(hashtype, "SHA256"))
		salt = make_sha256_salt(16);
	else if (!irccmp(hashtype, "SHA512"))
		salt = make_sha512_salt(16);
	else if (!irccmp(hashtype, "MD5"))
		salt = make_md5_salt(8);
	else
	{
		sendto_one_notice(source_p, ":MKPASSWD syntax error:  MKPASSWD pass [SHA256|SHA512|MD5]");
		return;
	}

	const char *crypted = op_crypt(parv[1], salt);
	sendto_one_notice(source_p, ":Hash [%s] for %s: %s",
		hashtype, parv[1], crypted ? crypted : "???");
}

/*
 * m_mkpasswd - user handler
 * parv[1] = password
 * parv[2] = type
 */
static void
m_mkpasswd(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	do_mkpasswd(source_p, parc, parv, true);
}

/*
 * mo_mkpasswd - oper handler
 * parv[1] = password
 * parv[2] = type
 */
static void
mo_mkpasswd(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	do_mkpasswd(source_p, parc, parv, false);
}

static char *
make_md5_salt(int length)
{
	static char salt[21];
	if (length > 16)
	{
		printf("MD5 salt length too long\n");
		exit(0);
	}
	salt[0] = '$';
	salt[1] = '1';
	salt[2] = '$';
	generate_random_salt(&salt[3], length);
	salt[length + 3] = '$';
	salt[length + 4] = '\0';
	return salt;
}

static char *
make_sha256_salt(int length)
{
	static char salt[21];
	if (length > 16)
	{
		printf("SHA256 salt length too long\n");
		exit(0);
	}
	salt[0] = '$';
	salt[1] = '5';
	salt[2] = '$';
	generate_random_salt(&salt[3], length);
	salt[length + 3] = '$';
	salt[length + 4] = '\0';
	return salt;
}

static char *
make_sha512_salt(int length)
{
	static char salt[21];
	if (length > 16)
	{
		printf("SHA512 salt length too long\n");
		exit(0);
	}
	salt[0] = '$';
	salt[1] = '6';
	salt[2] = '$';
	generate_random_salt(&salt[3], length);
	salt[length + 3] = '$';
	salt[length + 4] = '\0';
	return salt;
}

static char *
generate_poor_salt(char *salt, int length)
{
	unsigned char randbuf[22]; /* max salt length used (blowfish) */

	if (length > (int)sizeof(randbuf))
		length = (int)sizeof(randbuf);

	if (op_get_random(randbuf, length) == 0)
	{
		for (int i = 0; i < length; i++)
			salt[i] = saltChars[randbuf[i] % 64];
		return salt;
	}

	/* Last resort: time-seeded PRNG */
	srand((unsigned)time(NULL));
	for (int i = 0; i < length; i++)
		salt[i] = saltChars[rand() % 64];

	return salt;
}

static char *
generate_random_salt(char *salt, int length)
{
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0)
		return generate_poor_salt(salt, length);

	if (read(fd, salt, (size_t)length) != length)
	{
		close(fd);
		return generate_poor_salt(salt, length);
	}

	for (int i = 0; i < length; i++)
		salt[i] = saltChars[abs(salt[i]) % 64];

	close(fd);
	return salt;
}
