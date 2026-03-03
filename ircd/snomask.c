/*
 * ophion: an advanced internet relay chat daemon.
 * snomask.c: Server-notice mask management.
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
#include "snomask.h"

int snomask_modes[256] = {
	/* 0x00 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0x0F */
	/* 0x10 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0x1F */
	/* 0x20 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0x2F */
	/* 0x30 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0x3F */
	0,                /* @ */
	0,                /* A */
	0,                /* B */
	SNO_CCONNEXT,     /* C */
	0,                /* D */
	0,                /* E */
	0,                /* F */
	0,                /* G */
	0,                /* H */
	0,                /* I */
	0,                /* J */
	0,                /* K */
	0,                /* L */
	0,                /* M */
	0,                /* N */
	0,                /* O */
	0,                /* P */
	0,                /* Q */
	0,                /* R */
	0,                /* S */
	0,                /* T */
	0,                /* U */
	0,                /* V */
	0,                /* W */
	0,                /* X */
	0,                /* Y */
	SNO_OPERSPY,      /* Z */
	/* 0x5B */ 0, 0, 0, 0, 0, 0, /* 0x60 */
	0,                /* a */
	SNO_BOTS,         /* b */
	SNO_CCONN,        /* c */
	SNO_DEBUG,        /* d */
	0,                /* e */
	SNO_FULL,         /* f */
	0,                /* g */
	0,                /* h */
	0,                /* i */
	0,                /* j */
	SNO_SKILL,        /* k */
	0,                /* l */
	0,                /* m */
	SNO_NCHANGE,      /* n */
	0,                /* o */
	0,                /* p */
	0,                /* q */
	SNO_REJ,          /* r */
	SNO_GENERAL,      /* s */
	0,                /* t */
	SNO_UNAUTH,       /* u */
	0,                /* v */
	0,                /* w */
	SNO_EXTERNAL,     /* x */
	SNO_SPY,          /* y */
	0,                /* z */
	/* 0x7B */ 0, 0, 0, 0, 0, /* 0x7F */
	/* 0x80 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0x8F */
	/* 0x90 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0x9F */
	/* 0xA0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0xAF */
	/* 0xB0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0xBF */
	/* 0xC0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0xCF */
	/* 0xD0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0xDF */
	/* 0xE0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0xEF */
	/* 0xF0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  /* 0xFF */
};

static char snobuf[BUFSIZE];

char *
construct_snobuf(unsigned int val)
{
	char *ptr = snobuf;

	*ptr++ = '+';

	for(int i = 0; i < 128; i++)
	{
		if(snomask_modes[i] && (val & snomask_modes[i]))
			*ptr++ = (char)i;
	}

	*ptr = '\0';
	return snobuf;
}

unsigned int
parse_snobuf_to_mask(unsigned int val, const char *sno)
{
	int adding = SNO_ADD;

	if(sno == NULL)
		return val;

	for(const char *p = sno; *p != '\0'; p++)
	{
		if(*p == '+')
			adding = SNO_ADD;
		else if(*p == '-')
			adding = SNO_DEL;
		else if(adding == SNO_ADD)
			val |= snomask_modes[(unsigned char)*p];
		else
			val &= ~snomask_modes[(unsigned char)*p];
	}

	return val;
}

unsigned int
find_snomask_slot(void)
{
	unsigned int occupied = 0;

	for(unsigned int i = 0; i < 128; i++)
		occupied |= snomask_modes[i];

	unsigned int slot;
	for(slot = 1; slot && (occupied & slot); slot <<= 1)
		;

	return slot;
}
