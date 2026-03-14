/*
 *  Ophion IRC Daemon
 *  certfp.h: Certificate fingerprint method constants and helpers.
 *
 *  Copyright 2016 Simon Arlott
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307
 *  USA
 */

#ifndef INCLUDED_certfp_h
#define INCLUDED_certfp_h

#include <string.h>

#define CERTFP_NAME_CERT_SHA1		"sha1"
#define CERTFP_PREFIX_CERT_SHA1		"cert_sha1:"
#define CERTFP_NAME_CERT_SHA256		"sha256"
#define CERTFP_PREFIX_CERT_SHA256	"cert_sha256:"
#define CERTFP_NAME_CERT_SHA512		"sha512"
#define CERTFP_PREFIX_CERT_SHA512	"cert_sha512:"
#define CERTFP_NAME_SPKI_SHA256		"spki_sha256"
#define CERTFP_PREFIX_SPKI_SHA256	"spki_sha256:"
#define CERTFP_NAME_SPKI_SHA512		"spki_sha512"
#define CERTFP_PREFIX_SPKI_SHA512	"spki_sha512:"

/*
 * Array indices for LocalUser::certfps[].
 * One contiguous slot per fingerprint method — order must not change.
 */
#define CERTFP_IDX_CERT_SHA1		0
#define CERTFP_IDX_CERT_SHA256		1
#define CERTFP_IDX_CERT_SHA512		2
#define CERTFP_IDX_SPKI_SHA256		3
#define CERTFP_IDX_SPKI_SHA512		4
#define CERTFP_IDX_COUNT		5
#define CERTFP_IDX_UNKNOWN		(-1)

/*
 * certfp_method_to_idx -- maps an OP_SSL_CERTFP_METH_* constant
 * (defined in <op_commio.h>: cert_sha1=0x0000, cert_sha256=0x0001,
 * cert_sha512=0x0002, spki_sha256=0x1001, spki_sha512=0x1002)
 * to the corresponding CERTFP_IDX_* array index.
 * Returns CERTFP_IDX_UNKNOWN for unrecognised values.
 */
static inline int
certfp_method_to_idx(int meth)
{
	switch (meth) {
	case 0x0000: return CERTFP_IDX_CERT_SHA1;
	case 0x0001: return CERTFP_IDX_CERT_SHA256;
	case 0x0002: return CERTFP_IDX_CERT_SHA512;
	case 0x1001: return CERTFP_IDX_SPKI_SHA256;
	case 0x1002: return CERTFP_IDX_SPKI_SHA512;
	default:     return CERTFP_IDX_UNKNOWN;
	}
}

/*
 * certfp_prefix_to_idx -- inspects the method prefix of a stored fingerprint
 * string (e.g. "spki_sha512:a1b2...") and returns the matching CERTFP_IDX_*.
 * Returns CERTFP_IDX_UNKNOWN if fp is NULL or no prefix matches.
 */
static inline int
certfp_prefix_to_idx(const char *fp)
{
	if (fp == NULL)
		return CERTFP_IDX_UNKNOWN;
	if (strncmp(fp, CERTFP_PREFIX_CERT_SHA1,
			sizeof(CERTFP_PREFIX_CERT_SHA1) - 1) == 0)
		return CERTFP_IDX_CERT_SHA1;
	if (strncmp(fp, CERTFP_PREFIX_CERT_SHA256,
			sizeof(CERTFP_PREFIX_CERT_SHA256) - 1) == 0)
		return CERTFP_IDX_CERT_SHA256;
	if (strncmp(fp, CERTFP_PREFIX_CERT_SHA512,
			sizeof(CERTFP_PREFIX_CERT_SHA512) - 1) == 0)
		return CERTFP_IDX_CERT_SHA512;
	if (strncmp(fp, CERTFP_PREFIX_SPKI_SHA256,
			sizeof(CERTFP_PREFIX_SPKI_SHA256) - 1) == 0)
		return CERTFP_IDX_SPKI_SHA256;
	if (strncmp(fp, CERTFP_PREFIX_SPKI_SHA512,
			sizeof(CERTFP_PREFIX_SPKI_SHA512) - 1) == 0)
		return CERTFP_IDX_SPKI_SHA512;
	return CERTFP_IDX_UNKNOWN;
}

#endif /* INCLUDED_certfp_h */
