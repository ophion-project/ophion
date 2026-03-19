/*
 *  charybdis: an advanced internet relay chat daemon (ircd).
 *  hostmask.c: Code to efficiently find IP & hostmask based configs.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *  Copyright (C) 2005-2008 charybdis development team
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
 *
 *  $Id: hostmask.c 2757 2006-11-10 22:58:15Z jilles $
 */

#include "stdinc.h"
#include "ircd_defs.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "hostmask.h"
#include "numeric.h"
#include "send.h"
#include "match.h"

/*
 * Bitwise IPv4 mask comparison: compare two addresses under a /bits prefix
 * using a single uint32_t AND — no byte loop, no string parsing at match time.
 */
static inline bool __attribute__((hot))
match_ipv4_bits(const struct sockaddr_in *restrict a,
                const struct sockaddr_in *restrict b,
                int bits)
{
	/* Clamp: bits <= 0 is "match all"; bits >= 32 is "full address match".
	 * Without the lower bound a negative bits value makes (32 - bits) >= 32
	 * and 1u << (32 - bits) is undefined behaviour. */
	if (__builtin_expect(bits <= 0, 0))
		return true;

	uint32_t mask = bits >= 32 ? 0xFFFFFFFFu : ~((1u << (32 - bits)) - 1u);
	uint32_t av = ntohl(a->sin_addr.s_addr);
	uint32_t bv = ntohl(b->sin_addr.s_addr);
	return (av & mask) == (bv & mask);
}

/*
 * Bitwise IPv6 mask comparison: walk 32-bit words of the two addresses,
 * applying full-word masks where possible and a partial mask at the boundary.
 * This avoids the byte-by-byte loop in the legacy comp_with_mask_sock path.
 */
static inline bool __attribute__((hot))
match_ipv6_bits(const struct sockaddr_in6 *restrict a,
                const struct sockaddr_in6 *restrict b,
                int bits)
{
	/* Same negative-bits guard as match_ipv4_bits: 1u << (32 - remaining)
	 * is UB if remaining is negative.  Clamp to [0, 128]. */
	if (__builtin_expect(bits <= 0, 0))
		return true;

	const uint32_t *aw = (const uint32_t *)(const void *)&a->sin6_addr;
	const uint32_t *bw = (const uint32_t *)(const void *)&b->sin6_addr;

	int remaining = bits;
	for (int w = 0; w < 4; w++)
	{
		if (remaining >= 32)
		{
			if (ntohl(aw[w]) != ntohl(bw[w]))
				return false;
			remaining -= 32;
		}
		else if (remaining > 0)
		{
			uint32_t mask = ~((1u << (32 - remaining)) - 1u);
			if ((ntohl(aw[w]) & mask) != (ntohl(bw[w]) & mask))
				return false;
			return true;
		}
		else
		{
			return true;
		}
	}
	return true;
}

/* Public match_ipv4 / match_ipv6 — declared in hostmask.h, called externally. */
int __attribute__((hot))
match_ipv4(struct sockaddr *addr, struct sockaddr *mask, int bits)
{
	return match_ipv4_bits((struct sockaddr_in *)(void *)addr,
	                       (struct sockaddr_in *)(void *)mask,
	                       bits) ? 1 : 0;
}

int __attribute__((hot))
match_ipv6(struct sockaddr *addr, struct sockaddr *mask, int bits)
{
	return match_ipv6_bits((struct sockaddr_in6 *)(void *)addr,
	                       (struct sockaddr_in6 *)(void *)mask,
	                       bits) ? 1 : 0;
}

/* Forward declarations of private hash helpers. */
static unsigned long hash_ipv4(struct sockaddr *, int);
static unsigned long hash_ipv6(struct sockaddr *, int);

/*
 * _parse_netmask — core netmask parser.
 *
 * Returns HM_HOST / HM_IPV4 / HM_IPV6 / HM_ERROR.
 * Results written into *naddr and *nb when non-NULL.
 * When strict=true an out-of-range prefix length is an error;
 * otherwise it is clamped to the address-family maximum.
 */
static int __attribute__((cold))
_parse_netmask(const char *restrict text,
               struct op_sockaddr_storage *restrict naddr,
               int *restrict nb,
               bool strict)
{
	char *ip = LOCAL_COPY(text);
	char *endp;
	struct op_sockaddr_storage xaddr;
	int xb;
	struct op_sockaddr_storage *addr = naddr ? naddr : &xaddr;
	int *b = nb ? nb : &xb;

	/* Wildcard patterns are host masks — no IP parsing needed. */
	if (__builtin_expect(strpbrk(ip, "*?") != NULL, 0))
		return HM_HOST;

	/* Colon → IPv6 address (with optional /prefix). */
	if (strchr(ip, ':'))
	{
		char *ptr = strchr(ip, '/');
		if (ptr)
		{
			*ptr++ = '\0';
			long n = strtol(ptr, &endp, 10);
			if (endp == ptr || n < 0)
				return HM_HOST;
			if (n > 128 || *endp != '\0')
			{
				if (strict)
					return HM_ERROR;
				n = 128;
			}
			*b = (int)n;
		}
		else
		{
			*b = 128;
		}
		return op_inet_pton_sock(ip, addr) > 0 ? HM_IPV6 : HM_HOST;
	}

	/* Dot → IPv4 address (with optional /prefix). */
	if (strchr(text, '.'))
	{
		char *ptr = strchr(ip, '/');
		if (ptr)
		{
			*ptr++ = '\0';
			long n = strtol(ptr, &endp, 10);
			if (endp == ptr || n < 0)
				return HM_HOST;
			if (n > 32 || *endp != '\0')
			{
				if (strict)
					return HM_ERROR;
				n = 32;
			}
			*b = (int)n;
		}
		else
		{
			*b = 32;
		}
		return op_inet_pton_sock(ip, addr) > 0 ? HM_IPV4 : HM_HOST;
	}

	return HM_HOST;
}

int
parse_netmask(const char *mask, struct op_sockaddr_storage *addr, int *blen)
{
	return _parse_netmask(mask, addr, blen, false);
}

int
parse_netmask_strict(const char *mask, struct op_sockaddr_storage *addr, int *blen)
{
	return _parse_netmask(mask, addr, blen, true);
}

/* Hashtable — also accessed from m_stats.c. */
struct AddressRec *atable[ATABLE_SIZE];

void
init_host_hash(void)
{
	memset(atable, 0, sizeof(atable));
}

/*
 * hash_ipv4 — fold a masked IPv4 address into an ATABLE_SIZE bucket index.
 *
 * Mask to the supplied prefix width first, then XOR-fold the result.
 * Uses uint32_t arithmetic exclusively — no byte array access.
 */
static unsigned long __attribute__((hot))
hash_ipv4(struct sockaddr *saddr, int bits)
{
	if (__builtin_expect(bits == 0, 0))
		return 0;

	const struct sockaddr_in *addr = (const struct sockaddr_in *)(const void *)saddr;
	uint32_t av = ntohl(addr->sin_addr.s_addr);
	if (bits < 32)
		av &= ~((1u << (32 - bits)) - 1u);

	return ((av ^ (av >> 12) ^ (av >> 24)) & (ATABLE_SIZE - 1));
}

/*
 * hash_ipv6 — fold a masked IPv6 address into an ATABLE_SIZE bucket index.
 *
 * XOR each fully-covered byte, apply a partial mask at the prefix boundary,
 * then stop — identical semantics to the legacy version, same loop structure,
 * but with an explicit early-return guard on bits==0.
 */
static unsigned long __attribute__((hot))
hash_ipv6(struct sockaddr *saddr, int bits)
{
	if (__builtin_expect(bits == 0, 0))
		return 0;

	const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)(const void *)saddr;
	unsigned long v = 0;

	for (unsigned int n = 0; n < 16; n++)
	{
		if (bits >= 8)
		{
			v ^= addr->sin6_addr.s6_addr[n];
			bits -= 8;
		}
		else if (bits)
		{
			v ^= addr->sin6_addr.s6_addr[n] & ~((1u << (8 - bits)) - 1u);
			return v & (ATABLE_SIZE - 1);
		}
		else
		{
			return v & (ATABLE_SIZE - 1);
		}
	}
	return v & (ATABLE_SIZE - 1);
}

/*
 * hash_text — case-insensitive hash of a host / mask string segment.
 */
static int __attribute__((hot))
hash_text(const char *restrict start)
{
	unsigned long h = 0;

	for (const char *p = start; *p; p++)
		h = (h << 4) - (h + (unsigned char)irctolower(*p));

	return (int)(h & (ATABLE_SIZE - 1));
}

/*
 * get_mask_hash — derive the atable bucket for a wildcard host mask.
 *
 * Scans right-to-left to find the longest non-wildcard suffix component
 * and hashes from there, matching the lookup logic in find_conf_by_address.
 */
static unsigned long __attribute__((hot))
get_mask_hash(const char *restrict text)
{
	const char *hp = "";

	/* Guard against empty string: text + strlen(text) - 1 underflows
	 * the pointer when strlen == 0, which is undefined behaviour. */
	if (*text == '\0')
		return hash_text(text);

	for (const char *p = text + strlen(text) - 1; p >= text; p--)
	{
		if (*p == '*' || *p == '?')
			return hash_text(hp);
		if (*p == '.')
			hp = p + 1;
	}
	return hash_text(text);
}

/*
 * find_conf_by_address — primary ban/auth lookup.
 *
 * Searches the address hash table for the highest-precedence matching record
 * of the requested type.  Checks IPv6 subnets (step 16 bits), IPv4 subnets
 * (step 8 bits), then hostname / wildcard masks.
 *
 * Uses the fast bitwise match_ipv4_bits / match_ipv6_bits helpers instead of
 * calling comp_with_mask_sock, keeping the hot path inside this translation
 * unit where the compiler can inline them.
 */
struct ConfItem * __attribute__((hot))
find_conf_by_address(const char *name, const char *sockhost,
                     const char *orighost,
                     struct sockaddr *addr, int type, int fam,
                     const char *username, const char *auth_user)
{
	unsigned long hprecv = 0;
	struct ConfItem *hprec = NULL;
	struct sockaddr_in ip4;
	struct sockaddr *pip4 = NULL;

	if (username == NULL)
		username = "";

	if (__builtin_expect(addr != NULL, 1))
	{
		if (fam == AF_INET)
			pip4 = addr;

		if (fam == AF_INET6)
		{
			if (type == CONF_KILL &&
			    op_ipv4_from_ipv6((struct sockaddr_in6 *)addr, &ip4))
				pip4 = (struct sockaddr *)&ip4;

			const struct sockaddr_in6 *a6 =
			    (const struct sockaddr_in6 *)(const void *)addr;

			for (int b = 128; b >= 0; b -= 16)
			{
				for (struct AddressRec *arec = atable[hash_ipv6(addr, b)];
				     arec; arec = arec->next)
				{
					if (arec->type != (type & ~0x1) ||
					    arec->masktype != HM_IPV6 ||
					    arec->precedence <= hprecv)
						continue;

					const struct sockaddr_in6 *m6 =
					    (const struct sockaddr_in6 *)(const void *)
					    &arec->Mask.ipa.addr;

					if (!match_ipv6_bits(a6, m6, arec->Mask.ipa.bits))
						continue;
					if (!(type & 0x1) && !match(arec->username, username))
						continue;
					if (type == CONF_CLIENT && arec->auth_user &&
					    !(auth_user && match(arec->auth_user, auth_user)))
						continue;

					hprecv = arec->precedence;
					hprec  = arec->aconf;
				}
			}
		}

		if (pip4 != NULL)
		{
			const struct sockaddr_in *a4 =
			    (const struct sockaddr_in *)(const void *)pip4;

			for (int b = 32; b >= 0; b -= 8)
			{
				for (struct AddressRec *arec = atable[hash_ipv4(pip4, b)];
				     arec; arec = arec->next)
				{
					if (arec->type != (type & ~0x1) ||
					    arec->masktype != HM_IPV4 ||
					    arec->precedence <= hprecv)
						continue;

					const struct sockaddr_in *m4 =
					    (const struct sockaddr_in *)(const void *)
					    &arec->Mask.ipa.addr;

					if (!match_ipv4_bits(a4, m4, arec->Mask.ipa.bits))
						continue;
					if (!(type & 0x1) && !match(arec->username, username))
						continue;
					if (type == CONF_CLIENT && arec->auth_user &&
					    !(auth_user && match(arec->auth_user, auth_user)))
						continue;

					hprecv = arec->precedence;
					hprec  = arec->aconf;
				}
			}
		}
	}

	/* Host / wildcard lookup for orighost. */
	if (orighost != NULL)
	{
		for (const char *p = orighost; p != NULL;)
		{
			for (struct AddressRec *arec = atable[hash_text(p)];
			     arec; arec = arec->next)
			{
				if (arec->type != (type & ~0x1) ||
				    arec->masktype != HM_HOST ||
				    arec->precedence <= hprecv)
					continue;
				if (!match(arec->Mask.hostname, orighost))
					continue;
				if (type == CONF_CLIENT && arec->auth_user &&
				    !(auth_user && match(arec->auth_user, auth_user)))
					continue;
				if (!(type & 0x1) && !match(arec->username, username))
					continue;

				hprecv = arec->precedence;
				hprec  = arec->aconf;
			}
			p = strchr(p, '.');
			if (p != NULL)
				p++;
			else
				break;
		}

		/* Wildcard-only entries live in bucket 0. */
		for (struct AddressRec *arec = atable[0]; arec; arec = arec->next)
		{
			if (arec->type != (type & ~0x1) ||
			    arec->masktype != HM_HOST ||
			    arec->precedence <= hprecv)
				continue;
			if (!match(arec->Mask.hostname, orighost) &&
			    !(sockhost && match(arec->Mask.hostname, sockhost)))
				continue;
			if (type == CONF_CLIENT && arec->auth_user &&
			    !(auth_user && match(arec->auth_user, auth_user)))
				continue;
			if (!(type & 0x1) && !match(arec->username, username))
				continue;

			hprecv = arec->precedence;
			hprec  = arec->aconf;
		}
	}

	/* Host / wildcard lookup for name (reverse-DNS / vhost). */
	if (name != NULL)
	{
		for (const char *p = name; p != NULL;)
		{
			for (struct AddressRec *arec = atable[hash_text(p)];
			     arec; arec = arec->next)
			{
				if (arec->type != (type & ~0x1) ||
				    arec->masktype != HM_HOST ||
				    arec->precedence <= hprecv)
					continue;
				if (!match(arec->Mask.hostname, name))
					continue;
				if (type == CONF_CLIENT && arec->auth_user &&
				    !(auth_user && match(arec->auth_user, auth_user)))
					continue;
				if (!(type & 0x1) && !match(arec->username, username))
					continue;

				hprecv = arec->precedence;
				hprec  = arec->aconf;
			}
			p = strchr(p, '.');
			if (p != NULL)
				p++;
			else
				break;
		}

		for (struct AddressRec *arec = atable[0]; arec; arec = arec->next)
		{
			if (arec->type != (type & ~0x1) ||
			    arec->masktype != HM_HOST ||
			    arec->precedence <= hprecv)
				continue;
			if (!match(arec->Mask.hostname, name) &&
			    !(sockhost && match(arec->Mask.hostname, sockhost)))
				continue;
			if (type == CONF_CLIENT && arec->auth_user &&
			    !(auth_user && match(arec->auth_user, auth_user)))
				continue;
			if (!(type & 0x1) && !match(arec->username, username))
				continue;

			hprecv = arec->precedence;
			hprec  = arec->aconf;
		}
	}

	return hprec;
}

struct ConfItem *
find_address_conf(const char *host, const char *sockhost, const char *user,
                  const char *notildeuser, struct sockaddr *ip, int aftype,
                  char *auth_user)
{
	struct ConfItem *iconf = find_conf_by_address(host, sockhost, NULL, ip,
	                                              CONF_CLIENT, aftype,
	                                              user, auth_user);
	if (iconf == NULL)
		return NULL;

	const char *vuser = IsNoTilde(iconf) ? notildeuser : user;

	if (IsConfExemptKline(iconf))
		return iconf;

	if (IsConfDoSpoofIp(iconf))
	{
		char *p = strchr(iconf->info.name, '@');
		struct ConfItem *kconf;

		if (p)
		{
			*p = '\0';
			kconf = find_conf_by_address(p + 1, NULL, NULL, NULL,
			                             CONF_KILL, aftype,
			                             iconf->info.name, NULL);
			*p = '@';
		}
		else
		{
			kconf = find_conf_by_address(iconf->info.name, NULL, NULL, NULL,
			                             CONF_KILL, aftype, vuser, NULL);
		}

		if (kconf)
			return kconf;

		if (IsConfKlineSpoof(iconf))
			return iconf;
	}

	struct ConfItem *kconf = find_conf_by_address(host, sockhost, NULL, ip,
	                                              CONF_KILL, aftype, user, NULL);
	if (kconf)
		return kconf;

	if (user != vuser)
	{
		kconf = find_conf_by_address(host, sockhost, NULL, ip,
		                             CONF_KILL, aftype, vuser, NULL);
		if (kconf)
			return kconf;
	}

	return iconf;
}

struct ConfItem *
find_dline(struct sockaddr *addr, int aftype)
{
	struct ConfItem *aconf;

	aconf = find_conf_by_address(NULL, NULL, NULL, addr,
	                             CONF_EXEMPTDLINE | 1, aftype, NULL, NULL);
	if (aconf)
		return aconf;

	aconf = find_conf_by_address(NULL, NULL, NULL, addr,
	                             CONF_DLINE | 1, aftype, NULL, NULL);
	if (aconf)
		return aconf;

	if (addr->sa_family == AF_INET6)
	{
		struct sockaddr_in addr2;
		if (op_ipv4_from_ipv6((const struct sockaddr_in6 *)(const void *)addr, &addr2))
		{
			aconf = find_conf_by_address(NULL, NULL, NULL,
			                             (struct sockaddr *)&addr2,
			                             CONF_DLINE | 1, AF_INET,
			                             NULL, NULL);
			if (aconf)
				return aconf;
		}
	}
	return NULL;
}

struct ConfItem *
find_exact_conf_by_address(const char *address, int type, const char *username)
{
	struct op_sockaddr_storage addr;

	if (address == NULL)
		address = "/NOMATCH!/";

	int bits;
	int masktype = parse_netmask(address, &addr, &bits);
	unsigned long hv;

	if (masktype == HM_IPV6)
		hv = hash_ipv6((struct sockaddr *)&addr, bits - bits % 16);
	else if (masktype == HM_IPV4)
		hv = hash_ipv4((struct sockaddr *)&addr, bits - bits % 8);
	else
		hv = get_mask_hash(address);

	for (struct AddressRec *arec = atable[hv]; arec; arec = arec->next)
	{
		if (arec->type != type || arec->masktype != masktype)
			continue;

		bool user_match = (arec->username == NULL || username == NULL)
		                  ? arec->username == username
		                  : !irccmp(arec->username, username);
		if (!user_match)
			continue;

		if (masktype == HM_HOST)
		{
			if (!irccmp(arec->Mask.hostname, address))
				return arec->aconf;
		}
		else
		{
			if (arec->Mask.ipa.bits == bits &&
			    comp_with_mask_sock((struct sockaddr *)&arec->Mask.ipa.addr,
			                        (struct sockaddr *)&addr, bits))
				return arec->aconf;
		}
	}
	return NULL;
}

void
add_conf_by_address(const char *address, int type, const char *username,
                    const char *auth_user, struct ConfItem *aconf)
{
	static unsigned long prec_value = 0xFFFFFFFF;

	if (address == NULL)
		address = "/NOMATCH!/";

	struct AddressRec *arec = op_malloc(sizeof(struct AddressRec));
	int bits;
	arec->masktype = parse_netmask(address, &arec->Mask.ipa.addr, &bits);

	unsigned long hv;
	if (arec->masktype == HM_IPV6)
	{
		arec->Mask.ipa.bits = bits;
		bits -= bits % 16;
		hv = hash_ipv6((struct sockaddr *)&arec->Mask.ipa.addr, bits);
		arec->next = atable[hv];
		atable[hv] = arec;
	}
	else if (arec->masktype == HM_IPV4)
	{
		arec->Mask.ipa.bits = bits;
		bits -= bits % 8;
		hv = hash_ipv4((struct sockaddr *)&arec->Mask.ipa.addr, bits);
		arec->next = atable[hv];
		atable[hv] = arec;
	}
	else
	{
		arec->Mask.hostname = address;
		hv = get_mask_hash(address);
		arec->next = atable[hv];
		atable[hv] = arec;
	}

	arec->username   = username;
	arec->auth_user  = auth_user;
	arec->aconf      = aconf;
	arec->precedence = prec_value--;
	arec->type       = type;
}

void
delete_one_address_conf(const char *address, struct ConfItem *aconf)
{
	struct op_sockaddr_storage addr;
	int bits;
	int masktype = parse_netmask(address, &addr, &bits);
	unsigned long hv;

	if (masktype == HM_IPV6)
	{
		bits -= bits % 16;
		hv = hash_ipv6((struct sockaddr *)&addr, bits);
	}
	else if (masktype == HM_IPV4)
	{
		bits -= bits % 8;
		hv = hash_ipv4((struct sockaddr *)&addr, bits);
	}
	else
	{
		hv = get_mask_hash(address);
	}

	struct AddressRec *arecl = NULL;
	for (struct AddressRec *arec = atable[hv]; arec; arec = arec->next)
	{
		if (arec->aconf == aconf)
		{
			if (arecl)
				arecl->next = arec->next;
			else
				atable[hv] = arec->next;
			aconf->status |= CONF_ILLEGAL;
			if (!aconf->clients)
				free_conf(aconf);
			op_free(arec);
			return;
		}
		arecl = arec;
	}
}

/*
 * clear_address_conf — sweep the entire atable, freeing entries that do
 * not match the retention predicate.
 *
 * keep_auths=true  → retain CONF_CLIENT / CONF_EXEMPTDLINE plus temporaries.
 * keep_auths=false → retain everything else plus temporaries.
 */
static void __attribute__((cold))
clear_address_conf(bool keep_auths)
{
	for (int i = 0; i < ATABLE_SIZE; i++)
	{
		struct AddressRec **store_next = &atable[i];

		for (struct AddressRec *arec = atable[i], *arecn; arec; arec = arecn)
		{
			arecn = arec->next;

			bool keep = (arec->aconf->flags & CONF_FLAGS_TEMPORARY) ||
			            (keep_auths
			             ? (arec->type == CONF_CLIENT ||
			                arec->type == CONF_EXEMPTDLINE)
			             : (arec->type != CONF_CLIENT &&
			                arec->type != CONF_EXEMPTDLINE));

			if (keep)
			{
				*store_next = arec;
				store_next  = &arec->next;
			}
			else
			{
				arec->aconf->status |= CONF_ILLEGAL;
				if (!arec->aconf->clients)
					free_conf(arec->aconf);
				op_free(arec);
			}
		}
		*store_next = NULL;
	}
}

void
clear_out_address_conf(void)
{
	clear_address_conf(false);
}

void
clear_out_address_conf_bans(void)
{
	clear_address_conf(true);
}

char *
show_iline_prefix(struct Client *source_p, struct ConfItem *aconf, char *name)
{
	static char prefix_of_host[USERLEN + 15];
	char *prefix_ptr = prefix_of_host;

	if (IsNoTilde(aconf))
		*prefix_ptr++ = '-';
	if (IsConfDoSpoofIp(aconf))
		*prefix_ptr++ = '=';
	if (IsOper(source_p) && IsConfExemptFlood(aconf))
		*prefix_ptr++ = '|';
	if (IsOper(source_p) && IsConfExemptDNSBL(aconf) && !IsConfExemptKline(aconf))
		*prefix_ptr++ = '$';
	if (IsOper(source_p) && IsConfExemptKline(aconf))
		*prefix_ptr++ = '^';
	if (IsOper(source_p) && IsConfExemptLimits(aconf))
		*prefix_ptr++ = '>';
	*prefix_ptr = '\0';
	op_strlcpy(prefix_ptr, name, (size_t)(prefix_of_host + sizeof(prefix_of_host) - prefix_ptr));
	return prefix_of_host;
}

void
report_auth(struct Client *client_p)
{
	for (int i = 0; i < ATABLE_SIZE; i++)
	{
		for (struct AddressRec *arec = atable[i]; arec; arec = arec->next)
		{
			if (arec->type != CONF_CLIENT)
				continue;

			struct ConfItem *aconf = arec->aconf;

			if (!IsOperGeneral(client_p) && IsConfDoSpoofIp(aconf))
				continue;

			char *name, *host, *user, *classname;
			const char *pass;
			int port;
			get_printable_conf(aconf, &name, &host, &pass, &user, &port, &classname);

			if (!EmptyString(aconf->spasswd))
				pass = aconf->spasswd;

			sendto_one_numeric(client_p, RPL_STATSILINE,
			                   form_str(RPL_STATSILINE),
			                   name, pass,
			                   show_iline_prefix(client_p, aconf, user),
			                   show_ip_conf(aconf, client_p) ? host : "255.255.255.255",
			                   port, classname);
		}
	}
}
