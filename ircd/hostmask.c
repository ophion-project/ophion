/*
 *  ophion: an advanced internet relay chat daemon.
 *  hostmask.c: Code to efficiently find IP & hostmask based configs.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *  Copyright (C) 2005-2008 charybdis development team
 *  Copyright (C) 2024 ophion development team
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

#include "stdinc.h"
#include "ircd_defs.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "hostmask.h"
#include "numeric.h"
#include "send.h"
#include "match.h"

static unsigned long hash_ipv6(struct sockaddr *, int);
static unsigned long hash_ipv4(struct sockaddr *, int);


static int
_parse_netmask(const char *text, struct op_sockaddr_storage *naddr, int *nb, bool strict)
{
	char *ip = LOCAL_COPY(text);
	char *endp;
	struct op_sockaddr_storage xaddr;
	int xb;
	struct op_sockaddr_storage *addr = naddr ? naddr : &xaddr;
	int *b = nb ? nb : &xb;

	if(strpbrk(ip, "*?") != NULL)
		return HM_HOST;

	if(strchr(ip, ':'))
	{
		char *ptr = strchr(ip, '/');
		if(ptr)
		{
			*ptr++ = '\0';
			long n = strtol(ptr, &endp, 10);
			if(endp == ptr || n < 0)
				return HM_HOST;
			if(n > 128 || *endp != '\0')
			{
				if(strict)
					return HM_ERROR;
				n = 128;
			}
			*b = n;
		}
		else
			*b = 128;
		return op_inet_pton_sock(ip, addr) > 0 ? HM_IPV6 : HM_HOST;
	}

	if(strchr(text, '.'))
	{
		char *ptr = strchr(ip, '/');
		if(ptr)
		{
			*ptr++ = '\0';
			long n = strtol(ptr, &endp, 10);
			if(endp == ptr || n < 0)
				return HM_HOST;
			if(n > 32 || *endp != '\0')
			{
				if(strict)
					return HM_ERROR;
				n = 32;
			}
			*b = n;
		}
		else
			*b = 32;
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

/* Hashtable stuff...now external as its used in m_stats.c */
struct AddressRec *atable[ATABLE_SIZE];

void
init_host_hash(void)
{
	memset(atable, 0, sizeof(atable));
}

static unsigned long
hash_ipv4(struct sockaddr *saddr, int bits)
{
	struct sockaddr_in *addr = (struct sockaddr_in *)(void *)saddr;

	if(bits != 0)
	{
		unsigned long av = ntohl(addr->sin_addr.s_addr) & ~((1 << (32 - bits)) - 1);
		return (av ^ (av >> 12) ^ (av >> 24)) & (ATABLE_SIZE - 1);
	}

	return 0;
}

static unsigned long
hash_ipv6(struct sockaddr *saddr, int bits)
{
	struct sockaddr_in6 *addr = (struct sockaddr_in6 *)(void *)saddr;
	unsigned long v = 0;

	for(unsigned int n = 0; n < 16; n++)
	{
		if(bits >= 8)
		{
			v ^= addr->sin6_addr.s6_addr[n];
			bits -= 8;
		}
		else if(bits)
		{
			v ^= addr->sin6_addr.s6_addr[n] & ~((1 << (8 - bits)) - 1);
			return v & (ATABLE_SIZE - 1);
		}
		else
			return v & (ATABLE_SIZE - 1);
	}
	return v & (ATABLE_SIZE - 1);
}

static int
hash_text(const char *start)
{
	unsigned long h = 0;

	for(const char *p = start; *p; p++)
		h = (h << 4) - (h + (unsigned char)irctolower(*p));

	return (h & (ATABLE_SIZE - 1));
}

static unsigned long
get_mask_hash(const char *text)
{
	const char *hp = "", *p;

	for(p = text + strlen(text) - 1; p >= text; p--)
		if(*p == '*' || *p == '?')
			return hash_text(hp);
		else if(*p == '.')
			hp = p + 1;
	return hash_text(text);
}

struct ConfItem *
find_conf_by_address(const char *name, const char *sockhost,
		const char *orighost,
		struct sockaddr *addr, int type, int fam,
		const char *username, const char *auth_user)
{
	unsigned long hprecv = 0;
	struct ConfItem *hprec = NULL;
	struct sockaddr_in ip4;
	struct sockaddr *pip4 = NULL;

	if(username == NULL)
		username = "";

	if(addr)
	{
		if(fam == AF_INET)
			pip4 = addr;

		if(fam == AF_INET6)
		{
			if(type == CONF_KILL && op_ipv4_from_ipv6((struct sockaddr_in6 *)addr, &ip4))
				pip4 = (struct sockaddr *)&ip4;

			for(int b = 128; b >= 0; b -= 16)
			{
				for(struct AddressRec *arec = atable[hash_ipv6(addr, b)]; arec; arec = arec->next)
					if(arec->type == (type & ~0x1) &&
					   arec->masktype == HM_IPV6 &&
					   comp_with_mask_sock(addr, (struct sockaddr *)&arec->Mask.ipa.addr,
						arec->Mask.ipa.bits) &&
					   (type & 0x1 || match(arec->username, username)) &&
					   (type != CONF_CLIENT || !arec->auth_user ||
					   (auth_user && match(arec->auth_user, auth_user))) &&
					   arec->precedence > hprecv)
					{
						hprecv = arec->precedence;
						hprec = arec->aconf;
					}
			}
		}

		if(pip4 != NULL)
		{
			for(int b = 32; b >= 0; b -= 8)
			{
				for(struct AddressRec *arec = atable[hash_ipv4(pip4, b)]; arec; arec = arec->next)
					if(arec->type == (type & ~0x1) &&
					   arec->masktype == HM_IPV4 &&
					   comp_with_mask_sock(pip4, (struct sockaddr *)&arec->Mask.ipa.addr,
						arec->Mask.ipa.bits) &&
					   (type & 0x1 || match(arec->username, username)) &&
					   (type != CONF_CLIENT || !arec->auth_user ||
					   (auth_user && match(arec->auth_user, auth_user))) &&
					   arec->precedence > hprecv)
					{
						hprecv = arec->precedence;
						hprec = arec->aconf;
					}
			}
		}
	}

	if(orighost != NULL)
	{
		for(const char *p = orighost; p != NULL;)
		{
			for(struct AddressRec *arec = atable[hash_text(p)]; arec; arec = arec->next)
				if((arec->type == (type & ~0x1)) &&
				   (arec->masktype == HM_HOST) &&
				   arec->precedence > hprecv &&
				   match(arec->Mask.hostname, orighost) &&
				   (type != CONF_CLIENT || !arec->auth_user ||
				   (auth_user && match(arec->auth_user, auth_user))) &&
				   (type & 0x1 || match(arec->username, username)))
				{
					hprecv = arec->precedence;
					hprec = arec->aconf;
				}
			p = strchr(p, '.');
			if(p != NULL)
				p++;
			else
				break;
		}
		for(struct AddressRec *arec = atable[0]; arec; arec = arec->next)
		{
			if(arec->type == (type & ~0x1) &&
			   arec->masktype == HM_HOST &&
			   arec->precedence > hprecv &&
			   (match(arec->Mask.hostname, orighost) ||
			    (sockhost && match(arec->Mask.hostname, sockhost))) &&
			   (type != CONF_CLIENT || !arec->auth_user ||
			   (auth_user && match(arec->auth_user, auth_user))) &&
			   (type & 0x1 || match(arec->username, username)))
			{
				hprecv = arec->precedence;
				hprec = arec->aconf;
			}
		}
	}

	if(name != NULL)
	{
		for(const char *p = name; p != NULL;)
		{
			for(struct AddressRec *arec = atable[hash_text(p)]; arec; arec = arec->next)
				if((arec->type == (type & ~0x1)) &&
				   (arec->masktype == HM_HOST) &&
				   arec->precedence > hprecv &&
				   match(arec->Mask.hostname, name) &&
				   (type != CONF_CLIENT || !arec->auth_user ||
				   (auth_user && match(arec->auth_user, auth_user))) &&
				   (type & 0x1 || match(arec->username, username)))
				{
					hprecv = arec->precedence;
					hprec = arec->aconf;
				}
			p = strchr(p, '.');
			if(p != NULL)
				p++;
			else
				break;
		}
		for(struct AddressRec *arec = atable[0]; arec; arec = arec->next)
		{
			if(arec->type == (type & ~0x1) &&
			   arec->masktype == HM_HOST &&
			   arec->precedence > hprecv &&
			   (match(arec->Mask.hostname, name) ||
			    (sockhost && match(arec->Mask.hostname, sockhost))) &&
			   (type != CONF_CLIENT || !arec->auth_user ||
			   (auth_user && match(arec->auth_user, auth_user))) &&
			   (type & 0x1 || match(arec->username, username)))
			{
				hprecv = arec->precedence;
				hprec = arec->aconf;
			}
		}
	}
	return hprec;
}

struct ConfItem *
find_address_conf(const char *host, const char *sockhost, const char *user,
		const char *notildeuser, struct sockaddr *ip, int aftype, char *auth_user)
{
	struct ConfItem *iconf = find_conf_by_address(host, sockhost, NULL, ip, CONF_CLIENT, aftype, user, auth_user);
	if(iconf == NULL)
		return NULL;

	const char *vuser = IsNoTilde(iconf) ? notildeuser : user;

	if(IsConfExemptKline(iconf))
		return iconf;

	if(IsConfDoSpoofIp(iconf))
	{
		char *p = strchr(iconf->info.name, '@');
		struct ConfItem *kconf;

		if(p)
		{
			*p = '\0';
			kconf = find_conf_by_address(p+1, NULL, NULL, NULL, CONF_KILL, aftype, iconf->info.name, NULL);
			*p = '@';
		}
		else
			kconf = find_conf_by_address(iconf->info.name, NULL, NULL, NULL, CONF_KILL, aftype, vuser, NULL);

		if(kconf)
			return kconf;

		if(IsConfKlineSpoof(iconf))
			return iconf;
	}

	struct ConfItem *kconf = find_conf_by_address(host, sockhost, NULL, ip, CONF_KILL, aftype, user, NULL);
	if(kconf)
		return kconf;

	if(user != vuser)
	{
		kconf = find_conf_by_address(host, sockhost, NULL, ip, CONF_KILL, aftype, vuser, NULL);
		if(kconf)
			return kconf;
	}

	return iconf;
}

struct ConfItem *
find_dline(struct sockaddr *addr, int aftype)
{
	struct ConfItem *aconf;

	aconf = find_conf_by_address(NULL, NULL, NULL, addr, CONF_EXEMPTDLINE | 1, aftype, NULL, NULL);
	if(aconf)
		return aconf;
	aconf = find_conf_by_address(NULL, NULL, NULL, addr, CONF_DLINE | 1, aftype, NULL, NULL);
	if(aconf)
		return aconf;
	if(addr->sa_family == AF_INET6)
	{
		struct sockaddr_in addr2;
		if(op_ipv4_from_ipv6((const struct sockaddr_in6 *)(const void *)addr, &addr2))
		{
			aconf = find_conf_by_address(NULL, NULL, NULL, (struct sockaddr *)&addr2, CONF_DLINE | 1, AF_INET, NULL, NULL);
			if(aconf)
				return aconf;
		}
	}
	return NULL;
}

struct ConfItem *
find_exact_conf_by_address(const char *address, int type, const char *username)
{
	struct op_sockaddr_storage addr;

	if(address == NULL)
		address = "/NOMATCH!/";

	int bits;
	int masktype = parse_netmask(address, &addr, &bits);
	unsigned long hv;

	if(masktype == HM_IPV6)
		hv = hash_ipv6((struct sockaddr *)&addr, bits - bits % 16);
	else if(masktype == HM_IPV4)
		hv = hash_ipv4((struct sockaddr *)&addr, bits - bits % 8);
	else
		hv = get_mask_hash(address);

	for(struct AddressRec *arec = atable[hv]; arec; arec = arec->next)
	{
		if(arec->type == type &&
		   arec->masktype == masktype &&
		   (arec->username == NULL || username == NULL ? arec->username == username : !irccmp(arec->username, username)))
		{
			if(masktype == HM_HOST)
			{
				if(!irccmp(arec->Mask.hostname, address))
					return arec->aconf;
			}
			else
			{
				if(arec->Mask.ipa.bits == bits &&
				   comp_with_mask_sock((struct sockaddr *)&arec->Mask.ipa.addr, (struct sockaddr *)&addr, bits))
					return arec->aconf;
			}
		}
	}
	return NULL;
}

void
add_conf_by_address(const char *address, int type, const char *username, const char *auth_user, struct ConfItem *aconf)
{
	static unsigned long prec_value = 0xFFFFFFFF;

	if(address == NULL)
		address = "/NOMATCH!/";

	struct AddressRec *arec = op_malloc(sizeof(struct AddressRec));
	int bits;
	arec->masktype = parse_netmask(address, &arec->Mask.ipa.addr, &bits);

	unsigned long hv;
	if(arec->masktype == HM_IPV6)
	{
		arec->Mask.ipa.bits = bits;
		bits -= bits % 16;
		arec->next = atable[(hv = hash_ipv6((struct sockaddr *)&arec->Mask.ipa.addr, bits))];
		atable[hv] = arec;
	}
	else if(arec->masktype == HM_IPV4)
	{
		arec->Mask.ipa.bits = bits;
		bits -= bits % 8;
		arec->next = atable[(hv = hash_ipv4((struct sockaddr *)&arec->Mask.ipa.addr, bits))];
		atable[hv] = arec;
	}
	else
	{
		arec->Mask.hostname = address;
		arec->next = atable[(hv = get_mask_hash(address))];
		atable[hv] = arec;
	}
	arec->username = username;
	arec->auth_user = auth_user;
	arec->aconf = aconf;
	arec->precedence = prec_value--;
	arec->type = type;
}

void
delete_one_address_conf(const char *address, struct ConfItem *aconf)
{
	struct op_sockaddr_storage addr;
	int bits;
	int masktype = parse_netmask(address, &addr, &bits);
	unsigned long hv;

	if(masktype == HM_IPV6)
	{
		bits -= bits % 16;
		hv = hash_ipv6((struct sockaddr *)&addr, bits);
	}
	else if(masktype == HM_IPV4)
	{
		bits -= bits % 8;
		hv = hash_ipv4((struct sockaddr *)&addr, bits);
	}
	else
		hv = get_mask_hash(address);

	struct AddressRec *arecl = NULL;
	for(struct AddressRec *arec = atable[hv]; arec; arec = arec->next)
	{
		if(arec->aconf == aconf)
		{
			if(arecl)
				arecl->next = arec->next;
			else
				atable[hv] = arec->next;
			aconf->status |= CONF_ILLEGAL;
			if(!aconf->clients)
				free_conf(aconf);
			op_free(arec);
			return;
		}
		arecl = arec;
	}
}

static void
clear_address_conf(bool keep_auths)
{
	for(int i = 0; i < ATABLE_SIZE; i++)
	{
		struct AddressRec **store_next = &atable[i];
		struct AddressRec *arecn;

		for(struct AddressRec *arec = atable[i]; arec; arec = arecn)
		{
			arecn = arec->next;
			bool keep = (arec->aconf->flags & CONF_FLAGS_TEMPORARY) ||
			            (keep_auths
			                ? (arec->type == CONF_CLIENT || arec->type == CONF_EXEMPTDLINE)
			                : (arec->type != CONF_CLIENT && arec->type != CONF_EXEMPTDLINE));
			if(keep)
			{
				*store_next = arec;
				store_next = &arec->next;
			}
			else
			{
				arec->aconf->status |= CONF_ILLEGAL;
				if(!arec->aconf->clients)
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

	if(IsNoTilde(aconf))
		*prefix_ptr++ = '-';
	if(IsConfDoSpoofIp(aconf))
		*prefix_ptr++ = '=';
	if(IsOper(source_p) && IsConfExemptFlood(aconf))
		*prefix_ptr++ = '|';
	if(IsOper(source_p) && IsConfExemptDNSBL(aconf) && !IsConfExemptKline(aconf))
		*prefix_ptr++ = '$';
	if(IsOper(source_p) && IsConfExemptKline(aconf))
		*prefix_ptr++ = '^';
	if(IsOper(source_p) && IsConfExemptLimits(aconf))
		*prefix_ptr++ = '>';
	*prefix_ptr = '\0';
	op_strlcpy(prefix_ptr, name, USERLEN + 1);
	return prefix_of_host;
}

void
report_auth(struct Client *client_p)
{
	for(int i = 0; i < ATABLE_SIZE; i++)
		for(struct AddressRec *arec = atable[i]; arec; arec = arec->next)
		{
			if(arec->type != CONF_CLIENT)
				continue;

			struct ConfItem *aconf = arec->aconf;

			if(!IsOperGeneral(client_p) && IsConfDoSpoofIp(aconf))
				continue;

			char *name, *host, *user, *classname;
			const char *pass;
			int port;
			get_printable_conf(aconf, &name, &host, &pass, &user, &port, &classname);

			if(!EmptyString(aconf->spasswd))
				pass = aconf->spasswd;

			sendto_one_numeric(client_p, RPL_STATSILINE,
					   form_str(RPL_STATSILINE),
					   name, pass, show_iline_prefix(client_p, aconf, user),
					   show_ip_conf(aconf, client_p) ? host : "255.255.255.255",
					   port, classname);
		}
}
