/* This code is in the public domain.
 */

/* Maximum length of a config error/warning message sent to opers and logged.
 * Config messages are administrative text, not IRC wire messages, so they
 * are not bounded by BUFSIZE (512).  1024 bytes is sufficient for all
 * real-world config diagnostics including long DNSBL reject_reason strings. */
#define CONF_MSG_MAXLEN 1024

#include "stdinc.h"
#include "authproc.h"

#include "newconf.h"
#include "ircd_defs.h"
#include "logger.h"
#include "s_conf.h"
#include "s_user.h"
#include "s_newconf.h"
#include "send.h"
#include "setup.h"
#include "modules.h"
#include "listener.h"
#include "hostmask.h"
#include "s_serv.h"
#include "hash.h"
#include "cache.h"
#include "ircd.h"
#include "snomask.h"
#include "sslproc.h"
#include "wsproc.h"
#include "discordproc.h"
#include "privilege.h"
#include "chmode.h"
#include "certfp.h"
#include "services.h"
#include "geoip.h"

#define CF_TYPE(x) ((x) & CF_MTYPE)

static int yy_defer_accept = 1;
static int yy_wsock = 0;

struct TopConf *conf_cur_block;
static char *conf_cur_block_name = NULL;

static op_dictionary *conf_items_dict;

static struct ConfItem *yy_aconf = NULL;

static struct Class *yy_class = NULL;

static struct remote_conf *yy_shared = NULL;
static struct server_conf *yy_server = NULL;

static op_dlink_list yy_aconf_list;
static op_dlink_list yy_oper_list;
static op_dlink_list yy_shared_list;
static op_dlink_list yy_cluster_list;
static struct oper_conf *yy_oper = NULL;

static struct alias_entry *yy_alias = NULL;

static char *yy_dnsbl_entry_host = NULL;
static char *yy_dnsbl_entry_reason = NULL;
static uint8_t yy_dnsbl_entry_iptype = 0;
static op_dlink_list yy_dnsbl_entry_filters = { NULL, NULL, 0 };
static uint8_t yy_dnsbl_entry_action = DNSBL_ACTION_REJECT;
static time_t  yy_dnsbl_entry_duration = 0;
static bool    yy_dnsbl_entry_log = true;
static bool    yy_dnsbl_entry_enabled = true;

static char   *yy_iplist_entry_url = NULL;
static char   *yy_iplist_entry_name = NULL;
static char   *yy_iplist_entry_reason = NULL;
static uint8_t yy_iplist_entry_action = DNSBL_ACTION_REJECT;
static time_t  yy_iplist_entry_duration = 0;
static time_t  yy_iplist_entry_refresh = 0;
static bool    yy_iplist_entry_log = true;
static bool    yy_iplist_entry_enabled = true;

static char *yy_opm_address_ipv4 = NULL;
static char *yy_opm_address_ipv6 = NULL;
static uint16_t yy_opm_port_ipv4 = 0;
static uint16_t yy_opm_port_ipv6 = 0;
static int yy_opm_timeout = 0;
static op_dlink_list yy_opm_scanner_list;

static char *yy_privset_extends = NULL;

static const char *
conf_strtype(int type)
{
	switch (CF_TYPE(type))
	{
	case CF_INT:
		return "integer value";
	case CF_STRING:
		return "unquoted string";
	case CF_YESNO:
		return "yes/no value";
	case CF_QSTRING:
		return "quoted string";
	case CF_TIME:
		return "time/size value";
	default:
		return "unknown type";
	}
}

int
add_top_conf(const char *name, int (*sfunc) (struct TopConf *),
		int (*efunc) (struct TopConf *), struct ConfEntry *items,
		void **cur_obj)
{
	struct TopConf *tc;

	if(conf_items_dict == NULL)
		conf_items_dict = op_dictionary_create("conf blocks", op_dict_strcasecmp);

	tc = op_malloc(sizeof(struct TopConf));

	tc->tc_name = name;
	tc->tc_sfunc = sfunc;
	tc->tc_efunc = efunc;
	tc->tc_entries = items;
	tc->tc_cur_obj = cur_obj;

	op_dictionary_add(conf_items_dict, tc->tc_name, tc);
	return 0;
}

struct TopConf *
find_top_conf(const char *name)
{
	if(conf_items_dict == NULL)
		return NULL;

	return op_dictionary_retrieve(conf_items_dict, name);
}


struct ConfEntry *
find_conf_item(const struct TopConf *top, const char *name)
{
	struct ConfEntry *cf;
	op_dlink_node *d;

	if(top->tc_entries)
	{
		int i;

		for(i = 0; top->tc_entries[i].cf_type; i++)
		{
			cf = &top->tc_entries[i];

			if(!op_strcasecmp(cf->cf_name, name))
				return cf;
		}
	}

	OP_DLINK_FOREACH(d, top->tc_items.head)
	{
		cf = d->data;
		if(op_strcasecmp(cf->cf_name, name) == 0)
			return cf;
	}

	return NULL;
}

int
remove_top_conf(char *name)
{
	struct TopConf *tc;

	if(conf_items_dict == NULL)
		return -1;

	tc = op_dictionary_delete(conf_items_dict, name);
	if(tc == NULL)
		return -1;

	op_free(tc);
	return 0;
}

static void
conf_set_serverinfo_name(void *data)
{
	const char *s;

	for(s = data; *s != '\0'; s++)
	{
		if(!IsServChar(*s))
		{
			conf_report_error("Ignoring serverinfo::name "
					  "-- bogus servername.");
			return;
		}
	}

	s = data;

	if(IsDigit(*s))
	{
		conf_report_error("Ignoring serverinfo::name -- cannot begin with digit.");
		return;
	}

	if(strlen(s) <= HOSTLEN)
	{
		op_free(ServerInfo.name);
		ServerInfo.name = op_strdup((char *) data);
	}
}

static void
conf_set_serverinfo_sid(void *data)
{
	char *sid = data;

	if(ServerInfo.sid[0] == '\0')
	{
		if(!IsDigit(sid[0]) || !IsIdChar(sid[1]) ||
		   !IsIdChar(sid[2]) || sid[3] != '\0')
		{
			conf_report_error("Ignoring serverinfo::sid "
					  "-- bogus sid.");
			return;
		}

		op_strlcpy(ServerInfo.sid, sid, sizeof(ServerInfo.sid));
	}
}

static void
conf_set_serverinfo_network_name(void *data)
{
	char *p;

	if((p = strchr((char *) data, ' ')))
		*p = '\0';

	op_free(ServerInfo.network_name);
	ServerInfo.network_name = op_strdup((char *) data);
}

static void
conf_set_serverinfo_vhost(void *data)
{
	struct op_sockaddr_storage addr;

	if(op_inet_pton_sock(data, &addr) <= 0 || GET_SS_FAMILY(&addr) != AF_INET)
	{
		conf_report_error("Invalid IPv4 address for server vhost (%s)", (char *) data);
		return;
	}

	ServerInfo.bind4 = addr;
}

static void
conf_set_serverinfo_vhost6(void *data)
{

	struct op_sockaddr_storage addr;

	if(op_inet_pton_sock(data, &addr) <= 0 || GET_SS_FAMILY(&addr) != AF_INET6)
	{
		conf_report_error("Invalid IPv6 address for server vhost (%s)", (char *) data);
		return;
	}

	ServerInfo.bind6 = addr;
}

static void
conf_set_serverinfo_nicklen(void *data)
{
	ConfigFileEntry.nicklen = (*(unsigned int *) data) + 1;

	if (ConfigFileEntry.nicklen > NICKLEN)
	{
		conf_report_error("Warning -- ignoring serverinfo::nicklen -- provided nicklen (%u) is greater than allowed nicklen (%u)",
				  ConfigFileEntry.nicklen - 1, NICKLEN - 1);
		ConfigFileEntry.nicklen = NICKLEN;
	}
	else if (ConfigFileEntry.nicklen < 9 + 1)
	{
		conf_report_error("Warning -- serverinfo::nicklen is too low (%u) -- forcing 9",
				  ConfigFileEntry.nicklen - 1);
		ConfigFileEntry.nicklen = 9 + 1;
	}
}

static void
conf_set_modules_module(void *data)
{
	char *m_bn;

	m_bn = op_basename((char *) data);

	if(findmodule_byname(m_bn) == NULL)
		load_one_module((char *) data, MAPI_ORIGIN_EXTENSION, false);

	op_free(m_bn);
}

static void
conf_set_modules_path(void *data)
{
	mod_add_path((char *) data);
}

struct mode_table
{
	const char *name;
	int mode;
};

/* *INDENT-OFF* */
static struct mode_table umode_table[] = {
	{"deaf",	UMODE_DEAF	},
	{"invisible",	UMODE_INVISIBLE	},
	{"locops",	UMODE_LOCOPS	},
	{"noforward",	UMODE_NOFORWARD	},
	{"servnotice",	UMODE_SERVNOTICE},
	{"wallop",	UMODE_WALLOP	},
	{NULL, 0}
};

static struct mode_table oper_table[] = {
	{"encrypted",		OPER_ENCRYPTED		},
	{"need_ssl",		OPER_NEEDSSL		},
	{"certfp_only",		OPER_CERTFP_ONLY	},
	{NULL, 0}
};

static struct mode_table auth_table[] = {
	{"encrypted",		CONF_FLAGS_ENCRYPTED		},
	{"spoof_notice",	CONF_FLAGS_SPOOF_NOTICE		},
	{"exceed_limit",	CONF_FLAGS_NOLIMIT		},
	{"dnsbl_exempt",	CONF_FLAGS_EXEMPTDNSBL		},
	{"proxy_exempt",	CONF_FLAGS_EXEMPTPROXY		},
	{"kline_exempt",	CONF_FLAGS_EXEMPTKLINE		},
	{"flood_exempt",	CONF_FLAGS_EXEMPTFLOOD		},
	{"spambot_exempt",	CONF_FLAGS_EXEMPTSPAMBOT	},
	{"shide_exempt",	CONF_FLAGS_EXEMPTSHIDE		},
	{"jupe_exempt",		CONF_FLAGS_EXEMPTJUPE		},
	{"resv_exempt",		CONF_FLAGS_EXEMPTRESV		},
	{"no_tilde",		CONF_FLAGS_NO_TILDE		},
	{"need_ssl", 		CONF_FLAGS_NEED_SSL		},
	{"need_sasl",		CONF_FLAGS_NEED_SASL		},
	{"extend_chans",	CONF_FLAGS_EXTEND_CHANS		},
	{"allow_sctp",		CONF_FLAGS_ALLOW_SCTP		},
	{"kline_spoof_ip",	CONF_FLAGS_KLINE_SPOOF		},
	{NULL, 0}
};

static struct mode_table connect_table[] = {
	{ "autoconn",	SERVER_AUTOCONN		},
	{ "compressed",	SERVER_COMPRESSED	},
	{ "encrypted",	SERVER_ENCRYPTED	},
	{ "topicburst",	SERVER_TB		},
	{ "sctp",	SERVER_SCTP		},
	{ "ssl",	SERVER_SSL		},
	{ "no-export",	SERVER_NO_EXPORT	},
	{ NULL,		0			},
};

static struct mode_table cluster_table[] = {
	{ "kline",	SHARED_PKLINE	},
	{ "tkline",	SHARED_TKLINE	},
	{ "unkline",	SHARED_UNKLINE	},
	{ "locops",	SHARED_LOCOPS	},
	{ "xline",	SHARED_PXLINE	},
	{ "txline",	SHARED_TXLINE	},
	{ "unxline",	SHARED_UNXLINE	},
	{ "resv",	SHARED_PRESV	},
	{ "tresv",	SHARED_TRESV	},
	{ "unresv",	SHARED_UNRESV	},
	{ "all",	CLUSTER_ALL	},
	{NULL, 0}
};

static struct mode_table shared_table[] =
{
	{ "kline",	SHARED_PKLINE|SHARED_TKLINE	},
	{ "xline",	SHARED_PXLINE|SHARED_TXLINE	},
	{ "resv",	SHARED_PRESV|SHARED_TRESV	},
	{ "dline",	SHARED_PDLINE|SHARED_TDLINE	},
	{ "tdline",	SHARED_TDLINE	},
	{ "pdline",	SHARED_PDLINE   },
	{ "undline",    SHARED_UNDLINE  },
	{ "tkline",	SHARED_TKLINE	},
	{ "unkline",	SHARED_UNKLINE	},
	{ "txline",	SHARED_TXLINE	},
	{ "unxline",	SHARED_UNXLINE	},
	{ "tresv",	SHARED_TRESV	},
	{ "unresv",	SHARED_UNRESV	},
	{ "locops",	SHARED_LOCOPS	},
	{ "rehash",	SHARED_REHASH	},
	{ "grant",	SHARED_GRANT	},
	{ "die",	SHARED_DIE	},
	{ "module",	SHARED_MODULE	},
	{ "all",	SHARED_ALL	},
	{ "none",	0		},
	{NULL, 0}
};
/* *INDENT-ON* */

static int
find_umode(struct mode_table *tab, const char *name)
{
	int i;

	for (i = 0; tab[i].name; i++)
	{
		if(strcmp(tab[i].name, name) == 0)
			return tab[i].mode;
	}

	return -1;
}

static void
set_modes_from_table(int *modes, const char *whatis, struct mode_table *tab, conf_parm_t * args)
{
	for (; args; args = args->next)
	{
		const char *umode;
		int dir = 1;
		int mode;

		if(CF_TYPE(args->type) != CF_STRING)
		{
			conf_report_error("Warning -- %s is not a string; ignoring.", whatis);
			continue;
		}

		umode = args->v.string;

		if(*umode == '~')
		{
			dir = 0;
			umode++;
		}

		mode = find_umode(tab, umode);

		if(mode == -1)
		{
			conf_report_error("Warning -- unknown %s %s.", whatis, args->v.string);
			continue;
		}

		if(mode)
		{
			if(dir)
				*modes |= mode;
			else
				*modes &= ~mode;
		}
		else
			*modes = 0;
	}
}

static void
conf_set_privset_extends(void *data)
{
	yy_privset_extends = op_strdup((char *) data);
}

static void
conf_set_privset_privs(void *data)
{
	char *privs = NULL;
	conf_parm_t *args = data;

	for (; args; args = args->next)
	{
		if (privs == NULL)
			privs = op_strdup(args->v.string);
		else
		{
			char *privs_old = privs;

			{
				size_t privs_len = strlen(privs_old) + 1 + strlen(args->v.string) + 1;
				privs = op_malloc(privs_len);
				snprintf(privs, privs_len, "%s %s", privs_old, args->v.string);
			}

			op_free(privs_old);
		}
	}

	if (privs)
	{
		if (yy_privset_extends)
		{
			struct PrivilegeSet *set = privilegeset_get(yy_privset_extends);

			if (!set)
			{
				conf_report_error("Warning -- unknown parent privilege set %s for %s; assuming defaults", yy_privset_extends, conf_cur_block_name);

				set = privilegeset_get("default");
			}

			privilegeset_extend(set, conf_cur_block_name != NULL ? conf_cur_block_name : "<unknown>", privs, 0);

			op_free(yy_privset_extends);
			yy_privset_extends = NULL;
		}
		else
			privilegeset_set_new(conf_cur_block_name != NULL ? conf_cur_block_name : "<unknown>", privs, 0);

		op_free(privs);
	}
}

static int
conf_begin_oper(struct TopConf *tc)
{
	op_dlink_node *ptr;
	op_dlink_node *next_ptr;

	if(yy_oper != NULL)
	{
		free_oper_conf(yy_oper);
		yy_oper = NULL;
	}

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, yy_oper_list.head)
	{
		free_oper_conf(ptr->data);
		op_dlinkDestroy(ptr, &yy_oper_list);
	}

	yy_oper = make_oper_conf();
	yy_oper->flags |= OPER_ENCRYPTED;

	return 0;
}

static int
conf_end_oper(struct TopConf *tc)
{
	struct oper_conf *yy_tmpoper;
	op_dlink_node *ptr;
	op_dlink_node *next_ptr;

	if(conf_cur_block_name != NULL)
	{
		if(strlen(conf_cur_block_name) > OPERNICKLEN)
			conf_cur_block_name[OPERNICKLEN] = '\0';

		yy_oper->name = op_strdup(conf_cur_block_name);
	}

	if(EmptyString(yy_oper->name))
	{
		conf_report_error("Ignoring operator block -- missing name.");
		return 0;
	}

	if(EmptyString(yy_oper->passwd) && EmptyString(yy_oper->certfp))
	{
		conf_report_error("Ignoring operator block for %s -- missing password or fingerprint",
					yy_oper->name);
		return 0;
	}

	/* certfp_only requires a fingerprint to be set */
	if((yy_oper->flags & OPER_CERTFP_ONLY) && EmptyString(yy_oper->certfp))
	{
		conf_report_error("Ignoring operator block for %s -- certfp_only requires a fingerprint",
					yy_oper->name);
		return 0;
	}

	if (!yy_oper->privset)
		yy_oper->privset = privilegeset_get("default");

	/* certfp blocks may omit user{} lines; synthesise a wildcard entry so
	 * find_oper_conf() can locate the block regardless of the client's host.
	 * If no user lines and no certfp, report an error and bail out.
	 */
	if(op_dlink_list_length(&yy_oper_list) == 0)
	{
		if(!EmptyString(yy_oper->certfp))
		{
			struct oper_conf *yy_wildoper = make_oper_conf();
			yy_wildoper->username = op_strdup("*");
			yy_wildoper->host = op_strdup("*");
			op_dlinkAddAlloc(yy_wildoper, &yy_oper_list);
		}
		else
		{
			conf_report_error("Ignoring operator block for %s -- no user entries",
					yy_oper->name);
			return 0;
		}
	}

	/* now, yy_oper_list contains a stack of oper_conf's with just user
	 * and host in, yy_oper contains the rest of the information which
	 * we need to copy into each element in yy_oper_list
	 */
	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, yy_oper_list.head)
	{
		yy_tmpoper = ptr->data;

		yy_tmpoper->name = op_strdup(yy_oper->name);

		/* could be an rsa key instead.. */
		if(!EmptyString(yy_oper->passwd))
			yy_tmpoper->passwd = op_strdup(yy_oper->passwd);

		yy_tmpoper->flags = yy_oper->flags;
		yy_tmpoper->umodes = yy_oper->umodes;
		yy_tmpoper->snomask = yy_oper->snomask;
		yy_tmpoper->privset = yy_oper->privset;

		if(!EmptyString(yy_oper->vhost))
			yy_tmpoper->vhost = op_strdup(yy_oper->vhost);

		if(!EmptyString(yy_oper->certfp))
			yy_tmpoper->certfp = op_strdup(yy_oper->certfp);

		/* all is ok, put it on oper_conf_list */
		op_dlinkMoveNode(ptr, &yy_oper_list, &oper_conf_list);
	}

	free_oper_conf(yy_oper);
	yy_oper = NULL;

	return 0;
}

static void
conf_set_oper_flags(void *data)
{
	conf_parm_t *args = data;

	set_modes_from_table(&yy_oper->flags, "flag", oper_table, args);
}

static void
conf_set_oper_fingerprint(void *data)
{
	if (yy_oper->certfp)
		op_free(yy_oper->certfp);
	yy_oper->certfp = op_strdup((char *) data);
}

static void
conf_set_oper_privset(void *data)
{
	yy_oper->privset = privilegeset_get((char *) data);
}

static void
conf_set_oper_user(void *data)
{
	struct oper_conf *yy_tmpoper;
	char *p;
	char *host = (char *) data;

	yy_tmpoper = make_oper_conf();

	if((p = strchr(host, '@')))
	{
		*p++ = '\0';

		yy_tmpoper->username = op_strdup(host);
		yy_tmpoper->host = op_strdup(p);
	}
	else
	{

		yy_tmpoper->username = op_strdup("*");
		yy_tmpoper->host = op_strdup(host);
	}

	if(EmptyString(yy_tmpoper->username) || EmptyString(yy_tmpoper->host))
	{
		conf_report_error("Ignoring user -- missing username/host");
		free_oper_conf(yy_tmpoper);
		return;
	}

	op_dlinkAddAlloc(yy_tmpoper, &yy_oper_list);
}

static void
conf_set_oper_password(void *data)
{
	if(yy_oper->passwd)
	{
		memset(yy_oper->passwd, 0, strlen(yy_oper->passwd) + 1);
		op_free(yy_oper->passwd);
	}

	yy_oper->passwd = op_strdup((char *) data);
}

static void
conf_set_oper_umodes(void *data)
{
	set_modes_from_table(&yy_oper->umodes, "umode", umode_table, data);
}

static void
conf_set_oper_snomask(void *data)
{
	yy_oper->snomask = parse_snobuf_to_mask(0, (const char *) data);
}

static void
conf_set_oper_vhost(void *data)
{
	op_free(yy_oper->vhost);
	yy_oper->vhost = op_strdup((char *) data);
}

static int
conf_begin_class(struct TopConf *tc)
{
	if(yy_class)
		free_class(yy_class);

	yy_class = make_class();
	return 0;
}

static int
conf_end_class(struct TopConf *tc)
{
	if(conf_cur_block_name != NULL)
		yy_class->class_name = op_strdup(conf_cur_block_name);

	if(EmptyString(yy_class->class_name))
	{
		conf_report_error("Ignoring connect block -- missing name.");
		return 0;
	}

	add_class(yy_class);
	yy_class = NULL;
	return 0;
}

/* Validation callbacks for class fields that have range constraints. */
static void
conf_set_class_cidr_ipv4_bitlen(void *data)
{
	unsigned int maxsize = 32;
	if(*(unsigned int *) data > maxsize)
		conf_report_error
			("class::cidr_ipv4_bitlen argument exceeds maxsize (%d > %d) - ignoring.",
			 *(unsigned int *) data, maxsize);
	else
		yy_class->cidr_ipv4_bitlen = *(unsigned int *) data;
}

static void
conf_set_class_cidr_ipv6_bitlen(void *data)
{
	unsigned int maxsize = 128;
	if(*(unsigned int *) data > maxsize)
		conf_report_error
			("class::cidr_ipv6_bitlen argument exceeds maxsize (%d > %d) - ignoring.",
			 *(unsigned int *) data, maxsize);
	else
		yy_class->cidr_ipv6_bitlen = *(unsigned int *) data;
}

static char *listener_address[2];
static char *yy_listener_ssl_cert = NULL;
static char *yy_listener_ssl_key = NULL;
static char *yy_listener_sni_name = NULL;
static char *yy_listener_motd_file = NULL;
static int   yy_proxy = 0;
static void conf_apply_listener_config(struct Listener *);

/*
 * Listeners created within the current listen{} block.  We collect them
 * here so that conf_apply_listener_config() (which applies proxy=, SNI
 * cert=, etc.) runs *after* all options in the block are parsed — making
 * the configuration order-independent.
 */
static op_dlink_list block_listener_list;

static int
conf_begin_listen(struct TopConf *tc)
{
	op_dlink_node *ptr, *next;
	OP_DLINK_FOREACH_SAFE(ptr, next, block_listener_list.head)
		op_dlinkDestroy(ptr, &block_listener_list);

	for (int i = 0; i < (int)ARRAY_SIZE(listener_address); i++) {
		op_free(listener_address[i]);
		listener_address[i] = NULL;
	}
	yy_wsock = 0;
	yy_defer_accept = 0;
	yy_proxy = 0;
	op_free(yy_listener_ssl_cert);   yy_listener_ssl_cert  = NULL;
	op_free(yy_listener_ssl_key);    yy_listener_ssl_key   = NULL;
	op_free(yy_listener_sni_name);   yy_listener_sni_name  = NULL;
	op_free(yy_listener_motd_file);  yy_listener_motd_file = NULL;
	return 0;
}

static int
conf_end_listen(struct TopConf *tc)
{
	op_dlink_node *ptr, *next;

	/* Apply the fully-parsed per-block options (proxy=, SNI cert=, …)
	 * to every listener created in this block, now that all directives
	 * have been processed.  This makes directive order irrelevant. */
	OP_DLINK_FOREACH_SAFE(ptr, next, block_listener_list.head)
	{
		conf_apply_listener_config(ptr->data);
		op_dlinkDestroy(ptr, &block_listener_list);
	}

	for (int i = 0; i < (int)ARRAY_SIZE(listener_address); i++) {
		op_free(listener_address[i]);
		listener_address[i] = NULL;
	}
	yy_wsock = 0;
	yy_defer_accept = 0;
	yy_proxy = 0;
	op_free(yy_listener_ssl_cert);   yy_listener_ssl_cert  = NULL;
	op_free(yy_listener_ssl_key);    yy_listener_ssl_key   = NULL;
	op_free(yy_listener_sni_name);   yy_listener_sni_name  = NULL;
	op_free(yy_listener_motd_file);  yy_listener_motd_file = NULL;
	return 0;
}

static void
conf_set_listen_defer_accept(void *data)
{
	yy_defer_accept = *(unsigned int *) data;
}

static void
conf_set_listen_wsock(void *data)
{
	yy_wsock = *(unsigned int *) data;
}

static void
conf_set_listen_proxy(void *data)
{
	yy_proxy = *(unsigned int *) data;
}

static void
conf_set_listen_ssl_cert(void *data)
{
	op_free(yy_listener_ssl_cert);
	yy_listener_ssl_cert = op_strdup(data);
}

static void
conf_set_listen_ssl_key(void *data)
{
	op_free(yy_listener_ssl_key);
	yy_listener_ssl_key = op_strdup(data);
}

static void
conf_set_listen_sni_name(void *data)
{
	const char *name = (const char *)data;

	/* sni_name is inserted verbatim into IRC protocol messages (RPL_MYINFO,
	 * RPL_YOURHOST, RPL_WHOISSERVER, MOTD header).  Reject anything that is
	 * not a valid IRC hostname to prevent newline injection or other
	 * protocol-level attacks from a misconfigured or malicious config. */
	if(!valid_hostname(name))
	{
		conf_report_error("listen::sni_name '%s' is not a valid hostname "
		                  "— must contain only letters, digits, hyphens "
		                  "and dots with at least one dot; entry ignored.",
		                  name);
		return;
	}

	/* Enforce a sane upper bound (DNS max name length). */
	if(strlen(name) > 253)
	{
		conf_report_error("listen::sni_name '%s' is too long (max 253 chars); "
		                  "entry ignored.", name);
		return;
	}

	op_free(yy_listener_sni_name);
	yy_listener_sni_name = op_strdup(name);
}

static void
conf_set_listen_motd_file(void *data)
{
	op_free(yy_listener_motd_file);
	yy_listener_motd_file = op_strdup(data);
}

/* Apply all per-listener config options (SNI cert fields + proxy flag) to a
 * freshly created listener.  Called once per port/sslport line. */
static void
conf_apply_listener_config(struct Listener *listener)
{
	if(listener == NULL)
		return;

	/* SNI certificate fields */
	if(yy_listener_sni_name != NULL)
	{
		op_free(listener->ssl_cert);
		op_free(listener->ssl_key);
		op_free(listener->ssl_sni_name);
		listener->ssl_cert     = yy_listener_ssl_cert
		                         ? op_strdup(yy_listener_ssl_cert) : NULL;
		listener->ssl_key      = yy_listener_ssl_key
		                         ? op_strdup(yy_listener_ssl_key)  : NULL;
		listener->ssl_sni_name = op_strdup(yy_listener_sni_name);
	}

	/* Per-listener MOTD — always update so a motd_file removed on REHASH
	 * takes effect immediately (sets motd to NULL = use global). */
	free_cachefile(listener->motd);
	listener->motd = yy_listener_motd_file
	                 ? cache_file(yy_listener_motd_file, "listener_motd", 0)
	                 : NULL;

	/* PROXY protocol v2 */
	listener->proxy = yy_proxy;
}

static void
conf_listen_collect(struct Listener *l)
{
	if (l != NULL)
		op_dlinkAddAlloc(l, &block_listener_list);
}

static void
conf_set_listen_port_both(void *data, int ssl, int sctp)
{
	conf_parm_t *args = data;
	for (; args; args = args->next)
	{
		if(CF_TYPE(args->type) != CF_INT)
		{
			conf_report_error("listener::port argument is not an integer -- ignoring.");
			continue;
		}
                if(listener_address[0] == NULL)
                {
			if (sctp) {
				conf_report_error("listener::sctp_port has no addresses -- ignoring.");
			} else {
				conf_listen_collect(add_tcp_listener(args->v.number, NULL, AF_INET, ssl, ssl || yy_defer_accept, yy_wsock));
				conf_listen_collect(add_tcp_listener(args->v.number, NULL, AF_INET6, ssl, ssl || yy_defer_accept, yy_wsock));
			}
                }
		else
                {
			int family;
			if(strchr(listener_address[0], ':') != NULL)
				family = AF_INET6;
			else
				family = AF_INET;

			if (sctp) {
#ifdef HAVE_LIBSCTP
				conf_listen_collect(add_sctp_listener(args->v.number, listener_address[0], listener_address[1], ssl, yy_wsock));
#else
				conf_report_error("Warning -- ignoring listener::sctp_port -- SCTP support not available.");
#endif
			} else {
				conf_listen_collect(add_tcp_listener(args->v.number, listener_address[0], family, ssl, ssl || yy_defer_accept, yy_wsock));
			}
                }
	}
}

static void
conf_set_listen_port(void *data)
{
	conf_set_listen_port_both(data, 0, 0);
}

static void
conf_set_listen_sslport(void *data)
{
	conf_set_listen_port_both(data, 1, 0 );
}

static void
conf_set_listen_sctp_port(void *data)
{
	conf_set_listen_port_both(data, 0, 1);
}

static void
conf_set_listen_sctp_sslport(void *data)
{
	conf_set_listen_port_both(data, 1, 1);
}

static void
conf_set_listen_address(void *data)
{
	op_free(listener_address[1]);
	listener_address[1] = listener_address[0];
	listener_address[0] = op_strdup(data);
}

static int
conf_begin_auth(struct TopConf *tc)
{
	op_dlink_node *ptr;
	op_dlink_node *next_ptr;

	if(yy_aconf)
		free_conf(yy_aconf);

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, yy_aconf_list.head)
	{
		free_conf(ptr->data);
		op_dlinkDestroy(ptr, &yy_aconf_list);
	}

	yy_aconf = make_conf();
	yy_aconf->status = CONF_CLIENT;

	return 0;
}

static int
conf_end_auth(struct TopConf *tc)
{
	struct ConfItem *yy_tmp, *found_conf;
	op_dlink_node *ptr;
	op_dlink_node *next_ptr;

	if(EmptyString(yy_aconf->info.name))
		yy_aconf->info.name = op_strdup("NOMATCH");

	/* didnt even get one ->host? */
	if(EmptyString(yy_aconf->host))
	{
		conf_report_error("Ignoring auth block -- missing user@host");
		return 0;
	}

	/* so the stacking works in order.. */
	collapse(yy_aconf->user);
	collapse(yy_aconf->host);
	conf_add_class_to_conf(yy_aconf);
	if ((found_conf = find_exact_conf_by_address("*", CONF_CLIENT, "*")) && found_conf->spasswd == NULL)
		conf_report_error("Ignoring redundant auth block (after *@*)");
	else if ((found_conf = find_exact_conf_by_address(yy_aconf->host, CONF_CLIENT, yy_aconf->user)) &&
			(!found_conf->spasswd || (yy_aconf->spasswd &&
			    0 == irccmp(found_conf->spasswd, yy_aconf->spasswd))))
		conf_report_error("Ignoring duplicate auth block for %s@%s",
				yy_aconf->user, yy_aconf->host);
	else
		add_conf_by_address(yy_aconf->host, CONF_CLIENT, yy_aconf->user, yy_aconf->spasswd, yy_aconf);

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, yy_aconf_list.head)
	{
		yy_tmp = ptr->data;

		if(yy_aconf->passwd)
			yy_tmp->passwd = op_strdup(yy_aconf->passwd);

		if(yy_aconf->spasswd)
			yy_tmp->spasswd = op_strdup(yy_aconf->spasswd);

		/* this will always exist.. */
		yy_tmp->info.name = op_strdup(yy_aconf->info.name);

		if(yy_aconf->className)
			yy_tmp->className = op_strdup(yy_aconf->className);

		yy_tmp->flags = yy_aconf->flags;
		yy_tmp->port = yy_aconf->port;

		collapse(yy_tmp->user);
		collapse(yy_tmp->host);

		conf_add_class_to_conf(yy_tmp);

		if ((found_conf = find_exact_conf_by_address("*", CONF_CLIENT, "*")) && found_conf->spasswd == NULL)
			conf_report_error("Ignoring redundant auth block (after *@*)");
		else if ((found_conf = find_exact_conf_by_address(yy_tmp->host, CONF_CLIENT, yy_tmp->user)) &&
				(!found_conf->spasswd || (yy_tmp->spasswd &&
				    0 == irccmp(found_conf->spasswd, yy_tmp->spasswd))))
			conf_report_error("Ignoring duplicate auth block for %s@%s",
					yy_tmp->user, yy_tmp->host);
		else
			add_conf_by_address(yy_tmp->host, CONF_CLIENT, yy_tmp->user, yy_tmp->spasswd, yy_tmp);
		op_dlinkDestroy(ptr, &yy_aconf_list);
	}

	yy_aconf = NULL;
	return 0;
}

static void
conf_set_auth_user(void *data)
{
	struct ConfItem *yy_tmp;
	char *p;

	/* The first user= line doesn't allocate a new conf */
	if(!EmptyString(yy_aconf->host))
	{
		yy_tmp = make_conf();
		yy_tmp->status = CONF_CLIENT;
	}
	else
		yy_tmp = yy_aconf;

	if((p = strchr(data, '@')))
	{
		*p++ = '\0';

		yy_tmp->user = op_strdup(data);
		yy_tmp->host = op_strdup(p);
	}
	else
	{
		yy_tmp->user = op_strdup("*");
		yy_tmp->host = op_strdup(data);
	}

	if(yy_aconf != yy_tmp)
		op_dlinkAddAlloc(yy_tmp, &yy_aconf_list);
}

static void
conf_set_auth_auth_user(void *data)
{
	if(yy_aconf->spasswd)
		memset(yy_aconf->spasswd, 0, strlen(yy_aconf->spasswd) + 1);
	op_free(yy_aconf->spasswd);
	yy_aconf->spasswd = op_strdup(data);
}

static void
conf_set_auth_passwd(void *data)
{
	if(yy_aconf->passwd)
		memset(yy_aconf->passwd, 0, strlen(yy_aconf->passwd) + 1);
	op_free(yy_aconf->passwd);
	yy_aconf->passwd = op_strdup(data);
}

static void
conf_set_auth_spoof(void *data)
{
	char *p;
	char *user = NULL;
	char *host = NULL;

	host = data;

	/* user@host spoof */
	if((p = strchr(host, '@')) != NULL)
	{
		*p = '\0';
		user = data;
		host = p+1;

		if(EmptyString(user))
		{
			conf_report_error("Warning -- spoof ident empty.");
			return;
		}

		if(strlen(user) > USERLEN)
		{
			conf_report_error("Warning -- spoof ident length invalid.");
			return;
		}

		if(!valid_username(user))
		{
			conf_report_error("Warning -- invalid spoof (ident).");
			return;
		}

		/* this must be restored! */
		*p = '@';
	}

	if(EmptyString(host))
	{
		conf_report_error("Warning -- spoof host empty.");
		return;
	}

	if(strlen(host) > HOSTLEN)
	{
		conf_report_error("Warning -- spoof host length invalid.");
		return;
	}

	if(!valid_hostname(host))
	{
		conf_report_error("Warning -- invalid spoof (host).");
		return;
	}

	op_free(yy_aconf->info.name);
	yy_aconf->info.name = op_strdup(data);
	yy_aconf->flags |= CONF_FLAGS_SPOOF_IP;
}

static void
conf_set_auth_flags(void *data)
{
	conf_parm_t *args = data;

	set_modes_from_table((int *) &yy_aconf->flags, "flag", auth_table, args);
}

static void
conf_set_auth_redir_serv(void *data)
{
	yy_aconf->flags |= CONF_FLAGS_REDIR;
	op_free(yy_aconf->info.name);
	yy_aconf->info.name = op_strdup(data);
}

static void
conf_set_auth_redir_port(void *data)
{
	int port = *(unsigned int *) data;

	yy_aconf->flags |= CONF_FLAGS_REDIR;
	yy_aconf->port = port;
}

static void
conf_set_auth_class(void *data)
{
	op_free(yy_aconf->className);
	yy_aconf->className = op_strdup(data);
}

/* ok, shared_oper handles the stacking, shared_flags handles adding
 * things.. so all we need to do when we start and end a shared block, is
 * clean up anything thats been left over.
 */
static int
conf_cleanup_shared(struct TopConf *tc)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, yy_shared_list.head)
	{
		free_remote_conf(ptr->data);
		op_dlinkDestroy(ptr, &yy_shared_list);
	}

	if(yy_shared != NULL)
	{
		free_remote_conf(yy_shared);
		yy_shared = NULL;
	}

	return 0;
}

static void
conf_set_shared_oper(void *data)
{
	conf_parm_t *args = data;
	const char *username;
	char *p;

	if(yy_shared != NULL)
		free_remote_conf(yy_shared);

	yy_shared = make_remote_conf();

	if(args->next != NULL)
	{
		if(CF_TYPE(args->type) != CF_QSTRING)
		{
			conf_report_error("Ignoring shared::oper -- server is not a qstring");
			return;
		}

		yy_shared->server = op_strdup(args->v.string);
		args = args->next;
	}
	else
		yy_shared->server = op_strdup("*");

	if(CF_TYPE(args->type) != CF_QSTRING)
	{
		conf_report_error("Ignoring shared::oper -- oper is not a qstring");
		return;
	}

	if((p = strchr(args->v.string, '@')) == NULL)
	{
		conf_report_error("Ignoring shard::oper -- oper is not a user@host");
		return;
	}

	username = args->v.string;
	*p++ = '\0';

	if(EmptyString(p))
		yy_shared->host = op_strdup("*");
	else
		yy_shared->host = op_strdup(p);

	if(EmptyString(username))
		yy_shared->username = op_strdup("*");
	else
		yy_shared->username = op_strdup(username);

	op_dlinkAddAlloc(yy_shared, &yy_shared_list);
	yy_shared = NULL;
}

static void
conf_set_shared_flags(void *data)
{
	conf_parm_t *args = data;
	int flags = 0;
	op_dlink_node *ptr, *next_ptr;

	if(yy_shared != NULL)
		free_remote_conf(yy_shared);

	set_modes_from_table(&flags, "flag", shared_table, args);

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, yy_shared_list.head)
	{
		yy_shared = ptr->data;

		yy_shared->flags = flags;
		op_dlinkDestroy(ptr, &yy_shared_list);
		op_dlinkAddTail(yy_shared, &yy_shared->node, &shared_conf_list);
	}

	yy_shared = NULL;
}

static int
conf_begin_connect(struct TopConf *tc)
{
	if(yy_server)
		free_server_conf(yy_server);

	yy_server = make_server_conf();
	yy_server->port = PORTNUM;
	yy_server->flags |= SERVER_TB;

	if(conf_cur_block_name != NULL)
		yy_server->name = op_strdup(conf_cur_block_name);

	return 0;
}

static int
conf_end_connect(struct TopConf *tc)
{
	if(EmptyString(yy_server->name))
	{
		conf_report_error("Ignoring connect block -- missing name.");
		return 0;
	}

	if(ServerInfo.name != NULL && !irccmp(ServerInfo.name, yy_server->name))
	{
		conf_report_error("Ignoring connect block for %s -- name is equal to my own name.",
				yy_server->name);
		return 0;
	}

	if(EmptyString(yy_server->passwd) && EmptyString(yy_server->spasswd) && EmptyString(yy_server->certfp))
	{
		conf_report_error("Ignoring connect block for %s -- must specify either "
		                  "send_password/accept_password or fingerprint.",
		                  yy_server->name);
		return 0;
	}

	if(EmptyString(yy_server->connect_host)
			&& GET_SS_FAMILY(&yy_server->connect4) != AF_INET
			&& GET_SS_FAMILY(&yy_server->connect6) != AF_INET6
		)
	{
		conf_report_error("Ignoring connect block for %s -- missing host.",
					yy_server->name);
		return 0;
	}

	add_server_conf(yy_server);
	op_dlinkAdd(yy_server, &yy_server->node, &server_conf_list);

	yy_server = NULL;
	return 0;
}

static void
conf_set_connect_host(void *data)
{
	struct op_sockaddr_storage addr;

	if(op_inet_pton_sock(data, &addr) <= 0)
	{
		op_free(yy_server->connect_host);
		yy_server->connect_host = op_strdup(data);
	}
	else if(GET_SS_FAMILY(&addr) == AF_INET)
	{
		yy_server->connect4 = addr;
	}
	else if(GET_SS_FAMILY(&addr) == AF_INET6)
	{
		yy_server->connect6 = addr;
	}
	else
	{
		conf_report_error("Unsupported IP address for server connect host (%s)",
				  (char *)data);
		return;
	}
}

static void
conf_set_connect_vhost(void *data)
{
	struct op_sockaddr_storage addr;

	if(op_inet_pton_sock(data, &addr) <= 0)
	{
		op_free(yy_server->bind_host);
		yy_server->bind_host = op_strdup(data);
	}
	else if(GET_SS_FAMILY(&addr) == AF_INET)
	{
		yy_server->bind4 = addr;
	}
	else if(GET_SS_FAMILY(&addr) == AF_INET6)
	{
		yy_server->bind6 = addr;
	}
	else
	{
		conf_report_error("Unsupported IP address for server connect vhost (%s)",
				  (char *)data);
		return;
	}
}

static void
conf_set_connect_send_password(void *data)
{
	if(yy_server->spasswd)
	{
		memset(yy_server->spasswd, 0, strlen(yy_server->spasswd) + 1);
		op_free(yy_server->spasswd);
	}

	yy_server->spasswd = op_strdup(data);
}

static void
conf_set_connect_accept_password(void *data)
{
	if(yy_server->passwd)
	{
		memset(yy_server->passwd, 0, strlen(yy_server->passwd) + 1);
		op_free(yy_server->passwd);
	}
	yy_server->passwd = op_strdup(data);
}

static void
conf_set_connect_fingerprint(void *data)
{
	if (yy_server->certfp)
		op_free(yy_server->certfp);
	yy_server->certfp = op_strdup((char *) data);

	/* force SSL to be enabled if fingerprint is enabled. */
	yy_server->flags |= SERVER_SSL;
}

static void
conf_set_connect_port(void *data)
{
	int port = *(unsigned int *) data;

	if(port < 1)
		port = PORTNUM;

	yy_server->port = port;
}

static void
conf_set_connect_aftype(void *data)
{
	char *aft = data;

	if(op_strcasecmp(aft, "ipv4") == 0)
		yy_server->aftype = AF_INET;
	else if(op_strcasecmp(aft, "ipv6") == 0)
		yy_server->aftype = AF_INET6;
	else
		conf_report_error("connect::aftype '%s' is unknown.", aft);
}

static void
conf_set_connect_flags(void *data)
{
	conf_parm_t *args = data;

	set_modes_from_table(&yy_server->flags, "flag", connect_table, args);
}

static void
conf_set_connect_hub_mask(void *data)
{
	struct remote_conf *yy_hub;

	if(EmptyString(yy_server->name))
		return;

	yy_hub = make_remote_conf();
	yy_hub->flags = CONF_HUB;

	yy_hub->host = op_strdup(data);
	yy_hub->server = op_strdup(yy_server->name);
	op_dlinkAdd(yy_hub, &yy_hub->node, &hubleaf_conf_list);
}

static void
conf_set_connect_leaf_mask(void *data)
{
	struct remote_conf *yy_leaf;

	if(EmptyString(yy_server->name))
		return;

	yy_leaf = make_remote_conf();
	yy_leaf->flags = CONF_LEAF;

	yy_leaf->host = op_strdup(data);
	yy_leaf->server = op_strdup(yy_server->name);
	op_dlinkAdd(yy_leaf, &yy_leaf->node, &hubleaf_conf_list);
}

static void
conf_set_connect_class(void *data)
{
	op_free(yy_server->class_name);
	yy_server->class_name = op_strdup(data);
}

static void
conf_set_exempt_ip(void *data)
{
	struct ConfItem *yy_tmp;
	int masktype = parse_netmask_strict(data, NULL, NULL);

	if(masktype != HM_IPV4 && masktype != HM_IPV6)
	{
		conf_report_error("Ignoring exempt -- invalid exempt::ip.");
		return;
	}

	yy_tmp = make_conf();
	yy_tmp->passwd = op_strdup("*");
	yy_tmp->host = op_strdup(data);
	yy_tmp->status = CONF_EXEMPTDLINE;
	add_conf_by_address(yy_tmp->host, CONF_EXEMPTDLINE, NULL, NULL, yy_tmp);
}

/* proxy_trusted {} block — populate the trusted proxy CIDR list.
 *
 * The list is rebuilt from scratch each time this block is parsed.  Only
 * one proxy_trusted{} block is meaningful per config file; a second block
 * replaces the first rather than extending it.  Use multiple ip = lines
 * within a single block to list more than one trusted CIDR. */
static int
conf_begin_proxy_trusted(struct TopConf *tc)
{
	clear_trusted_proxies();
	return 0;
}

static void
conf_set_proxy_trusted_ip(void *data)
{
	int masktype = parse_netmask_strict(data, NULL, NULL);

	if(masktype != HM_IPV4 && masktype != HM_IPV6)
	{
		conf_report_error("proxy_trusted::ip '%s' is not a valid IP/CIDR — ignoring.", (char *)data);
		return;
	}

	add_trusted_proxy(data);
}

static int
conf_cleanup_cluster(struct TopConf *tc)
{
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, yy_cluster_list.head)
	{
		free_remote_conf(ptr->data);
		op_dlinkDestroy(ptr, &yy_cluster_list);
	}

	if(yy_shared != NULL)
	{
		free_remote_conf(yy_shared);
		yy_shared = NULL;
	}

	return 0;
}

static void
conf_set_cluster_name(void *data)
{
	if(yy_shared != NULL)
		free_remote_conf(yy_shared);

	yy_shared = make_remote_conf();
	yy_shared->server = op_strdup(data);
	op_dlinkAddAlloc(yy_shared, &yy_cluster_list);

	yy_shared = NULL;
}

static void
conf_set_cluster_flags(void *data)
{
	conf_parm_t *args = data;
	int flags = 0;
	op_dlink_node *ptr, *next_ptr;

	if(yy_shared != NULL)
		free_remote_conf(yy_shared);

	set_modes_from_table(&flags, "flag", cluster_table, args);

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, yy_cluster_list.head)
	{
		yy_shared = ptr->data;
		yy_shared->flags = flags;
		op_dlinkAddTail(yy_shared, &yy_shared->node, &cluster_conf_list);
		op_dlinkDestroy(ptr, &yy_cluster_list);
	}

	yy_shared = NULL;
}

static void
conf_set_general_havent_read_conf(void *data)
{
	if(*(unsigned int *) data)
	{
		conf_report_error("You haven't read your config file properly.");
		conf_report_error
			("There is a line in the example conf that will kill your server if not removed.");
		conf_report_error
			("Consider actually reading/editing the conf file, and removing this line.");
		if (!testing_conf)
			exit(0);
	}
}

static void
conf_set_general_hide_error_messages(void *data)
{
	char *val = data;

	if(op_strcasecmp(val, "yes") == 0)
		ConfigFileEntry.hide_error_messages = 2;
	else if(op_strcasecmp(val, "opers") == 0)
		ConfigFileEntry.hide_error_messages = 1;
	else if(op_strcasecmp(val, "no") == 0)
		ConfigFileEntry.hide_error_messages = 0;
	else
		conf_report_error("Invalid setting '%s' for general::hide_error_messages.", val);
}

static void
conf_set_general_stats_k_oper_only(void *data)
{
	char *val = data;

	if(op_strcasecmp(val, "yes") == 0)
		ConfigFileEntry.stats_k_oper_only = 2;
	else if(op_strcasecmp(val, "masked") == 0)
		ConfigFileEntry.stats_k_oper_only = 1;
	else if(op_strcasecmp(val, "no") == 0)
		ConfigFileEntry.stats_k_oper_only = 0;
	else
		conf_report_error("Invalid setting '%s' for general::stats_k_oper_only.", val);
}

static void
conf_set_general_stats_i_oper_only(void *data)
{
	char *val = data;

	if(op_strcasecmp(val, "yes") == 0)
		ConfigFileEntry.stats_i_oper_only = 2;
	else if(op_strcasecmp(val, "masked") == 0)
		ConfigFileEntry.stats_i_oper_only = 1;
	else if(op_strcasecmp(val, "no") == 0)
		ConfigFileEntry.stats_i_oper_only = 0;
	else
		conf_report_error("Invalid setting '%s' for general::stats_i_oper_only.", val);
}

static void
conf_set_general_default_umodes(void *data)
{
	char *pm;
	int what = MODE_ADD, flag;

	ConfigFileEntry.default_umodes = 0;
	for (pm = (char *) data; *pm; pm++)
	{
		switch (*pm)
		{
		case '+':
			what = MODE_ADD;
			break;
		case '-':
			what = MODE_DEL;
			break;

		/* don't allow +o */
		case 'o':
		case 'S':
		case 'Z':
		case ' ':
			break;

		default:
			if ((flag = user_modes[(unsigned char) *pm]))
			{
				/* Proper value has probably not yet been set
				 * so don't check oper_only_umodes -- jilles */
				if (what == MODE_ADD)
					ConfigFileEntry.default_umodes |= flag;
				else
					ConfigFileEntry.default_umodes &= ~flag;
			}
			break;
		}
	}
}

static void
conf_set_general_oper_umodes(void *data)
{
	set_modes_from_table(&ConfigFileEntry.oper_umodes, "umode", umode_table, data);
}

static void
conf_set_general_certfp_method(void *data)
{
	char *method = data;

	if (!op_strcasecmp(method, CERTFP_NAME_CERT_SHA1))
		ConfigFileEntry.certfp_method = OP_SSL_CERTFP_METH_CERT_SHA1;
	else if (!op_strcasecmp(method, CERTFP_NAME_CERT_SHA256))
		ConfigFileEntry.certfp_method = OP_SSL_CERTFP_METH_CERT_SHA256;
	else if (!op_strcasecmp(method, CERTFP_NAME_CERT_SHA512))
		ConfigFileEntry.certfp_method = OP_SSL_CERTFP_METH_CERT_SHA512;
	else if (!op_strcasecmp(method, CERTFP_NAME_SPKI_SHA256))
		ConfigFileEntry.certfp_method = OP_SSL_CERTFP_METH_SPKI_SHA256;
	else if (!op_strcasecmp(method, CERTFP_NAME_SPKI_SHA512))
		ConfigFileEntry.certfp_method = OP_SSL_CERTFP_METH_SPKI_SHA512;
	else
	{
		ConfigFileEntry.certfp_method = OP_SSL_CERTFP_METH_SPKI_SHA512;
		conf_report_error("Ignoring general::certfp_method -- bogus certfp method %s", method);
	}
}

static void
conf_set_general_certfp_whois_method(void *data)
{
	char *method = data;

	if (!op_strcasecmp(method, CERTFP_NAME_CERT_SHA1))
		ConfigFileEntry.certfp_whois_method = OP_SSL_CERTFP_METH_CERT_SHA1;
	else if (!op_strcasecmp(method, CERTFP_NAME_CERT_SHA256))
		ConfigFileEntry.certfp_whois_method = OP_SSL_CERTFP_METH_CERT_SHA256;
	else if (!op_strcasecmp(method, CERTFP_NAME_CERT_SHA512))
		ConfigFileEntry.certfp_whois_method = OP_SSL_CERTFP_METH_CERT_SHA512;
	else if (!op_strcasecmp(method, CERTFP_NAME_SPKI_SHA256))
		ConfigFileEntry.certfp_whois_method = OP_SSL_CERTFP_METH_SPKI_SHA256;
	else if (!op_strcasecmp(method, CERTFP_NAME_SPKI_SHA512))
		ConfigFileEntry.certfp_whois_method = OP_SSL_CERTFP_METH_SPKI_SHA512;
	else
	{
		ConfigFileEntry.certfp_whois_method = OP_SSL_CERTFP_METH_SPKI_SHA512;
		conf_report_error("Ignoring general::certfp_whois_method -- "
				"unknown method '%s'; valid values: "
				"sha1, sha256, sha512, spki_sha256, spki_sha512", method);
	}
}

static void
conf_set_general_certfp_in_whois(void *data)
{
	char *val = data;

	if (!op_strcasecmp(val, "all"))
		ConfigFileEntry.certfp_in_whois = CERTFP_WHOIS_ALL;
	else if (!op_strcasecmp(val, "self"))
		ConfigFileEntry.certfp_in_whois = CERTFP_WHOIS_SELF;
	else if (!op_strcasecmp(val, "opers"))
		ConfigFileEntry.certfp_in_whois = CERTFP_WHOIS_OPER;
	else if (!op_strcasecmp(val, "none"))
		ConfigFileEntry.certfp_in_whois = CERTFP_WHOIS_NONE;
	else
	{
		ConfigFileEntry.certfp_in_whois = CERTFP_WHOIS_ALL;
		conf_report_error("Ignoring general::certfp_in_whois -- unknown value '%s' "
				"(expected: all, self, opers, none)", val);
	}
}

static void
conf_set_general_oper_only_umodes(void *data)
{
	set_modes_from_table(&ConfigFileEntry.oper_only_umodes, "umode", umode_table, data);
}

static void
conf_set_general_oper_snomask(void *data)
{
	char *pm;
	int what = MODE_ADD, flag;

	ConfigFileEntry.oper_snomask = 0;
	for (pm = (char *) data; *pm; pm++)
	{
		switch (*pm)
		{
		case '+':
			what = MODE_ADD;
			break;
		case '-':
			what = MODE_DEL;
			break;

		default:
			if ((flag = snomask_modes[(unsigned char) *pm]))
			{
				if (what == MODE_ADD)
					ConfigFileEntry.oper_snomask |= flag;
				else
					ConfigFileEntry.oper_snomask &= ~flag;
			}
			break;
		}
	}
}

static void
conf_set_serverhide_links_delay(void *data)
{
	int val = *(unsigned int *) data;

	ConfigServerHide.links_delay = val;
}

static void
conf_set_service_name(void *data)
{
	const char *s;
	char *tmp;

	for(s = data; *s != '\0'; s++)
	{
		if(!IsServChar(*s))
		{
			conf_report_error("Ignoring service::name "
					 "-- bogus servername.");
			return;
		}
	}

	tmp = op_strdup(data);
	op_dlinkAddAlloc(tmp, &service_list);
}

static int
conf_begin_alias(struct TopConf *tc)
{
	yy_alias = op_malloc(sizeof(struct alias_entry));

	if (conf_cur_block_name != NULL)
		yy_alias->name = op_strdup(conf_cur_block_name);

	yy_alias->flags = 0;

	return 0;
}

static int
conf_end_alias(struct TopConf *tc)
{
	if (yy_alias == NULL)
		return -1;

	if (yy_alias->name == NULL)
	{
		conf_report_error("Ignoring alias -- must have a name.");

		op_free(yy_alias);

		return -1;
	}

	if (yy_alias->target == NULL)
	{
		conf_report_error("Ignoring alias -- must have a target.");

		op_free(yy_alias);

		return -1;
	}

	op_dictionary_add(alias_dict, yy_alias->name, yy_alias);

	return 0;
}

static void
conf_set_alias_name(void *data)
{
	if (data == NULL || yy_alias == NULL)	/* this shouldn't ever happen */
		return;

	yy_alias->name = op_strdup(data);
}

static void
conf_set_alias_target(void *data)
{
	if (data == NULL || yy_alias == NULL)	/* this shouldn't ever happen */
		return;

	yy_alias->target = op_strdup(data);
}

static void
conf_set_channel_autochanmodes(void *data)
{
	char *pm;
	int what = MODE_ADD;

	ConfigChannel.autochanmodes = 0;
	for (pm = (char *) data; *pm; pm++)
	{
		switch (*pm)
		{
		case '+':
			what = MODE_ADD;
			break;
		case '-':
			what = MODE_DEL;
			break;

		default:
			if (chmode_table[(unsigned char) *pm].set_func == chm_simple)
			{
				if (what == MODE_ADD)
					ConfigChannel.autochanmodes |= chmode_table[(unsigned char) *pm].mode_type;
				else
					ConfigChannel.autochanmodes &= ~chmode_table[(unsigned char) *pm].mode_type;
			}
			else
			{
				conf_report_error("channel::autochanmodes -- Invalid channel mode %c", *pm);
				continue;
			}
			break;
		}
	}
}

/* Forward declarations: defined below in the iplist/DNSBL section. */
static void conf_set_dnsbl_entry_reason(void *data);
static int conf_end_iplist(struct TopConf *tc);

/* ---- shared: parse "reject" / "warn" / "kline" string → action code --- */
static uint8_t
parse_auth_action(const char *str, const char *block)
{
	if (!op_strcasecmp(str, "reject"))
		return DNSBL_ACTION_REJECT;
	if (!op_strcasecmp(str, "warn"))
		return DNSBL_ACTION_WARN;
	if (!op_strcasecmp(str, "kline"))
		return DNSBL_ACTION_KLINE;

	conf_report_error("%s::action has unknown value '%s' (use reject/warn/kline)", block, str);
	return DNSBL_ACTION_REJECT;
}

#define IPTYPE_IPV4 1
#define IPTYPE_IPV6 2

static int
conf_warn_blacklist_deprecation(struct TopConf *tc)
{
	conf_report_error("blacklist{} blocks have been deprecated -- use dnsbl{} blocks instead.");
	return 0;
}

static void
conf_set_dnsbl_entry_host(void *data)
{
	if (yy_dnsbl_entry_host)
	{
		conf_report_error("dnsbl::host %s overlaps existing host %s",
			(char *)data, yy_dnsbl_entry_host);

		/* Cleanup */
		conf_set_dnsbl_entry_reason(NULL);
		return;
	}

	yy_dnsbl_entry_iptype |= IPTYPE_IPV4;
	yy_dnsbl_entry_host = op_strdup(data);
}

static void
conf_set_dnsbl_entry_type(void *data)
{
	conf_parm_t *args = data;

	/* Don't assume we have either if we got here */
	yy_dnsbl_entry_iptype = 0;

	for (; args; args = args->next)
	{
		if (!op_strcasecmp(args->v.string, "ipv4"))
			yy_dnsbl_entry_iptype |= IPTYPE_IPV4;
		else if (!op_strcasecmp(args->v.string, "ipv6"))
			yy_dnsbl_entry_iptype |= IPTYPE_IPV6;
		else
			conf_report_error("dnsbl::type has unknown address family %s",
					  args->v.string);
	}

	/* If we have neither, just default to IPv4 */
	if (!yy_dnsbl_entry_iptype)
	{
		conf_report_warning("dnsbl::type has neither IPv4 nor IPv6 (defaulting to IPv4)");
		yy_dnsbl_entry_iptype = IPTYPE_IPV4;
	}
}

static void
conf_set_dnsbl_entry_matches(void *data)
{
	conf_parm_t *args = data;
	enum filter_t { FILTER_NONE, FILTER_ALL, FILTER_LAST };

	for (; args; args = args->next)
	{
		char *str = args->v.string;
		char *p;
		enum filter_t type = FILTER_LAST;

		if (CF_TYPE(args->type) != CF_QSTRING)
		{
			conf_report_error("dnsbl::matches -- must be quoted string");
			continue;
		}

		if (str == NULL)
		{
			conf_report_error("dnsbl::matches -- invalid entry");
			continue;
		}

		if (strlen(str) > HOSTIPLEN)
		{
			conf_report_error("dnsbl::matches has an entry too long: %s",
					str);
			continue;
		}

		for (p = str; *p != '\0'; p++)
		{
			/* Check for validity */
			if (*p == '.')
				type = FILTER_ALL;
			else if (!isdigit((unsigned char)*p))
			{
				conf_report_error("dnsbl::matches has invalid IP match entry %s",
						str);
				type = FILTER_NONE;
				break;
			}
		}

		if (type == FILTER_ALL)
		{
			/* Basic IP sanity check */
			struct op_sockaddr_storage tmp;
			if (op_inet_pton(AF_INET, str, &tmp) <= 0)
			{
				conf_report_error("dnsbl::matches has invalid IP match entry %s",
						str);
				continue;
			}
		}
		else if (type == FILTER_LAST)
		{
			/* Verify it's the correct length */
			if (strlen(str) > 3)
			{
				conf_report_error("dnsbl::matches has invalid octet match entry %s",
						str);
				continue;
			}
		}
		else
		{
			continue; /* Invalid entry */
		}

		op_dlinkAddAlloc(op_strdup(str), &yy_dnsbl_entry_filters);
	}
}

static void
conf_set_dnsbl_entry_action(void *data)
{
	yy_dnsbl_entry_action = parse_auth_action((char *)data, "dnsbl");
}

static void
conf_set_dnsbl_entry_duration(void *data)
{
	yy_dnsbl_entry_duration = *(time_t *)data;
}

static void
conf_set_dnsbl_entry_log(void *data)
{
	yy_dnsbl_entry_log = *(int *)data ? true : false;
}

static void
conf_set_dnsbl_entry_enabled(void *data)
{
	yy_dnsbl_entry_enabled = *(int *)data ? true : false;
}

static void
conf_set_dnsbl_entry_reason(void *data)
{
	op_dlink_node *ptr, *nptr;

	if (yy_dnsbl_entry_host && data)
	{
		yy_dnsbl_entry_reason = op_strdup(data);
		if (yy_dnsbl_entry_iptype & IPTYPE_IPV6)
		{
			/* Make sure things fit (magic number 64 = alnum count + dots)
			 * Example: 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa
			 */
			if ((64 + strlen(yy_dnsbl_entry_host)) > IRCD_RES_HOSTLEN)
			{
				conf_report_error("dnsbl::host %s results in IPv6 queries that are too long",
						  yy_dnsbl_entry_host);
				goto cleanup_bl;
			}
		}
		/* Avoid doing redundant check, IPv6 is bigger than IPv4 --Elizabeth */
		if ((yy_dnsbl_entry_iptype & IPTYPE_IPV4) && !(yy_dnsbl_entry_iptype & IPTYPE_IPV6))
		{
			/* Make sure things fit for worst case (magic number 16 = number of nums + dots)
			 * Example: 127.127.127.127.in-addr.arpa
			 */
			if ((16 + strlen(yy_dnsbl_entry_host)) > IRCD_RES_HOSTLEN)
			{
				conf_report_error("dnsbl::host %s results in IPv4 queries that are too long",
						  yy_dnsbl_entry_host);
				goto cleanup_bl;
			}
		}

		add_dnsbl_entry(yy_dnsbl_entry_host, yy_dnsbl_entry_reason,
		                yy_dnsbl_entry_iptype, &yy_dnsbl_entry_filters,
		                yy_dnsbl_entry_action, yy_dnsbl_entry_duration,
		                yy_dnsbl_entry_log, yy_dnsbl_entry_enabled);
	}

cleanup_bl:
	OP_DLINK_FOREACH_SAFE(ptr, nptr, yy_dnsbl_entry_filters.head)
	{
		op_free(ptr->data);
		op_dlinkDestroy(ptr, &yy_dnsbl_entry_filters);
	}

	yy_dnsbl_entry_filters = (op_dlink_list){ NULL, NULL, 0 };

	op_free(yy_dnsbl_entry_host);
	op_free(yy_dnsbl_entry_reason);
	yy_dnsbl_entry_host     = NULL;
	yy_dnsbl_entry_reason   = NULL;
	yy_dnsbl_entry_iptype   = 0;
	yy_dnsbl_entry_action   = DNSBL_ACTION_REJECT;
	yy_dnsbl_entry_duration = 0;
	yy_dnsbl_entry_log      = true;
	yy_dnsbl_entry_enabled  = true;
}


struct opm_scanner
{
	const char *type;
	uint16_t port;

	op_dlink_node node;
};

static int
conf_begin_opm(struct TopConf *tc)
{
	yy_opm_address_ipv4 = yy_opm_address_ipv6 = NULL;
	yy_opm_port_ipv4 = yy_opm_port_ipv6 = yy_opm_timeout = 0;
	delete_opm_proxy_scanner_all();
	delete_opm_listener_all();
	return 0;
}

static int
conf_end_opm(struct TopConf *tc)
{
	op_dlink_node *ptr, *nptr;
	bool fail = false;

	if(op_dlink_list_length(&yy_opm_scanner_list) == 0)
	{
		conf_report_error("No opm scanners configured -- disabling opm.");
		fail = true;
		goto end;
	}

	if(yy_opm_port_ipv4 > 0)
	{
		if(yy_opm_address_ipv4 != NULL)
			conf_create_opm_listener(yy_opm_address_ipv4, yy_opm_port_ipv4);
		else
		{
			char ip[HOSTIPLEN];
			if(!op_inet_ntop_sock((struct sockaddr *)&ServerInfo.bind4, ip, sizeof(ip)))
				conf_report_error("No opm::listen_ipv4 nor serverinfo::vhost directive; cannot listen on IPv4");
			else
				conf_create_opm_listener(ip, yy_opm_port_ipv4);
		}
	}

	if(yy_opm_port_ipv6 > 0)
	{
		if(yy_opm_address_ipv6 != NULL)
			conf_create_opm_listener(yy_opm_address_ipv6, yy_opm_port_ipv6);
		else
		{
			char ip[HOSTIPLEN];
			if(!op_inet_ntop_sock((struct sockaddr *)&ServerInfo.bind6, ip, sizeof(ip)))
				conf_report_error("No opm::listen_ipv6 nor serverinfo::vhost directive; cannot listen on IPv6");
			else
				conf_create_opm_listener(ip, yy_opm_port_ipv6);
		}
	}

	/* If there's no listeners... */
	fail = (yy_opm_port_ipv4 == 0 || yy_opm_port_ipv6 == 0);
	if(!fail && yy_opm_timeout > 0 && yy_opm_timeout < 60)
		/* Send timeout */
		set_authd_timeout("opm_timeout", yy_opm_timeout);
	else if(fail)
		conf_report_error("No opm listeners -- disabling");
	else if(yy_opm_timeout <= 0 || yy_opm_timeout >= 60)
		conf_report_error("opm::timeout value is invalid -- ignoring");

end:
	OP_DLINK_FOREACH_SAFE(ptr, nptr, yy_opm_scanner_list.head)
	{
		struct opm_scanner *scanner = ptr->data;

		if(!fail)
			create_opm_proxy_scanner(scanner->type, scanner->port);

		op_dlinkDelete(&scanner->node, &yy_opm_scanner_list);
		op_free(scanner);
	}

	if(!fail)
		opm_check_enable(true);

	op_free(yy_opm_address_ipv4);
	op_free(yy_opm_address_ipv6);
	return 0;
}

static void
conf_set_opm_timeout(void *data)
{
	int timeout = *((int *)data);

	if(timeout <= 0 || timeout > 60)
	{
		conf_report_error("opm::timeout value %d is bogus, ignoring", timeout);
		return;
	}

	yy_opm_timeout = timeout;
}

static void
conf_set_opm_listen_address_both(void *data, bool ipv6)
{
	struct op_sockaddr_storage addr;
	const char *confstr = (ipv6 ? "opm::listen_ipv6" : "opm::listen_ipv4");
	char *ip = data;

	if(!op_inet_pton_sock(ip, &addr))
	{
		conf_report_error("%s is an invalid address: %s", confstr, ip);
		return;
	}

	if(ipv6)
	{
		if(GET_SS_FAMILY(&addr) != AF_INET6)
		{
			conf_report_error("%s is of the wrong address type: %s", confstr, ip);
			return;
		}

		if(yy_opm_address_ipv6 != NULL)
		{
			conf_report_error("%s overwrites previous address %s", confstr, ip);
			return;
		}

		yy_opm_address_ipv6 = op_strdup(ip);
	}
	else
	{
		if(GET_SS_FAMILY(&addr) != AF_INET)
		{
			conf_report_error("%s is of the wrong address type: %s", confstr, ip);
			return;
		}

		if(yy_opm_address_ipv4 != NULL)
		{
			conf_report_error("%s overwrites previous address %s", confstr, ip);
			return;
		}

		yy_opm_address_ipv4 = op_strdup(ip);
	}
}

static void
conf_set_opm_listen_address_ipv4(void *data)
{
	conf_set_opm_listen_address_both(data, false);
}

static void
conf_set_opm_listen_address_ipv6(void *data)
{
	conf_set_opm_listen_address_both(data, true);
}

static void
conf_set_opm_listen_port_both(void *data, bool ipv6)
{
	int port = *((int *)data);
	const char *confstr = (ipv6 ? "opm::port_ipv6" : "opm::port_ipv4");

	if(port > 65535 || port <= 0)
	{
		conf_report_error("%s is out of range: %d", confstr, port);
		return;
	}

	if(ipv6)
	{
		if(yy_opm_port_ipv4)
		{
			conf_report_error("%s overwrites existing port %hu",
					confstr, yy_opm_port_ipv4);
			return;
		}

		yy_opm_port_ipv4 = port;
	}
	else
	{
		if(yy_opm_port_ipv6)
		{
			conf_report_error("%s overwrites existing port %hu",
					confstr, yy_opm_port_ipv6);
			return;
		}

		yy_opm_port_ipv6 = port;
	}
}

static void
conf_set_opm_listen_port_ipv4(void *data)
{
	conf_set_opm_listen_port_both(data, false);
}

static void
conf_set_opm_listen_port_ipv6(void *data)
{
	conf_set_opm_listen_port_both(data, true);
}

static void
conf_set_opm_listen_port(void *data)
{
	conf_set_opm_listen_port_both(data, true);
	conf_set_opm_listen_port_both(data, false);
}

static void
conf_set_opm_scan_ports_all(void *data, const char *node, const char *type)
{
	conf_parm_t *args = data;
	for (; args; args = args->next)
	{
		op_dlink_node *ptr;
		bool dup = false;

		if(CF_TYPE(args->type) != CF_INT)
		{
			conf_report_error("%s argument is not an integer -- ignoring.", node);
			continue;
		}

		if(args->v.number > 65535 || args->v.number <= 0)
		{
			conf_report_error("%s argument is not an integer between 1 and 65535 -- ignoring.", node);
			continue;
		}

		/* Check for duplicates */
		OP_DLINK_FOREACH(ptr, yy_opm_scanner_list.head)
		{
			struct opm_scanner *scanner = ptr->data;

			if(scanner->port == args->v.number && strcmp(type, scanner->type) == 0)
			{
				conf_report_error("%s argument is duplicate", node);
				dup = true;
				break;
			}
		}

		if(!dup)
		{
			struct opm_scanner *scanner = op_malloc(sizeof(struct opm_scanner));
			scanner->port = args->v.number;
			scanner->type = type;
			op_dlinkAdd(scanner, &scanner->node, &yy_opm_scanner_list);
		}
	}
}

static void
conf_set_opm_scan_ports_socks4(void *data)
{
	conf_set_opm_scan_ports_all(data, "opm::socks4_ports", "socks4");
}

static void
conf_set_opm_scan_ports_socks5(void *data)
{
	conf_set_opm_scan_ports_all(data, "opm::socks5_ports", "socks5");
}

static void
conf_set_opm_scan_ports_httpconnect(void *data)
{
	conf_set_opm_scan_ports_all(data, "opm::httpconnect_ports", "httpconnect");
}

static void
conf_set_opm_scan_ports_httpsconnect(void *data)
{
	conf_set_opm_scan_ports_all(data, "opm::httpsconnect_ports", "httpsconnect");
}

/* public functions */


void
conf_report_error(const char *fmt, ...)
{
	va_list ap;
	char msg[CONF_MSG_MAXLEN + 1] = { 0 };

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	if (testing_conf)
	{
		fprintf(stderr, "\"%s\", line %d: %s\n", current_file, lineno + 1, msg);
		return;
	}

	ierror("\"%s\", line %d: %s", current_file, lineno + 1, msg);
	sendto_realops_snomask(SNO_GENERAL, L_ALL, "error: \"%s\", line %d: %s", current_file, lineno + 1, msg);
}

void
conf_report_warning(const char *fmt, ...)
{
	va_list ap;
	char msg[CONF_MSG_MAXLEN + 1] = { 0 };

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	if (testing_conf)
	{
		fprintf(stderr, "\"%s\", line %d: %s\n", current_file, lineno + 1, msg);
		return;
	}

	iwarn("\"%s\", line %d: %s", current_file, lineno + 1, msg);
	sendto_realops_snomask(SNO_GENERAL, L_ALL, "warning: \"%s\", line %d: %s", current_file, lineno + 1, msg);
}

int
conf_start_block(char *block, char *name)
{
	if((conf_cur_block = find_top_conf(block)) == NULL)
	{
		conf_report_error("Configuration block '%s' is not defined.", block);
		return -1;
	}

	if(name)
		conf_cur_block_name = op_strdup(name);
	else
		conf_cur_block_name = NULL;

	if(conf_cur_block->tc_sfunc)
		if(conf_cur_block->tc_sfunc(conf_cur_block) < 0)
			return -1;

	return 0;
}

int
conf_end_block(struct TopConf *tc)
{
	int ret = 0;
	if(tc->tc_efunc)
		ret = tc->tc_efunc(tc);

	op_free(conf_cur_block_name);
	conf_cur_block_name = NULL;
	return ret;
}

static void
conf_set_generic_int(void *data, void *location)
{
	*((int *) location) = *((unsigned int *) data);
}

static void
conf_set_generic_string(void *data, int len, void *location)
{
	char **loc = location;
	char *input = data;

	if(len && strlen(input) > (unsigned int)len)
		input[len] = '\0';

	op_free(*loc);
	*loc = op_strdup(input);
}

int
conf_call_set(struct TopConf *tc, char *item, conf_parm_t * value)
{
	struct ConfEntry *cf;
	conf_parm_t *cp;

	if(!tc)
		return -1;

	if(!value)
		return -1;

	if((cf = find_conf_item(tc, item)) == NULL)
	{
		conf_report_error
			("Non-existent configuration setting %s::%s.", tc->tc_name, (char *) item);
		return -1;
	}

	/* if it takes one thing, make sure they only passed one thing,
	   and handle as needed. */
	if((value->v.list->type & CF_FLIST) && !(cf->cf_type & CF_FLIST))
	{
		conf_report_error
			("Option %s::%s does not take a list of values.", tc->tc_name, item);
		return -1;
	}

	cp = value->v.list;


	if(CF_TYPE(value->v.list->type) != CF_TYPE(cf->cf_type))
	{
		/* if it expects a string value, but we got a yesno,
		 * convert it back
		 */
		if((CF_TYPE(value->v.list->type) == CF_YESNO) &&
		   (CF_TYPE(cf->cf_type) == CF_STRING))
		{
			value->v.list->type = CF_STRING;

			if(cp->v.number == 1)
				cp->v.string = op_strdup("yes");
			else
				cp->v.string = op_strdup("no");
		}

		/* maybe it's a CF_TIME and they passed CF_INT --
		   should still be valid */
		else if(!((CF_TYPE(value->v.list->type) == CF_INT) &&
			  (CF_TYPE(cf->cf_type) == CF_TIME)))
		{
			conf_report_error
				("Wrong type for %s::%s (expected %s, got %s)",
				 tc->tc_name, (char *) item,
				 conf_strtype(cf->cf_type), conf_strtype(value->v.list->type));
			return -1;
		}
	}

	if(cf->cf_type & CF_FLIST)
	{
		/* just pass it the extended argument list */
		cf->cf_func(value->v.list);
	}
	else
	{
		/*
		 * Resolve the write target.  Two cases:
		 *   1. tc_cur_obj is set (per-block heap object):
		 *      cf_arg is an offsetof() value; combine with *tc_cur_obj.
		 *   2. tc_cur_obj is NULL (global struct field):
		 *      cf_arg is the direct target address (existing behaviour).
		 * If neither cf_arg nor cf_func is set, report a programming error.
		 */
		void *target;
		if (tc->tc_cur_obj && *tc->tc_cur_obj)
			target = cf->cf_arg ? (char *)*tc->tc_cur_obj + (size_t)cf->cf_arg : NULL;
		else
			target = cf->cf_arg;

		switch (cf->cf_type)
		{
		case CF_INT:
		case CF_TIME:
		case CF_YESNO:
			if(target)
				conf_set_generic_int(&cp->v.number, target);
			else
				cf->cf_func(&cp->v.number);
			break;
		case CF_STRING:
		case CF_QSTRING:
			if(EmptyString(cp->v.string))
				conf_report_error("Ignoring %s::%s -- empty field",
						tc->tc_name, item);
			else if(target)
				conf_set_generic_string(cp->v.string, cf->cf_len, target);
			else
				cf->cf_func(cp->v.string);
			break;
		}
	}


	return 0;
}

int
add_conf_item(const char *topconf, const char *name, int type, void (*func) (void *))
{
	struct TopConf *tc;
	struct ConfEntry *cf;

	if((tc = find_top_conf(topconf)) == NULL)
		return -1;

	if(find_conf_item(tc, name) != NULL)
		return -1;

	cf = op_malloc(sizeof(struct ConfEntry));

	cf->cf_name = name;
	cf->cf_type = type;
	cf->cf_func = func;
	cf->cf_arg = NULL;

	op_dlinkAddAlloc(cf, &tc->tc_items);

	return 0;
}

int
remove_conf_item(const char *topconf, const char *name)
{
	struct TopConf *tc;
	struct ConfEntry *cf;
	op_dlink_node *ptr;

	if((tc = find_top_conf(topconf)) == NULL)
		return -1;

	if((cf = find_conf_item(tc, name)) == NULL)
		return -1;

	if((ptr = op_dlinkFind(cf, &tc->tc_items)) == NULL)
		return -1;

	op_dlinkDestroy(ptr, &tc->tc_items);
	op_free(cf);

	return 0;
}

/* *INDENT-OFF* */
static struct ConfEntry conf_serverinfo_table[] =
{
	{ "description", 	CF_QSTRING, NULL, 0, &ServerInfo.description	},

	{ "network_name", 	CF_QSTRING, conf_set_serverinfo_network_name,	0, NULL },
	{ "name", 		CF_QSTRING, conf_set_serverinfo_name,	0, NULL },
	{ "sid", 		CF_QSTRING, conf_set_serverinfo_sid,	0, NULL },
	{ "vhost", 		CF_QSTRING, conf_set_serverinfo_vhost,	0, NULL },
	{ "vhost6", 		CF_QSTRING, conf_set_serverinfo_vhost6,	0, NULL },

	{ "ssl_private_key",    CF_QSTRING, NULL, 0, &ServerInfo.ssl_private_key },
	{ "ssl_ca_cert",        CF_QSTRING, NULL, 0, &ServerInfo.ssl_ca_cert },
	{ "ssl_cert",           CF_QSTRING, NULL, 0, &ServerInfo.ssl_cert },
	{ "ssl_dh_params",      CF_QSTRING, NULL, 0, &ServerInfo.ssl_dh_params },
	{ "ssl_cipher_list",	CF_QSTRING, NULL, 0, &ServerInfo.ssl_cipher_list },
	{ "ssld_count",		CF_INT,	    NULL, 0, &ServerInfo.ssld_count },
	{ "wsockd_count",	CF_INT,	    NULL, 0, &ServerInfo.wsockd_count },
	{ "ssl_client_cert",	CF_YESNO,   NULL, 0, &ServerInfo.ssl_client_cert },

	{ "default_max_clients",CF_INT,     NULL, 0, &ServerInfo.default_max_clients },

	{ "nicklen",		CF_INT,     conf_set_serverinfo_nicklen, 0, NULL },

	{ "\0",	0, NULL, 0, NULL }
};

static struct ConfEntry conf_admin_table[] =
{
	{ "name",	CF_QSTRING, NULL, 200, &AdminInfo.name		},
	{ "description",CF_QSTRING, NULL, 200, &AdminInfo.description	},
	{ "email",	CF_QSTRING, NULL, 200, &AdminInfo.email		},
	{ "\0",	0, NULL, 0, NULL }
};

static struct ConfEntry conf_log_table[] =
{
	{ "fname_userlog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_userlog	},
	{ "fname_fuserlog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_fuserlog	},
	{ "fname_operlog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_operlog	},
	{ "fname_foperlog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_foperlog	},
	{ "fname_serverlog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_serverlog	},
	{ "fname_killlog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_killlog	},
	{ "fname_klinelog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_klinelog	},
	{ "fname_operspylog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_operspylog	},
	{ "fname_ioerrorlog", 	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_ioerrorlog },
	{ "fname_ssllog",	CF_QSTRING, NULL, PATH_MAX, &ConfigFileEntry.fname_ssllog     },
	{ "\0",			0,	    NULL, 0,          NULL }
};

static struct ConfEntry conf_operator_table[] =
{
	{ "flags",	CF_STRING | CF_FLIST, conf_set_oper_flags,	0, NULL },
	{ "umodes",	CF_STRING | CF_FLIST, conf_set_oper_umodes,	0, NULL },
	{ "privset",	CF_QSTRING, conf_set_oper_privset,	0, NULL },
	{ "snomask",    CF_QSTRING, conf_set_oper_snomask,      0, NULL },
	{ "user",	CF_QSTRING, conf_set_oper_user,		0, NULL },
	{ "password",	CF_QSTRING, conf_set_oper_password,	0, NULL },
	{ "fingerprint",	CF_QSTRING, conf_set_oper_fingerprint,	0, NULL },
	{ "vhost",	CF_QSTRING, conf_set_oper_vhost,	0, NULL },
	{ "\0",	0, NULL, 0, NULL }
};

static struct ConfEntry conf_privset_table[] =
{
	{ "extends",	CF_QSTRING,		conf_set_privset_extends,	0, NULL },
	{ "privs",	CF_STRING | CF_FLIST,	conf_set_privset_privs,		0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

/*
 * Offset macro for struct Class fields.  When tc_cur_obj is set to &yy_class,
 * these entries write directly into the current class object via field offsets,
 * eliminating the need for a separate one-liner callback per field.
 */
#define COFF(field) ((void *)(size_t)offsetof(struct Class, field))

static struct ConfEntry conf_class_table[] =
{
	{ "ping_time",            CF_TIME, NULL,                           0, COFF(ping_freq)          },
	{ "cidr_ipv4_bitlen",     CF_INT,  conf_set_class_cidr_ipv4_bitlen, 0, NULL                   },
	{ "cidr_ipv6_bitlen",     CF_INT,  conf_set_class_cidr_ipv6_bitlen, 0, NULL                   },
	{ "number_per_cidr",      CF_INT,  NULL,                           0, COFF(cidr_amount)        },
	{ "number_per_ip",        CF_INT,  NULL,                           0, COFF(max_local)          },
	{ "number_per_ip_global", CF_INT,  NULL,                           0, COFF(max_global)         },
	{ "number_per_ident",     CF_INT,  NULL,                           0, COFF(max_ident)          },
	{ "connectfreq",          CF_TIME, NULL,                           0, COFF(con_freq)           },
	{ "max_number",           CF_INT,  NULL,                           0, COFF(max_total)          },
	{ "sendq",                CF_TIME, NULL,                           0, COFF(max_sendq)          },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_auth_table[] =
{
	{ "user",	CF_QSTRING, conf_set_auth_user,		0, NULL },
	{ "auth_user",  CF_QSTRING, conf_set_auth_auth_user,    0, NULL },
	{ "password",	CF_QSTRING, conf_set_auth_passwd,	0, NULL },
	{ "class",	CF_QSTRING, conf_set_auth_class,	0, NULL },
	{ "spoof",	CF_QSTRING, conf_set_auth_spoof,	0, NULL },
	{ "redirserv",	CF_QSTRING, conf_set_auth_redir_serv,	0, NULL },
	{ "redirport",	CF_INT,     conf_set_auth_redir_port,	0, NULL },
	{ "flags",	CF_STRING | CF_FLIST, conf_set_auth_flags,	0, NULL },
	{ "\0",	0, NULL, 0, NULL }
};

static struct ConfEntry conf_connect_table[] =
{
	{ "send_password",	CF_QSTRING,   conf_set_connect_send_password,	0, NULL },
	{ "accept_password",	CF_QSTRING,   conf_set_connect_accept_password,	0, NULL },
	{ "fingerprint",	CF_QSTRING,   conf_set_connect_fingerprint,	0, NULL },
	{ "flags",	CF_STRING | CF_FLIST, conf_set_connect_flags,	0, NULL },
	{ "host",	CF_QSTRING, conf_set_connect_host,	0, NULL },
	{ "vhost",	CF_QSTRING, conf_set_connect_vhost,	0, NULL },
	{ "port",	CF_INT,     conf_set_connect_port,	0, NULL },
	{ "aftype",	CF_STRING,  conf_set_connect_aftype,	0, NULL },
	{ "hub_mask",	CF_QSTRING, conf_set_connect_hub_mask,	0, NULL },
	{ "leaf_mask",	CF_QSTRING, conf_set_connect_leaf_mask,	0, NULL },
	{ "class",	CF_QSTRING, conf_set_connect_class,	0, NULL },
	{ "\0",	0, NULL, 0, NULL }
};

static struct ConfEntry conf_general_table[] =
{
	{ "oper_only_umodes", 	CF_STRING | CF_FLIST, conf_set_general_oper_only_umodes, 0, NULL },
	{ "oper_umodes", 	CF_STRING | CF_FLIST, conf_set_general_oper_umodes,	 0, NULL },
	{ "oper_snomask",	CF_QSTRING, conf_set_general_oper_snomask, 0, NULL },
	{ "havent_read_conf", 	CF_YESNO,  conf_set_general_havent_read_conf,	0, NULL },
	{ "hide_error_messages",CF_STRING, conf_set_general_hide_error_messages,0, NULL },
	{ "stats_k_oper_only", 	CF_STRING, conf_set_general_stats_k_oper_only,	0, NULL },
	{ "stats_i_oper_only", 	CF_STRING, conf_set_general_stats_i_oper_only,	0, NULL },
	{ "default_umodes",	CF_QSTRING, conf_set_general_default_umodes, 0, NULL },

	{ "default_operstring",	CF_QSTRING, NULL, REALLEN,    &ConfigFileEntry.default_operstring },
	{ "default_adminstring",CF_QSTRING, NULL, REALLEN,    &ConfigFileEntry.default_adminstring },
	{ "servicestring",	CF_QSTRING, NULL, REALLEN,    &ConfigFileEntry.servicestring },
	{ "kline_reason",	CF_QSTRING, NULL, REALLEN, &ConfigFileEntry.kline_reason },
	{ "identify_service",	CF_QSTRING, NULL, REALLEN, &ConfigFileEntry.identifyservice },
	{ "identify_command",	CF_QSTRING, NULL, REALLEN, &ConfigFileEntry.identifycommand },
	{ "sasl_service",	CF_QSTRING, NULL, REALLEN, &ConfigFileEntry.sasl_service },

	{ "anti_spam_exit_message_time", CF_TIME,  NULL, 0, &ConfigFileEntry.anti_spam_exit_message_time },
	{ "disable_fake_channels",	 CF_YESNO, NULL, 0, &ConfigFileEntry.disable_fake_channels },
	{ "min_nonwildcard_simple",	 CF_INT,   NULL, 0, &ConfigFileEntry.min_nonwildcard_simple },
	{ "non_redundant_klines",	 CF_YESNO, NULL, 0, &ConfigFileEntry.non_redundant_klines },
	{ "tkline_expire_notices",	 CF_YESNO, NULL, 0, &ConfigFileEntry.tkline_expire_notices },

	{ "anti_nick_flood",	CF_YESNO, NULL, 0, &ConfigFileEntry.anti_nick_flood	},
	{ "burst_away",		CF_YESNO, NULL, 0, &ConfigFileEntry.burst_away		},
	{ "caller_id_wait",	CF_TIME,  NULL, 0, &ConfigFileEntry.caller_id_wait	},
	{ "client_exit",	CF_YESNO, NULL, 0, &ConfigFileEntry.client_exit		},
	{ "collision_fnc",	CF_YESNO, NULL, 0, &ConfigFileEntry.collision_fnc	},
	{ "resv_fnc",		CF_YESNO, NULL, 0, &ConfigFileEntry.resv_fnc		},
	{ "post_registration_delay", CF_TIME, NULL, 0, &ConfigFileEntry.post_registration_delay	},
	{ "connect_timeout",	CF_TIME,  NULL, 0, &ConfigFileEntry.connect_timeout	},
	{ "default_floodcount", CF_INT,   NULL, 0, &ConfigFileEntry.default_floodcount	},
	{ "disable_auth",	CF_YESNO, NULL, 0, &ConfigFileEntry.disable_auth	},
	{ "rdns_lookups",	CF_YESNO, NULL, 0, &ConfigFileEntry.rdns_lookups	},
	{ "dots_in_ident",	CF_INT,   NULL, 0, &ConfigFileEntry.dots_in_ident	},
	{ "failed_oper_notice",	CF_YESNO, NULL, 0, &ConfigFileEntry.failed_oper_notice	},
	{ "global_snotices",	CF_YESNO, NULL, 0, &ConfigFileEntry.global_snotices	},
	{ "hide_spoof_ips",	CF_YESNO, NULL, 0, &ConfigFileEntry.hide_spoof_ips	},
	{ "dline_with_reason",	CF_YESNO, NULL, 0, &ConfigFileEntry.dline_with_reason	},
	{ "kline_with_reason",	CF_YESNO, NULL, 0, &ConfigFileEntry.kline_with_reason	},
	{ "hide_tkdline_duration",	CF_YESNO, NULL, 0, &ConfigFileEntry.hide_tkdline_duration	},
	{ "map_oper_only",	CF_YESNO, NULL, 0, &ConfigFileEntry.map_oper_only	},
	{ "max_accept",		CF_INT,   NULL, 0, &ConfigFileEntry.max_accept		},
	{ "max_monitor",	CF_INT,   NULL, 0, &ConfigFileEntry.max_monitor		},
	{ "max_nick_time",	CF_TIME,  NULL, 0, &ConfigFileEntry.max_nick_time	},
	{ "max_nick_changes",	CF_INT,   NULL, 0, &ConfigFileEntry.max_nick_changes	},
	{ "max_mode_params",		CF_INT, NULL, 0, &ConfigFileEntry.max_mode_params	  },
	{ "mode_broadcast_params",	CF_INT, NULL, 0, &ConfigFileEntry.mode_broadcast_params },
	{ "max_targets",		CF_INT, NULL, 0, &ConfigFileEntry.max_targets		  },
	{ "min_nonwildcard",	CF_INT,   NULL, 0, &ConfigFileEntry.min_nonwildcard	},
	{ "nick_delay",		CF_TIME,  NULL, 0, &ConfigFileEntry.nick_delay		},
	{ "no_oper_flood",	CF_YESNO, NULL, 0, &ConfigFileEntry.no_oper_flood	},
	{ "operspy_admin_only",	CF_YESNO, NULL, 0, &ConfigFileEntry.operspy_admin_only	},
	{ "operspy_dont_care_user_info", CF_YESNO, NULL, 0, &ConfigFileEntry.operspy_dont_care_user_info },
	{ "pace_wait",		CF_TIME,  NULL, 0, &ConfigFileEntry.pace_wait		},
	{ "pace_wait_simple",	CF_TIME,  NULL, 0, &ConfigFileEntry.pace_wait_simple	},
	{ "ping_cookie",	CF_YESNO, NULL, 0, &ConfigFileEntry.ping_cookie		},
	{ "reject_after_count",	CF_INT,   NULL, 0, &ConfigFileEntry.reject_after_count	},
	{ "reject_ban_time",	CF_TIME,  NULL, 0, &ConfigFileEntry.reject_ban_time	},
	{ "reject_duration",	CF_TIME,  NULL, 0, &ConfigFileEntry.reject_duration	},
	{ "throttle_count",	CF_INT,   NULL, 0, &ConfigFileEntry.throttle_count	},
	{ "throttle_duration",	CF_TIME,  NULL, 0, &ConfigFileEntry.throttle_duration	},
	{ "short_motd",		CF_YESNO, NULL, 0, &ConfigFileEntry.short_motd		},
	{ "stats_c_oper_only",	CF_YESNO, NULL, 0, &ConfigFileEntry.stats_c_oper_only	},
	{ "stats_e_disabled",	CF_YESNO, NULL, 0, &ConfigFileEntry.stats_e_disabled	},
	{ "stats_h_oper_only",	CF_YESNO, NULL, 0, &ConfigFileEntry.stats_h_oper_only	},
	{ "stats_o_oper_only",	CF_YESNO, NULL, 0, &ConfigFileEntry.stats_o_oper_only	},
	{ "stats_P_oper_only",	CF_YESNO, NULL, 0, &ConfigFileEntry.stats_P_oper_only	},
	{ "stats_y_oper_only",	CF_YESNO, NULL, 0, &ConfigFileEntry.stats_y_oper_only	},
	{ "target_change",	CF_YESNO, NULL, 0, &ConfigFileEntry.target_change	},
	{ "ts_max_delta",	CF_TIME,  NULL, 0, &ConfigFileEntry.ts_max_delta	},
	{ "ts_warn_delta",	CF_TIME,  NULL, 0, &ConfigFileEntry.ts_warn_delta	},
	{ "use_whois_actually", CF_YESNO, NULL, 0, &ConfigFileEntry.use_whois_actually	},
	{ "warn_no_nline",	CF_YESNO, NULL, 0, &ConfigFileEntry.warn_no_nline	},
	{ "use_propagated_bans",CF_YESNO, NULL, 0, &ConfigFileEntry.use_propagated_bans	},
	{ "client_flood_max_lines",	CF_INT,   NULL, 0, &ConfigFileEntry.client_flood_max_lines	},
	{ "client_flood_burst_rate",	CF_INT,   NULL, 0, &ConfigFileEntry.client_flood_burst_rate	},
	{ "client_flood_burst_max",	CF_INT,   NULL, 0, &ConfigFileEntry.client_flood_burst_max	},
	{ "client_flood_message_num",	CF_INT,   NULL, 0, &ConfigFileEntry.client_flood_message_num	},
	{ "client_flood_message_time",	CF_INT,   NULL, 0, &ConfigFileEntry.client_flood_message_time	},
	{ "max_ratelimit_tokens",	CF_INT,   NULL, 0, &ConfigFileEntry.max_ratelimit_tokens	},
	{ "away_interval",		CF_INT,   NULL, 0, &ConfigFileEntry.away_interval		},
	{ "hide_opers_in_whois",	CF_YESNO, NULL, 0, &ConfigFileEntry.hide_opers_in_whois		},
	{ "hide_opers",		CF_YESNO, NULL, 0, &ConfigFileEntry.hide_opers		},
	{ "certfp_method",        CF_STRING, conf_set_general_certfp_method,        0, NULL },
	{ "certfp_whois_method",  CF_STRING, conf_set_general_certfp_whois_method,  0, NULL },
	{ "certfp_in_whois",      CF_STRING, conf_set_general_certfp_in_whois,      0, NULL },
	{ "drain_reason",	CF_QSTRING, NULL, BUFSIZE, &ConfigFileEntry.drain_reason	},
	{ "cloaking_style",	CF_QSTRING, NULL, BUFSIZE, &ConfigFileEntry.cloaking_style	},
	{ "tls_ciphers_oper_only",	CF_YESNO, NULL, 0, &ConfigFileEntry.tls_ciphers_oper_only	},
	{ "oper_kick_protection",	CF_YESNO, NULL, 0, &ConfigFileEntry.oper_kick_protection	},
	{ "oper_auto_op",		CF_YESNO, NULL, 0, &ConfigFileEntry.oper_auto_op		},
	{ "kick_flood_count",		CF_INT,   NULL, 0, &ConfigFileEntry.kick_flood_count		},
	{ "kick_flood_time",		CF_TIME,  NULL, 0, &ConfigFileEntry.kick_flood_time		},
	{ "mode_flood_count",		CF_INT,   NULL, 0, &ConfigFileEntry.mode_flood_count		},
	{ "mode_flood_time",		CF_TIME,  NULL, 0, &ConfigFileEntry.mode_flood_time		},
	{ "prop_flood_count",		CF_INT,   NULL, 0, &ConfigFileEntry.prop_flood_count		},
	{ "prop_flood_time",		CF_TIME,  NULL, 0, &ConfigFileEntry.prop_flood_time		},
	{ "server_max_sendq",		CF_INT,   NULL, 0, &ConfigFileEntry.server_max_sendq		},
	{ "server_sendq_warn_percent",	CF_INT,   NULL, 0, &ConfigFileEntry.server_sendq_warn_percent	},
	{ "secure_dns",		CF_YESNO, NULL, 0, &ConfigFileEntry.secure_dns	},
	{ "dns_server",		CF_QSTRING, NULL, HOSTIPLEN, &ConfigFileEntry.dns_server	},
	{ "dns_port",		CF_INT,   NULL, 0, &ConfigFileEntry.dns_port	},
	{ "\0", 		0, 	  NULL, 0, NULL }
};

static struct ConfEntry conf_channel_table[] =
{
	{ "burst_topicwho",	CF_YESNO, NULL, 0, &ConfigChannel.burst_topicwho	},
	{ "knock_delay",	CF_TIME,  NULL, 0, &ConfigChannel.knock_delay		},
	{ "knock_delay_channel",CF_TIME,  NULL, 0, &ConfigChannel.knock_delay_channel	},
	{ "max_bans",		CF_INT,   NULL, 0, &ConfigChannel.max_bans		},
	{ "max_bans_large",	CF_INT,   NULL, 0, &ConfigChannel.max_bans_large	},
	{ "max_chans_per_user", CF_INT,   NULL, 0, &ConfigChannel.max_chans_per_user 	},
	{ "max_chans_per_user_large", CF_INT,   NULL, 0, &ConfigChannel.max_chans_per_user_large 	},
	{ "only_ascii_channels", CF_YESNO, NULL, 0, &ConfigChannel.only_ascii_channels },
	{ "use_except",		CF_YESNO, NULL, 0, &ConfigChannel.use_except		},
	{ "use_invex",		CF_YESNO, NULL, 0, &ConfigChannel.use_invex		},
	{ "use_forward",	CF_YESNO, NULL, 0, &ConfigChannel.use_forward		},
	{ "use_knock",		CF_YESNO, NULL, 0, &ConfigChannel.use_knock		},
	{ "resv_forcepart",     CF_YESNO, NULL, 0, &ConfigChannel.resv_forcepart	},
	{ "channel_target_change", CF_YESNO, NULL, 0, &ConfigChannel.channel_target_change	},
	{ "disable_local_channels", CF_YESNO, NULL, 0, &ConfigChannel.disable_local_channels },
	{ "autochanmodes",	CF_QSTRING, conf_set_channel_autochanmodes, 0, NULL	},
	{ "displayed_usercount",	CF_INT, NULL, 0, &ConfigChannel.displayed_usercount	},
	{ "strip_topic_colors",	CF_YESNO, NULL, 0, &ConfigChannel.strip_topic_colors	},
	{ "opmod_send_statusmsg", CF_YESNO, NULL, 0, &ConfigChannel.opmod_send_statusmsg	},
	{ "max_prop",		CF_INT,   NULL, 0, &ConfigChannel.max_prop		},
	{ "max_access",		CF_INT,   NULL, 0, &ConfigChannel.max_access		},
	{ "max_listx",		CF_INT,   NULL, 0, &ConfigChannel.max_listx		},
	{ "\0", 		0, 	  NULL, 0, NULL }
};

static struct ConfEntry conf_features_table[] =
{
	/* channel modes */
	{ "channel_nocolour",	CF_YESNO, NULL, 0, &ConfigFeatures.channel_nocolour	},
	{ "channel_noctcp",	CF_YESNO, NULL, 0, &ConfigFeatures.channel_noctcp	},
	{ "channel_operonly",	CF_YESNO, NULL, 0, &ConfigFeatures.channel_operonly	},
	{ "channel_sslonly",	CF_YESNO, NULL, 0, &ConfigFeatures.channel_sslonly	},
	/* user modes */
	{ "umode_callerid",	CF_YESNO, NULL, 0, &ConfigFeatures.umode_callerid	},
	{ "umode_regonlymsg",	CF_YESNO, NULL, 0, &ConfigFeatures.umode_regonlymsg	},
	{ "umode_noctcp",	CF_YESNO, NULL, 0, &ConfigFeatures.umode_noctcp	},
	/* extended ban types */
	{ "extban_account",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_account	},
	{ "extban_ssl",		CF_YESNO, NULL, 0, &ConfigFeatures.extban_ssl		},
	{ "extban_oper",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_oper		},
	{ "extban_realname",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_realname	},
	{ "extban_server",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_server	},
	{ "extban_hostmask",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_hostmask	},
	{ "extban_extgecos",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_extgecos	},
	{ "extban_usermode",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_usermode	},
	{ "extban_group",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_group	},
	{ "extban_canjoin",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_canjoin	},
	{ "extban_channel",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_channel	},
	{ "extban_combi",	CF_YESNO, NULL, 0, &ConfigFeatures.extban_combi	},
	{ "\0",			0,	  NULL, 0, NULL }
};

static struct ConfEntry conf_serverhide_table[] =
{
	{ "disable_hidden",	CF_YESNO, NULL, 0, &ConfigServerHide.disable_hidden	},
	{ "flatten_links",	CF_YESNO, NULL, 0, &ConfigServerHide.flatten_links	},
	{ "hidden",		CF_YESNO, NULL, 0, &ConfigServerHide.hidden		},
	{ "links_delay",	CF_TIME,  conf_set_serverhide_links_delay, 0, NULL	},
	{ "\0", 		0, 	  NULL, 0, NULL }
};

static struct ConfEntry conf_sts_table[] =
{
	{ "enabled",		CF_YESNO, NULL, 0, &STSInfo.enabled			},
	{ "preload",		CF_YESNO, NULL, 0, &STSInfo.preload			},
	{ "duration",		CF_TIME,  NULL, 0, &STSInfo.duration			},
	{ "port",		CF_INT,   NULL, 0, &STSInfo.port			},
	{ "\0",			0,        NULL, 0, NULL }
};
/* *INDENT-ON* */

/* -------------------------------------------------------------------------
 * geoip {} — GeoIP database path overrides (all fields optional).
 *
 * When any path is omitted the server auto-probes well-known system
 * locations such as /usr/share/GeoIP/GeoLite2-Country.mmdb.
 * ---------------------------------------------------------------------- */

static void
conf_set_geoip_country_db(void *data)
{
	op_free(ConfigGeoIP.country_db);
	ConfigGeoIP.country_db = op_strdup((char *)data);
}

static void
conf_set_geoip_asn_db(void *data)
{
	op_free(ConfigGeoIP.asn_db);
	ConfigGeoIP.asn_db = op_strdup((char *)data);
}

static void
conf_set_geoip_city_db(void *data)
{
	op_free(ConfigGeoIP.city_db);
	ConfigGeoIP.city_db = op_strdup((char *)data);
}

/* *INDENT-OFF* */
static struct ConfEntry conf_geoip_table[] =
{
	{ "country_db",	CF_QSTRING, conf_set_geoip_country_db, 0, NULL },
	{ "asn_db",	CF_QSTRING, conf_set_geoip_asn_db,     0, NULL },
	{ "city_db",	CF_QSTRING, conf_set_geoip_city_db,    0, NULL },
	{ "\0",		0,          NULL,                       0, NULL }
};
/* *INDENT-ON* */

/* -------------------------------------------------------------------------
 * Services configuration callbacks
 *
 * services {
 *     enabled = yes;
 *     hub = yes;                        # is this server the authoritative hub?
 *     hub_name = "hub.example.com";    # (leaf-only) name of the hub server
 *     db_path = "/var/lib/ophion/services.db";
 *     nick_expire_days = 30;
 *     chan_expire_days = 60;
 *     enforce_delay_secs = 30;
 *     maxnicks = 10;
 *     maxmemos = 20;
 *     registration_open = yes;
 * };
 * ---------------------------------------------------------------------- */

/* Bool fields need their own callbacks because sizeof(bool)==1 on most
 * platforms, so the generic int-writer would overflow adjacent bytes. */
static void
conf_set_services_enabled(void *data)
{
	services.enabled = *(int *)data ? true : false;
}

static void
conf_set_services_hub(void *data)
{
	services.is_hub = *(int *)data ? true : false;
}

static void
conf_set_services_db_path(void *data)
{
	op_strlcpy(services.db_path, (char *)data, sizeof(services.db_path));
}

static void
conf_set_services_registration_open(void *data)
{
	services.registration_open = *(int *)data ? true : false;
}

/* -------------------------------------------------------------------------
 * Discord bridge configuration callbacks
 * ---------------------------------------------------------------------- */

static int
conf_begin_discord(struct TopConf *tc)
{
	(void)tc;
	discord_config_clear();
	return 0;
}

static int
conf_end_discord(struct TopConf *tc)
{
	(void)tc;
	/* start_discord_bridge() is called later, after all config is loaded */
	return 0;
}

static void
conf_set_discord_enabled(void *data)
{
	discord_config.enabled = *(int *)data ? true : false;
}

/*
 * conf_set_discord_channel_map - parse a "channel_map" entry of the form
 * "#ircchannel=discord_snowflake".  Multiple entries may be listed via
 * CF_FLIST.
 */
static void
conf_set_discord_channel_map(void *data)
{
	char *entry = (char *)data;
	char *eq;
	struct DiscordChannelMap *map;

	eq = strchr(entry, '=');
	if(eq == NULL)
	{
		conf_report_error("discord: channel_map entry \"%s\" missing "
				  "'=' separator (expected #channel=snowflake)",
				  entry);
		return;
	}

	map = op_malloc(sizeof(*map));
	*eq = '\0';

	op_strlcpy(map->irc_channel,       entry,  sizeof(map->irc_channel));
	op_strlcpy(map->discord_channel_id, eq + 1, sizeof(map->discord_channel_id));

	*eq = '='; /* restore */

	op_dlinkAddAlloc(map, &discord_config.channel_maps);
}

/* -------------------------------------------------------------------------
 * Static descriptor tables for blocks that previously used inline
 * add_conf_item() calls in newconf_init().  Every config directive is now
 * defined in exactly one place.
 * ---------------------------------------------------------------------- */

static struct ConfEntry conf_modules_table[] =
{
	{ "path",   CF_QSTRING, conf_set_modules_path,   0, NULL },
	{ "module", CF_QSTRING, conf_set_modules_module, 0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_listen_table[] =
{
	{ "defer_accept",  CF_YESNO,            conf_set_listen_defer_accept,   0, NULL },
	{ "wsock",         CF_YESNO,            conf_set_listen_wsock,          0, NULL },
	{ "port",          CF_INT | CF_FLIST,   conf_set_listen_port,           0, NULL },
	{ "sslport",       CF_INT | CF_FLIST,   conf_set_listen_sslport,        0, NULL },
	{ "sctp_port",     CF_INT | CF_FLIST,   conf_set_listen_sctp_port,      0, NULL },
	{ "sctp_sslport",  CF_INT | CF_FLIST,   conf_set_listen_sctp_sslport,   0, NULL },
	{ "ip",            CF_QSTRING,          conf_set_listen_address,        0, NULL },
	{ "host",          CF_QSTRING,          conf_set_listen_address,        0, NULL },
	{ "ssl_cert",      CF_QSTRING,          conf_set_listen_ssl_cert,       0, NULL },
	{ "ssl_key",       CF_QSTRING,          conf_set_listen_ssl_key,        0, NULL },
	{ "sni_name",      CF_QSTRING,          conf_set_listen_sni_name,       0, NULL },
	{ "motd_file",     CF_QSTRING,          conf_set_listen_motd_file,      0, NULL },
	{ "proxy",         CF_YESNO,            conf_set_listen_proxy,          0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_shared_table[] =
{
	{ "oper",  CF_QSTRING | CF_FLIST, conf_set_shared_oper,  0, NULL },
	{ "flags", CF_STRING  | CF_FLIST, conf_set_shared_flags, 0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_exempt_table[] =
{
	{ "ip", CF_QSTRING, conf_set_exempt_ip, 0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_proxy_trusted_table[] =
{
	{ "ip", CF_QSTRING, conf_set_proxy_trusted_ip, 0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_cluster_table[] =
{
	{ "name",  CF_QSTRING,           conf_set_cluster_name,  0, NULL },
	{ "flags", CF_STRING | CF_FLIST, conf_set_cluster_flags, 0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_service_table[] =
{
	{ "name", CF_QSTRING, conf_set_service_name, 0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_alias_table[] =
{
	{ "name",   CF_QSTRING, conf_set_alias_name,   0, NULL },
	{ "target", CF_QSTRING, conf_set_alias_target, 0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_dnsbl_table[] =
{
	{ "host",          CF_QSTRING,            conf_set_dnsbl_entry_host,     0, NULL },
	{ "type",          CF_STRING | CF_FLIST,  conf_set_dnsbl_entry_type,     0, NULL },
	{ "matches",       CF_QSTRING | CF_FLIST, conf_set_dnsbl_entry_matches,  0, NULL },
	{ "reject_reason", CF_QSTRING,            conf_set_dnsbl_entry_reason,   0, NULL },
	{ "action",        CF_STRING,             conf_set_dnsbl_entry_action,   0, NULL },
	{ "duration",      CF_TIME,               conf_set_dnsbl_entry_duration, 0, NULL },
	{ "log",           CF_YESNO,              conf_set_dnsbl_entry_log,      0, NULL },
	{ "enabled",       CF_YESNO,              conf_set_dnsbl_entry_enabled,  0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

/* ---- iplist{} configuration handlers ---------------------------------- */

static int
conf_begin_iplist(struct TopConf *tc)
{
	(void)tc;
	op_free(yy_iplist_entry_url);
	op_free(yy_iplist_entry_name);
	op_free(yy_iplist_entry_reason);
	yy_iplist_entry_url      = NULL;
	yy_iplist_entry_name     = NULL;
	yy_iplist_entry_reason   = NULL;
	yy_iplist_entry_action   = DNSBL_ACTION_REJECT;
	yy_iplist_entry_duration = 0;
	yy_iplist_entry_refresh  = 0;
	yy_iplist_entry_log      = true;
	yy_iplist_entry_enabled  = true;
	return 0;
}

static int
conf_end_iplist(struct TopConf *tc)
{
	(void)tc;

	if (yy_iplist_entry_url == NULL)
	{
		conf_report_error("iplist{} block missing required 'url' directive");
		goto cleanup;
	}
	if (yy_iplist_entry_reason == NULL)
	{
		conf_report_error("iplist{} block missing required 'reject_reason' directive");
		goto cleanup;
	}

	add_iplist_entry(
	    yy_iplist_entry_url,
	    yy_iplist_entry_name ? yy_iplist_entry_name : yy_iplist_entry_url,
	    yy_iplist_entry_reason,
	    yy_iplist_entry_action,
	    yy_iplist_entry_duration,
	    yy_iplist_entry_refresh,
	    yy_iplist_entry_log,
	    yy_iplist_entry_enabled
	);

cleanup:
	op_free(yy_iplist_entry_url);
	op_free(yy_iplist_entry_name);
	op_free(yy_iplist_entry_reason);
	yy_iplist_entry_url      = NULL;
	yy_iplist_entry_name     = NULL;
	yy_iplist_entry_reason   = NULL;
	yy_iplist_entry_action   = DNSBL_ACTION_REJECT;
	yy_iplist_entry_duration = 0;
	yy_iplist_entry_refresh  = 0;
	yy_iplist_entry_log      = true;
	yy_iplist_entry_enabled  = true;
	return 0;
}

static void conf_set_iplist_url(void *data)      { yy_iplist_entry_url    = op_strdup(data); }
static void conf_set_iplist_name(void *data)     { yy_iplist_entry_name   = op_strdup(data); }
static void conf_set_iplist_reason(void *data)   { yy_iplist_entry_reason = op_strdup(data); }
static void conf_set_iplist_duration(void *data) { yy_iplist_entry_duration = *(time_t *)data; }
static void conf_set_iplist_refresh(void *data)  { yy_iplist_entry_refresh  = *(time_t *)data; }
static void conf_set_iplist_log(void *data)      { yy_iplist_entry_log     = *(int *)data ? true : false; }
static void conf_set_iplist_enabled(void *data)  { yy_iplist_entry_enabled = *(int *)data ? true : false; }
static void conf_set_iplist_action(void *data)
{
	yy_iplist_entry_action = parse_auth_action((char *)data, "iplist");
}

static struct ConfEntry conf_iplist_table[] =
{
	{ "url",           CF_QSTRING, conf_set_iplist_url,      0, NULL },
	{ "name",          CF_QSTRING, conf_set_iplist_name,     0, NULL },
	{ "reject_reason", CF_QSTRING, conf_set_iplist_reason,   0, NULL },
	{ "action",        CF_STRING,  conf_set_iplist_action,   0, NULL },
	{ "duration",      CF_TIME,    conf_set_iplist_duration, 0, NULL },
	{ "refresh",       CF_TIME,    conf_set_iplist_refresh,  0, NULL },
	{ "log",           CF_YESNO,   conf_set_iplist_log,      0, NULL },
	{ "enabled",       CF_YESNO,   conf_set_iplist_enabled,  0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_opm_table[] =
{
	{ "timeout",            CF_INT,            conf_set_opm_timeout,                0, NULL },
	{ "listen_ipv4",        CF_QSTRING,        conf_set_opm_listen_address_ipv4,    0, NULL },
	{ "listen_ipv6",        CF_QSTRING,        conf_set_opm_listen_address_ipv6,    0, NULL },
	{ "port_v4",            CF_INT,            conf_set_opm_listen_port_ipv4,       0, NULL },
	{ "port_v6",            CF_INT,            conf_set_opm_listen_port_ipv6,       0, NULL },
	{ "listen_port",        CF_INT,            conf_set_opm_listen_port,            0, NULL },
	{ "socks4_ports",       CF_INT | CF_FLIST, conf_set_opm_scan_ports_socks4,      0, NULL },
	{ "socks5_ports",       CF_INT | CF_FLIST, conf_set_opm_scan_ports_socks5,      0, NULL },
	{ "httpconnect_ports",  CF_INT | CF_FLIST, conf_set_opm_scan_ports_httpconnect, 0, NULL },
	{ "httpsconnect_ports", CF_INT | CF_FLIST, conf_set_opm_scan_ports_httpsconnect,0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

static struct ConfEntry conf_discord_table[] =
{
	{ "enabled",     CF_YESNO,              conf_set_discord_enabled,     0, NULL                     },
	/* token and guild_id: direct free+strdup via generic string writer. */
	{ "token",       CF_QSTRING,            NULL, 0, &discord_config.token                            },
	{ "guild_id",    CF_QSTRING,            NULL, 0, &discord_config.guild_id                         },
	{ "channel_map", CF_QSTRING | CF_FLIST, conf_set_discord_channel_map, 0, NULL                     },
	{ "\0", 0, NULL, 0, NULL }
};

/*
 * services{} table.  Simple int fields use direct cf_arg pointers into the
 * global `services` struct.  Bool fields need explicit callbacks because
 * sizeof(bool)==1 on most platforms.
 */
static struct ConfEntry conf_services_table[] =
{
	{ "enabled",           CF_YESNO,   conf_set_services_enabled,           0, NULL                         },
	{ "hub",               CF_YESNO,   conf_set_services_hub,               0, NULL                         },
	{ "db_path",           CF_QSTRING, conf_set_services_db_path,           0, NULL                         },
	{ "nick_expire_days",  CF_INT,     NULL,                                0, &services.nick_expire_days    },
	{ "chan_expire_days",  CF_INT,     NULL,                                0, &services.chan_expire_days    },
	{ "enforce_delay_secs",CF_INT,     NULL,                                0, &services.enforce_delay_secs },
	{ "maxnicks",          CF_INT,     NULL,                                0, &services.maxnicks            },
	{ "maxmemos",          CF_INT,     NULL,                                0, &services.maxmemos            },
	{ "registration_open", CF_YESNO,   conf_set_services_registration_open, 0, NULL                         },
	{ "\0", 0, NULL, 0, NULL }
};

void
newconf_init(void)
{
	add_top_conf("modules",       NULL,                          NULL,                 conf_modules_table,      NULL);
	add_top_conf("serverinfo",    NULL,                          NULL,                 conf_serverinfo_table,   NULL);
	add_top_conf("admin",         NULL,                          NULL,                 conf_admin_table,        NULL);
	add_top_conf("log",           NULL,                          NULL,                 conf_log_table,          NULL);
	add_top_conf("operator",      conf_begin_oper,               conf_end_oper,        conf_operator_table,     NULL);
	add_top_conf("class",         conf_begin_class,              conf_end_class,       conf_class_table,        (void **)&yy_class);
	add_top_conf("privset",       NULL,                          NULL,                 conf_privset_table,      NULL);

	add_top_conf("listen",        conf_begin_listen,             conf_end_listen,      conf_listen_table,       NULL);
	add_top_conf("auth",          conf_begin_auth,               conf_end_auth,        conf_auth_table,         NULL);
	add_top_conf("shared",        conf_cleanup_shared,           conf_cleanup_shared,  conf_shared_table,       NULL);
	add_top_conf("connect",       conf_begin_connect,            conf_end_connect,     conf_connect_table,      NULL);
	add_top_conf("exempt",        NULL,                          NULL,                 conf_exempt_table,       NULL);
	add_top_conf("proxy_trusted", conf_begin_proxy_trusted,      NULL,                 conf_proxy_trusted_table,NULL);
	add_top_conf("cluster",       conf_cleanup_cluster,          conf_cleanup_cluster, conf_cluster_table,      NULL);

	add_top_conf("general",       NULL,                          NULL,                 conf_general_table,      NULL);
	add_top_conf("channel",       NULL,                          NULL,                 conf_channel_table,      NULL);
	add_top_conf("features",      NULL,                          NULL,                 conf_features_table,     NULL);
	add_top_conf("serverhide",    NULL,                          NULL,                 conf_serverhide_table,   NULL);

	add_top_conf("service",       NULL,                          NULL,                 conf_service_table,      NULL);
	add_top_conf("alias",         conf_begin_alias,              conf_end_alias,       conf_alias_table,        NULL);

	add_top_conf("dnsbl",         NULL,                          NULL,                 conf_dnsbl_table,        NULL);
	add_top_conf("blacklist",     conf_warn_blacklist_deprecation, NULL,               conf_dnsbl_table,        NULL);
	add_top_conf("iplist",        conf_begin_iplist,             conf_end_iplist,      conf_iplist_table,       NULL);

	add_top_conf("opm",           conf_begin_opm,                conf_end_opm,         conf_opm_table,          NULL);
	add_top_conf("sts",           NULL,                          NULL,                 conf_sts_table,          NULL);
	add_top_conf("geoip",         NULL,                          NULL,                 conf_geoip_table,        NULL);
	add_top_conf("discord",       conf_begin_discord,            conf_end_discord,     conf_discord_table,      NULL);

	/* Ophion built-in account services */
	add_top_conf("services",      NULL,                          NULL,                 conf_services_table,     NULL);
}
