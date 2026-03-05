/*
 * Ophion IRC Server
 * ircd/geoip.c — GeoIP country/city/ASN lookup subsystem
 *
 * Copyright (C) 2025-2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "stdinc.h"
#include "client.h"
#include "geoip.h"
#include "logger.h"
#include "s_conf.h"

#ifdef HAVE_MAXMINDDB
#  include <maxminddb.h>

/* -------------------------------------------------------------------------
 * Open database handles (NULL when no file could be opened).
 * ---------------------------------------------------------------------- */
static MMDB_s *country_db;
static MMDB_s *asn_db;
static MMDB_s *city_db;

/* -------------------------------------------------------------------------
 * Well-known system paths to probe when no explicit path is configured.
 * ---------------------------------------------------------------------- */
static const char *default_country_paths[] = {
	"/usr/share/GeoIP/GeoLite2-Country.mmdb",
	"/var/lib/GeoIP/GeoLite2-Country.mmdb",
	"/usr/local/share/GeoIP/GeoLite2-Country.mmdb",
	"/usr/share/GeoIP/GeoIP2-Country.mmdb",
	"/var/lib/GeoIP/GeoIP2-Country.mmdb",
	"/usr/share/GeoIP2/GeoLite2-Country.mmdb",
	"/var/lib/GeoIP2/GeoLite2-Country.mmdb",
	"/etc/GeoIP/GeoLite2-Country.mmdb",
	NULL
};

static const char *default_asn_paths[] = {
	"/usr/share/GeoIP/GeoLite2-ASN.mmdb",
	"/var/lib/GeoIP/GeoLite2-ASN.mmdb",
	"/usr/local/share/GeoIP/GeoLite2-ASN.mmdb",
	"/usr/share/GeoIP2/GeoLite2-ASN.mmdb",
	"/var/lib/GeoIP2/GeoLite2-ASN.mmdb",
	"/etc/GeoIP/GeoLite2-ASN.mmdb",
	NULL
};

static const char *default_city_paths[] = {
	"/usr/share/GeoIP/GeoLite2-City.mmdb",
	"/var/lib/GeoIP/GeoLite2-City.mmdb",
	"/usr/local/share/GeoIP/GeoLite2-City.mmdb",
	"/usr/share/GeoIP/GeoIP2-City.mmdb",
	"/var/lib/GeoIP/GeoIP2-City.mmdb",
	"/usr/share/GeoIP2/GeoLite2-City.mmdb",
	"/var/lib/GeoIP2/GeoLite2-City.mmdb",
	"/etc/GeoIP/GeoLite2-City.mmdb",
	NULL
};

/* -------------------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------------- */

/* Try to open one MMDB file.  Returns allocated MMDB_s on success, NULL on
 * failure.  The returned pointer must be freed with mmdb_close_and_free(). */
static MMDB_s *
mmdb_open(const char *path)
{
	if (path == NULL || *path == '\0')
		return NULL;

	MMDB_s *db = malloc(sizeof *db);
	if (db == NULL)
		return NULL;

	int status = MMDB_open(path, MMDB_MODE_MMAP, db);
	if (status != MMDB_SUCCESS)
	{
		free(db);
		return NULL;
	}
	return db;
}

/* Try a list of paths in order; return the first that opens successfully. */
static MMDB_s *
mmdb_open_list(const char *configured, const char **defaults)
{
	MMDB_s *db;

	if (configured != NULL && *configured != '\0')
	{
		db = mmdb_open(configured);
		if (db != NULL)
			return db;
		ilog(L_MAIN, "GeoIP: could not open configured database '%s': %s",
		     configured, strerror(errno));
	}

	for (const char **p = defaults; *p != NULL; p++)
	{
		db = mmdb_open(*p);
		if (db != NULL)
			return db;
	}
	return NULL;
}

static void
mmdb_close_and_free(MMDB_s **dbp)
{
	if (*dbp != NULL)
	{
		MMDB_close(*dbp);
		free(*dbp);
		*dbp = NULL;
	}
}

/* Extract a UTF-8 string datum from an MMDB lookup entry given a variadic
 * NULL-terminated path.  Copies at most (outlen - 1) bytes into out and
 * always NUL-terminates.  Returns true on success. */
static bool
mmdb_get_string(MMDB_entry_s *entry, char *out, size_t outlen, ...)
{
	MMDB_entry_data_s data;
	int status;
	va_list ap;

	va_start(ap, outlen);
	status = MMDB_vget_value(entry, &data, ap);
	va_end(ap);

	if (status != MMDB_SUCCESS || !data.has_data)
		return false;
	if (data.type != MMDB_DATA_TYPE_UTF8_STRING)
		return false;

	size_t n = data.data_size < outlen - 1 ? data.data_size : outlen - 1;
	memcpy(out, data.utf8_string, n);
	out[n] = '\0';
	return true;
}

/* Extract a uint32 datum. */
static bool
mmdb_get_uint32(MMDB_entry_s *entry, uint32_t *out, ...)
{
	MMDB_entry_data_s data;
	int status;
	va_list ap;

	va_start(ap, out);
	status = MMDB_vget_value(entry, &data, ap);
	va_end(ap);

	if (status != MMDB_SUCCESS || !data.has_data)
		return false;
	if (data.type != MMDB_DATA_TYPE_UINT32)
		return false;

	*out = data.uint32;
	return true;
}

/* -------------------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------------- */

void
geoip_init(void)
{
	mmdb_close_and_free(&country_db);
	mmdb_close_and_free(&asn_db);
	mmdb_close_and_free(&city_db);

	/* Build runtime-prefix paths (e.g. /home/kain/ircd/etc/GeoLite2-*.mmdb)
	 * and try them before the hardcoded system paths. */
	char rt_country[PATH_MAX], rt_asn[PATH_MAX], rt_city[PATH_MAX];
	snprintf(rt_country, sizeof rt_country, "%s/GeoLite2-Country.mmdb", ircd_paths[IRCD_PATH_ETC]);
	snprintf(rt_asn,     sizeof rt_asn,     "%s/GeoLite2-ASN.mmdb",     ircd_paths[IRCD_PATH_ETC]);
	snprintf(rt_city,    sizeof rt_city,    "%s/GeoLite2-City.mmdb",     ircd_paths[IRCD_PATH_ETC]);

	const char *country_probe[] = { rt_country, NULL };
	const char *asn_probe[]     = { rt_asn,     NULL };
	const char *city_probe[]    = { rt_city,    NULL };

	/* Try prefix/etc first, then fall through to system defaults. */
	country_db = mmdb_open_list(ConfigGeoIP.country_db, country_probe);
	if (country_db == NULL)
		country_db = mmdb_open_list(NULL, default_country_paths);

	asn_db = mmdb_open_list(ConfigGeoIP.asn_db, asn_probe);
	if (asn_db == NULL)
		asn_db = mmdb_open_list(NULL, default_asn_paths);

	city_db = mmdb_open_list(ConfigGeoIP.city_db, city_probe);
	if (city_db == NULL)
		city_db = mmdb_open_list(NULL, default_city_paths);

	if (country_db != NULL)
		ilog(L_MAIN, "GeoIP: country database loaded");
	else
		ilog(L_MAIN, "GeoIP: country database not found — country lookups disabled. "
		     "Install GeoLite2-Country.mmdb from MaxMind or set geoip { country_db = \"...\"; }");

	if (asn_db != NULL)
		ilog(L_MAIN, "GeoIP: ASN database loaded");
	else
		ilog(L_MAIN, "GeoIP: ASN database not found — ASN lookups disabled. "
		     "Install GeoLite2-ASN.mmdb from MaxMind or set geoip { asn_db = \"...\"; }");

	if (city_db != NULL)
		ilog(L_MAIN, "GeoIP: city database loaded");
	/* City is optional and not warned about individually */
}

void
geoip_destroy(void)
{
	mmdb_close_and_free(&country_db);
	mmdb_close_and_free(&asn_db);
	mmdb_close_and_free(&city_db);
}

void
geoip_lookup_client(struct Client *client_p)
{
	if (client_p == NULL || client_p->localClient == NULL)
		return;

	/* Reset all fields. */
	client_p->localClient->geoip_country[0] = '\0';
	client_p->localClient->geoip_region[0]  = '\0';
	client_p->localClient->geoip_city[0]    = '\0';
	client_p->localClient->geoip_asn        = 0;
	client_p->localClient->geoip_asorg[0]   = '\0';

	/* Convert the socket address to a printable IP string for MMDB. */
	char ipstr[HOSTIPLEN];
	op_inet_ntop_sock((struct sockaddr *)&client_p->localClient->ip,
	                  ipstr, sizeof ipstr);

	/* Strip any trailing zone-ID (%eth0) from IPv6 addresses. */
	char *pct = strchr(ipstr, '%');
	if (pct != NULL)
		*pct = '\0';

	int gai_error, mmdb_error;

	/* ---- Country lookup ---- */
	if (country_db != NULL)
	{
		MMDB_lookup_result_s result =
			MMDB_lookup_string(country_db, ipstr, &gai_error, &mmdb_error);

		if (gai_error == 0 && mmdb_error == MMDB_SUCCESS && result.found_entry)
		{
			mmdb_get_string(&result.entry,
			                client_p->localClient->geoip_country,
			                sizeof client_p->localClient->geoip_country,
			                "country", "iso_code", NULL);
		}
	}

	/* ---- City + region lookup ---- */
	if (city_db != NULL)
	{
		MMDB_lookup_result_s result =
			MMDB_lookup_string(city_db, ipstr, &gai_error, &mmdb_error);

		if (gai_error == 0 && mmdb_error == MMDB_SUCCESS && result.found_entry)
		{
			/* City name */
			mmdb_get_string(&result.entry,
			                client_p->localClient->geoip_city,
			                sizeof client_p->localClient->geoip_city,
			                "city", "names", "en", NULL);

			/* State / region (first subdivision) */
			mmdb_get_string(&result.entry,
			                client_p->localClient->geoip_region,
			                sizeof client_p->localClient->geoip_region,
			                "subdivisions", "0", "names", "en", NULL);

			/* Country code from city DB if not already found */
			if (client_p->localClient->geoip_country[0] == '\0')
			{
				mmdb_get_string(&result.entry,
				                client_p->localClient->geoip_country,
				                sizeof client_p->localClient->geoip_country,
				                "country", "iso_code", NULL);
			}
		}
	}

	/* ---- ASN lookup ---- */
	if (asn_db != NULL)
	{
		MMDB_lookup_result_s result =
			MMDB_lookup_string(asn_db, ipstr, &gai_error, &mmdb_error);

		if (gai_error == 0 && mmdb_error == MMDB_SUCCESS && result.found_entry)
		{
			mmdb_get_uint32(&result.entry,
			                &client_p->localClient->geoip_asn,
			                "autonomous_system_number", NULL);

			mmdb_get_string(&result.entry,
			                client_p->localClient->geoip_asorg,
			                sizeof client_p->localClient->geoip_asorg,
			                "autonomous_system_organization", NULL);
		}
	}
}

const char *
geoip_format_location(struct Client *client_p, char *buf, size_t len)
{
	if (client_p == NULL || client_p->localClient == NULL ||
	    client_p->localClient->geoip_country[0] == '\0')
	{
		op_strlcpy(buf, "unknown", len);
		return buf;
	}

	const char *cc   = client_p->localClient->geoip_country;
	const char *city = client_p->localClient->geoip_city;
	const char *reg  = client_p->localClient->geoip_region;

	if (*city != '\0' && *reg != '\0')
		snprintf(buf, len, "%s / %s / %s", cc, reg, city);
	else if (*city != '\0')
		snprintf(buf, len, "%s / %s", cc, city);
	else if (*reg != '\0')
		snprintf(buf, len, "%s / %s", cc, reg);
	else
		op_strlcpy(buf, cc, len);

	return buf;
}

#else /* !HAVE_MAXMINDDB */

/* Stub implementations when libmaxminddb is not available at build time. */

void
geoip_init(void)
{
	/* GeoIP support was not compiled in (libmaxminddb not found at build time). */
}

void
geoip_destroy(void)
{
}

void
geoip_lookup_client(struct Client *client_p)
{
	if (client_p == NULL || client_p->localClient == NULL)
		return;
	client_p->localClient->geoip_country[0] = '\0';
	client_p->localClient->geoip_region[0]  = '\0';
	client_p->localClient->geoip_city[0]    = '\0';
	client_p->localClient->geoip_asn        = 0;
	client_p->localClient->geoip_asorg[0]   = '\0';
}

const char *
geoip_format_location(struct Client *client_p, char *buf, size_t len)
{
	(void)client_p;
	op_strlcpy(buf, "unknown", len);
	return buf;
}

#endif /* HAVE_MAXMINDDB */
