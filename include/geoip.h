/*
 * Ophion IRC Server
 * include/geoip.h — GeoIP country/city/ASN lookup subsystem
 *
 * Copyright (C) 2025-2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#ifndef OPHION_GEOIP_H
#define OPHION_GEOIP_H

struct Client;

/*
 * geoip_init() — open (or re-open) the MaxMind MMDB database files.
 *
 * Called once at startup after read_conf_files() and again on REHASH so that
 * updated database files are picked up without a full restart.
 *
 * Database files are located using the following priority:
 *   1. Paths explicitly set in the geoip{} config block (ConfigGeoIP.country_db,
 *      ConfigGeoIP.asn_db, ConfigGeoIP.city_db).
 *   2. A list of well-known system-wide paths such as
 *      /usr/share/GeoIP/GeoLite2-Country.mmdb.
 *
 * Missing or unreadable files are silently skipped; lookups on clients
 * will simply leave the geoip_* fields empty in that case.
 */
void geoip_init(void);

/*
 * geoip_destroy() — close all open MMDB handles.
 * Called at daemon shutdown.
 */
void geoip_destroy(void);

/*
 * geoip_lookup_client() — populate client_p->localClient->geoip_* fields.
 *
 * Must be called only for locally connected clients (MyClient()).
 * Looks up the client's IP address in the country, ASN, and city databases
 * and stores the results directly in the LocalUser struct.
 *
 * Fields populated:
 *   geoip_country[3]  — ISO 3166-1 alpha-2 country code, e.g. "US"
 *   geoip_region[64]  — region / state subdivision, e.g. "California"
 *   geoip_city[64]    — city name, e.g. "Los Angeles"
 *   geoip_asn         — Autonomous System Number (uint32_t), e.g. 15169
 *   geoip_asorg[64]   — AS organisation name, e.g. "Google LLC"
 *
 * All fields are NUL-terminated.  Fields that cannot be determined are set to
 * the empty string (or 0 for geoip_asn).
 */
void geoip_lookup_client(struct Client *client_p);

/*
 * geoip_format_location() — build a printable location string for a client.
 *
 * Fills buf (of length len) with a human-readable summary such as
 * "US / California / Los Angeles" or just "US" if city data is absent.
 * Returns buf.  Never returns NULL.
 */
const char *geoip_format_location(struct Client *client_p, char *buf, size_t len);

#endif /* OPHION_GEOIP_H */
