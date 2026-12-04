// SPDX-License-Identifier: GPL-2.0-or-later
#include "zebra.h"
#include "route_changes.h"
#include "vrf.h"

#include <arpa/inet.h>
#include <assert.h>
#include <json-c/json.h>
#include <stdlib.h>
#include <string.h>

static struct json_object *field(struct json_object *object, const char *key)
{
	struct json_object *value = NULL;
	assert(json_object_object_get_ex(object, key, &value));
	return value;
}

static struct json_object *default_v4(struct json_object *snapshot)
{
	struct json_object *rows = field(snapshot, "rows");
	struct json_object *row;
	size_t i;

	for (i = 0; i < json_object_array_length(rows); i++) {
		row = json_object_array_get_idx(rows, i);
		if (!strcmp(json_object_get_string(field(row, "vrf")), VRF_DEFAULT_NAME) &&
		    !strcmp(json_object_get_string(field(row, "address_family")), "ipv4"))
			return row;
	}
	abort();
}

int main(void)
{
	struct route_changes_state bgpd = {0};
	struct json_object *snapshot;
	struct json_object *row;
	struct json_object *counters;
	int64_t last_success_ms;

	route_changes_init(&bgpd, "bgpd");
	route_changes_set(&bgpd);
	route_changes_register_vrf(&bgpd, 0);
	route_changes_record(&bgpd, 0, AF_INET, RC_ZAPI_FAILED);
	snapshot = route_changes_snapshot(&bgpd);
	assert(strmatch(json_object_get_string(field(snapshot, "module")), "bgpd"));
	row = default_v4(snapshot);
	assert(!field(row, "last_change_at_ms"));
	assert(!field(row, "last_change"));
	assert(!strcmp(json_object_get_string(field(row, "operation")),
		       "ZAPI route submission failed"));
	json_object_put(snapshot);

	route_changes_record(&bgpd, 0, AF_INET, RC_ZAPI_ADD);
	snapshot = route_changes_snapshot(&bgpd);
	row = default_v4(snapshot);
	counters = field(row, "counters");
	assert(json_object_get_int64(field(counters, "add_or_update")) == 1);
	assert(!strcmp(json_object_get_string(field(row, "last_change")),
		       "ZAPI route add or update submitted"));
	assert(json_object_is_type(field(row, "last_change_at_ms"), json_type_int));
	last_success_ms = json_object_get_int64(field(row, "last_change_at_ms"));
	json_object_put(snapshot);

	route_changes_record(&bgpd, 0, AF_INET, RC_ZAPI_FAILED);
	snapshot = route_changes_snapshot(&bgpd);
	row = default_v4(snapshot);
	assert(json_object_get_int64(field(row, "last_change_at_ms")) == last_success_ms);
	assert(!strcmp(json_object_get_string(field(row, "operation")),
		       "ZAPI route submission failed"));
	assert(json_object_get_int64(field(field(row, "counters"), "failed")) == 2);
	json_object_put(snapshot);

	route_changes_record(&bgpd, 0, AF_INET, RC_ZAPI_DELETE);
	snapshot = route_changes_snapshot(&bgpd);
	row = default_v4(snapshot);
	counters = field(row, "counters");
	assert(json_object_get_int64(field(counters, "delete")) == 1);
	assert(!strcmp(json_object_get_string(field(row, "last_change")),
		       "ZAPI route delete submitted"));
	assert(json_object_get_int64(field(row, "last_operation_at_ms")) ==
	       json_object_get_int64(field(row, "last_change_at_ms")));
	json_object_put(snapshot);

	route_changes_unset(&bgpd);
	route_changes_set(&bgpd);
	snapshot = route_changes_snapshot(&bgpd);
	assert(strmatch(json_object_get_string(field(snapshot, "status")), "Available"));
	assert(!json_object_array_length(field(snapshot, "rows")));
	json_object_put(snapshot);
	route_changes_fini(&bgpd);
	return 0;
}
