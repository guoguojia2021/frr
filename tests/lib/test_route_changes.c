// SPDX-License-Identifier: GPL-2.0-or-later
#include "zebra.h"
#include "memory.h"
#include "route_changes.h"
#include "vrf.h"

#include <arpa/inet.h>
#include <assert.h>
#include <json-c/json.h>
#include <stdio.h>
#include <string.h>

static struct json_object *field(struct json_object *object, const char *key)
{
	struct json_object *value = NULL;
	assert(json_object_object_get_ex(object, key, &value));
	return value;
}

static bool has_field(struct json_object *object, const char *key)
{
	struct json_object *value = NULL;
	return json_object_object_get_ex(object, key, &value);
}

static struct json_object *find_row(struct json_object *snapshot, const char *family)
{
	struct json_object *rows = field(snapshot, "rows");
	struct json_object *row;
	size_t i;

	for (i = 0; i < json_object_array_length(rows); i++) {
		row = json_object_array_get_idx(rows, i);
		if (!strcmp(json_object_get_string(field(row, "address_family")), family))
			return row;
	}
	return NULL;
}

static struct json_object *find_counters(struct json_object *snapshot,
					 const char *first, int64_t first_value,
					 const char *second, int64_t second_value)
{
	struct json_object *rows = field(snapshot, "rows");
	struct json_object *row;
	struct json_object *counters;
	size_t i;

	for (i = 0; i < json_object_array_length(rows); i++) {
		row = json_object_array_get_idx(rows, i);
		counters = field(row, "counters");

		if (json_object_get_int64(field(counters, first)) == first_value &&
		    json_object_get_int64(field(counters, second)) == second_value)
			return row;
	}
	return NULL;
}

static void *record_fpm_updates(void *arg)
{
	struct route_changes_state *state = arg;
	size_t i;

	for (i = 0; i < 4096; i++)
		route_changes_record(state, VRF_DEFAULT, AF_INET, RC_FPM_UPDATE);
	return NULL;
}

static void test_default_vrf_at_capacity(void)
{
	struct route_changes_state state = {0};
	struct vrf *vrfs = XCALLOC(MTYPE_TMP, (MAX_TRACKED_VRFS + 1) * sizeof(*vrfs));
	struct json_object *snapshot, *row;
	uint32_t id;

	route_changes_init(&state, "bgpd");
	for (id = 1; id <= MAX_TRACKED_VRFS; id++) {
		vrfs[id].vrf_id = id;
		vrfs[id].status = VRF_ACTIVE;
		RB_INSERT(vrf_id_head, &vrfs_by_id, &vrfs[id]);
	}
	route_changes_set(&state);
	assert(state.tracked_vrf_count == MAX_TRACKED_VRFS);
	assert(state.max_vrf_probe_distance == 0);
	assert(!CHECK_FLAG(state.flags, ROUTE_CHANGES_VRF_LIMIT_REACHED));

	vrfs[VRF_DEFAULT].status = VRF_ACTIVE;
	RB_INSERT(vrf_id_head, &vrfs_by_id, &vrfs[VRF_DEFAULT]);
	route_changes_register_vrf(&state, VRF_DEFAULT);
	route_changes_record(&state, VRF_DEFAULT, AF_INET, RC_ZAPI_ADD);
	assert(state.unscoped_events == 1);
	RB_REMOVE(vrf_id_head, &vrfs_by_id, &vrfs[1]);
	route_changes_forget_vrf(&state, 1);
	route_changes_record(&state, VRF_DEFAULT, AF_INET, RC_ZAPI_ADD);
	assert(state.unscoped_events == 1 && state.tracked_vrf_count == MAX_TRACKED_VRFS);

	route_changes_unset(&state);
	for (id = 0; id < MAX_TRACKED_VRFS; id++)
		assert(!state.vrf_stats_table[id]);
	route_changes_clear(&state);
	RB_INSERT(vrf_id_head, &vrfs_by_id, &vrfs[1]);
	route_changes_set(&state);
	assert(CHECK_FLAG(state.flags, ROUTE_CHANGES_VRF_LIMIT_REACHED));
	route_changes_record(&state, VRF_DEFAULT, AF_INET, RC_ZAPI_DELETE);
	snapshot = route_changes_snapshot(&state);
	row = find_counters(snapshot, "delete", 1, "add_or_update", 0);
	assert(row && strmatch(json_object_get_string(field(row, "vrf")), VRF_DEFAULT_NAME));
	json_object_put(snapshot);

	/* The final ordinary VRF was active when the table filled. No second enable is sent. */
	route_changes_record(&state, MAX_TRACKED_VRFS, AF_INET, RC_ZAPI_ADD);
	assert(state.unscoped_events == 1);
	vrfs[1].status = 0;
	route_changes_forget_vrf(&state, 1);
	route_changes_record(&state, MAX_TRACKED_VRFS, AF_INET, RC_ZAPI_ADD);
	assert(state.unscoped_events == 1);
	route_changes_fini(&state);
	for (id = 0; id <= MAX_TRACKED_VRFS; id++)
		RB_REMOVE(vrf_id_head, &vrfs_by_id, &vrfs[id]);
	XFREE(MTYPE_TMP, vrfs);
}

static void test_probe_limit_after_vrf_replacement(void)
{
	struct route_changes_state state = {0};
	uint32_t id;

	route_changes_init(&state, "zebra");
	route_changes_set(&state);
	for (id = 0; id < MAX_TRACKED_VRFS - 1; id++)
		route_changes_register_vrf(&state, id);
	route_changes_register_vrf(&state, MAX_TRACKED_VRFS);
	assert(state.max_vrf_probe_distance == MAX_TRACKED_VRFS - 1);
	route_changes_forget_vrf(&state, MAX_TRACKED_VRFS);
	route_changes_register_vrf(&state, MAX_TRACKED_VRFS - 1);
	assert(state.tracked_vrf_count == MAX_TRACKED_VRFS);
	assert(state.max_vrf_probe_distance == 0);
	route_changes_fini(&state);
}

int main(void)
{
	struct route_changes_state zebra = {0};
	struct route_changes_state bgpd = {0};
	struct vrf default_vrf = { .vrf_id = VRF_DEFAULT, .status = VRF_ACTIVE };
	struct json_object *snapshot;
	struct json_object *row;
	struct timeval since;
	int64_t successful_ms;
	size_t existing_rows;
	size_t free_slots;
	uint32_t vrf;
	const uint32_t colliding_vrf = 200 + MAX_TRACKED_VRFS;
	const uint32_t first_vrf = 5000;
	const uint32_t end = MAX_TRACKED_VRFS - 1;
	pthread_t writer;

	route_changes_init(&zebra, "zebra");
	assert(!route_changes_enabled(&zebra));
	route_changes_record(&zebra, 0, AF_INET, RC_FPM_ADD);
	snapshot = route_changes_snapshot(&zebra);
	assert(strmatch(json_object_get_string(field(snapshot, "module")), "zebra"));
	assert(!strcmp(json_object_get_string(field(snapshot, "status")), "Disabled"));
	assert(!json_object_array_length(field(snapshot, "rows")));
	json_object_put(snapshot);

	route_changes_set(&zebra);
	since = zebra.since;
	snapshot = route_changes_snapshot(&zebra);
	assert(!strcmp(json_object_get_string(field(snapshot, "status")), "Unavailable"));
	json_object_put(snapshot);
	route_changes_set_fpm_available(&zebra, true);

	/* Route recording must not allocate an unknown VRF on the hot path. */
	route_changes_record(&zebra, 99, AF_INET, RC_FPM_ADD);
	snapshot = route_changes_snapshot(&zebra);
	assert(!find_row(snapshot, "ipv4"));
	json_object_put(snapshot);

	route_changes_register_vrf(&zebra, 100);
	route_changes_record(&zebra, 100, AF_INET, RC_FPM_ADD);
	route_changes_set(&zebra);
	assert(timercmp(&since, &zebra.since, ==));
	snapshot = route_changes_snapshot(&zebra);
	row = find_row(snapshot, "ipv4");
	assert(row);
	assert(json_object_get_int(field(snapshot, "schema_version")) == 3);
	assert(!has_field(snapshot, "boot_id"));
	assert(!has_field(snapshot, "instance"));
	assert(!has_field(snapshot, "source"));
	assert(!has_field(snapshot, "ttl_ms"));
	assert(!has_field(snapshot, "reasons"));
	assert(!has_field(row, "operation"));
	assert(!has_field(row, "last_operation_at_ms"));
	assert(!has_field(row, "vrf_id"));
	assert(!has_field(row, "coverage"));
	assert(json_object_is_type(field(row, "last_change_at_ms"), json_type_int));
	successful_ms = json_object_get_int64(field(row, "last_change_at_ms"));
	assert(json_object_get_int64(field(field(row, "counters"), "add")) == 1);
	assert(!strcmp(json_object_get_string(field(row, "last_change")),
		       "FPM route add queued"));
	assert(!has_field(snapshot, "window"));
	assert(!has_field(snapshot, "sampled_at_utc"));
	json_object_put(snapshot);

	route_changes_register_vrf(&zebra, 100);
	route_changes_record(&zebra, 100, AF_INET, RC_FPM_UPDATE);
	route_changes_register_vrf(&zebra, 101);
	route_changes_record(&zebra, 101, AF_INET6, RC_FPM_DELETE);
	snapshot = route_changes_snapshot(&zebra);
	row = find_row(snapshot, "ipv4");
	assert(json_object_get_int64(field(row, "last_change_at_ms")) >= successful_ms);
	assert(json_object_get_int64(field(field(row, "counters"), "add")) == 1);
	assert(!strcmp(json_object_get_string(field(row, "last_change")),
		       "FPM route update queued"));
	assert(find_row(snapshot, "ipv6"));
	json_object_put(snapshot);

	route_changes_forget_vrf(&zebra, 100);
	snapshot = route_changes_snapshot(&zebra);
	assert(!find_row(snapshot, "ipv4"));
	assert(find_row(snapshot, "ipv6"));
	json_object_put(snapshot);

	route_changes_register_vrf(&zebra, 100);
	route_changes_record(&zebra, 100, AF_INET, RC_FPM_DELETE);
	snapshot = route_changes_snapshot(&zebra);
	row = find_row(snapshot, "ipv4");
	assert(json_object_get_int64(field(field(row, "counters"), "add")) == 0);
	assert(json_object_get_int64(field(field(row, "counters"), "delete")) == 1);
	json_object_put(snapshot);

	/* IDs that map to the same bucket stay independent through deletion. */
	route_changes_register_vrf(&zebra, 200);
	route_changes_register_vrf(&zebra, colliding_vrf);
	route_changes_record(&zebra, colliding_vrf, AF_INET, RC_FPM_DELETE);
	route_changes_record(&zebra, colliding_vrf, AF_INET, RC_FPM_DELETE);
	route_changes_record(&zebra, 200, AF_INET, RC_FPM_ADD);
	snapshot = route_changes_snapshot(&zebra);
	assert(find_counters(snapshot, "add", 1, "delete", 0));
	assert(find_counters(snapshot, "delete", 2, "add", 0));
	json_object_put(snapshot);

	route_changes_forget_vrf(&zebra, 200);
	route_changes_record(&zebra, colliding_vrf, AF_INET, RC_FPM_DELETE);
	route_changes_register_vrf(&zebra, 200);
	route_changes_record(&zebra, 200, AF_INET, RC_FPM_UPDATE);
	snapshot = route_changes_snapshot(&zebra);
	assert(!find_counters(snapshot, "add", 1, "delete", 0));
	assert(find_counters(snapshot, "update", 1, "add", 0));
	assert(find_counters(snapshot, "delete", 3, "add", 0));
	existing_rows = json_object_array_length(field(snapshot, "rows"));
	json_object_put(snapshot);

	/* Capacity counts registrations regardless of their numeric IDs. */
	route_changes_register_vrf(&zebra, UINT32_MAX - 1);
	route_changes_record(&zebra, UINT32_MAX - 1, AF_INET6, RC_FPM_ADD);
	free_slots = MAX_TRACKED_VRFS - zebra.tracked_vrf_count;
	for (vrf = first_vrf; vrf < first_vrf + free_slots; vrf++)
		route_changes_register_vrf(&zebra, vrf);
	snapshot = route_changes_snapshot(&zebra);
	assert(!strcmp(json_object_get_string(field(snapshot, "coverage")), "Complete"));
	assert(!has_field(snapshot, "reasons"));
	assert(json_object_array_length(field(snapshot, "rows")) == existing_rows + 1);
	json_object_put(snapshot);

	route_changes_register_vrf(&zebra, vrf);
	route_changes_record(&zebra, vrf, AF_INET, RC_FPM_ADD);
	snapshot = route_changes_snapshot(&zebra);
	assert(!strcmp(json_object_get_string(field(snapshot, "coverage")), "Partial"));
	assert(!strcmp(json_object_get_string(json_object_array_get_idx(
			       field(snapshot, "reasons"), 0)), "VRF limit reached"));
	assert(json_object_array_length(field(snapshot, "rows")) == existing_rows + 1);
	json_object_put(snapshot);

	route_changes_forget_vrf(&zebra, first_vrf);
	route_changes_register_vrf(&zebra, vrf);
	route_changes_record(&zebra, vrf, AF_INET, RC_FPM_ADD);
	snapshot = route_changes_snapshot(&zebra);
	assert(json_object_array_length(field(snapshot, "rows")) == existing_rows + 2);
	json_object_put(snapshot);

	route_changes_set_fpm_available(&zebra, false);
	snapshot = route_changes_snapshot(&zebra);
	assert(!strcmp(json_object_get_string(field(snapshot, "status")), "Unavailable"));
	json_object_put(snapshot);
	route_changes_set_fpm_available(&zebra, true);
	route_changes_clear(&zebra);
	snapshot = route_changes_snapshot(&zebra);
	assert(route_changes_enabled(&zebra));
	assert(!strcmp(json_object_get_string(field(snapshot, "coverage")), "Partial"));
	assert(!json_object_array_length(field(snapshot, "rows")));
	json_object_put(snapshot);

	route_changes_record(&zebra, 101, AF_INET6, RC_FPM_ADD);
	snapshot = route_changes_snapshot(&zebra);
	row = find_row(snapshot, "ipv6");
	assert(row);
	assert(json_object_get_int64(field(field(row, "counters"), "add")) == 1);
	assert(json_object_get_int64(field(field(row, "counters"), "delete")) == 0);
	json_object_put(snapshot);

	route_changes_unset(&zebra);
	route_changes_unset(&zebra);
	/* A worker passed the enqueue-side check before disable removed the VRF. */
	route_changes_record(&zebra, 101, AF_INET6, RC_FPM_DELETE);
	assert(!zebra.unscoped_events);
	assert(!route_changes_enabled(&zebra));
	assert(CHECK_FLAG(zebra.flags, ROUTE_CHANGES_FPM_AVAILABLE));
	assert(!CHECK_FLAG(zebra.flags, ROUTE_CHANGES_VRF_LIMIT_REACHED));
	assert(zebra.tracked_vrf_count == 0);
	assert(!timerisset(&zebra.since));

	/* Deleting the first member of a cluster at the end of the array must
	 * preserve the members on the other side of slot zero. */
	route_changes_set(&zebra);
	route_changes_register_vrf(&zebra, end);
	route_changes_register_vrf(&zebra, end + MAX_TRACKED_VRFS);
	route_changes_register_vrf(&zebra, end + 2 * MAX_TRACKED_VRFS);
	route_changes_forget_vrf(&zebra, end);
	route_changes_forget_vrf(&zebra, end); /* already absent */
	for (vrf = 0; vrf < MAX_TRACKED_VRFS; ++vrf) {
		route_changes_register_vrf(&zebra, 4 * MAX_TRACKED_VRFS + vrf);
		route_changes_forget_vrf(&zebra, 4 * MAX_TRACKED_VRFS + vrf);
	}
	route_changes_record(&zebra, end, AF_INET, RC_FPM_ADD);
	route_changes_record(&zebra, end + MAX_TRACKED_VRFS, AF_INET, RC_FPM_ADD);
	route_changes_record(&zebra, end + 2 * MAX_TRACKED_VRFS, AF_INET6, RC_FPM_DELETE);
	assert(zebra.unscoped_events == 1);
	snapshot = route_changes_snapshot(&zebra);
	assert(!strcmp(json_object_get_string(field(snapshot, "coverage")), "Complete"));
	assert(json_object_array_length(field(snapshot, "rows")) == 2);
	assert(find_counters(snapshot, "add", 1, "delete", 0));
	assert(find_counters(snapshot, "add", 0, "delete", 1));
	json_object_put(snapshot);

	/* FPM replay and the normal worker can update the same VRF at once. */
	route_changes_register_vrf(&zebra, VRF_DEFAULT);
	assert(!pthread_create(&writer, NULL, record_fpm_updates, &zebra));
	record_fpm_updates(&zebra);
	assert(!pthread_join(writer, NULL));

	/* Starting and stopping a second recorder must leave Zebra's counters intact. */
	route_changes_init(&bgpd, "bgpd");
	assert(!route_changes_enabled(&bgpd));
	RB_INSERT(vrf_id_head, &vrfs_by_id, &default_vrf);
	route_changes_set(&bgpd);
	RB_REMOVE(vrf_id_head, &vrfs_by_id, &default_vrf);
	route_changes_record(&bgpd, VRF_DEFAULT, AF_INET, RC_ZAPI_DELETE);
	snapshot = route_changes_snapshot(&bgpd);
	assert(find_counters(snapshot, "delete", 1, "add_or_update", 0));
	json_object_put(snapshot);
	route_changes_fini(&bgpd);

	snapshot = route_changes_snapshot(&zebra);
	assert(find_counters(snapshot, "update", 8192, "add", 0));
	json_object_put(snapshot);
	route_changes_fini(&zebra);

	test_default_vrf_at_capacity();
	test_probe_limit_after_vrf_replacement();
	puts("route change source statistics passed");
	return 0;
}
