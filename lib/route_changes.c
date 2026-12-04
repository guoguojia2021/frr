// SPDX-License-Identifier: GPL-2.0-or-later
/* Aggregate observations at the bgpd-to-Zebra and Zebra-to-FPM boundaries.
 * This recorder reports activity; it does not decide device convergence. */
#include "zebra.h"
#include "route_changes.h"

#include "frr_pthread.h"
#include "json.h"
#include "memory.h"
#include "monotime.h"
#include "vrf.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

DEFINE_MTYPE_STATIC(LIB, ROUTE_CHANGE_VRF, "Route change VRF statistics");
DEFINE_MTYPE_STATIC(LIB, ROUTE_CHANGE_SNAPSHOT, "Route change snapshot");

static const struct route_change_event_description descriptions[RC_EVENT_END] = {
	[RC_ZAPI_ADD] = {"add_or_update", "ZAPI route add or update submitted", true},
	[RC_ZAPI_DELETE] = {"delete", "ZAPI route delete submitted", true},
	[RC_ZAPI_FAILED] = {"failed", "ZAPI route submission failed", false},
	[RC_FPM_ADD] = {"add", "FPM route add queued", true},
	[RC_FPM_UPDATE] = {"update", "FPM route update queued", true},
	[RC_FPM_DELETE] = {"delete", "FPM route delete queued", true},
};

/* The state starts zeroed. The registered FRR name lives as long as the daemon. */
void route_changes_init(struct route_changes_state *state, const char *daemon_name)
{
	state->daemon_name = daemon_name;
	pthread_mutex_init(&state->lock, NULL);
}

void route_changes_fini(struct route_changes_state *state)
{
	route_changes_unset(state);
	pthread_mutex_destroy(&state->lock);
}

void route_changes_set_fpm_available(struct route_changes_state *state, bool available)
{
	COND_FLAG(state->flags, ROUTE_CHANGES_FPM_AVAILABLE, available);
}

/* Return the matching slot or the first empty slot within the probe limit. */
static size_t find_vrf_bucket(const struct route_changes_state *state, uint32_t vrf_id,
			      size_t max_distance)
{
	size_t start = vrf_id % MAX_TRACKED_VRFS;
	size_t n;
	size_t bucket;
	struct route_change_vrf_stats *stats;

	for (n = 0; n <= max_distance; n++) {
		bucket = (start + n) % MAX_TRACKED_VRFS;
		stats = state->vrf_stats_table[bucket];
		if (!stats || stats->vrf_id == vrf_id)
			return bucket;
	}
	return MAX_TRACKED_VRFS;
}

static struct route_change_vrf_stats *
route_change_vrf_stats_lookup(const struct route_changes_state *state, uint32_t vrf_id)
{
	size_t bucket = find_vrf_bucket(state, vrf_id, state->max_vrf_probe_distance);

	return bucket == MAX_TRACKED_VRFS ? NULL : state->vrf_stats_table[bucket];
}

static size_t probe_distance(size_t bucket, size_t home)
{
	return (bucket + MAX_TRACKED_VRFS - home) % MAX_TRACKED_VRFS;
}

static void register_vrf_locked(struct route_changes_state *state, uint32_t vrf_id)
{
	struct route_change_vrf_stats *stats;
	size_t bucket, distance;
	size_t search_limit = MAX_TRACKED_VRFS - 1;

	if (vrf_id == VRF_UNKNOWN)
		return;

	if (state->tracked_vrf_count == MAX_TRACKED_VRFS)
		search_limit = state->max_vrf_probe_distance;
	bucket = find_vrf_bucket(state, vrf_id, search_limit);
	if (bucket == MAX_TRACKED_VRFS) {
		SET_FLAG(state->flags, ROUTE_CHANGES_VRF_LIMIT_REACHED);
		return;
	}
	if (state->vrf_stats_table[bucket])
		return;
	stats = XCALLOC(MTYPE_ROUTE_CHANGE_VRF, sizeof(*stats));
	stats->vrf_id = vrf_id;
	state->vrf_stats_table[bucket] = stats;
	state->tracked_vrf_count++;
	distance = probe_distance(bucket, vrf_id % MAX_TRACKED_VRFS);
	if (distance > state->max_vrf_probe_distance)
		state->max_vrf_probe_distance = distance;
}

static void register_active_vrfs_locked(struct route_changes_state *state, uint32_t removed)
{
	struct vrf *vrf;

	vrf = vrf_lookup_by_id(VRF_DEFAULT);
	if (removed != VRF_DEFAULT && vrf_is_enabled(vrf))
		register_vrf_locked(state, VRF_DEFAULT);
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		if (state->tracked_vrf_count == MAX_TRACKED_VRFS &&
		    CHECK_FLAG(state->flags, ROUTE_CHANGES_VRF_LIMIT_REACHED))
			break;
		if (vrf->vrf_id != VRF_DEFAULT && vrf->vrf_id != removed && vrf_is_enabled(vrf))
			register_vrf_locked(state, vrf->vrf_id);
	}
}

/* VTY and VRF lifecycle callbacks run on the main thread. */
void route_changes_set(struct route_changes_state *state)
{
	if (route_changes_enabled(state))
		return;

	frr_mutex_lock_autounlock(&state->lock);
	register_active_vrfs_locked(state, VRF_UNKNOWN);
	monotime(&state->since);
	atomic_store_explicit(&state->enabled, true, memory_order_relaxed);
}

void route_changes_unset(struct route_changes_state *state)
{
	size_t i;

	if (!route_changes_enabled(state))
		return;

	atomic_store_explicit(&state->enabled, false, memory_order_relaxed);
	frr_mutex_lock_autounlock(&state->lock);
	UNSET_FLAG(state->flags, ROUTE_CHANGES_VRF_LIMIT_REACHED);
	for (i = 0; i < MAX_TRACKED_VRFS; i++)
		XFREE(MTYPE_ROUTE_CHANGE_VRF, state->vrf_stats_table[i]);

	state->tracked_vrf_count = 0;
	state->max_vrf_probe_distance = 0;
	state->unscoped_events = 0;
	state->unscoped_last = (struct timeval){0};
	state->since = (struct timeval){0};
}

void route_changes_clear(struct route_changes_state *state)
{
	struct route_change_vrf_stats *stats;
	size_t i;

	frr_mutex_lock_autounlock(&state->lock);
	for (i = 0; i < MAX_TRACKED_VRFS; i++) {
		stats = state->vrf_stats_table[i];
		if (stats)
			memset(stats->af, 0, sizeof(stats->af));
	}
	state->unscoped_events = 0;
	state->unscoped_last = (struct timeval){0};
	if (state->tracked_vrf_count < MAX_TRACKED_VRFS)
		UNSET_FLAG(state->flags, ROUTE_CHANGES_VRF_LIMIT_REACHED);
	monotime(&state->since);
}

void route_changes_register_vrf(struct route_changes_state *state, uint32_t vrf_id)
{
	if (!route_changes_enabled(state))
		return;

	frr_mutex_lock_autounlock(&state->lock);
	register_vrf_locked(state, vrf_id);
}

void route_changes_forget_vrf(struct route_changes_state *state, uint32_t vrf_id)
{
	struct route_change_vrf_stats **table = state->vrf_stats_table;
	size_t hole, scan, home, n;
	size_t max_distance;
	bool recalculate;

	if (!route_changes_enabled(state) || vrf_id == VRF_UNKNOWN)
		return;

	frr_mutex_lock_autounlock(&state->lock);
	max_distance = state->max_vrf_probe_distance;
	hole = find_vrf_bucket(state, vrf_id, max_distance);
	if (hole == MAX_TRACKED_VRFS || !table[hole])
		return;
	recalculate = probe_distance(hole, vrf_id % MAX_TRACKED_VRFS) == max_distance;
	XFREE(MTYPE_ROUTE_CHANGE_VRF, table[hole]);
	state->tracked_vrf_count--;

	/* Close the gap only for IDs whose probe passed through it. This keeps
	 * misses short after VRF churn, including clusters wrapping past slot 0. */
	scan = hole;
	for (n = 1; max_distance && n < MAX_TRACKED_VRFS; n++) {
		scan = (scan + 1) % MAX_TRACKED_VRFS;
		if (!table[scan])
			break;
		home = table[scan]->vrf_id % MAX_TRACKED_VRFS;
		if (probe_distance(hole, home) < probe_distance(scan, home)) {
			if (probe_distance(scan, home) == max_distance)
				recalculate = true;
			table[hole] = table[scan];
			table[scan] = NULL;
			hole = scan;
		}
	}

	if (max_distance && recalculate) {
		state->max_vrf_probe_distance = 0;
		for (n = 0; n < MAX_TRACKED_VRFS; n++)
			if (table[n])
				state->max_vrf_probe_distance = MAX(state->max_vrf_probe_distance,
						probe_distance(n, table[n]->vrf_id % MAX_TRACKED_VRFS));
	}
	if (state->tracked_vrf_count == MAX_TRACKED_VRFS - 1 &&
	    CHECK_FLAG(state->flags, ROUTE_CHANGES_VRF_LIMIT_REACHED))
		register_active_vrfs_locked(state, vrf_id);
	if (state->tracked_vrf_count < MAX_TRACKED_VRFS)
		UNSET_FLAG(state->flags, ROUTE_CHANGES_VRF_LIMIT_REACHED);
}

static inline void record_event(struct route_changes_state *state, uint32_t vrf_id, int family,
				enum route_change_event event)
{
	struct timeval timestamp;
	struct route_change_vrf_stats *stats;
	struct route_change_af_stats *af_stats;

	monotime(&timestamp);
	stats = route_change_vrf_stats_lookup(state, vrf_id);
	if (!stats) {
		state->unscoped_events++;
		state->unscoped_last = timestamp;
		return;
	}
	af_stats = &stats->af[family == AF_INET6];
	af_stats->counters[event]++;
	if (event <= RC_ZAPI_FAILED) {
		af_stats->operation = event;
		af_stats->last_operation = timestamp;
	}
	if (descriptions[event].updates_route) {
		af_stats->change = event;
		af_stats->last_route_update = timestamp;
	}
}

void route_changes_record(struct route_changes_state *state, uint32_t vrf_id, int family,
			  enum route_change_event event)
{
	if ((family != AF_INET && family != AF_INET6) || event <= RC_NONE || event >= RC_EVENT_END)
		return;

	/* ZAPI submissions and the VRF callbacks run on bgpd's main thread. */
	if (event <= RC_ZAPI_FAILED) {
		record_event(state, vrf_id, family, event);
		return;
	}

	frr_mutex_lock_autounlock(&state->lock);
	if (route_changes_enabled(state))
		record_event(state, vrf_id, family, event);
}

static struct json_object *json_monotime_ms(const struct timeval *timestamp)
{
	if (!timerisset(timestamp))
		return NULL;
	return json_object_new_int64((int64_t)timestamp->tv_sec * 1000 + timestamp->tv_usec / 1000);
}

static struct json_object *json_counter(uint64_t value)
{
#if JSON_C_VERSION_NUM >= 0x000e00
	return json_object_new_uint64(value);
#else
	/* Older json-c has only signed integers. Supply the exact JSON number. */
	char decimal[32];

	if (value <= INT64_MAX)
		return json_object_new_int64((int64_t)value);
	snprintf(decimal, sizeof(decimal), "%" PRIu64, value);
	return json_object_new_double_s((double)value, decimal);
#endif
}

static void json_object_nullable_string_add(struct json_object *object, const char *key,
					    const char *value)
{
	if (value)
		json_object_string_add(object, key, value);
	else
		json_object_object_add(object, key, NULL);
}

static const char *vrf_display_name(uint32_t vrf_id)
{
	struct vrf *vrf;

	if (vrf_id == VRF_DEFAULT)
		return VRF_DEFAULT_NAME;
	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf)
		return NULL;
	return vrf->aliasName[0] ? vrf->aliasName : vrf->name;
}

static struct json_object *source_rows(bool is_bgpd,
				       const struct route_change_vrf_stats *copy, size_t count,
				       bool available)
{
	struct json_object *rows;
	struct json_object *item;
	struct json_object *counters;
	const struct route_change_af_stats *af_stats;
	size_t i;
	unsigned int af, event;
	bool supported;

	rows = json_object_new_array();
	for (i = 0; i < count; i++) {
		for (af = 0; af < 2; af++) {
			af_stats = &copy[i].af[af];
			if (!af_stats->change && !af_stats->operation)
				continue;
			item = json_object_new_object();
			counters = json_object_new_object();
			json_object_nullable_string_add(item, "vrf", vrf_display_name(copy[i].vrf_id));
			json_object_string_add(item, "address_family",
					       af ? "ipv6" : "ipv4");
			json_object_object_add(item, "last_change_at_ms",
					       json_monotime_ms(&af_stats->last_route_update));
			json_object_nullable_string_add(
				item, "last_change",
				af_stats->change
					? descriptions[af_stats->change].label
					: NULL);
			if (is_bgpd) {
				json_object_object_add(item, "last_operation_at_ms",
						       json_monotime_ms(&af_stats->last_operation));
				json_object_string_add(item, "operation",
						       descriptions[af_stats->operation].label);
			}
			for (event = 1; event < RC_EVENT_END; event++) {
				supported = is_bgpd ? event <= RC_ZAPI_FAILED : event >= RC_FPM_ADD;
				if (supported)
					json_object_object_add(
						counters, descriptions[event].counter,
						json_counter(available ? af_stats->counters[event] : 0));
			}
			json_object_object_add(item, "counters", counters);
			json_object_array_add(rows, item);
		}
	}
	return rows;
}

/* Copy under the recorder lock, then format on the VTY thread. */
struct json_object *route_changes_snapshot(struct route_changes_state *state)
{
	struct route_change_vrf_stats *copy = NULL;
	struct json_object *result;
	struct json_object *reasons;
	struct json_object *unattributed;
	struct json_object *item;
	size_t count = 0;
	const size_t tracked_vrf_count = state->tracked_vrf_count;
	size_t i;
	const char *unavailable_reason = NULL;
	uint8_t flags;
	bool limit_reached;
	bool enabled;
	const bool is_bgpd = strmatch(state->daemon_name, "bgpd");
	struct timeval since;
	struct timeval sampled;
	uint64_t dropped;
	struct timeval dropped_last;

	/* Only the main thread registers or forgets VRFs, so the count is stable
	 * while this VTY command allocates outside the FPM worker's lock. */
	if (tracked_vrf_count)
		copy = XMALLOC(MTYPE_ROUTE_CHANGE_SNAPSHOT, tracked_vrf_count * sizeof(*copy));
	{
		frr_mutex_lock_autounlock(&state->lock);

		monotime(&sampled);
		enabled = route_changes_enabled(state);
		flags = state->flags;
		since = state->since;
		dropped = state->unscoped_events;
		dropped_last = state->unscoped_last;
		for (i = 0; i < MAX_TRACKED_VRFS && count < tracked_vrf_count; i++)
			if (state->vrf_stats_table[i])
				copy[count++] = *state->vrf_stats_table[i];
	}

	limit_reached = CHECK_FLAG(flags, ROUTE_CHANGES_VRF_LIMIT_REACHED);
	if (enabled && !is_bgpd && !CHECK_FLAG(flags, ROUTE_CHANGES_FPM_AVAILABLE))
		unavailable_reason = "SONiC FPM provider unavailable";

	result = json_object_new_object();
	json_object_int_add(result, "schema_version", 3);
	json_object_string_add(result, "module", state->daemon_name);
	json_object_object_add(result, "counters_since_ms", json_monotime_ms(&since));
	json_object_object_add(result, "sampled_at_ms", json_monotime_ms(&sampled));
	json_object_string_add(result, "status",
			       !enabled ? "Disabled"
					: unavailable_reason ? "Unavailable" : "Available");
	json_object_string_add(result, "coverage",
			       !enabled ? "Disabled"
			       : unavailable_reason ? "Unavailable"
			       : limit_reached ? "Partial" : "Complete");
	if (unavailable_reason || limit_reached) {
		reasons = json_object_new_array();

		if (unavailable_reason)
			json_array_string_add(reasons, unavailable_reason);
		if (limit_reached)
			json_array_string_add(reasons, "VRF limit reached");
		json_object_object_add(result, "reasons", reasons);
	}
	json_object_object_add(result, "rows",
			       source_rows(is_bgpd, copy, count, !unavailable_reason));
	XFREE(MTYPE_ROUTE_CHANGE_SNAPSHOT, copy);
	unattributed = json_object_new_array();
	if (dropped) {
		item = json_object_new_object();
		json_object_string_add(item, "object_type", "ROUTE_ENTRY");
		json_object_string_add(item, "operation",
				       "Route observation dropped");
		json_object_string_add(item, "result", "vrf_not_registered");
		json_object_object_add(item, "count", json_counter(dropped));
		json_object_object_add(item, "last_operation_at_ms", json_monotime_ms(&dropped_last));
		json_object_array_add(unattributed, item);
	}
	json_object_object_add(result, "unattributed", unattributed);
	return result;
}
