// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_ROUTE_CHANGES_H
#define FRR_ROUTE_CHANGES_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/time.h>

#include "frratomic.h"

struct json_object;

enum route_change_event {
	RC_NONE,
	RC_ZAPI_ADD, RC_ZAPI_DELETE, RC_ZAPI_FAILED,
	RC_FPM_ADD, RC_FPM_UPDATE, RC_FPM_DELETE,
	RC_EVENT_END
};

struct route_change_event_description {
	const char *counter;
	const char *label;
	bool updates_route;
};

struct route_change_af_stats {
	uint64_t counters[RC_EVENT_END];
	struct timeval last_operation;
	struct timeval last_route_update;
	enum route_change_event operation;
	enum route_change_event change;
};

struct route_change_vrf_stats {
	uint32_t vrf_id;
	struct route_change_af_stats af[2];
};

/* Per-daemon statistics capacity, including the default VRF. */
#define MAX_TRACKED_VRFS 4096

struct route_changes_state {
	pthread_mutex_t lock; /* Serializes FPM writers with snapshots and VRF changes. */
	const char *daemon_name;
	struct timeval since;
	atomic_bool enabled;
	uint8_t flags; /* Main thread only. */
#define ROUTE_CHANGES_FPM_AVAILABLE	(1U << 0)
#define ROUTE_CHANGES_VRF_LIMIT_REACHED	(1U << 1)

	struct route_change_vrf_stats *vrf_stats_table[MAX_TRACKED_VRFS];
	size_t tracked_vrf_count;
	size_t max_vrf_probe_distance; /* Longest probe among currently registered VRFs. */

	uint64_t unscoped_events;
	struct timeval unscoped_last;
};

static inline bool route_changes_enabled(const struct route_changes_state *state)
{
	return atomic_load_explicit(&state->enabled, memory_order_relaxed);
}

void route_changes_init(struct route_changes_state *state, const char *daemon_name);
void route_changes_fini(struct route_changes_state *state);
void route_changes_vty_init(struct route_changes_state *state, const char *daemon_name);
void route_changes_set(struct route_changes_state *state);
void route_changes_unset(struct route_changes_state *state);
void route_changes_clear(struct route_changes_state *state);
void route_changes_set_fpm_available(struct route_changes_state *state, bool available);
void route_changes_register_vrf(struct route_changes_state *state, uint32_t vrf_id);
void route_changes_forget_vrf(struct route_changes_state *state, uint32_t vrf_id);
/* Callers check route_changes_enabled() before extracting route fields.
 * The FPM worker rechecks it under the lock that protects the VRF table. */
void route_changes_record(struct route_changes_state *state, uint32_t vrf_id, int family,
			  enum route_change_event event);
struct json_object *route_changes_snapshot(struct route_changes_state *state);

#endif /* FRR_ROUTE_CHANGES_H */
