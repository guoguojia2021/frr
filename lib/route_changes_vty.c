// SPDX-License-Identifier: GPL-2.0-or-later
#include "zebra.h"
#include "command.h"
#include "json.h"
#include "route_changes.h"
#include "vty.h"

/* VTY handlers share the state owned by this daemon. */
static struct route_changes_state *vty_state;

DEFUN(show_route_changes_source, show_route_changes_source_cmd,
      "show route-changes source json",
      SHOW_STR "Route change observations\n" "Local daemon source\n" JSON_STR)
{
	return vty_json(vty, route_changes_snapshot(vty_state));
}

DEFUN_HIDDEN(route_changes_control, route_changes_control_cmd,
	     "route-changes control <enable|disable|clear>",
	     "Route change observations\n"
	     "Control the local recorder\n"
	     "Enable collection\n"
	     "Disable collection\n"
	     "Clear recorded counters and timestamps\n")
{
	const char *operation = argv[argc - 1]->text;
	struct json_object *result;

	if (strmatch(operation, "enable"))
		route_changes_set(vty_state);
	else if (strmatch(operation, "disable"))
		route_changes_unset(vty_state);
	else
		route_changes_clear(vty_state);

	result = json_object_new_object();
	json_object_boolean_add(result, "enabled", route_changes_enabled(vty_state));
	return vty_json(vty, result);
}

void route_changes_vty_init(struct route_changes_state *state, const char *daemon_name)
{
	route_changes_init(state, daemon_name);
	vty_state = state;
	install_element(VIEW_NODE, &show_route_changes_source_cmd);
	install_element(ENABLE_NODE, &route_changes_control_cmd);
}
