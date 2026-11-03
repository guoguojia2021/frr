// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>

#include "buffer.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "link_state.h"
#include "zclient.h"

static struct ls_node_id node_id(uint8_t id)
{
	struct ls_node_id node = { .origin = ISIS_L2 };

	node.id.iso.sys_id[0] = 0x10;
	node.id.iso.sys_id[2] = 0x01;
	node.id.iso.sys_id[5] = id;
	node.id.iso.level = 2;
	return node;
}

static struct ls_attributes *attributes(struct ls_node_id source, struct ls_node_id destination,
					uint32_t local, uint32_t remote)
{
	struct ls_attributes *attr = XCALLOC(MTYPE_LS_DB, sizeof(*attr));

	attr->adv = source;
	attr->edge_dst = destination;
	attr->standard.local_id = local;
	attr->standard.remote_id = remote;
	attr->flags = LS_ATTR_LOCAL_ID | LS_ATTR_NEIGH_ID;
	admin_group_init(&attr->ext_admin_group);
	return attr;
}

static void assert_endpoints(struct ls_edge *edge, struct ls_node_id source,
			     struct ls_node_id destination)
{
	assert(edge->source);
	assert(edge->destination);
	assert(ls_node_id_same(edge->source->node->adv, source));
	assert(ls_node_id_same(edge->destination->node->adv, destination));
}

static void test_router_scope(void)
{
	struct ls_ted *ted = ls_ted_new(1, "router scope", 0);
	struct ls_node_id a = node_id(1), b = node_id(2);
	struct ls_node_id c = node_id(3), d = node_id(4);
	struct ls_edge *ab = ls_edge_update(ted, attributes(a, b, 1, 2));
	struct ls_edge *cd = ls_edge_update(ted, attributes(c, d, 1, 2));

	assert(ab != cd);
	assert(edges_count(&ted->edges) == 2);
	assert(ls_node_id_same(ab->attributes->adv, a));
	assert(ls_node_id_same(cd->attributes->adv, c));
	ls_edge_update(ted, attributes(b, a, 2, 1));
	ls_edge_update(ted, attributes(d, c, 2, 1));
	assert(edges_count(&ted->edges) == 4);
	assert_endpoints(ab, a, b);
	assert_endpoints(cd, c, d);
	ls_ted_del_all(&ted);
	assert(!ted);
}

static void test_equal_ids(void)
{
	struct ls_node_id a = node_id(1), b = node_id(2);

	for (unsigned int order = 0; order < 2; order++) {
		struct ls_ted *ted = ls_ted_new(1, "equal IDs", 0);
		struct ls_node_id source = order ? b : a;
		struct ls_node_id destination = order ? a : b;
		struct ls_edge *first;
		struct ls_edge *reverse;

		first = ls_edge_add(ted, attributes(source, destination, 3, 3));
		assert(first);
		assert(!first->destination);
		assert(!ls_find_edge_by_destination(ted, first->attributes));
		reverse = ls_edge_update(ted, attributes(destination, source, 3, 3));
		assert(reverse != first);
		assert(edges_count(&ted->edges) == 2);
		assert_endpoints(first, source, destination);
		assert_endpoints(reverse, destination, source);
		ls_ted_del_all(&ted);
	}
}

static void test_parallel_links(void)
{
	struct ls_ted *ted = ls_ted_new(1, "parallel links", 0);
	struct ls_node_id a = node_id(1), b = node_id(2);
	struct ls_edge *first = ls_edge_update(ted, attributes(a, b, 1, 11));
	struct ls_edge *second = ls_edge_update(ted, attributes(a, b, 2, 12));

	ls_edge_update(ted, attributes(b, a, 12, 2));
	ls_edge_update(ted, attributes(b, a, 11, 1));
	assert(first != second);
	assert(edges_count(&ted->edges) == 4);
	assert_endpoints(first, a, b);
	assert_endpoints(second, a, b);
	assert(ls_find_edge_by_destination(ted, first->attributes) !=
	       ls_find_edge_by_destination(ted, second->attributes));
	ls_ted_del_all(&ted);
}

static void test_topology_scope(void)
{
	struct ls_ted *ted = ls_ted_new(1, "topology scope", 0);
	struct ls_node_id a = node_id(1), b = node_id(2);
	struct ls_edge *base = ls_edge_update(ted, attributes(a, b, 1, 2));
	struct ls_attributes *attr = attributes(a, b, 1, 2);
	struct ls_edge *mt;
	struct ls_edge *level;

	attr->mt_id = 2;
	SET_FLAG(attr->flags, LS_ATTR_MT_ID);
	mt = ls_edge_update(ted, attr);
	a.origin = ISIS_L1;
	a.id.iso.level = 1;
	b.origin = ISIS_L1;
	b.id.iso.level = 1;
	level = ls_edge_update(ted, attributes(a, b, 1, 2));
	assert(base != mt);
	assert(base != level);
	assert(edges_count(&ted->edges) == 3);
	assert(edge_cmp(base, mt) != 0);
	assert(edge_cmp(base, level) != 0);
	ls_ted_del_all(&ted);
}

static void test_zero_ids(void)
{
	struct ls_ted *ted = ls_ted_new(1, "zero IDs", 0);
	struct ls_node_id a = node_id(1), b = node_id(2);
	struct ls_edge *ab = ls_edge_update(ted, attributes(a, b, 0, 0));
	struct ls_edge *ba;

	assert(ab);
	assert(!ab->destination);
	ba = ls_edge_update(ted, attributes(b, a, 0, 0));
	assert(ba != ab);
	assert(edges_count(&ted->edges) == 2);
	assert_endpoints(ab, a, b);
	assert_endpoints(ba, b, a);
	ls_ted_del_all(&ted);
}

static void test_missing_identifiers(void)
{
	struct ls_ted *ted = ls_ted_new(1, "missing identifiers", 0);
	struct ls_node_id a = node_id(1), b = node_id(2);
	struct ls_attributes *attr = attributes(a, b, 1, 1);
	struct ls_edge *edge;

	UNSET_FLAG(attr->flags, LS_ATTR_LOCAL_ID | LS_ATTR_NEIGH_ID);
	assert(!ls_find_edge_by_source(ted, attr));
	assert(!ls_edge_add(ted, attr));
	ls_attributes_del(attr);

	attr = attributes(a, b, 1, 1);
	UNSET_FLAG(attr->flags, LS_ATTR_NEIGH_ID);
	edge = ls_edge_add(ted, attr);
	assert(edge);
	assert(!ls_find_edge_by_destination(ted, attr));
	assert(!edge->destination);
	ls_ted_del_all(&ted);

	ted = ls_ted_new(1, "unknown peer", 0);
	attr = attributes(a, b, 3, 3);
	attr->edge_dst.origin = UNKNOWN;
	edge = ls_edge_add(ted, attr);
	assert(edge);
	assert(!ls_find_edge_by_destination(ted, attr));
	assert(!edge->destination);
	ls_ted_del_all(&ted);
}

static void test_stale_reverse(void)
{
	struct ls_ted *ted = ls_ted_new(1, "stale reverse", 0);
	struct ls_node_id a = node_id(1), b = node_id(2), c = node_id(3);
	struct ls_edge *ab = ls_edge_update(ted, attributes(a, b, 1, 2));
	struct ls_edge *ca = ls_edge_update(ted, attributes(c, a, 9, 1));

	assert(!ls_find_edge_by_destination(ted, ca->attributes));
	assert(!ab->destination);
	assert(!ca->destination);
	ls_ted_del_all(&ted);
}

static void test_remote_id_change(void)
{
	struct ls_ted *ted = ls_ted_new(1, "remote ID change", 0);
	struct ls_node_id a = node_id(1), b = node_id(2);
	struct ls_edge *first = ls_edge_update(ted, attributes(a, b, 1, 2));
	struct ls_edge *second;

	ls_edge_update(ted, attributes(b, a, 2, 1));
	assert_endpoints(first, a, b);
	second = ls_edge_update(ted, attributes(a, b, 1, 3));
	assert(first != second);
	assert(edges_count(&ted->edges) == 3);
	assert(!second->destination);
	ls_edge_update(ted, attributes(b, a, 3, 1));
	assert(edges_count(&ted->edges) == 4);
	assert_endpoints(second, a, b);
	assert_endpoints(first, a, b);
	ls_ted_del_all(&ted);
}

static void test_address_priority(void)
{
	struct ls_node_id a = node_id(1), b = node_id(2);

	for (unsigned int ipv6 = 0; ipv6 < 2; ipv6++) {
		struct ls_ted *ted = ls_ted_new(1, "address priority", 0);
		struct ls_attributes *forward = attributes(a, b, 3, 3);
		struct ls_attributes *reverse = attributes(b, a, 3, 3);
		struct ls_edge *ab, *ba;

		if (ipv6) {
			inet_pton(AF_INET6, "2001:db8::1", &forward->standard.local6);
			inet_pton(AF_INET6, "2001:db8::2", &forward->standard.remote6);
			reverse->standard.local6 = forward->standard.remote6;
			reverse->standard.remote6 = forward->standard.local6;
			SET_FLAG(forward->flags, LS_ATTR_LOCAL_ADDR6 | LS_ATTR_NEIGH_ADDR6);
			SET_FLAG(reverse->flags, LS_ATTR_LOCAL_ADDR6 | LS_ATTR_NEIGH_ADDR6);
		} else {
			inet_pton(AF_INET, "192.0.2.1", &forward->standard.local);
			inet_pton(AF_INET, "192.0.2.2", &forward->standard.remote);
			reverse->standard.local = forward->standard.remote;
			reverse->standard.remote = forward->standard.local;
			SET_FLAG(forward->flags, LS_ATTR_LOCAL_ADDR | LS_ATTR_NEIGH_ADDR);
			SET_FLAG(reverse->flags, LS_ATTR_LOCAL_ADDR | LS_ATTR_NEIGH_ADDR);
		}
		ab = ls_edge_add(ted, forward);
		ba = ls_edge_add(ted, reverse);
		assert(ab->key.family == AF_UNSPEC);
		assert(ba->key.family == AF_UNSPEC);
		assert_endpoints(ab, a, b);
		assert_endpoints(ba, b, a);
		ls_ted_del_all(&ted);
	}
}

static void test_node_only(void)
{
	struct ls_ted *ted = ls_ted_new(1, "node only", 0);
	struct ls_node_id a = node_id(1), b = node_id(2);
	struct ls_attributes *forward = attributes(a, b, 0, 0);
	struct ls_attributes *reverse = attributes(b, a, 0, 0);
	struct ls_edge *ab, *ba;

	forward->flags = reverse->flags = 0;
	forward->node_only = reverse->node_only = true;
	forward->src_node_key = reverse->dst_node_key = 1;
	forward->dst_node_key = reverse->src_node_key = 2;
	ab = ls_edge_add(ted, forward);
	ba = ls_edge_add(ted, reverse);
	assert(ab->key.family == AF_KEY_NODE);
	assert(ab->key.link_id == ((UINT64_C(1) << 32) | 2));
	assert_endpoints(ab, a, b);
	assert_endpoints(ba, b, a);
	ls_ted_del_all(&ted);
}

static void test_non_isis(void)
{
	struct ls_ted *ted = ls_ted_new(1, "non IS-IS", 0);
	struct ls_node_id a = { .origin = OSPFv2 }, b = { .origin = OSPFv2 };
	struct ls_edge *ab, *ba;

	inet_pton(AF_INET, "192.0.2.1", &a.id.ip.addr);
	inet_pton(AF_INET, "192.0.2.2", &b.id.ip.addr);
	ab = ls_edge_add(ted, attributes(a, b, 4, 6));
	ba = ls_edge_add(ted, attributes(b, a, 6, 4));
	assert(ab->key.family == AF_LOCAL);
	assert(ab->key.link_id == ((UINT64_C(4) << 32) | 6));
	assert(ba->key.link_id == ((UINT64_C(6) << 32) | 4));
	assert(ab->source->node->adv.id.ip.addr.s_addr == a.id.ip.addr.s_addr);
	assert(ab->destination->node->adv.id.ip.addr.s_addr == b.id.ip.addr.s_addr);
	assert(ls_find_edge_by_destination(ted, ab->attributes) == ba);
	ls_ted_del_all(&ted);
}

static struct ls_message *roundtrip(struct ls_edge *edge, uint8_t event)
{
	struct zclient client = { 0 };
	struct ls_message message, *parsed;
	struct stream *input = stream_new(8192);
	struct zapi_opaque_msg opaque;
	uint16_t size, command;
	uint8_t marker, version;
	vrf_id_t vrf;
	int sockets[2];

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
	client.sock = sockets[0];
	client.obuf = stream_new(8192);
	client.wb = buffer_new(4096);
	ls_edge2msg(&message, edge);
	message.event = event;
	assert(ls_send_msg(&client, &message, NULL) == ZCLIENT_SEND_SUCCESS);
	assert(zclient_read_header(input, sockets[1], &size, &marker, &version, &vrf, &command) ==
	       0);
	assert(command == ZEBRA_OPAQUE_MESSAGE);
	assert(zclient_opaque_decode(input, &opaque) == 0);
	assert(opaque.type == LINK_STATE_UPDATE);
	parsed = ls_parse_msg(input);
	assert(parsed);
	assert(parsed->event == event);
	assert(parsed->type == LS_MSG_TYPE_ATTRIBUTES);
	assert(ls_node_id_same(parsed->remote_id, message.remote_id));
	assert(ls_node_id_same(parsed->data.attr->adv, edge->attributes->adv));
	assert(parsed->data.attr->standard.local_id == edge->attributes->standard.local_id);
	assert(parsed->data.attr->standard.remote_id == edge->attributes->standard.remote_id);
	buffer_free(client.wb);
	stream_free(client.obuf);
	stream_free(input);
	close(sockets[0]);
	close(sockets[1]);
	return parsed;
}

static void test_message_import(void)
{
	struct ls_ted *source = ls_ted_new(1, "source", 0);
	struct ls_ted *target = ls_ted_new(2, "target", 0);
	struct ls_node_id a = node_id(1), b = node_id(2);
	struct ls_edge *ab = ls_edge_update(source, attributes(a, b, 1, 2));
	struct ls_edge *ba = ls_edge_update(source, attributes(b, a, 2, 1));
	struct ls_edge *changed, *changed_reverse;
	struct ls_edge *imported, *reverse;
	struct ls_message *msg;

	msg = roundtrip(ab, LS_MSG_EVENT_ADD);
	imported = ls_msg2edge(target, msg, false);
	ls_delete_msg(msg);
	assert(imported);
	assert(ls_node_id_same(imported->attributes->edge_dst, b));
	msg = roundtrip(ba, LS_MSG_EVENT_SYNC);
	reverse = ls_msg2edge(target, msg, false);
	ls_delete_msg(msg);
	assert_endpoints(imported, a, b);
	assert_endpoints(reverse, b, a);

	changed = ls_edge_update(source, attributes(a, b, 1, 3));
	assert(changed != ab);
	msg = roundtrip(changed, LS_MSG_EVENT_ADD);
	changed = ls_msg2edge(target, msg, false);
	ls_delete_msg(msg);
	assert(changed);
	assert(edges_count(&target->edges) == 3);
	assert(!changed->destination);
	changed_reverse = ls_edge_update(source, attributes(b, a, 3, 1));
	msg = roundtrip(changed_reverse, LS_MSG_EVENT_SYNC);
	changed_reverse = ls_msg2edge(target, msg, false);
	ls_delete_msg(msg);
	assert_endpoints(changed, a, b);
	assert_endpoints(changed_reverse, b, a);

	msg = roundtrip(changed, LS_MSG_EVENT_DELETE);
	assert(!ls_msg2edge(target, msg, true));
	ls_delete_msg(msg);
	assert(edges_count(&target->edges) == 3);
	ls_ted_del_all(&target);
	ls_ted_del_all(&source);
}

int main(int argc, char **argv)
{
	const struct {
		const char *name;
		void (*run)(void);
	} tests[] = {
		{ "router scope", test_router_scope },
		{ "equal IDs", test_equal_ids },
		{ "parallel links", test_parallel_links },
		{ "topology scope", test_topology_scope },
		{ "zero IDs", test_zero_ids },
		{ "missing identifiers", test_missing_identifiers },
		{ "stale reverse", test_stale_reverse },
		{ "remote ID change", test_remote_id_change },
		{ "address priority", test_address_priority },
		{ "node only", test_node_only },
		{ "non IS-IS", test_non_isis },
		{ "message import", test_message_import },
	};

	bool matched = false;

	for (size_t i = 0; i < array_size(tests); i++) {
		if (argc > 1 && strcmp(argv[1], tests[i].name))
			continue;
		matched = true;
		tests[i].run();
		printf("%s: OK\n", tests[i].name);
	}
	return matched ? 0 : 1;
}
