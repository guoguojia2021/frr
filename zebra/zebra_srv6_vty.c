// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra SRv6 VTY functions
 * Copyright (C) 2020  Hiroki Shirokura, LINE Corporation
 */

#include <zebra.h>

#include "memory.h"
#include "if.h"
#include "prefix.h"
#include "command.h"
#include "table.h"
#include "rib.h"
#include "nexthop.h"
#include "vrf.h"
#include "srv6.h"
#include "lib/json.h"
#include "lib/termtable.h"

#include "zebra/zserv.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_srv6.h"
#include "zebra/zebra_srv6_opcode.h"
#include "zebra/zebra_srv6_vty.h"
#include "zebra/zebra_srte.h"
#include "zebra/zebra_rnh.h"
#include "zebra/redistribute.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_dplane.h"

#include "zebra/zebra_srv6_vty_clippy.c"

static int zebra_sr_config(struct vty *vty);

static struct cmd_node sr_node = {
	.name = "sr",
	.node = SEGMENT_ROUTING_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-sr)# ",
	.config_write = zebra_sr_config,
};

static struct cmd_node srv6_node = {
	.name = "srv6",
	.node = SRV6_NODE,
	.parent_node = SEGMENT_ROUTING_NODE,
	.prompt = "%s(config-srv6)# ",

};

static struct cmd_node srv6_locs_node = {
	.name = "srv6-locators",
	.node = SRV6_LOCS_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-locators)# ",
};

static struct cmd_node srv6_loc_node = {
	.name = "srv6-locator",
	.node = SRV6_LOC_NODE,
	.parent_node = SRV6_LOCS_NODE,
	.prompt = "%s(config-srv6-locator)# "
};

static struct cmd_node srv6_encap_node = {
	.name = "srv6-encap",
	.node = SRV6_ENCAP_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-encap)# "
};

static struct cmd_node srv6_sid_formats_node = {
	.name = "srv6-formats",
	.node = SRV6_SID_FORMATS_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-formats)# ",
};

static struct cmd_node srv6_sid_format_usid_f3216_node = {
	.name = "srv6-format-usid-f3216",
	.node = SRV6_SID_FORMAT_USID_F3216_NODE,
	.parent_node = SRV6_SID_FORMATS_NODE,
	.prompt = "%s(config-srv6-format)# "
};

static struct cmd_node srv6_sid_format_uncompressed_f4024_node = {
	.name = "srv6-format-uncompressed-f4024",
	.node = SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE,
	.parent_node = SRV6_SID_FORMATS_NODE,
	.prompt = "%s(config-srv6-format)# "
};

DEFPY (show_srv6_manager,
       show_srv6_manager_cmd,
       "show segment-routing srv6 manager [json]",
       SHOW_STR
       "Segment Routing\n"
       "Segment Routing SRv6\n"
       "Verify SRv6 Manager\n"
       JSON_STR)
{
	const bool uj = use_json(argc, argv);
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();
	json_object *json = NULL;
	json_object *json_parameters = NULL;
	json_object *json_encapsulation = NULL;
	json_object *json_source_address = NULL;

	if (uj) {
		json = json_object_new_object();
		json_parameters = json_object_new_object();
		json_object_object_add(json, "parameters", json_parameters);
		json_encapsulation = json_object_new_object();
		json_object_object_add(json_parameters, "encapsulation",
				       json_encapsulation);
		json_source_address = json_object_new_object();
		json_object_object_add(json_encapsulation, "sourceAddress",
				       json_source_address);
		json_object_string_addf(json_source_address, "configured",
					"%pI6", &srv6->encap_src_addr);
		vty_json(vty, json);
	} else {
		vty_out(vty, "Parameters:\n");
		vty_out(vty, "  Encapsulation:\n");
		vty_out(vty, "    Source Address:\n");
		vty_out(vty, "      Configured: %pI6\n", &srv6->encap_src_addr);
	}

	return CMD_SUCCESS;
}

const char *policystatus2str(enum zebra_sr_policy_status status,
			     struct zebra_sr_policy_show_para *para)
{
	switch (status) {
	case ZEBRA_SR_POLICY_UP:
		para->active_count++;
		return "Active";
	case ZEBRA_SR_POLICY_DOWN:
		para->inactive_count++;
		return "Inactive";
	case ZEBRA_SR_POLICY_INIT:
		para->init_count++;
		return "Init";
	default:
		break;
	}
	return NULL;
}

static int zebra_show_sr_policy_walk(struct hash_bucket *hb, void *arg)
{
	struct zebra_sr_policy *policy;
	struct route_node *rn;
	struct ttable *tt;
	struct zebra_sr_policy_show_para *para = arg;
	struct srte_table_key *srte_key_table = hb->data;

	if (!srte_key_table || !srte_key_table->table)
		return 0;

	tt = para->tt;

	for (rn = route_top(srte_key_table->table); rn; rn = route_next(rn)) {
		char endpoint[60];
		char binding_sid[INET6_ADDRSTRLEN] = "-";
		char segmentlist_old[4096];
		char segmentlist[4096];
		int off;

		policy = rn->info;
		if (!policy)
			continue;

		if (!ipaddr_is_zero(&policy->binding_v6_sid.sid_v6))
			ipaddr2str(&policy->binding_v6_sid.sid_v6, binding_sid,
				   sizeof(binding_sid));

		off = snprintf(segmentlist_old, sizeof(segmentlist_old), "[");
		for (uint32_t i = 0;
		     i < policy->srv6_segment_list.path_num_old
		     && off < (int)sizeof(segmentlist_old) - 2;
		     i++) {
			const char *type =
				CHECK_FLAG(policy->srv6_segment_list.sidlists_old[i].flags,
					   SRV6_SID_LIST_BACKUP) ? "B" : "M";
			off += snprintf(segmentlist_old + off,
					sizeof(segmentlist_old) - off,
					"(%s-%u-%s)",
					policy->srv6_segment_list.sidlists_old[i].sidlist_name,
					policy->srv6_segment_list.sidlists_old[i].my_discriminator,
					type);
		}
		snprintf(segmentlist_old + off, sizeof(segmentlist_old) - off, "]");

		off = snprintf(segmentlist, sizeof(segmentlist), "[");
		for (uint32_t i = 0;
		     i < policy->srv6_segment_list.path_num
		     && off < (int)sizeof(segmentlist) - 2;
		     i++) {
			const char *type =
				CHECK_FLAG(policy->srv6_segment_list.sidlists[i].flags,
					   SRV6_SID_LIST_BACKUP) ? "B" : "M";
			off += snprintf(segmentlist + off,
					sizeof(segmentlist) - off,
					"(%s-%u-%s)",
					policy->srv6_segment_list.sidlists[i].sidlist_name,
					policy->srv6_segment_list.sidlists[i].my_discriminator,
					type);
		}
		snprintf(segmentlist + off, sizeof(segmentlist) - off, "]");
		inet_ntop(rn->p.family, &rn->p.u.prefix, endpoint, 60);

		ttable_add_row(tt, "%s|%u|%s|%s|%s|%s|%s", endpoint,
			       policy->color, policy->name, binding_sid,
			       policystatus2str(policy->status, para),
			       segmentlist_old, segmentlist);
	}

	return 0;
}

DEFUN (show_srv6_tunnel,
       show_srv6_tunnel_cmd,
       "show sr-te tunnel",
       SHOW_STR
       "SR-TE info\n"
       "Tunnel info\n")
{
	struct ttable *tt;
	char *table;
	struct zebra_sr_policy_show_para para = {0};

	/* Prepare table. */
	tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
	ttable_add_row(tt, "Endpoint|Color|Name|BSID|Status|SegmentList_old|SegmentList");
	tt->style.cell.rpad = 2;
	tt->style.corner = '+';
	ttable_restyle(tt);
	ttable_rowseps(tt, 0, BOTTOM, true, '-');
	para.vty = vty;
	para.tt = tt;

	hash_walk(srte_table_hash, zebra_show_sr_policy_walk, &para);

	/* Dump the generated table. */
	table = ttable_dump(tt, "\n");
	vty_out(vty, "%s\n", table);

	vty_out(vty,
		"Init count :%d    Active count :%d    Inactive count :%d\n",
		para.init_count, para.active_count, para.inactive_count);

	XFREE(MTYPE_TMP_TTABLE, table);

	ttable_del(tt);

	return CMD_SUCCESS;
}

DEFUN (show_srv6_sidlist,
       show_srv6_sidlist_cmd,
       "show sr-te sidlist",
       SHOW_STR
       "SR-TE info\n"
       "SID list info\n")
{
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();
	struct zebra_srv6_sidlist *sid_list;
	struct listnode *node;
	char sid_str[IPADDR_STRING_SIZE];

	if (list_isempty(srv6->sidlists)) {
		vty_out(vty, "No SRv6 SID lists configured\n");
		return CMD_SUCCESS;
	}

	vty_out(vty, "%-40s %s\n", "Sidlist Name", "Segment Count");
	vty_out(vty, "%-40s %s\n", "--------------------", "--------------");

	for (ALL_LIST_ELEMENTS_RO(srv6->sidlists, node, sid_list)) {
		vty_out(vty, "%-40s %u\n", sid_list->sidlist_name_,
			sid_list->segment_count_);

		vty_out(vty, "  %-8s %s\n", "Index", "SID Value");
		for (uint32_t i = 0; i < sid_list->segment_count_; i++) {
			ipaddr2str(&sid_list->segments_[i].srv6_sid_value_,
				   sid_str, sizeof(sid_str));
			vty_out(vty, "  %-8u %s\n",
				sid_list->segments_[i].index_, sid_str);
		}
		vty_out(vty, "\n");
	}

	return CMD_SUCCESS;
}

static const char *sr_policy_status_short(enum zebra_sr_policy_status status)
{
	switch (status) {
	case ZEBRA_SR_POLICY_UP:
		return "up";
	case ZEBRA_SR_POLICY_DOWN:
		return "down";
	case ZEBRA_SR_POLICY_INIT:
		return "init";
	default:
		return "unknown";
	}
}

static void show_sr_policy_rnh(struct vty *vty,
			       struct zebra_sr_policy *policy,
			       struct rnh *rnh, bool backup)
{
	char rnh_prefix[PREFIX_STRLEN];
	char endpoint[PREFIX_STRLEN];
	uint32_t color = backup ? rnh->srte_backup_color : rnh->srte_color;
	uint8_t color_flag = backup ? rnh->srte_backup_color_flag
				    : rnh->srte_color_flag;
	enum zebra_sr_policy_status status =
		backup ? rnh->backup_srp_status : rnh->srp_status;

	prefix2str(&policy->node->p, endpoint, sizeof(endpoint));
	prefix2str(&rnh->node->p, rnh_prefix, sizeof(rnh_prefix));

	vty_out(vty, "%-40s|%-8u|%-8s|%-40s|%-8u|%-4u|%-8s\n",
		endpoint, policy->color,
		backup ? "backup" : "primary",
		rnh_prefix, color, color_flag,
		sr_policy_status_short(status));
}

static int zebra_show_sr_policy_nht_walk(struct hash_bucket *hb, void *arg)
{
	struct zebra_sr_policy_show_para *para = arg;
	struct srte_table_key *srte_key_table = hb->data;
	struct route_node *rn;
	struct rnh *rnh;

	if (!srte_key_table || !srte_key_table->table)
		return 0;

	for (rn = route_top(srte_key_table->table); rn; rn = route_next(rn)) {
		struct zebra_sr_policy *policy = rn->info;

		if (!policy)
			continue;

		frr_each(rnh_srte_list, &policy->nht, rnh)
			show_sr_policy_rnh(para->vty, policy, rnh, false);

		frr_each(rnh_backup_srte_list, &policy->backup_nht, rnh)
			show_sr_policy_rnh(para->vty, policy, rnh, true);
	}

	return 0;
}

DEFUN (show_srv6_tunnel_nht,
       show_srv6_tunnel_nht_cmd,
       "show sr-te tunnel nexthop-tracking",
       SHOW_STR
       "SR-TE info\n"
       "Tunnel info\n"
       "Nexthop tracking entries\n")
{
	struct zebra_sr_policy_show_para para = {0};

	para.vty = vty;
	vty_out(vty,
		"%-40s|%-8s|%-8s|%-40s|%-8s|%-4s|%-8s\n",
		"Endpoint", "Color", "Type", "RNH-Prefix", "Color",
		"Flag", "Status");

	hash_walk(srte_table_hash, zebra_show_sr_policy_nht_walk, &para);

	return CMD_SUCCESS;
}

DEFUN (show_srv6_locator,
       show_srv6_locator_cmd,
       "show segment-routing srv6 locator [json]",
       SHOW_STR
       "Segment Routing\n"
       "Segment Routing SRv6\n"
       "Locator Information\n"
       JSON_STR)
{
	const bool uj = use_json(argc, argv);
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();
	struct srv6_locator *locator;
	struct listnode *node;
	char str[256];
	int id;
	json_object *json = NULL;
	json_object *json_locators = NULL;
	json_object *json_locator = NULL;

	if (uj) {
		json = json_object_new_object();
		json_locators = json_object_new_array();
		json_object_object_add(json, "locators", json_locators);

		for (ALL_LIST_ELEMENTS_RO(srv6->locators, node, locator)) {
			json_locator = srv6_locator_json(locator);
			if (!json_locator)
				continue;
			json_object_array_add(json_locators, json_locator);

		}

		vty_json(vty, json);
	} else {
		vty_out(vty, "Locator:\n");
		vty_out(vty, "Name                 ID      Prefix                   Status\n");
		vty_out(vty, "-------------------- ------- ------------------------ -------\n");

		id = 1;
		for (ALL_LIST_ELEMENTS_RO(srv6->locators, node, locator)) {
			prefix2str(&locator->prefix, str, sizeof(str));
			vty_out(vty, "%-20s %7d %-24s %s\n",
				locator->name, id, str,
				locator->status_up ? "Up" : "Down");
			++id;
		}
		vty_out(vty, "\n");
	}

	return CMD_SUCCESS;
}

DEFUN (show_srv6_locator_detail,
       show_srv6_locator_detail_cmd,
       "show segment-routing srv6 locator NAME detail [json]",
       SHOW_STR
       "Segment Routing\n"
       "Segment Routing SRv6\n"
       "Locator Information\n"
       "Locator Name\n"
       "Detailed information\n"
       JSON_STR)
{
	const bool uj = use_json(argc, argv);
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();
	struct srv6_locator *locator;
	struct listnode *node;
	char str[256];
	const char *locator_name = argv[4]->arg;
	json_object *json_locator = NULL;

	if (uj) {
		struct zebra_srv6_sid_ctx *sctx;
		struct listnode *snode;
		json_object *jo_sids, *jo_sid;

		locator = zebra_srv6_locator_lookup(locator_name);
		if (!locator)
			return CMD_WARNING;

		json_locator = srv6_locator_detailed_json(locator);

		jo_sids = json_object_new_array();
		json_object_object_add(json_locator, "sids", jo_sids);
		for (ALL_LIST_ELEMENTS_RO(srv6->sids, snode, sctx)) {
			if (!sctx->sid || sctx->sid->locator != locator)
				continue;

			jo_sid = json_object_new_object();
			json_object_string_addf(jo_sid, "sid", "%pI6",
						&sctx->sid->value);
			json_object_string_add(jo_sid, "behavior",
					       seg6local_action2str(
						       sctx->ctx.behavior));
			json_object_int_add(jo_sid, "func", sctx->sid->func);
			json_object_string_add(jo_sid, "allocMode",
					       srv6_sid_alloc_mode2str(
						       sctx->sid->alloc_mode));

			if (sctx->ctx.vrf_id != VRF_UNKNOWN) {
				struct vrf *vrf =
					vrf_lookup_by_id(sctx->ctx.vrf_id);
				if (vrf)
					json_object_string_add(jo_sid, "vrf",
							       vrf->name);
			}
			if (sctx->ctx.nh4.s_addr != INADDR_ANY)
				json_object_string_addf(jo_sid, "nexthop",
							"%pI4",
							&sctx->ctx.nh4);
			if (!IN6_IS_ADDR_UNSPECIFIED(&sctx->ctx.nh6))
				json_object_string_addf(jo_sid, "nexthop",
							"%pI6",
							&sctx->ctx.nh6);

			json_object_array_add(jo_sids, jo_sid);
		}

		vty_json(vty, json_locator);
		return CMD_SUCCESS;
	}

	for (ALL_LIST_ELEMENTS_RO(srv6->locators, node, locator)) {
		struct listnode *node;
		struct srv6_locator_chunk *chunk;
		struct zebra_srv6_sid_ctx *sctx;
		struct listnode *snode;
		char ctx_str[256];

		if (strcmp(locator->name, locator_name) != 0)
			continue;

		prefix2str(&locator->prefix, str, sizeof(str));
		vty_out(vty, "Name: %s\n", locator->name);
		vty_out(vty, "Prefix: %s\n", str);
		if (locator->sid_format) {
			vty_out(vty, "Block-Bit-Len: %u\n",
				locator->sid_format->block_len);
			vty_out(vty, "Node-Bit-Len: %u\n",
				locator->sid_format->node_len);
			vty_out(vty, "Function-Bit-Len: %u\n",
				locator->sid_format->function_len);
			vty_out(vty, "Argument-Bit-Len: %u\n",
				locator->sid_format->argument_len);

			if (locator->sid_format->type ==
			    SRV6_SID_FORMAT_TYPE_USID)
				vty_out(vty, "Behavior: uSID\n");
		} else {
			vty_out(vty, "Block-Bit-Len: %u\n",
				locator->block_bits_length);
			vty_out(vty, "Node-Bit-Len: %u\n",
				locator->node_bits_length);
			vty_out(vty, "Function-Bit-Len: %u\n",
				locator->function_bits_length);
			vty_out(vty, "Argument-Bit-Len: %u\n",
				locator->argument_bits_length);

			if (CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID))
				vty_out(vty, "Behavior: uSID\n");
		}

		vty_out(vty, "Chunks:\n");
		for (ALL_LIST_ELEMENTS_RO((struct list *)locator->chunks, node,
					  chunk)) {
			prefix2str(&chunk->prefix, str, sizeof(str));
			vty_out(vty, "- prefix: %s, owner: %s\n", str,
				zebra_route_string(chunk->proto));
		}

		vty_out(vty, "SIDs:\n");
		for (ALL_LIST_ELEMENTS_RO(srv6->sids, snode, sctx)) {
			if (!sctx->sid || sctx->sid->locator != locator)
				continue;

			srv6_sid_ctx2str(ctx_str, sizeof(ctx_str),
					 &sctx->ctx);
			vty_out(vty,
				"- sid: %pI6, func: %u, context: %s, alloc-mode: %s\n",
				&sctx->sid->value, sctx->sid->func, ctx_str,
				srv6_sid_alloc_mode2str(
					sctx->sid->alloc_mode));
		}
	}

	return CMD_SUCCESS;
}

DEFUN_NOSH (segment_routing,
            segment_routing_cmd,
            "segment-routing",
            "Segment Routing\n")
{
	vty->node = SEGMENT_ROUTING_NODE;
	return CMD_SUCCESS;
}

DEFUN_NOSH (srv6,
            srv6_cmd,
            "srv6",
            "Segment Routing SRv6\n")
{
	vty->node = SRV6_NODE;
	return CMD_SUCCESS;
}

DEFUN (no_srv6,
       no_srv6_cmd,
       "no srv6",
       NO_STR
       "Segment Routing SRv6\n")
{
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();
	struct srv6_locator *locator;
	struct listnode *node, *nnode;
	struct zebra_srv6_sid_block *block;
	struct zebra_srv6_sid_ctx *ctx;

	for (ALL_LIST_ELEMENTS(srv6->sids, node, nnode, ctx)) {
		if (ctx->sid)
			zebra_srv6_sid_free(ctx->sid);

		listnode_delete(srv6->sids, ctx);
		zebra_srv6_sid_ctx_free(ctx);
	}

	for (ALL_LIST_ELEMENTS(srv6->locators, node, nnode, locator)) {
		block = locator->sid_block;
		if (block) {
			block->refcnt--;
			if (block->refcnt == 0) {
				listnode_delete(srv6->sid_blocks, block);
				zebra_srv6_sid_block_free(block);
			}
			locator->sid_block = NULL;
		}

		zebra_srv6_locator_delete(locator);
	}
	return CMD_SUCCESS;
}

DEFUN_NOSH (srv6_locators,
            srv6_locators_cmd,
            "locators",
            "Segment Routing SRv6 locators\n")
{
	vty->node = SRV6_LOCS_NODE;
	return CMD_SUCCESS;
}

/*
 * alibgp 8.2.2 compatibility:
 *   "locator WORD" alone           - enter locator sub-node (10.3 style)
 *   "locator WORD prefix .. ..."   - one-liner that fills all fields and
 *                                    enters the sub-node (8.2.2 style).
 *
 * The one-liner accepts an optional [argu-bits (8-80)] argument that is
 * stored on the locator (its on-the-wire effect is wired up by the SAI
 * layer in a follow-up iteration).
 */
DEFPY_NOSH (srv6_locator,
	    srv6_locator_cmd,
	    "locator WORD$name [prefix X:X::X:X/M$prefix [block-len (16-64)$block_bit_len] \
	     [node-len (16-64)$node_bit_len] [func-bits (0-80)$func_bit_len] \
	     [argu-bits (8-80)$argu_bit_len]]",
	    "Segment Routing SRv6 locator\n"
	    "Specify locator-name\n"
	    "Configure SRv6 locator prefix\n"
	    "Specify SRv6 locator prefix\n"
	    "Configure SRv6 locator block length in bits\n"
	    "Specify SRv6 locator block length in bits\n"
	    "Configure SRv6 locator node length in bits\n"
	    "Specify SRv6 locator node length in bits\n"
	    "Configure SRv6 locator function length in bits\n"
	    "Specify SRv6 locator function length in bits\n"
	    "Configure SRv6 locator argument length in bits\n"
	    "Specify SRv6 locator argument length in bits\n")
{
	struct srv6_locator *locator = NULL;

	locator = zebra_srv6_locator_lookup(name);
	if (!locator) {
		locator = srv6_locator_alloc(name);
		locator->status_up = true;
	} else {
		locator->status_up = true;
		/* If no prefix on this re-entry line, just push context. */
		if (!prefix_str) {
			VTY_PUSH_CONTEXT(SRV6_LOC_NODE, locator);
			return CMD_SUCCESS;
		}
	}

	/* Sub-node only entry (no prefix on the line). */
	if (!prefix_str) {
		VTY_PUSH_CONTEXT(SRV6_LOC_NODE, locator);
		vty->node = SRV6_LOC_NODE;
		return CMD_SUCCESS;
	}

	/* 8.2.2 one-liner with prefix - fill all locator fields here. */
	{
		struct srv6_locator_chunk *chunk = NULL;
		struct zebra_srv6 *srv6 = zebra_srv6_get_default();
		struct srv6_locator *other;
		struct listnode *lnode;

		locator->prefix = *prefix;

		for (ALL_LIST_ELEMENTS_RO(srv6->locators, lnode, other)) {
			if (other == locator)
				continue;
			if (prefix_same((struct prefix *)&other->prefix,
					(struct prefix *)&locator->prefix)) {
				vty_out(vty, "%% Duplicate locator prefix\n");
				return CMD_WARNING_CONFIG_FAILED;
			}
		}

		if (block_bit_len == 0 && node_bit_len == 0) {
			block_bit_len = prefix->prefixlen -
					ZEBRA_SRV6_LOCATOR_NODE_LENGTH;
			node_bit_len = ZEBRA_SRV6_LOCATOR_NODE_LENGTH;
		} else if (block_bit_len == 0) {
			block_bit_len = prefix->prefixlen - node_bit_len;
		} else if (node_bit_len == 0) {
			node_bit_len = prefix->prefixlen - block_bit_len;
		} else {
			if (block_bit_len + node_bit_len != prefix->prefixlen) {
				vty_out(vty,
					"%% block-len + node-len must be equal to the prefix length %u\n",
					prefix->prefixlen);
				return CMD_WARNING_CONFIG_FAILED;
			}
		}

		if (prefix->prefixlen + func_bit_len + argu_bit_len > 128) {
			vty_out(vty,
				"%% prefix-len + function-len + arg-len cannot be greater than 128\n");
			return CMD_WARNING_CONFIG_FAILED;
		}

		locator->block_bits_length = block_bit_len;
		locator->node_bits_length = node_bit_len;
		locator->function_bits_length = func_bit_len;
		locator->argument_bits_length = argu_bit_len;

		if (list_isempty(locator->chunks)) {
			chunk = srv6_locator_chunk_alloc();
			chunk->prefix = *prefix;
			chunk->proto = 0;
			listnode_add(locator->chunks, chunk);
		}

		zebra_srv6_locator_format_set(locator, locator->sid_format);
	}

	VTY_PUSH_CONTEXT(SRV6_LOC_NODE, locator);
	vty->node = SRV6_LOC_NODE;
	return CMD_SUCCESS;
}

/*
 * 8.2.2 compressed locator (uSID): turns on SRV6_LOCATOR_USID flag and
 * locks block/node/func to the f3216 format ratios.
 */
DEFPY_NOSH (srv6_compress_locator,
	    srv6_compress_locator_cmd,
	    "locator WORD$name prefix X:X::X:X/M$prefix compress-16 next \
	     [block-len (16-64)$block_bit_len] [node-len (16-64)$node_bit_len] \
	     [func-bits (16-64)$func_bit_len]",
	    "Segment Routing SRv6 locator\n"
	    "Specify locator-name\n"
	    "Configure SRv6 locator prefix\n"
	    "Specify SRv6 locator prefix\n"
	    "Configure SRv6 micro-sid\n"
	    "Specify SRv6 micro-sid flavor\n"
	    "Configure SRv6 locator block length in bits\n"
	    "Specify SRv6 locator block length in bits\n"
	    "Configure SRv6 locator node length in bits\n"
	    "Specify SRv6 locator node length in bits\n"
	    "Configure SRv6 locator function length in bits\n"
	    "Specify SRv6 locator function length in bits\n")
{
	struct srv6_locator *locator;
	struct srv6_locator_chunk *chunk = NULL;
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();
	struct srv6_locator *other;
	struct listnode *lnode;

	locator = zebra_srv6_locator_lookup(name);
	if (!locator) {
		locator = srv6_locator_alloc(name);
		locator->status_up = true;
	} else {
		locator->status_up = true;
	}

	SET_FLAG(locator->flags, SRV6_LOCATOR_USID);
	locator->prefix = *prefix;

	for (ALL_LIST_ELEMENTS_RO(srv6->locators, lnode, other)) {
		if (other == locator)
			continue;
		if (prefix_same((struct prefix *)&other->prefix,
				(struct prefix *)&locator->prefix)) {
			vty_out(vty, "%% Duplicate locator prefix\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
	}

	if (prefix->prefixlen != 48 || (block_bit_len && block_bit_len != 32) ||
	    (node_bit_len && node_bit_len != 16) ||
	    (func_bit_len && func_bit_len != 16)) {
		vty_out(vty,
			"%% compress-16 next requires prefix /48 with block-len 32 node-len 16 func-bits 16\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	zebra_srv6_opcode_locator_end_del(locator);

	locator->block_bits_length = 32;
	locator->node_bits_length = 16;
	locator->function_bits_length = 16;
	locator->argument_bits_length = 64;

	if (list_isempty(locator->chunks)) {
		chunk = srv6_locator_chunk_alloc();
		chunk->prefix = *prefix;
		chunk->proto = 0;
		listnode_add(locator->chunks, chunk);
	}

	zebra_srv6_locator_format_set(locator, locator->sid_format);
	if (zebra_srv6_opcode_locator_end_add(locator) < 0) {
		vty_out(vty, "%% Failed to install compressed locator End route\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	VTY_PUSH_CONTEXT(SRV6_LOC_NODE, locator);
	vty->node = SRV6_LOC_NODE;
	return CMD_SUCCESS;
}

DEFUN (no_srv6_locator,
       no_srv6_locator_cmd,
       "no locator WORD",
       NO_STR
       "Segment Routing SRv6 locator\n"
       "Specify locator-name\n")
{
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();
	struct zebra_srv6_sid_block *block;
	struct listnode *node, *nnode;
	struct zebra_srv6_sid_ctx *ctx;
	struct srv6_locator *locator = zebra_srv6_locator_lookup(argv[2]->arg);
	if (!locator) {
		vty_out(vty, "%% Can't find SRv6 locator\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	/* alibgp opcode CLI: withdraw RIB routes & free per-locator opcode
	 * SID state before the locator itself is deleted.
	 */
	zebra_srv6_opcode_cleanup_locator(locator);

	for (ALL_LIST_ELEMENTS(srv6->sids, node, nnode, ctx)) {
		if (!ctx->sid || ctx->sid->locator != locator)
			continue;

		if (ctx->sid)
			zebra_srv6_sid_free(ctx->sid);

		listnode_delete(srv6->sids, ctx);
		zebra_srv6_sid_ctx_free(ctx);
	}

	block = locator->sid_block;
	if (block) {
		block->refcnt--;
		if (block->refcnt == 0) {
			listnode_delete(srv6->sid_blocks, block);
			zebra_srv6_sid_block_free(block);
		}
		locator->sid_block = NULL;
	}

	zebra_srv6_locator_delete(locator);
	return CMD_SUCCESS;
}

DEFPY (locator_prefix,
       locator_prefix_cmd,
       "prefix X:X::X:X/M$prefix [block-len (16-64)$block_bit_len]  \
	        [node-len (16-64)$node_bit_len] [func-bits (0-80)$func_bit_len] \
	        [argu-bits (8-80)$argu_bit_len]",
       "Configure SRv6 locator prefix\n"
       "Specify SRv6 locator prefix\n"
       "Configure SRv6 locator block length in bits\n"
       "Specify SRv6 locator block length in bits\n"
       "Configure SRv6 locator node length in bits\n"
       "Specify SRv6 locator node length in bits\n"
       "Configure SRv6 locator function length in bits\n"
       "Specify SRv6 locator function length in bits\n"
       "Configure SRv6 locator argument length in bits\n"
       "Specify SRv6 locator argument length in bits\n")
{
	VTY_DECLVAR_CONTEXT(srv6_locator, locator);
	struct srv6_locator_chunk *chunk = NULL;
	struct listnode *node = NULL;
	uint8_t expected_prefixlen;
	struct srv6_sid_format *format;
	int idx = 0;

	locator->prefix = *prefix;
	/* Only set default if func_bit_len was not provided in command */
	if (func_bit_len == 0 && !argv_find(argv, argc, "func-bits", &idx))
		func_bit_len = ZEBRA_SRV6_FUNCTION_LENGTH;

	expected_prefixlen = prefix->prefixlen;
	format = locator->sid_format;
	if (format) {
		if (strmatch(format->name, SRV6_SID_FORMAT_USID_F3216_NAME))
			expected_prefixlen =
				SRV6_SID_FORMAT_USID_F3216_BLOCK_LEN +
				SRV6_SID_FORMAT_USID_F3216_NODE_LEN;
		else if (strmatch(format->name,
				  SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NAME))
			expected_prefixlen =
				SRV6_SID_FORMAT_UNCOMPRESSED_F4024_BLOCK_LEN +
				SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE_LEN;
	}

	if (prefix->prefixlen != expected_prefixlen) {
		vty_out(vty,
			"%% Locator prefix length '%u' inconsistent with configured format '%s'. Please either use a prefix length that is consistent with the format or change the format.\n",
			prefix->prefixlen, format->name);
		return CMD_WARNING_CONFIG_FAILED;
	}

	/* Resolve optional arguments */
	if (block_bit_len == 0 && node_bit_len == 0) {
		block_bit_len = prefix->prefixlen -
				ZEBRA_SRV6_LOCATOR_NODE_LENGTH;
		node_bit_len = ZEBRA_SRV6_LOCATOR_NODE_LENGTH;
	} else if (block_bit_len == 0) {
		block_bit_len = prefix->prefixlen - node_bit_len;
	} else if (node_bit_len == 0) {
		node_bit_len = prefix->prefixlen - block_bit_len;
	} else {
		if (block_bit_len + node_bit_len != prefix->prefixlen) {
			vty_out(vty,
				"%% block-len + node-len must be equal to the selected prefix length %d\n",
				prefix->prefixlen);
			return CMD_WARNING_CONFIG_FAILED;
		}
	}

	if (prefix->prefixlen + func_bit_len + argu_bit_len > 128) {
		vty_out(vty,
			"%% prefix-len + function-len + arg-len (%ld) cannot be greater than 128\n",
			prefix->prefixlen + func_bit_len + argu_bit_len);
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID))
		zebra_srv6_opcode_locator_end_del(locator);

	locator->block_bits_length = block_bit_len;
	locator->node_bits_length = node_bit_len;
	locator->function_bits_length = func_bit_len;
	locator->argument_bits_length = argu_bit_len;

	if (list_isempty(locator->chunks)) {
		chunk = srv6_locator_chunk_alloc();
		chunk->prefix = *prefix;
		chunk->proto = 0;
		listnode_add(locator->chunks, chunk);
	} else {
		for (ALL_LIST_ELEMENTS_RO(locator->chunks, node, chunk)) {
			uint8_t zero[16] = {0};

			if (memcmp(&chunk->prefix.prefix, zero, 16) == 0) {
				struct zserv *client;
				struct listnode *client_node;

				chunk->prefix = *prefix;
				for (ALL_LIST_ELEMENTS_RO(zrouter.client_list,
							  client_node,
							  client)) {
					struct srv6_locator *tmp;

					if (client->proto != chunk->proto)
						continue;

					srv6_manager_get_locator_chunk_call(
							&tmp, client,
							locator->name,
							VRF_DEFAULT);
				}
			}
		}
	}

	zebra_srv6_locator_format_set(locator, locator->sid_format);
	if (CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID) &&
	    zebra_srv6_opcode_locator_end_add(locator) < 0) {
		vty_out(vty, "%% Failed to install compressed locator End route\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	return CMD_SUCCESS;
}

DEFPY (locator_behavior,
       locator_behavior_cmd,
       "[no] behavior usid",
       NO_STR
       "Configure SRv6 behavior\n"
       "Specify SRv6 behavior uSID\n")
{
	VTY_DECLVAR_CONTEXT(srv6_locator, locator);

	if (no && !CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID))
		/* SRv6 locator uSID flag already unset, nothing to do */
		return CMD_SUCCESS;

	if (!no && CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID))
		/* SRv6 locator uSID flag already set, nothing to do */
		return CMD_SUCCESS;

	if (!locator->sid_format)
		/* Remove old locator from zclients */
		zebra_notify_srv6_locator_delete(locator);

	/* Set/Unset the SRV6_LOCATOR_USID */
	if (no) {
		zebra_srv6_opcode_locator_end_del(locator);
		UNSET_FLAG(locator->flags, SRV6_LOCATOR_USID);
	} else {
		SET_FLAG(locator->flags, SRV6_LOCATOR_USID);
		if (zebra_srv6_opcode_locator_end_add(locator) < 0) {
			vty_out(vty, "%% Failed to install compressed locator End route\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
	}

	if (!locator->sid_format)
		/* Notify the new locator to zclients */
		zebra_srv6_locator_add(locator);

	return CMD_SUCCESS;
}

DEFPY(locator_sid_format,
      locator_sid_format_cmd,
      "format <usid-f3216|uncompressed-f4024>$format",
      "Configure SRv6 SID format\n"
      "Specify usid-f3216 format\n"
      "Specify uncompressed-f4024 format\n")
{
	VTY_DECLVAR_CONTEXT(srv6_locator, locator);
	struct srv6_sid_format *sid_format = NULL;
	uint8_t expected_prefixlen;

	expected_prefixlen = locator->prefix.prefixlen;
	if (strmatch(format, SRV6_SID_FORMAT_USID_F3216_NAME))
		expected_prefixlen = SRV6_SID_FORMAT_USID_F3216_BLOCK_LEN +
				     SRV6_SID_FORMAT_USID_F3216_NODE_LEN;
	else if (strmatch(format, SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NAME))
		expected_prefixlen =
			SRV6_SID_FORMAT_UNCOMPRESSED_F4024_BLOCK_LEN +
			SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE_LEN;

	if (IPV6_ADDR_SAME(&locator->prefix, &in6addr_any)) {
		vty_out(vty,
			"%% Unexpected configuration sequence: the prefix of the locator is required before configuring the format. Please configure the prefix first and then configure the format.\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (locator->prefix.prefixlen != expected_prefixlen) {
		vty_out(vty,
			"%% Locator prefix length '%u' inconsistent with configured format '%s'. Please either use a prefix length that is consistent with the format or change the format.\n",
			locator->prefix.prefixlen, format);
		return CMD_WARNING_CONFIG_FAILED;
	}

	sid_format = srv6_sid_format_lookup(format);
	if (!sid_format) {
		vty_out(vty, "%% Cannot find SRv6 SID format '%s'\n", format);
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (sid_format == locator->sid_format)
		/* Format has not changed, nothing to do */
		return CMD_SUCCESS;

	zebra_srv6_locator_format_set(locator, sid_format);

	return CMD_SUCCESS;
}

DEFPY (no_locator_sid_format,
       no_locator_sid_format_cmd,
       "no format [WORD]",
       NO_STR
       "Configure SRv6 SID format\n"
       "Specify SRv6 SID format\n")
{
	VTY_DECLVAR_CONTEXT(srv6_locator, locator);

	if (!locator->sid_format)
		/* SID format already unset, nothing to do */
		return CMD_SUCCESS;

	zebra_srv6_locator_format_set(locator, NULL);

	return CMD_SUCCESS;
}

/*
 * Validate the combined full SID against format-specific rules.
 * Ported from alibgp 8.2.2 zebra_srv6_local_sid_format_valid() and
 * zebra_srv6_local_sid_get_format().
 */
static bool opcode_sid_format_valid(const struct srv6_locator *locator,
				    const struct in6_addr *sid)
{
	enum srv6_format format;
	uint16_t sid_masklen;
	uint32_t addr_1 = sid->s6_addr32[1];
	uint32_t addr_2 = sid->s6_addr32[2];
	uint32_t addr_3 = sid->s6_addr32[3];

	if (locator->block_bits_length == 40 &&
	    locator->node_bits_length == 24 &&
	    locator->function_bits_length == 16 &&
	    locator->argument_bits_length == 8) {
		format = SRV6_FORMAT_F1;
	} else if ((locator->block_bits_length == 32 &&
		    locator->node_bits_length == 16 &&
		    locator->function_bits_length == 0) ||
		   (locator->block_bits_length == 32 &&
		    locator->node_bits_length == 0 &&
		    locator->function_bits_length == 16) ||
		   (locator->block_bits_length == 32 &&
		    locator->node_bits_length == 16 &&
		    locator->function_bits_length == 16) ||
		   (locator->block_bits_length == 32 &&
		    locator->node_bits_length == 16 &&
		    locator->function_bits_length == 32)) {
		format = SRV6_FORMAT_USID_3216;
	} else {
		return false;
	}

	sid_masklen = (format == SRV6_FORMAT_F1)
			      ? 128
			      : locator->block_bits_length +
					locator->node_bits_length +
					locator->function_bits_length;

	if (format == SRV6_FORMAT_F1) {
		if (sid_masklen == 128) {
			if ((addr_2 & 0xff000000) == 0 &&
			    (addr_3 & 0xffffffff) == 0)
				return true;
		}
		return false;
	}

	/* SRV6_FORMAT_USID_3216 */
	if (sid_masklen == 48) {
		if ((addr_1 & 0xffff) != 0)
			return true;
		return false;
	}

	if (sid_masklen == 64) {
		if ((addr_1 & 0xffff0000) != 0)
			return true;
		return false;
	}

	if (sid_masklen == 80) {
		/* WLIB format */
		if ((addr_1 & 0xf8ff0000) != 0xf0ff0000)
			return false;
		if ((addr_2 & 0xffff) != 0)
			return true;
	}

	return false;
}

/*
 * alibgp 8.2.2-compatible opcode CLI.
 *
 * The first argument WORD is a bare IPv6 address (without /M) that
 * encodes the function and argument bits - the block + node bits in
 * WORD MUST be zero. The full SID is computed by OR-ing WORD into the
 * locator prefix, then validated against 8.2.2 format rules.
 *
 * Behaviors: end / end-dt4 / end-dt6 / end-dt46 / end-x
 * Optional service-sid-marking (end-dt* only) shortens the installed RIB
 * route by 4 bits and is handed to the dataplane as the
 * FPM_SRV6_LOCALSID_MARKING attribute.
 */
DEFUN (locator_opcode,
       locator_opcode_cmd,
       "opcode WORD"
       " <end"
       "  | end-dt4 vrf VIEWVRFNAME [service-sid-marking]"
       "  | end-dt6 vrf VIEWVRFNAME [service-sid-marking]"
       "  | end-dt46 vrf VIEWVRFNAME [service-sid-marking]"
       "  | end-x interface IFNAME nexthop <A.B.C.D|X:X::X:X>>",
       "Configure SRv6 locator opcode\n"
       "Specify SRv6 locator hex opcode\n"
       "Apply End behavior\n"
       "Apply End.DT4 behavior\n"
       "Specify the VRF\n"
       "VRF name\n"
       "Service SID marking flag\n"
       "Apply End.DT6 behavior\n"
       "Specify the VRF\n"
       "VRF name\n"
       "Service SID marking flag\n"
       "Apply End.DT46 behavior\n"
       "Specify the VRF\n"
       "VRF name\n"
       "Service SID marking flag\n"
       "Apply End.X behavior\n"
       "Select an interface to configure\n"
       "Interface's name\n"
       "Nexthop\n"
       "Nexthop IPv4 address\n"
       "Nexthop IPv6 address\n")
{
	VTY_DECLVAR_CONTEXT(srv6_locator, locator);
	struct prefix_ipv6 word_pfx = {};
	struct in6_addr opcode_value = {};
	struct in6_addr full_sid = {};
	enum seg6local_action_t behavior = ZEBRA_SEG6_LOCAL_ACTION_UNSPEC;
	vrf_id_t vrf_id = VRF_DEFAULT;
	struct vrf *vrf = NULL;
	struct ipaddr endx_nexthop = {};
	const char *word_str = NULL;
	const char *vrfname_str = NULL;
	const char *endx_ifname = NULL;
	const char *endx_nhp_str = NULL;
	bool service_sid_marking = false;
	int idx = 0;
	int byte_idx;
	char err[128] = {};
	int ret;

	/* Step 0: WORD is at argv[1] in this command. */
	word_str = argv[1]->arg;

	/* Step 1: parse WORD as a bare IPv6 address. */
	if (str2prefix_ipv6(word_str, &word_pfx) != 1) {
		vty_out(vty, "%% Malformed IPv6 address '%s'\n", word_str);
		return CMD_WARNING_CONFIG_FAILED;
	}
	opcode_value = word_pfx.prefix;

	/* Step 2: behavior decode by keyword search. */
	idx = 0;
	if (argv_find(argv, argc, "end-dt46", &idx)) {
		behavior = ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
		vrfname_str = argv[idx + 2]->arg;
	} else {
		idx = 0;
		if (argv_find(argv, argc, "end-dt4", &idx)) {
			behavior = ZEBRA_SEG6_LOCAL_ACTION_END_DT4;
			vrfname_str = argv[idx + 2]->arg;
		} else {
			idx = 0;
			if (argv_find(argv, argc, "end-dt6", &idx)) {
				behavior = ZEBRA_SEG6_LOCAL_ACTION_END_DT6;
				vrfname_str = argv[idx + 2]->arg;
			} else {
				idx = 0;
				if (argv_find(argv, argc, "end-x", &idx)) {
					behavior = ZEBRA_SEG6_LOCAL_ACTION_END_X;
					endx_ifname = argv[idx + 2]->arg;
					endx_nhp_str = argv[idx + 4]->arg;
				} else {
					behavior = ZEBRA_SEG6_LOCAL_ACTION_END;
				}
			}
		}
	}

	idx = 0;
	if (argv_find(argv, argc, "service-sid-marking", &idx))
		service_sid_marking = true;

	/* Step 3: end-x nexthop parse. */
	if (behavior == ZEBRA_SEG6_LOCAL_ACTION_END_X) {
		if (inet_pton(AF_INET, endx_nhp_str,
			      &endx_nexthop.ipaddr_v4) == 1)
			endx_nexthop.ipa_type = IPADDR_V4;
		else if (inet_pton(AF_INET6, endx_nhp_str,
				   &endx_nexthop.ipaddr_v6) == 1)
			endx_nexthop.ipa_type = IPADDR_V6;
		else {
			vty_out(vty, "%% Malformed nexthop address '%s'\n",
				endx_nhp_str);
			return CMD_WARNING_CONFIG_FAILED;
		}
	}

	/* Step 4: VRF resolution for DT-family behaviors. Accept config
	 * even if the VRF does not yet exist - install will be retried on
	 * VRF enable (see zebra_srv6_opcode_vrf_enable).
	 */
	if (behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
	    behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
	    behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46) {
		vrf = vrf_lookup_by_name(vrfname_str);
		vrf_id = vrf ? vrf->vrf_id : VRF_UNKNOWN;
	}

	/* Step 5: reject non-zero bits in the block+node (locator-prefix)
	 * portion of WORD — they would collide with the locator's own
	 * prefix when OR'd.  Function and argument bits are allowed,
	 * matching alibgp 8.2.2 behavior.
	 */
	{
		uint16_t func_start = locator->block_bits_length +
				      locator->node_bits_length;
		uint16_t bit_idx;

		for (bit_idx = 0; bit_idx < func_start; bit_idx++) {
			uint8_t b = opcode_value.s6_addr[bit_idx / 8];
			uint8_t mask = 0x80 >> (bit_idx % 8);

			if (b & mask) {
				vty_out(vty,
					"%% opcode WORD bit %u is in the locator-prefix range [0, %u); block+node bits must be zero\n",
					bit_idx, func_start);
				return CMD_WARNING_CONFIG_FAILED;
			}
		}
	}

	/* Step 6: build full SID = locator prefix OR opcode WORD. */
	full_sid = locator->prefix.prefix;
	for (byte_idx = 0; byte_idx < 16; byte_idx++)
		full_sid.s6_addr[byte_idx] |= opcode_value.s6_addr[byte_idx];

	/* Step 6b: validate the combined SID against 8.2.2 format rules. */
	if (!opcode_sid_format_valid(locator, &full_sid)) {
		vty_out(vty, "%% Malformed locator sid opcode format\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	/* Step 7: hand off to opcode subsystem. */
	ret = zebra_srv6_opcode_add(
		locator, &full_sid, &opcode_value, word_str, behavior, vrf_id,
		(behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 ||
		 behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
		 behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46)
			? vrfname_str
			: NULL,
		service_sid_marking, endx_ifname,
		(behavior == ZEBRA_SEG6_LOCAL_ACTION_END_X) ? &endx_nexthop
							    : NULL,
		err, sizeof(err));
	if (ret < 0) {
		vty_out(vty, "%% Failed to add opcode SID: %s\n", err);
		return CMD_WARNING_CONFIG_FAILED;
	}

	return CMD_SUCCESS;
}

DEFUN (no_locator_opcode,
       no_locator_opcode_cmd,
       "no opcode WORD",
       NO_STR
       "Remove SRv6 locator opcode\n"
       "SID hex opcode (bare IPv6 form, e.g. ::FFF1:0EEE:0:0:0)\n")
{
	VTY_DECLVAR_CONTEXT(srv6_locator, locator);
	struct prefix_ipv6 word_pfx = {};
	struct in6_addr full_sid = {};
	const char *word_str = argv[2]->arg;
	char err[128] = {};
	int byte_idx;
	int ret;

	if (str2prefix_ipv6(word_str, &word_pfx) != 1) {
		vty_out(vty, "%% Malformed IPv6 address '%s'\n", word_str);
		return CMD_WARNING_CONFIG_FAILED;
	}

	full_sid = locator->prefix.prefix;
	for (byte_idx = 0; byte_idx < 16; byte_idx++)
		full_sid.s6_addr[byte_idx] |= word_pfx.prefix.s6_addr[byte_idx];

	ret = zebra_srv6_opcode_del(locator, &full_sid, err, sizeof(err));
	if (ret < 0) {
		vty_out(vty, "%% Failed to remove opcode SID: %s\n", err);
		return CMD_WARNING_CONFIG_FAILED;
	}

	return CMD_SUCCESS;
}

DEFUN (no_locator_endx_opcode,
       no_locator_endx_opcode_cmd,
       "no opcode WORD end-x interface IFNAME nexthop <A.B.C.D|X:X::X:X>",
       NO_STR
       "Remove SRv6 locator opcode\n"
       "SID hex opcode (bare IPv6 form)\n"
       "Apply End.X behavior\n"
       "Select an interface to configure\n"
       "Interface's name\n"
       "Nexthop\n"
       "Nexthop IPv4 address\n"
       "Nexthop IPv6 address\n")
{
	VTY_DECLVAR_CONTEXT(srv6_locator, locator);
	struct prefix_ipv6 word_pfx = {};
	struct in6_addr full_sid = {};
	struct ipaddr nexthop = {};
	const char *word_str = argv[2]->arg;
	const char *ifname = argv[5]->arg;
	const char *nhp_str = argv[7]->arg;
	char err[128] = {};
	int byte_idx;
	int ret;

	if (str2prefix_ipv6(word_str, &word_pfx) != 1) {
		vty_out(vty, "%% Malformed IPv6 address '%s'\n", word_str);
		return CMD_WARNING_CONFIG_FAILED;
	}

	full_sid = locator->prefix.prefix;
	for (byte_idx = 0; byte_idx < 16; byte_idx++)
		full_sid.s6_addr[byte_idx] |= word_pfx.prefix.s6_addr[byte_idx];

	if (inet_pton(AF_INET, nhp_str, &nexthop.ipaddr_v4) == 1)
		nexthop.ipa_type = IPADDR_V4;
	else if (inet_pton(AF_INET6, nhp_str, &nexthop.ipaddr_v6) == 1)
		nexthop.ipa_type = IPADDR_V6;
	else {
		vty_out(vty, "%% Malformed nexthop address '%s'\n", nhp_str);
		return CMD_WARNING_CONFIG_FAILED;
	}

	ret = zebra_srv6_opcode_endx_del(locator, &full_sid, ifname, &nexthop,
					 err, sizeof(err));
	if (ret < 0) {
		vty_out(vty, "%% Failed to remove opcode SID: %s\n", err);
		return CMD_WARNING_CONFIG_FAILED;
	}

	return CMD_SUCCESS;
}

DEFUN_NOSH (srv6_encap,
            srv6_encap_cmd,
            "encapsulation",
            "Segment Routing SRv6 encapsulation\n")
{
	vty->node = SRV6_ENCAP_NODE;
	return CMD_SUCCESS;
}

DEFPY (srv6_src_addr,
       srv6_src_addr_cmd,
       "source-address X:X::X:X$encap_src_addr",
       "Segment Routing SRv6 source address\n"
       "Specify source address for SRv6 encapsulation\n")
{
	zebra_srv6_encap_src_addr_set(&encap_src_addr);
	dplane_srv6_encap_srcaddr_set(&encap_src_addr, NS_DEFAULT);
	zsend_srv6_encap_source_info(ZEBRA_SRV6_ENCAP_SOURCE_ADD,
				     &encap_src_addr);
	return CMD_SUCCESS;
}

DEFPY (no_srv6_src_addr,
       no_srv6_src_addr_cmd,
       "no source-address [X:X::X:X$encap_src_addr]",
       NO_STR
       "Segment Routing SRv6 source address\n"
       "Specify source address for SRv6 encapsulation\n")
{
	struct in6_addr zero_src = {};

	zebra_srv6_encap_src_addr_unset();
	dplane_srv6_encap_srcaddr_set(&in6addr_any, NS_DEFAULT);
	zsend_srv6_encap_source_info(ZEBRA_SRV6_ENCAP_SOURCE_DEL, &zero_src);
	return CMD_SUCCESS;
}

DEFUN_NOSH(srv6_sid_formats,
           srv6_sid_formats_cmd,
           "formats",
           "Segment Routing SRv6 SID formats\n")
{
	vty->node = SRV6_SID_FORMATS_NODE;
	return CMD_SUCCESS;
}

DEFUN_NOSH (srv6_sid_format_f3216_usid,
            srv6_sid_format_f3216_usid_cmd,
            "format usid-f3216",
            "Configure SRv6 SID format\n"
            "Configure the uSID f3216 format\n")
{
	struct srv6_sid_format *format;

	format = srv6_sid_format_lookup(SRV6_SID_FORMAT_USID_F3216_NAME);
	assert(format);

	VTY_PUSH_CONTEXT(SRV6_SID_FORMAT_USID_F3216_NODE, format);
	return CMD_SUCCESS;
}

DEFUN(no_srv6_sid_format_f3216_usid,
      no_srv6_sid_format_f3216_usid_cmd,
      "no format usid-f3216",
      NO_STR
      "Configure SRv6 SID format\n"
      "Configure the uSID f3216 format\n")
{
	struct srv6_sid_format *format;

	format = srv6_sid_format_lookup(SRV6_SID_FORMAT_USID_F3216_NAME);
	assert(format);

	format->config.usid.lib_start = SRV6_SID_FORMAT_USID_F3216_LIB_START;
	format->config.usid.elib_start = SRV6_SID_FORMAT_USID_F3216_ELIB_START;
	format->config.usid.elib_end = SRV6_SID_FORMAT_USID_F3216_ELIB_END;
	format->config.usid.wlib_start = SRV6_SID_FORMAT_USID_F3216_WLIB_START;
	format->config.usid.wlib_end = SRV6_SID_FORMAT_USID_F3216_WLIB_END;
	format->config.usid.ewlib_start = SRV6_SID_FORMAT_USID_F3216_EWLIB_START;

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFUN_NOSH (srv6_sid_format_f4024_uncompressed,
            srv6_sid_format_uncompressed_cmd,
            "format uncompressed-f4024",
            "Configure SRv6 SID format\n"
            "Configure the uncompressed f4024 format\n")
{
	struct srv6_sid_format *format;

	format = srv6_sid_format_lookup(SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NAME);
	assert(format);

	VTY_PUSH_CONTEXT(SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE, format);
	return CMD_SUCCESS;
}

DEFUN(no_srv6_sid_format_f4024_uncompressed,
      no_srv6_sid_format_f4024_uncompressed_cmd,
      "no format uncompressed-f4024",
      NO_STR
      "Configure SRv6 SID format\n"
      "Configure the uncompressed f4024 format\n")
{
	struct srv6_sid_format *format;

	format = srv6_sid_format_lookup(SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NAME);
	assert(format);

	format->config.uncompressed.explicit_start =
		SRV6_SID_FORMAT_UNCOMPRESSED_F4024_EXPLICIT_RANGE_START;

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(srv6_sid_format_usid_lib,
      srv6_sid_format_usid_lib_cmd,
      "local-id-block start (0-4294967295)$start",
      "Configure LIB\n"
      "Configure the start value for the LIB\n"
      "Specify the start value for the LIB\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	format->config.usid.lib_start = start;

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(no_srv6_sid_format_usid_lib,
      no_srv6_sid_format_usid_lib_cmd,
      "no local-id-block [start (0-4294967295)]",
      NO_STR
      "Configure LIB\n"
      "Configure the start value for the LIB\n"
      "Specify the start value for the LIB\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	if (strmatch(format->name, SRV6_SID_FORMAT_USID_F3216_NAME))
		format->config.usid.lib_start =
			SRV6_SID_FORMAT_USID_F3216_LIB_START;
	else
		assert(0);

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(srv6_sid_format_usid_lib_explicit,
      srv6_sid_format_usid_lib_explicit_cmd,
      "local-id-block explicit start (0-4294967295)$start end (0-4294967295)$end",
      "Configure LIB\n"
      "Configure the Explicit LIB\n"
      "Configure the start value for the Explicit LIB\n"
      "Specify the start value for the Explicit LIB\n"
      "Configure the end value for the Explicit LIB\n"
      "Specify the end value for the Explicit LIB\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	format->config.usid.elib_start = start;
	format->config.usid.elib_end = end;

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(no_srv6_sid_format_usid_lib_explicit,
      no_srv6_sid_format_usid_lib_explicit_cmd,
      "no local-id-block explicit [start (0-4294967295) end (0-4294967295)]",
      NO_STR
      "Configure LIB\n"
      "Configure the Explicit LIB\n"
      "Configure the start value for the Explicit LIB\n"
      "Specify the start value for the Explicit LIB\n"
      "Configure the end value for the Explicit LIB\n"
      "Specify the end value for the Explicit LIB\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	if (strmatch(format->name, SRV6_SID_FORMAT_USID_F3216_NAME)) {
		format->config.usid.elib_start =
			SRV6_SID_FORMAT_USID_F3216_ELIB_START;
		format->config.usid.elib_end =
			SRV6_SID_FORMAT_USID_F3216_ELIB_END;
	} else {
		assert(0);
	}

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(srv6_sid_format_usid_wlib,
      srv6_sid_format_usid_wlib_cmd,
      "wide-local-id-block start (0-4294967295)$start end (0-4294967295)$end",
      "Configure Wide LIB\n"
      "Configure the start value for the Wide LIB\n"
      "Specify the start value for the Wide LIB\n"
      "Configure the end value for the Wide LIB\n"
      "Specify the end value for the Wide LIB\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	format->config.usid.wlib_start = start;
	format->config.usid.wlib_end = end;

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(no_srv6_sid_format_usid_wlib,
      no_srv6_sid_format_usid_wlib_cmd,
      "no wide-local-id-block [start (0-4294967295) end (0-4294967295)]",
      NO_STR
      "Configure Wide LIB\n"
      "Configure the start value for the Wide LIB\n"
      "Specify the start value for the Wide LIB\n"
      "Configure the end value for the Wide LIB\n"
      "Specify the end value for the Wide LIB\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	if (strmatch(format->name, SRV6_SID_FORMAT_USID_F3216_NAME)) {
		format->config.usid.wlib_start =
			SRV6_SID_FORMAT_USID_F3216_WLIB_START;
		format->config.usid.wlib_end =
			SRV6_SID_FORMAT_USID_F3216_WLIB_END;
	} else {
		assert(0);
	}

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(srv6_sid_format_usid_wide_lib_explicit,
      srv6_sid_format_usid_wide_lib_explicit_cmd,
      "wide-local-id-block explicit start (0-4294967295)$start",
      "Configure Wide LIB\n"
      "Configure Explicit Wide LIB\n"
      "Configure the start value for the Explicit Wide LIB\n"
      "Specify the start value for the Explicit Wide LIB\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	format->config.usid.ewlib_start = start;

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(no_srv6_sid_format_usid_wide_lib_explicit,
      no_srv6_sid_format_usid_wide_lib_explicit_cmd,
      "no wide-local-id-block explicit [start (0-4294967295)]",
	  NO_STR
      "Configure Wide LIB\n"
      "Configure Explicit Wide LIB\n"
      "Configure the start value for the Explicit Wide LIB\n"
      "Specify the start value for the Explicit Wide LIB\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	if (strmatch(format->name, SRV6_SID_FORMAT_USID_F3216_NAME))
		format->config.usid.ewlib_start =
			SRV6_SID_FORMAT_USID_F3216_EWLIB_START;
	else
		assert(0);

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(srv6_sid_format_explicit,
      srv6_sid_format_explicit_cmd,
      "explicit start (0-4294967295)$start",
      "Configure Explicit range\n"
      "Configure the start value for the Explicit range\n"
      "Specify the start value for the Explicit range\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	format->config.uncompressed.explicit_start = start;

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

DEFPY(no_srv6_sid_format_explicit,
      no_srv6_sid_format_explicit_cmd,
      "no explicit [start (0-4294967295)$start]",
	  NO_STR
      "Configure Explicit range\n"
      "Configure the start value for the Explicit range\n"
      "Specify the start value for the Explicit range\n")
{
	VTY_DECLVAR_CONTEXT(srv6_sid_format, format);

	if (strmatch(format->name, SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NAME))
		format->config.usid.ewlib_start =
			SRV6_SID_FORMAT_UNCOMPRESSED_F4024_EXPLICIT_RANGE_START;
	else
		assert(0);

	/* Notify zclients that the format has changed */
	zebra_srv6_sid_format_changed_cb(format);

	return CMD_SUCCESS;
}

static int zebra_sr_config(struct vty *vty)
{
	struct zebra_srv6 *srv6 = zebra_srv6_get_default();
	struct listnode *node;
	struct srv6_locator *locator;
	struct srv6_sid_format *format;
	char str[256];
	bool display_source_srv6 = false;

	if (srv6 && !IPV6_ADDR_SAME(&srv6->encap_src_addr, &in6addr_any))
		display_source_srv6 = true;

	vty_out(vty, "!\n");
	if (display_source_srv6 || zebra_srv6_is_enable()) {
		vty_out(vty, "segment-routing\n");
		vty_out(vty, " srv6\n");
	}
	if (display_source_srv6) {
		if (!IPV6_ADDR_SAME(&srv6->encap_src_addr, &in6addr_any)) {
			vty_out(vty, "  encapsulation\n");
			vty_out(vty, "   source-address %pI6\n",
				&srv6->encap_src_addr);
			vty_out(vty, "  exit\n");
		}
	}
	if (srv6 && zebra_srv6_is_enable()) {
		vty_out(vty, "  locators\n");
		for (ALL_LIST_ELEMENTS_RO(srv6->locators, node, locator)) {
			bool is_usid =
				CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID);

			inet_ntop(AF_INET6, &locator->prefix.prefix, str,
				  sizeof(str));

			/* alibgp 8.2.2 single-line locator form:
			 *   locator NAME prefix X/M [compress-16 next]
			 *     [block-len N] [node-len N] [func-bits N]
			 *     [argu-bits N]
			 */
			vty_out(vty, "   locator %s prefix %s/%u",
				locator->name, str, locator->prefix.prefixlen);
			if (is_usid)
				vty_out(vty, " compress-16 next");
			if (locator->block_bits_length)
				vty_out(vty, " block-len %u",
					locator->block_bits_length);
			if (locator->node_bits_length)
				vty_out(vty, " node-len %u",
					locator->node_bits_length);
			if (locator->function_bits_length)
				vty_out(vty, " func-bits %u",
					locator->function_bits_length);
			if (!is_usid && locator->argument_bits_length)
				vty_out(vty, " argu-bits %u",
					locator->argument_bits_length);
			vty_out(vty, "\n");
			if (locator->sid_format) {
				format = locator->sid_format;
				vty_out(vty, "    format %s\n", format->name);
			}
			zebra_srv6_opcode_config_write(vty, locator);
			vty_out(vty, "   exit\n");
			vty_out(vty, "   !\n");
		}
		vty_out(vty, "  exit\n");
		vty_out(vty, "  !\n");
		vty_out(vty, "  formats\n");
		for (ALL_LIST_ELEMENTS_RO(srv6->sid_formats, node, format)) {
			if (format->type == SRV6_SID_FORMAT_TYPE_UNCOMPRESSED) {
				vty_out(vty, "   format %s\n", format->name);
				if (format->config.uncompressed.explicit_start !=
				    SRV6_SID_FORMAT_UNCOMPRESSED_F4024_EXPLICIT_RANGE_START)
					vty_out(vty, "    explicit start %u\n",
						format->config.uncompressed
							.explicit_start);
			}
			if (format->type == SRV6_SID_FORMAT_TYPE_USID) {
				vty_out(vty, "   format %s\n", format->name);
				if (format->config.usid.lib_start !=
				    SRV6_SID_FORMAT_USID_F3216_LIB_START)
					vty_out(vty,
						"    local-id-block start %u\n",
						format->config.usid.lib_start);
				if (format->config.usid.elib_start !=
					    SRV6_SID_FORMAT_USID_F3216_ELIB_START ||
				    format->config.usid.elib_end !=
					    SRV6_SID_FORMAT_USID_F3216_ELIB_END)
					vty_out(vty,
						"    local-id-block explicit start %u end %u\n",
						format->config.usid.elib_start,
						format->config.usid.elib_end);
				if (format->config.usid.wlib_start !=
					    SRV6_SID_FORMAT_USID_F3216_WLIB_START ||
				    format->config.usid.wlib_end !=
					    SRV6_SID_FORMAT_USID_F3216_WLIB_END)
					vty_out(vty,
						"    wide-local-id-block start %u end %u\n",
						format->config.usid.wlib_start,
						format->config.usid.wlib_end);
				if (format->config.usid.ewlib_start !=
				    SRV6_SID_FORMAT_USID_F3216_EWLIB_START)
					vty_out(vty,
						"    wide-local-id-block explicit start %u\n",
						format->config.usid.ewlib_start);
			}
			vty_out(vty, "   exit\n");
			vty_out(vty, "   !\n");
		}
		vty_out(vty, "  exit\n");
		vty_out(vty, "  !\n");
		vty_out(vty, " exit\n");
		vty_out(vty, " !\n");
	}
	if (display_source_srv6 || zebra_srv6_is_enable()) {
		vty_out(vty, "exit\n");
		vty_out(vty, "!\n");
	}
	return 0;
}

void zebra_srv6_vty_init(void)
{
	/* Install nodes and its default commands */
	install_node(&sr_node);
	install_node(&srv6_node);
	install_node(&srv6_locs_node);
	install_node(&srv6_loc_node);
	install_node(&srv6_encap_node);
	install_node(&srv6_sid_formats_node);
	install_node(&srv6_sid_format_usid_f3216_node);
	install_node(&srv6_sid_format_uncompressed_f4024_node);
	install_default(SEGMENT_ROUTING_NODE);
	install_default(SRV6_NODE);
	install_default(SRV6_LOCS_NODE);
	install_default(SRV6_LOC_NODE);
	install_default(SRV6_ENCAP_NODE);
	install_default(SRV6_SID_FORMATS_NODE);
	install_default(SRV6_SID_FORMAT_USID_F3216_NODE);
	install_default(SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE);

	/* Command for change node */
	install_element(CONFIG_NODE, &segment_routing_cmd);
	install_element(SEGMENT_ROUTING_NODE, &srv6_cmd);
	install_element(SEGMENT_ROUTING_NODE, &no_srv6_cmd);
	install_element(SRV6_NODE, &srv6_locators_cmd);
	install_element(SRV6_NODE, &srv6_encap_cmd);
	install_element(SRV6_NODE, &srv6_sid_formats_cmd);
	install_element(SRV6_LOCS_NODE, &srv6_locator_cmd);
	install_element(SRV6_LOCS_NODE, &srv6_compress_locator_cmd);
	install_element(SRV6_LOCS_NODE, &no_srv6_locator_cmd);
	install_element(SRV6_SID_FORMATS_NODE, &srv6_sid_format_f3216_usid_cmd);
	install_element(SRV6_SID_FORMATS_NODE,
			&srv6_sid_format_uncompressed_cmd);
	install_element(SRV6_SID_FORMATS_NODE,
			&no_srv6_sid_format_f3216_usid_cmd);
	install_element(SRV6_SID_FORMATS_NODE,
			&no_srv6_sid_format_f4024_uncompressed_cmd);

	/* Command for configuration */
	install_element(SRV6_LOC_NODE, &locator_prefix_cmd);
	install_element(SRV6_LOC_NODE, &locator_behavior_cmd);
	install_element(SRV6_LOC_NODE, &locator_sid_format_cmd);
	install_element(SRV6_LOC_NODE, &no_locator_sid_format_cmd);
	/* alibgp opcode CLI extension */
	install_element(SRV6_LOC_NODE, &locator_opcode_cmd);
	install_element(SRV6_LOC_NODE, &no_locator_opcode_cmd);
	install_element(SRV6_LOC_NODE, &no_locator_endx_opcode_cmd);
	install_element(SRV6_ENCAP_NODE, &srv6_src_addr_cmd);
	install_element(SRV6_ENCAP_NODE, &no_srv6_src_addr_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&srv6_sid_format_usid_lib_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&no_srv6_sid_format_usid_lib_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&srv6_sid_format_usid_lib_explicit_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&no_srv6_sid_format_usid_lib_explicit_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&srv6_sid_format_usid_wlib_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&no_srv6_sid_format_usid_wlib_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&srv6_sid_format_usid_wide_lib_explicit_cmd);
	install_element(SRV6_SID_FORMAT_USID_F3216_NODE,
			&no_srv6_sid_format_usid_wide_lib_explicit_cmd);
	install_element(SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE,
			&srv6_sid_format_explicit_cmd);
	install_element(SRV6_SID_FORMAT_UNCOMPRESSED_F4024_NODE,
			&no_srv6_sid_format_explicit_cmd);

	/* Command for operation */
	install_element(VIEW_NODE, &show_srv6_locator_cmd);
	install_element(VIEW_NODE, &show_srv6_locator_detail_cmd);
	install_element(VIEW_NODE, &show_srv6_manager_cmd);
	install_element(VIEW_NODE, &show_srv6_tunnel_cmd);
	install_element(VIEW_NODE, &show_srv6_tunnel_nht_cmd);
	install_element(VIEW_NODE, &show_srv6_sidlist_cmd);
}
