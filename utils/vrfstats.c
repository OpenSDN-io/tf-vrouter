/*
 * vrfstats.c -- utility to dump vrf stats
 *
 * Copyright (c) 2013 Juniper Networks, Inc. All rights reserved.
 * Copyright Contributors to the OpenSDN project
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <stdbool.h>
#include <getopt.h>
#include <stddef.h>

#include "vr_os.h"

#include <sys/types.h>
#include <sys/socket.h>

#include <net/if.h>

#include "vr_types.h"
#include "vr_nexthop.h"
#include "nl_util.h"
#include "vr_mpls.h"
#include "vr_defs.h"

#include <json-c/json.h>

static struct nl_client *cl;
static unsigned int stats_op;
static int marker = -1;
static int vrf = -1;

static int get_set, dump_set;
static int help_set;
static bool dump_pending = false;

static int json_set = 0;
static json_object *json_root = NULL;
static json_object *json_rows = NULL;
const char *table_name = "vrfstats";

#define if_printf(cond, ...) \
    ((cond) ? printf(__VA_ARGS__) : 0)

static void
flush_json(void)
{
    printf("\n\n%s\n\n",
            json_object_to_json_string_ext(json_root,
                JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE));
    json_object_put(json_root);
}

/*
 * VRF statistics counters, in the order they are printed: the same table is
 * used by the text and JSON output. vvsd_eol tells that the counter is the
 * last one of its line.
 */
struct vr_vrf_stat_desc {
    const char *vvsd_name;
    size_t vvsd_offset;
    bool vvsd_eol;
};

#define VR_VRF_STAT(name, field, eol) \
    { name, offsetof(vr_vrf_stats_req, field), eol }

static const struct vr_vrf_stat_desc vr_vrf_stats_desc[] = {
    VR_VRF_STAT("Discards", vsr_discards, false),
    VR_VRF_STAT("Resolves", vsr_resolves, false),
    VR_VRF_STAT("Receives", vsr_receives, false),
    VR_VRF_STAT("L2 Receives", vsr_l2_receives, false),
    VR_VRF_STAT("Vrf Translates", vsr_vrf_translates, false),
    VR_VRF_STAT("Unknown Unicast Floods", vsr_uuc_floods, true),
    VR_VRF_STAT("Ecmp Composites", vsr_ecmp_composites, false),
    VR_VRF_STAT("L2 Mcast Composites", vsr_l2_mcast_composites, false),
    VR_VRF_STAT("Fabric Composites", vsr_fabric_composites, false),
    VR_VRF_STAT("Encap Composites", vsr_encap_composites, false),
    VR_VRF_STAT("Evpn Composites", vsr_evpn_composites, true),
    VR_VRF_STAT("Udp Tunnels", vsr_udp_tunnels, false),
    VR_VRF_STAT("Udp Mpls Tunnels", vsr_udp_mpls_tunnels, false),
    VR_VRF_STAT("Gre Mpls Tunnels", vsr_gre_mpls_tunnels, false),
    VR_VRF_STAT("Vxlan Tunnels", vsr_vxlan_tunnels, false),
    VR_VRF_STAT("Pbb Tunnels", vsr_pbb_tunnels, false),
    VR_VRF_STAT("Mpls over Mpls Tunnels", vsr_udp_mpls_over_mpls_tunnels, true),
    VR_VRF_STAT("L2 Encaps", vsr_l2_encaps, false),
    VR_VRF_STAT("Encaps", vsr_encaps, true),
    VR_VRF_STAT("GROs", vsr_gros, false),
    VR_VRF_STAT("Diags", vsr_diags, true),
    VR_VRF_STAT("Arp Virtual Proxys", vsr_arp_virtual_proxy, false),
    VR_VRF_STAT("Arp Virtual Stitchs", vsr_arp_virtual_stitch, false),
    VR_VRF_STAT("Arp Virtual Floods", vsr_arp_virtual_flood, false),
    VR_VRF_STAT("Arp Physical Stitchs", vsr_arp_physical_stitch, false),
    VR_VRF_STAT("Arp Tor Proxys", vsr_arp_tor_proxy, false),
    VR_VRF_STAT("Arp Physical Floods", vsr_arp_physical_flood, true),
};

#define VR_VRF_STATS_DESC_SIZE \
    (sizeof(vr_vrf_stats_desc) / sizeof(vr_vrf_stats_desc[0]))

static uint64_t
vr_vrf_stat_value(vr_vrf_stats_req *stats, const struct vr_vrf_stat_desc *desc)
{
    return *(uint64_t *)((char *)stats + desc->vvsd_offset);
}

/* JSON counterpart of vrf_stats_req_process(): all the counters of a VRF */
static void
vrf_stats_json(vr_vrf_stats_req *stats)
{
    unsigned int i;
    json_object *json_vrf = json_object_new_object();

    json_object_object_add(json_vrf, "Vrf", json_object_new_int(stats->vsr_vrf));
    for (i = 0; i < VR_VRF_STATS_DESC_SIZE; i++)
        json_object_object_add(json_vrf, vr_vrf_stats_desc[i].vvsd_name,
                json_object_new_int64(vr_vrf_stat_value(stats,
                        &vr_vrf_stats_desc[i])));

    if (stats_op == SANDESH_OP_GET)
        json_object_object_add(json_root, table_name, json_vrf);
    else
        json_object_array_add(json_rows, json_vrf);

    return;
}

static void
vrf_stats_req_process(void *s_req)
{
    vr_vrf_stats_req *stats = (vr_vrf_stats_req *)s_req;

    unsigned int i;

    marker = stats->vsr_vrf;
    if_printf(!json_set, "Vrf: %d\n", stats->vsr_vrf);
    for (i = 0; i < VR_VRF_STATS_DESC_SIZE; i++)
        if_printf(!json_set, "%s %" PRIu64 "%s", vr_vrf_stats_desc[i].vvsd_name,
                vr_vrf_stat_value(stats, &vr_vrf_stats_desc[i]),
                vr_vrf_stats_desc[i].vvsd_eol ? "\n" : ", ");

    if_printf(!json_set, "\n");

    if (json_set)
        vrf_stats_json(stats);

    return;
}

static void
response_process(void *s)
{
    vr_response_common_process((vr_response *)s, &dump_pending);
    return;
}

static void
vrfstats_fill_nl_callbacks()
{
    nl_cb.vr_vrf_stats_req_process = vrf_stats_req_process;
    nl_cb.vr_response_process = response_process;
}


static int
vr_stats_op(struct nl_client *cl)
{
    int ret;
    bool dump = false;

op_retry:
    switch (stats_op) {
    case SANDESH_OP_GET:
        ret = vr_send_vrf_stats_get(cl, 0, vrf);
        break;

    case SANDESH_OP_DUMP:
        dump = true;
        ret = vr_send_vrf_stats_dump(cl, 0, marker);
        break;

    default:
        ret = -EINVAL;
        break;
    }

    if (ret < 0)
        return ret;

    ret = vr_recvmsg(cl, dump);
    if (ret <= 0)
        return ret;

    if (dump_pending)
        goto op_retry;

    return 0;
}

enum opt_index {
    GET_OPT_INDEX,
    DUMP_OPT_INDEX,
    HELP_OPT_INDEX,
    JSON_OPT_INDEX,
    MAX_OPT_INDEX
};

static struct option long_options[] = {
    [GET_OPT_INDEX]     =   {"get",     required_argument,  &get_set,       1},
    [DUMP_OPT_INDEX]    =   {"dump",    no_argument,        &dump_set,      1},
    [HELP_OPT_INDEX]    =   {"help",    no_argument,        &help_set,      1},
    [JSON_OPT_INDEX]    =   {"json",    no_argument,        &json_set,      1},
    [MAX_OPT_INDEX]     =   {NULL,    0,                  0,              0},
};

static void
Usage()
{
    printf("Usage: vrfstats --get <vrf> [--json]\n");
    printf("                --dump [--json]\n");
    printf("                --help\n");
    printf("\n");

    printf("--get <vrf>    Displays packet statistics for the vrf <vrf>\n");
    printf("--dump         Displays packet statistics for all vrfs\n");
    printf("--json         Formats the output as a JSON\n");
    printf("--help         Displays this help message\n");

    exit(-EINVAL);
}

static void
parse_long_opts(int opt_index, char *opt_arg)
{
    errno = 0;
    switch (opt_index) {
    case GET_OPT_INDEX:
        vrf = strtol(opt_arg, NULL, 0);
        stats_op = SANDESH_OP_GET;

        break;

    case DUMP_OPT_INDEX:
        stats_op = SANDESH_OP_DUMP;
        break;

    case JSON_OPT_INDEX:
        break;

    case HELP_OPT_INDEX:
    default:
        Usage();
        break;
    }

    if (errno)
        Usage();
    return;
}

static void
validate_options(void)
{
    int options;
    options = get_set + dump_set + help_set;
    if (!options)
        Usage();

    if (options > 1 || help_set)
        Usage();

    return;
}

int
main(int argc, char *argv[])
{
    char opt;
    int ret, option_index;

    vrfstats_fill_nl_callbacks();

    while (((opt = getopt_long(argc, argv, "j",
                        long_options, &option_index)) >= 0)) {
        switch (opt) {
        case 0:
            parse_long_opts(option_index, optarg);
            break;

        case 'j':
            json_set = 1;
            break;

        default:
            Usage();
        }
    }

    validate_options();

    if (json_set) {
        json_root = json_object_new_object();
        if (stats_op == SANDESH_OP_DUMP) {
            json_rows = json_object_new_array();
            json_object_object_add(json_root, table_name, json_rows);
        }

        if (atexit(flush_json)) {
            printf ("Failed to set JSON flush function\n");
        }
    }

    cl = vr_get_nl_client(VR_NETLINK_PROTO_DEFAULT);
    if (!cl) {
        exit(1);
    }

    vr_stats_op(cl);

    return 0;
}
