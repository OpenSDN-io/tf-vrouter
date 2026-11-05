/*
 * flow.c -- flow handling utility
 *
 * Copyright (c) 2013 Juniper Networks, Inc. All rights reserved.
 * Copyright Contributors to the OpenSDN project
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdbool.h>
#include <assert.h>
#include <time.h>
#include <inttypes.h>

#include <sys/types.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/mman.h>
#if defined(__linux__)
#include <asm/types.h>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_ether.h>
#endif

#include <net/if.h>
#if defined(__linux__)
#include <netinet/ether.h>
#endif

#include <json-c/json.h>

#include "vr_types.h"
#include "vr_qos.h"
#include "vr_flow.h"
#include "vr_mirror.h"
#include "vr_genetlink.h"
#include "nl_util.h"
#include "vr_os.h"
#include "ini_parser.h"
#include "vr_packet.h"
#include "vr_message.h"
#include "vr_mem.h"

#define TABLE_FLAG_VALID        0x1

#define MAX_FLOW_NL_MSG_BUNCH   15
#define MAX_FLOWS               4000000

static int mem_fd;

static int dvrf_set, mir_set, show_evicted_set, sock_dir_set;
static int help_set, match_set, get_set, force_evict_set, json_set = 0;
static unsigned short dvrf;
static int list, flow_cmd, mirror = -1;
static unsigned long flow_index;
static int rate, stats, perf, flush, bunch = 1;
static bool more = false;

#define FLOW_GET_FIELD_LENGTH   30
#define FLOW_COMPONENT_NH_COUNT 16

char src_vif_name[IFNAMSIZ];
char src_l3_vif_name[IFNAMSIZ], dst_l3_vif_name[IFNAMSIZ];
char src_l2_vif_name[IFNAMSIZ], dst_l2_vif_name[IFNAMSIZ];
vr_interface_req *src_vif, *src_l3_vif, *dst_l3_vif, *resp_vif;
vr_interface_req *src_l2_vif, *dst_l2_vif;

vr_nexthop_req *src_nh, *resp_nh;
vr_nexthop_req *src_l3_nh, *dst_l3_nh;
vr_nexthop_req *src_l2_nh, *dst_l2_nh;
vr_nexthop_req *component_nh[FLOW_COMPONENT_NH_COUNT];
vr_nexthop_req *mirror_nh, *mirror1_nh;

vr_route_req *resp_rt;
vr_route_req *src_l3_rt, *dst_l3_rt;
vr_route_req *src_l2_rt, *dst_l2_rt;

uint8_t req_prefix[VR_IP6_ADDRESS_LEN];
uint8_t req_mac[VR_ETHER_ALEN];

vr_mirror_req *resp_mirror;

vr_drop_stats_req *resp_ds, *global_ds;

unsigned char addr_string[INET6_ADDRSTRLEN];
int ecmp_index = -1;

/* match variables */
static unsigned int match_family, match_family_size;
static int32_t match_port1 = -1, match_port2 = -1;
static int32_t match_proto = -1, match_vrf = -1;
static char *match_ip1, *match_ip2;

/* to accommodate '*' */
bool match_ip1_set, match_ip2_set;

struct flow_table {
    struct vr_flow_entry *ft_entries;
    u_int64_t ft_entries_p;
    u_int64_t ft_span;
    u_int64_t ft_processed;
    u_int64_t ft_created;
    u_int64_t ft_added;
    u_int64_t ft_deleted;
    u_int64_t ft_changed;
    u_int64_t ft_total_entries;
    unsigned int ft_burst_free_tokens;
    unsigned int ft_hold_entries;
    unsigned int ft_num_entries;
    unsigned int ft_flags;
    unsigned int ft_cpus;
    unsigned int ft_hold_oflows;
    unsigned int ft_hold_stat_count;
    unsigned int ft_oflow_entries;
    u_int32_t ft_hold_stat[128];
    char flow_table_path[256];
} main_table;

struct flow_md {
    unsigned int fmd_index;
    unsigned int fmd_gen_id;
};


struct nl_client *cl;
vr_flow_req flow_req;
vr_flow_table_data ftable;
static struct flow_md flow_md_mem[MAX_FLOWS];
static int array_index;

static void flow_dump_nexthop(vr_nexthop_req *, vr_interface_req *,
        char *, bool);
static vr_nexthop_req *flow_get_nexthop(int);
static int flow_table_map(vr_flow_table_data *);
static int flow_table_get(void);

static json_object *json_root = NULL;
const char *table_name = "flow";

#define if_printf(cond, ...) \
    ((cond) ? printf(__VA_ARGS__) : 0)

static void
response_process(void *sresp)
{
    vr_response *resp = (vr_response *)sresp;

    if (resp->resp_code < 0) {
        printf("%s: %s\n", __func__, strerror(-resp->resp_code));
        exit(-2);
    }

    return;
}

static void
flow_response_process(void *sresp)
{
    if (array_index == -1)
        return;

    vr_flow_response *resp = (vr_flow_response *)sresp;
    flow_md_mem[array_index].fmd_index = resp->fresp_index;
    flow_md_mem[array_index].fmd_gen_id = resp->fresp_gen_id;
    return;
}


static void
flow_table_data_process(void *sreq)
{
    vr_flow_table_data *ftable = (vr_flow_table_data *)sreq;

    flow_table_map(ftable);

    return;
}

static void
interface_req_process(void *arg)
{
    vr_interface_req *req = (vr_interface_req *)arg;

    resp_vif = vr_interface_req_get_copy(req);

    return;
}

static void
nexthop_req_process(void *arg)
{
    vr_nexthop_req *req = (vr_nexthop_req *)arg;

    resp_nh = vr_nexthop_req_get_copy(req);

    return;
}

static void
route_req_process(void *arg)
{
    vr_route_req *req = (vr_route_req *)arg;

    resp_rt = vr_route_req_get_copy(req);

    return;
}

static void
drop_stats_req_process(void *arg)
{
    vr_drop_stats_req *req = (vr_drop_stats_req *)arg;

    resp_ds = vr_drop_stats_req_get_copy(req);

    return;
}

static void
flow_fill_nl_callbacks()
{
    nl_cb.vr_response_process = response_process;
    nl_cb.vr_flow_response_process = flow_response_process;
    nl_cb.vr_flow_table_data_process = flow_table_data_process;
    nl_cb.vr_interface_req_process = interface_req_process;
    nl_cb.vr_nexthop_req_process = nexthop_req_process;
    nl_cb.vr_route_req_process = route_req_process;
    nl_cb.vr_drop_stats_req_process = drop_stats_req_process;
}

struct vr_flow_entry *
flow_get(unsigned long flow_index)
{
    if (flow_index >= main_table.ft_num_entries)
        return NULL;

    return &main_table.ft_entries[flow_index];
}

static vr_drop_stats_req *
flow_get_dropstats(void)
{
    int ret;

    ret = vr_send_drop_stats_get(cl, 0, 0);
    if (ret < 0)
        return NULL;

    ret = vr_recvmsg(cl, false);
    if (ret <= 0)
        return NULL;

    return resp_ds;
}

static vr_nexthop_req *
flow_get_nexthop(int id)
{
    int ret;

    resp_nh = NULL;

    ret = vr_send_nexthop_get(cl, 0, id);
    if (ret < 0)
        return NULL;

    ret = vr_recvmsg(cl, false);
    if (ret <= 0)
        return NULL;

    return resp_nh;
}

static vr_nexthop_req *
flow_get_mirror_nh(int id)
{
    int ret;

    ret = vr_send_mirror_get(cl, 0, id);
    if (ret < 0)
        return NULL;

    ret = vr_recvmsg(cl, false);
    if (ret <= 0)
        return NULL;

    return flow_get_nexthop(resp_mirror->mirr_nhid);
}

static vr_interface_req *
flow_get_vif(int vif_index)
{
    int ret;

    ret = vr_send_interface_get(cl, 0, vif_index, -1, 0, 0);
    if (ret < 0)
        return NULL;

    ret = vr_recvmsg(cl, false);
    if (ret <= 0)
        return NULL;

    return resp_vif;
}

static vr_route_req *
flow_get_route(unsigned int family, unsigned int vrf, uint8_t *prefix)
{
    int ret;
    unsigned int prefix_size;

    switch (family) {
    case AF_INET:
        prefix_size = VR_IP_ADDRESS_LEN;
        break;

    case AF_INET6:
        prefix_size = VR_IP6_ADDRESS_LEN;
        break;

    case AF_BRIDGE:
        prefix_size = VR_ETHER_ALEN;
        memcpy(req_mac, prefix, prefix_size);
        break;

    default:
        return NULL;
    }

    memcpy(req_prefix, prefix, prefix_size);
    if (family == AF_BRIDGE) {
        ret = vr_send_route_get(cl, 0, vrf, family, NULL, 0, req_mac);
    } else {
        ret = vr_send_route_get(cl, 0, vrf, family, req_prefix,
                prefix_size * 8, req_mac);
    }

    if (ret < 0)
        return NULL;

    ret = vr_recvmsg(cl, false);
    if (ret <= 0)
        return NULL;

    return resp_rt;
}

const char *
flow_get_drop_reason(uint8_t drop_code)
{
    switch (drop_code) {
    case VR_FLOW_DR_UNKNOWN:
        return "Unknown";
    case VR_FLOW_DR_UNAVIALABLE_INTF:
        return "IntfErr";
    case VR_FLOW_DR_IPv4_FWD_DIS:
        return "Ipv4Dis";
    case VR_FLOW_DR_UNAVAILABLE_VRF:
        return "VrfErr";
    case VR_FLOW_DR_NO_SRC_ROUTE:
        return "NoSrcRt";
    case VR_FLOW_DR_NO_DST_ROUTE:
        return "NoDstRt";
    case VR_FLOW_DR_AUDIT_ENTRY:
        return "Audit";
    case VR_FLOW_DR_VRF_CHANGE:
        return "VrfChange";
    case VR_FLOW_DR_NO_REVERSE_FLOW:
        return "NoRevFlow";
    case VR_FLOW_DR_REVERSE_FLOW_CHANGE:
        return "RevFlowChng";
    case VR_FLOW_DR_NAT_CHANGE:
        return "NatChng";
    case VR_FLOW_DR_FLOW_LIMIT:
        return "FlowLim";
    case VR_FLOW_DR_LINKLOCAL_SRC_NAT:
        return "LinkSrcNatErr";
    case VR_FLOW_DR_FAILED_VROUTER_INSTALL:
        return "VrouterInstallFail";
    case VR_FLOW_DR_INVALID_L2_FLOW:
        return "InvalidL2Flow";
    case VR_FLOW_DR_FLOW_ON_TSN:
        return "TSNFlow";
    case VR_FLOW_DR_PORT_MAP_DROP:
        return "NoFipPortMap";
    case VR_FLOW_DR_NO_SRC_ROUTE_L2RPF:
        return "NoSrcRtRpfNh";
    case VR_FLOW_DR_FAT_FLOW_NAT_CONFLICT:
        return "FatFlowNatConflict";
    case VR_FLOW_DR_POLICY:
        return "Policy";
    case VR_FLOW_DR_OUT_POLICY:
        return "OutPolicy";
    case VR_FLOW_DR_SG:
        return "SG";
    case VR_FLOW_DR_OUT_SG:
        return "OutSG";
    case VR_FLOW_DR_REVERSE_SG:
        return "RevSG";
    case VR_FLOW_DR_REVERSE_OUT_SG:
        return "RevOutSG";
    case VR_FLOW_DR_FW_POLICY:
        return "FwPolicy";
    case VR_FLOW_DR_OUT_FW_POLICY:
        return "OutFwPolicy";
    case VR_FLOW_DR_REVERSE_FW_POLICY:
        return "RevFwPolicy";
    case VR_FLOW_DR_REVERSE_OUT_FW_POLICY:
        return "RevOutFwPolicy";
    case VR_FLOW_DR_SAME_FLOW_RFLOW_KEY:
        return "SameFlowRflowKey";
    case VR_FLOW_DR_NO_MIRROR_ENTRY:
        return "NoMirrorentry";
    case VR_FLOW_DR_FWAAS_POLICY:
        return "FWAASPolicy";
    case VR_FLOW_DR_OUT_FWAAS_POLICY:
        return "OutFWAASPolicy";
    case VR_FLOW_DR_REVERSE_FWAAS_POLICY:
        return "RevFWAASPolicy";
    case VR_FLOW_DR_REVERSE_OUT_FWAAS_POLICY:
        return "RevOutFWAASPolicy";
    default:
        break;
    }
    return NULL;
}

static void
flow_dump_legend(void)
{
    if_printf(!json_set, "Action:F=Forward, D=Drop ");
    if_printf(!json_set, "N=NAT(S=SNAT, D=DNAT, Ps=SPAT, Pd=DPAT, ");
    if_printf(!json_set, "L=Link Local Port)\n");

    if_printf(!json_set, " Other:K(nh)=Key_Nexthop, S(nh)=RPF_Nexthop\n");
    if_printf(!json_set, " Flags:E=Evicted, Ec=Evict Candidate, N=New Flow, M=Modified Dm=Delete Marked\n");
    if_printf(!json_set, "TCP(r=reverse):S=SYN, F=FIN, R=RST, C=HalfClose, E=Established, D=Dead\n");
    if_printf(!json_set, "\n");

    return;
}

static bool
flow_match_dest(struct vr_flow_entry *fe, uint8_t *addr, int32_t port)
{
    if (!addr && (port < 0))
        return false;

    if (!memcmp(&fe->fe_key.flow_ip[VR_IP_ADDR_SIZE(fe->fe_type)],
                addr, match_family_size)) {
        if (port < 0)
            return true;
        if (ntohs(fe->fe_key.flow_dport) == port)
            return true;
    }

    return false;
}

static bool
flow_match_source(struct vr_flow_entry *fe, uint8_t *addr, int32_t port)
{
    if (!addr && (port < 0))
        return false;

    if (!addr || !memcmp(fe->fe_key.flow_ip, addr, match_family_size)) {
        if (port < 0)
            return true;
        if (ntohs(fe->fe_key.flow_sport) == port)
            return true;
    }

    return false;
}

/*
 * Helpers shared by the text and the JSON output
 */

#define FLOW_ARRAY_SIZE(a)      (sizeof(a) / sizeof((a)[0]))

/*
 * Flag designations: the short name is used by the flow list (-l), the long
 * name by the flow entry (--get). ffd_in_list/ffd_in_get tell whether the
 * text output of -l/--get shows the flag; the JSON output shows all flags.
 */
struct flow_flag_desc {
    unsigned int ffd_flag;
    const char *ffd_short;
    const char *ffd_long;
    bool ffd_in_list;
    bool ffd_in_get;
};

/* Must stay in the ascending bit order, as they used to be printed */
static const struct flow_flag_desc flow_nat_flags[] = {
    {VR_FLOW_FLAG_SNAT,             "S",    "SourceNAT", true, true},
    {VR_FLOW_FLAG_SPAT,             "Ps",   "SourcePortNAT", true, true},
    {VR_FLOW_FLAG_DNAT,             "D",    "DestinationNAT", true, true},
    {VR_FLOW_FLAG_DPAT,             "Pd",   "DestinationPortNAT", true, true},
    {VR_FLOW_FLAG_LINK_LOCAL,       "L",    "LinkLocalNAT", true, true},
};

static const struct flow_flag_desc flow_entry_flags[] = {
    {VR_FLOW_FLAG_EVICTED,          "E",    "EVICTED", true, true},
    {VR_FLOW_FLAG_EVICT_CANDIDATE,  "Ec",   "EVICT CANDIDATE", true, true},
    {VR_FLOW_FLAG_NEW_FLOW,         "N",    "NEW", true, true},
    {VR_FLOW_FLAG_MODIFIED,         "M",    "MODIFIED", true, true},
    {VR_FLOW_FLAG_DELETE_MARKED,    "Dm",   "DELETE MARKED", true, false},
    {VR_FLOW_FLAG_MIRROR,           "Mi",   "MIRROR", false, true},
};

static const struct flow_flag_desc flow_tcp_flags[] = {
    {VR_FLOW_TCP_SYN,               "S",    "SYN", true, true},
    {VR_FLOW_TCP_SYN_R,             "Sr",   "SYN(REVERSE)", true, true},
    {VR_FLOW_TCP_ESTABLISHED,       "E",    "ESTABLISHED", true, true},
    {VR_FLOW_TCP_ESTABLISHED_R,     "Er",   "ESTABLISHED(REVERSE)", true, true},
    {VR_FLOW_TCP_FIN,               "F",    "FIN", true, true},
    {VR_FLOW_TCP_FIN_R,             "Fr",   "FIN(REVERSE)", true, true},
    {VR_FLOW_TCP_RST,               "R",    "RESET", true, true},
    {VR_FLOW_TCP_HALF_CLOSE,        "C",    "HALFCLOSED", true, true},
    {VR_FLOW_TCP_DEAD,              "D",    "DEAD", true, true},
};

/* Flow actions: the short name is used by -l, the long one by --get */
static const char *
flow_action_name(uint8_t action, bool long_name)
{
    switch (action) {
    case VR_FLOW_ACTION_HOLD:
        return long_name ? "HOLD" : "H";
    case VR_FLOW_ACTION_FORWARD:
        return long_name ? "FORWARD" : "F";
    case VR_FLOW_ACTION_DROP:
        return long_name ? "DROP" : "D";
    case VR_FLOW_ACTION_NAT:
        return long_name ? "NAT" : "N";
    default:
        break;
    }

    return long_name ? "Unknown" : "U";
}

static const char *
flow_flag_name(const struct flow_flag_desc *desc, bool long_name)
{
    return long_name ? desc->ffd_long : desc->ffd_short;
}

/* Whether the text output of --get (long_name) or -l shows the flag */
static bool
flow_flag_shown(const struct flow_flag_desc *desc, bool long_name)
{
    return long_name ? desc->ffd_in_get : desc->ffd_in_list;
}

/*
 * Prints the names of the set flags, each one followed by sep.
 * Returns the number of printed characters.
 */
static int
flow_print_flags(const struct flow_flag_desc *desc, unsigned int count,
        unsigned int flags, bool long_name, const char *sep)
{
    unsigned int i;
    int printed = 0;
    const char *name;

    for (i = 0; i < count; i++) {
        name = flow_flag_name(&desc[i], long_name);
        if ((flags & desc[i].ffd_flag) && flow_flag_shown(&desc[i], long_name))
            printed += if_printf(!json_set, "%s%s", name, sep);
    }

    return printed;
}

/* Concatenates the short names of the set flags into buf */
static void
flow_flags_string(const struct flow_flag_desc *desc, unsigned int count,
        unsigned int flags, char *buf, size_t size)
{
    unsigned int i;
    size_t len = 0, name_len;

    memset(buf, 0, size);
    for (i = 0; i < count; i++) {
        if (!(flags & desc[i].ffd_flag) || !flow_flag_shown(&desc[i], false))
            continue;

        name_len = strlen(desc[i].ffd_short);
        if (len + name_len >= size)
            break;
        memcpy(buf + len, desc[i].ffd_short, name_len);
        len += name_len;
    }

    return;
}

/*
 * Fills src and dst (INET6_ADDRSTRLEN bytes each) with the addresses of
 * the flow key. Returns false for non IP flows, leaving them untouched.
 */
static bool
flow_entry_addresses(struct vr_flow_entry *fe, char *src, char *dst)
{
    if ((fe->fe_type != VP_TYPE_IP) && (fe->fe_type != VP_TYPE_IP6))
        return false;

    inet_ntop(VR_FLOW_FAMILY(fe->fe_type), fe->fe_key.flow_ip,
            src, INET6_ADDRSTRLEN);
    inet_ntop(VR_FLOW_FAMILY(fe->fe_type),
            &fe->fe_key.flow_ip[VR_IP_ADDR_SIZE(fe->fe_type)],
            dst, INET6_ADDRSTRLEN);

    return true;
}

/*
 * Returns true if the active flow entry has to be listed according to
 * --show-evicted and the --match criteria
 */
static bool
flow_entry_is_listed(struct vr_flow_entry *fe)
{
    bool smatch, dmatch;

    if ((fe->fe_flags & VR_FLOW_FLAG_EVICTED) &&
            !show_evicted_set) {
        return false;
    }


    if (match_vrf >= 0) {
        if (fe->fe_vrf != match_vrf)
            return false;
    }

    if (match_proto >= 0) {
        if (fe->fe_key.flow_proto != match_proto)
            return false;
    }

    if (match_family) {
        if (match_family != VR_FLOW_FAMILY(fe->fe_type)) {
            return false;
        }

        smatch = dmatch = false;
        if (match_ip1_set) {
            smatch = flow_match_source(fe, match_ip1, match_port1);
            if (!smatch) {
                dmatch = flow_match_dest(fe, match_ip1, match_port1);
            }
        }

        if (match_ip2_set) {
            if (smatch) {
                dmatch = flow_match_dest(fe, match_ip2, match_port2);
                if (!dmatch)
                    return false;
            } else if (dmatch) {
                smatch = flow_match_source(fe, match_ip2, match_port2);
                if (!smatch)
                    return false;
            } else {
                smatch = flow_match_source(fe, match_ip2, match_port2);
                if (!smatch) {
                    dmatch = flow_match_dest(fe, match_ip2, match_port2);
                }

            }
        }

        if (!smatch && !dmatch)
            return false;

        if (match_ip1_set && match_ip2_set) {
            if (!smatch || !dmatch) {
                return false;
            }
        }
    }

    return true;
}

/*
 * JSON helpers
 */
static void
flush_json(void)
{
    printf("\n\n%s\n\n",
            json_object_to_json_string_ext(json_root,
                JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE));
    json_object_put(json_root);
}

static json_object *
json_new_string_or_null(const char *str)
{
    return str ? json_object_new_string(str) : NULL;
}

static json_object *
json_new_addr_port(const char *addr, int port)
{
    json_object *json_ap = json_object_new_object();

    json_object_object_add(json_ap, "Address", json_new_string_or_null(addr));
    json_object_object_add(json_ap, "Port", json_object_new_int(port));

    return json_ap;
}

static json_object *
json_new_packets_bytes(uint64_t packets, uint64_t bytes)
{
    json_object *json_stats = json_object_new_object();

    json_object_object_add(json_stats, "Packets", json_object_new_int64(packets));
    json_object_object_add(json_stats, "Bytes", json_object_new_int64(bytes));

    return json_stats;
}

/* JSON counterpart of flow_print_flags(): includes all the set flags */
static json_object *
flow_flags_json(const struct flow_flag_desc *desc, unsigned int count,
        unsigned int flags, bool long_name)
{
    unsigned int i;
    const char *name;
    json_object *json_flags = json_object_new_array();

    for (i = 0; i < count; i++) {
        name = flow_flag_name(&desc[i], long_name);
        if (flags & desc[i].ffd_flag)
            json_object_array_add(json_flags, json_object_new_string(name));
    }

    return json_flags;
}

static void
flow_print_spaces(void)
{
    unsigned int i;

    for (i = 0; i < FLOW_GET_FIELD_LENGTH; i++)
        if_printf(!json_set, "%c", ' ');
    return;
}

static void
flow_print_field_name(const char *field)
{
    unsigned int printed = 0, i;

    printed = if_printf(!json_set, "%s:", field);
    if (printed < FLOW_GET_FIELD_LENGTH) {
        for (i = printed; i < FLOW_GET_FIELD_LENGTH; i++)
            if_printf(!json_set, " ");
    }

    return;
}

static void
flow_print_nh_header(vr_nexthop_req *nh)
{
    if_printf(!json_set, "NextHop(Index, VRF, Type): %u, %u, ",
            nh->nhr_id, nh->nhr_vrf);
    if_printf(!json_set, "%s", vr_nexthop_type_string(nh));
    if_printf(!json_set, "\n");
    return;
}

static void
flow_print_vif(vr_interface_req *vif, char *vif_name, bool ingress)
{
    if (vif) {
        flow_print_spaces();
        if (ingress)
            if_printf(!json_set, "Ingress ");
        else
            if_printf(!json_set, "Egress ");
        if_printf(!json_set, "Interface(Index, VRF, OS): vif0/%u, %d, %s\n",
                vif->vifr_idx, vif->vifr_vrf, vif_name);

        flow_print_spaces();
        if_printf(!json_set, "Interface Statistics(Out, In, Errors): %" PRIu64 ", %" PRIu64 ", %" PRIu64 "\n",
                vif->vifr_opackets, vif->vifr_ipackets,
                vif->vifr_ierrors + vif->vifr_oerrors);
    }

    return;
}

static void
flow_dump_tunnel(vr_nexthop_req *nh, vr_interface_req *vif,
       char *vif_name, bool ingress)
{
    if (nh) {
        flow_print_nh_header(nh);
        flow_print_spaces();
        if_printf(!json_set, "Tunnel Source: ");
        if (nh->nhr_family == AF_INET) {
            if_printf(!json_set, "%s\n",
                    inet_ntop(nh->nhr_family, &nh->nhr_tun_dip,
                        addr_string, sizeof(addr_string)));
        } else if (nh->nhr_family == AF_INET6) {
            if_printf(!json_set, "%s\n",
                    inet_ntop(nh->nhr_family, nh->nhr_tun_dip6,
                        addr_string, sizeof(addr_string)));
        }
    }

    flow_print_vif(vif, vif_name, ingress);
    return;
}

static void
flow_dump_composite(vr_nexthop_req *nh, vr_interface_req *vif,
        char *vif_name, bool ingress)
{
    unsigned int i;

    if (nh) {
        flow_print_nh_header(nh);
        flow_print_spaces();
        if (nh->nhr_flags & NH_FLAG_COMPOSITE_ECMP) {
            if_printf(!json_set, "ECMP\n");
            flow_print_spaces();
            for (i = 0; i < nh->nhr_nh_list_size; i++) {
                if (i >= FLOW_COMPONENT_NH_COUNT)
                    break;

                if_printf(!json_set, "%d", nh->nhr_nh_list[i]);
                if (ecmp_index == i)
                    if_printf(!json_set, "*");
                if_printf(!json_set, ", ");
            }
            if_printf(!json_set, "\n");
            flow_print_spaces();
            if (ecmp_index >= 0) {
                nh = flow_get_nexthop(nh->nhr_nh_list[ecmp_index]);
                flow_dump_nexthop(nh, vif, vif_name, ingress);
            }
        }
    }

    return;
}

static void
flow_dump_encap(vr_nexthop_req *nh, vr_interface_req *vif,
        char *vif_name, bool ingress)
{
    flow_print_nh_header(nh);
    flow_print_vif(vif, vif_name, ingress);

    return;
}

static void
flow_dump_nexthop(vr_nexthop_req *src, vr_interface_req *vif,
        char *vif_name, bool ingress)
{
    if (src) {
        switch (src->nhr_type) {
        case NH_ENCAP:
        case NH_RCV:
            flow_dump_encap(src, vif, vif_name, ingress);
            break;

        case NH_COMPOSITE:
            flow_dump_composite(src, vif, vif_name, ingress);
            break;

        case NH_TUNNEL:
            flow_dump_tunnel(src, vif, vif_name, ingress);
            break;

        default:
            break;
        }
    }

    return;
}

static void
flow_dump_source(vr_nexthop_req *src)
{
    flow_print_field_name("Expected Source");
    flow_dump_nexthop(src, src_vif, src_vif_name, true);

    return;
}

static void
flow_dump_mirror(vr_nexthop_req *req)
{
    if (req->nhr_type == NH_TUNNEL) {
        if_printf(!json_set, "NextHop %u\n", req->nhr_id);
        flow_print_spaces();
        if_printf(!json_set, "To Destination ");
        if (req->nhr_family == AF_INET) {
            if_printf(!json_set, "%s ", inet_ntop(req->nhr_family, &req->nhr_tun_dip,
                        addr_string, sizeof(addr_string)));
        } else if (req->nhr_family == AF_INET6) {
            if_printf(!json_set, "%s ", inet_ntop(req->nhr_family, req->nhr_tun_dip6,
                        addr_string, sizeof(addr_string)));
        }

        if (req->nhr_vrf < 0)
            if_printf(!json_set, "in the same VRF (%d)\n", req->nhr_vrf);
        else
            if_printf(!json_set, "in VRF %d\n", req->nhr_vrf);
        flow_print_spaces();
        if (req->nhr_flags & NH_FLAG_TUNNEL_SIP_COPY) {
            if_printf(!json_set, "Tunnel Source IP from packet\n");
        } else {
            if_printf(!json_set, "Tunnel Source IP ");
            if (req->nhr_family == AF_INET) {
                if_printf(!json_set, "%s ", inet_ntop(req->nhr_family, &req->nhr_tun_sip,
                        addr_string, sizeof(addr_string)));
            } else if (req->nhr_family == AF_INET6) {
                if_printf(!json_set, "%s ", inet_ntop(req->nhr_family, req->nhr_tun_sip6,
                            addr_string, sizeof(addr_string)));
            }
        }
    } else {
        if_printf(!json_set, "NextHop %u of type %u", req->nhr_id, req->nhr_type);
    }

    return;
}


static uint64_t
flow_sum_drops_stats(vr_drop_stats_req *req)
{
    uint64_t sum = 0;

    sum += req->vds_flow_queue_limit_exceeded;
    sum += req->vds_flow_no_memory;
    sum += req->vds_flow_invalid_protocol;
    sum += req->vds_flow_nat_no_rflow;
    sum += req->vds_flow_action_drop;
    sum += req->vds_flow_action_invalid;
    sum += req->vds_flow_unusable;
    sum += req->vds_flow_table_full;
    sum += req->vds_drop_new_flow;

    return sum;
}

static void
flow_dump_entry(struct vr_flow_entry *fe)
{
    char in_src[INET6_ADDRSTRLEN], in_dest[INET6_ADDRSTRLEN];
    char in_rsrc[INET6_ADDRSTRLEN], in_rdest[INET6_ADDRSTRLEN];
    char in_rt[INET6_ADDRSTRLEN];

    struct vr_flow_entry *rfe;

    if (!json_set)
        system(CLEAN_SCREEN_CMD);
    flow_print_field_name("Flow Index");
    if_printf(!json_set, "%lu\n", flow_index);

    flow_print_field_name("Flow Generation ID");
    if_printf(!json_set, "%u\n", fe->fe_gen_id);

    flow_print_field_name("Reverse Flow Index");
    if ((fe->fe_flags & VR_RFLOW_VALID) && (fe->fe_rflow >= 0)) {
        if_printf(!json_set, "%u", fe->fe_rflow);
        rfe = flow_get(fe->fe_rflow);
        if (rfe)
            flow_entry_addresses(rfe, in_rsrc, in_rdest);

    } else {
        if_printf(!json_set, "-1");
    }
    if_printf(!json_set, "\n");

    flow_entry_addresses(fe, in_src, in_dest);


    flow_print_field_name("VRF");
    if_printf(!json_set, "%d\n", fe->fe_vrf);

    flow_print_field_name("Destination VRF");
    if (fe->fe_flags & VR_FLOW_FLAG_VRFT) {
        if_printf(!json_set, "%d", fe->fe_dvrf);
    } else {
        if_printf(!json_set, "%d", fe->fe_vrf);
    }
    if_printf(!json_set, "\n");

    flow_print_field_name("Flow Source");
    if_printf(!json_set, "[%s]:%-5u\n", in_src, ntohs(fe->fe_key.flow_sport));

    flow_print_field_name("Flow Destination");
    if_printf(!json_set, "[%s]:%-5u\n", in_dest, ntohs(fe->fe_key.flow_dport));

    flow_print_field_name("Flow Protocol");
    if_printf(!json_set, "%s\n", vr_proto_string(fe->fe_key.flow_proto));

    if(fe->fe_underlay_ecmp_index >= 0) {
        flow_print_field_name("Flow Underlay ECMP Index");
        if_printf(!json_set, "%d\n", fe->fe_underlay_ecmp_index);
    }

    flow_print_field_name("Flow Action");
    if_printf(!json_set, "%s", flow_action_name(fe->fe_action, true));
    if (fe->fe_action == VR_FLOW_ACTION_DROP) {
        if_printf(!json_set, ":");
        flow_print_spaces();
        if_printf(!json_set, "%s", flow_get_drop_reason(fe->fe_drop_reason));
    } else if (fe->fe_action == VR_FLOW_ACTION_NAT) {
        if_printf(!json_set, ": ");
        flow_print_flags(flow_nat_flags, FLOW_ARRAY_SIZE(flow_nat_flags),
                fe->fe_flags, true, ", ");
    }
    if_printf(!json_set, "\n");

    if (fe->fe_action == VR_FLOW_ACTION_NAT) {
        flow_print_spaces();
        if_printf(!json_set, "NAT(Source, Destination): ");
        if (rfe) {
            if (fe->fe_flags & VR_FLOW_FLAG_SNAT)
                if_printf(!json_set, "[%s]:", in_rdest);
            else
                if_printf(!json_set, "[%s]:", in_src);

            if (fe->fe_flags & VR_FLOW_FLAG_SPAT)
                if_printf(!json_set, "%d", ntohs(rfe->fe_key.flow_dport));
            else
                if_printf(!json_set, "%d", ntohs(fe->fe_key.flow_sport));
            if_printf(!json_set, ", ");

            if (fe->fe_flags & VR_FLOW_FLAG_DNAT)
                if_printf(!json_set, "[%s]:", in_rsrc);
            else
                if_printf(!json_set, "[%s]:", in_dest);

            if (fe->fe_flags & VR_FLOW_FLAG_DPAT)
                if_printf(!json_set, "%d", ntohs(rfe->fe_key.flow_sport));
            else
                if_printf(!json_set, "%d", ntohs(fe->fe_key.flow_dport));
        }
        if_printf(!json_set, "\n");
    }

    if (src_nh) {
        flow_dump_source(src_nh);
    }


    if (src_l3_rt) {
        flow_print_field_name("Source Information");
        if_printf(!json_set, "VRF: %u\n", src_l3_rt->rtr_vrf_id);
        address_mask(src_l3_rt->rtr_prefix, src_l3_rt->rtr_prefix_len,
                src_l3_rt->rtr_family);
        flow_print_spaces();
        if_printf(!json_set, "Layer 3 Route Information\n");
        flow_print_spaces();
        if_printf(!json_set, "Matching Route: %s/%-2d\n",
                inet_ntop(src_l3_rt->rtr_family, src_l3_rt->rtr_prefix, in_rt,
                    sizeof(in_rt)), src_l3_rt->rtr_prefix_len);
        if (src_l3_nh) {
            flow_print_spaces();
            flow_dump_nexthop(src_l3_nh, src_l3_vif, src_l3_vif_name, true);
        }

        if (src_l3_rt->rtr_mac) {
            if_printf(!json_set, "\n");
            flow_print_spaces();
            if_printf(!json_set, "Layer 2 Route Information\n");
            flow_print_spaces();
            if_printf(!json_set, "SourceMAC: ");
            if_printf(!json_set, "%s\n", ether_ntoa((struct ether_addr *)(src_l3_rt->rtr_mac)));
            if (src_l2_rt) {
                flow_print_spaces();
                flow_dump_nexthop(src_l2_nh, src_l2_vif, src_l2_vif_name, true);
            }
        }

    }

    if (dst_l3_rt) {
        flow_print_field_name("Destination Information");
        if_printf(!json_set, "VRF: %u\n", dst_l3_rt->rtr_vrf_id);
        address_mask(dst_l3_rt->rtr_prefix, dst_l3_rt->rtr_prefix_len,
                dst_l3_rt->rtr_family);
        flow_print_spaces();
        if_printf(!json_set, "Layer 3 Route Information\n");
        flow_print_spaces();
        if_printf(!json_set, "Matching Route: %s/%-2d\n",
                inet_ntop(dst_l3_rt->rtr_family, dst_l3_rt->rtr_prefix, in_rt,
                    sizeof(in_rt)), dst_l3_rt->rtr_prefix_len);
        if (dst_l3_nh) {
            flow_print_spaces();
            flow_dump_nexthop(dst_l3_nh, dst_l3_vif, dst_l3_vif_name, false);
        }

        if (dst_l3_rt->rtr_mac) {
            if_printf(!json_set, "\n");
            flow_print_spaces();
            if_printf(!json_set, "Layer 2 Route Information\n");
            flow_print_spaces();
            if_printf(!json_set, "DestinationMAC: ");
            if_printf(!json_set, "%s\n", ether_ntoa((struct ether_addr *)(dst_l3_rt->rtr_mac)));
            if (dst_l2_rt) {
                flow_print_spaces();
                flow_dump_nexthop(dst_l2_nh, dst_l2_vif, dst_l2_vif_name, false);
            }
        }

    }

    if_printf(!json_set, "\n");
    flow_print_field_name("Flow Flags");
    flow_print_flags(flow_entry_flags, FLOW_ARRAY_SIZE(flow_entry_flags),
            fe->fe_flags, true, " ");
    if_printf(!json_set, "\n");

    if (fe->fe_key.flow_proto == VR_IP_PROTO_TCP) {
        flow_print_field_name("TCP FLAGS");
        flow_print_flags(flow_tcp_flags, FLOW_ARRAY_SIZE(flow_tcp_flags),
                fe->fe_tcp_flags, true, ", ");
        if_printf(!json_set, "\n");
    }

    flow_print_field_name("UDP Source Port");
    if_printf(!json_set, "%u\n", fe->fe_udp_src_port);

    if (fe->fe_flags & VR_FLOW_FLAG_MIRROR) {
        if_printf(!json_set, "\n");
        flow_print_field_name("Mirror Index");
        if (fe->fe_mirror_id < VR_MAX_MIRROR_INDICES)
            if_printf(!json_set, "%d", fe->fe_mirror_id);
        if (fe->fe_sec_mirror_id < VR_MAX_MIRROR_INDICES)
            if_printf(!json_set, ", %d, ", fe->fe_sec_mirror_id);


        if (mirror_nh) {
            flow_print_field_name("Primary Mirror");
            flow_dump_mirror(mirror_nh);
        }

        if (mirror1_nh) {
            flow_print_field_name("Secondary Mirror");
            flow_dump_mirror(mirror1_nh);
        }
    }

    if_printf(!json_set, "\n");
    flow_print_field_name("Flow Statistics");
    if_printf(!json_set, "%u/%u\n", fe->fe_stats.flow_packets, fe->fe_stats.flow_bytes);
    flow_print_field_name("System Wide Packet Drops");
    if_printf(!json_set, "%" PRIu64 "\n", vr_sum_drop_stats(global_ds));
    flow_print_spaces();
    if_printf(!json_set, "Reverse Path Failures: %" PRIu64 "\n", global_ds->vds_invalid_source);
    flow_print_spaces();
    if_printf(!json_set, "Flow Block Drops: %" PRId64 "\n", flow_sum_drops_stats(global_ds));

    return;
}

/* Interface (Index, VRF, OS), as printed by flow_print_vif() */
static json_object *
flow_vif_json(vr_interface_req *vif, char *vif_name)
{
    char buf[32];
    json_object *json_vif;

    if (!vif)
        return NULL;

    json_vif = json_object_new_object();
    snprintf(buf, sizeof(buf), "vif0/%u", vif->vifr_idx);
    json_object_object_add(json_vif, "Index", json_object_new_string(buf));
    json_object_object_add(json_vif, "VRF", json_object_new_int(vif->vifr_vrf));
    json_object_object_add(json_vif, "OS", json_new_string_or_null(vif_name));

    return json_vif;
}

/* Interface Statistics (Out, In, Errors), as printed by flow_print_vif() */
static json_object *
flow_vif_stats_json(vr_interface_req *vif)
{
    json_object *json_stats;

    if (!vif)
        return NULL;

    json_stats = json_object_new_object();
    json_object_object_add(json_stats, "Out",
            json_object_new_int64(vif->vifr_opackets));
    json_object_object_add(json_stats, "In",
            json_object_new_int64(vif->vifr_ipackets));
    json_object_object_add(json_stats, "Errors",
            json_object_new_int64(vif->vifr_ierrors + vif->vifr_oerrors));

    return json_stats;
}

/* JSON counterpart of flow_dump_nexthop() */
static json_object *
flow_nexthop_json(vr_nexthop_req *nh)
{
    unsigned int i;
    char addr[INET6_ADDRSTRLEN];
    json_object *json_nh, *json_ecmp;

    if (!nh)
        return NULL;

    if ((nh->nhr_type != NH_ENCAP) && (nh->nhr_type != NH_RCV) &&
            (nh->nhr_type != NH_COMPOSITE) && (nh->nhr_type != NH_TUNNEL))
        return NULL;

    json_nh = json_object_new_object();
    json_object_object_add(json_nh, "Index", json_object_new_int(nh->nhr_id));
    json_object_object_add(json_nh, "VRF", json_object_new_int(nh->nhr_vrf));
    json_object_object_add(json_nh, "Type",
            json_object_new_string(vr_nexthop_type_string(nh)));

    switch (nh->nhr_type) {
    case NH_ENCAP:
    case NH_RCV:
        break;

    case NH_TUNNEL:
        if (nh->nhr_family == AF_INET)
            json_object_object_add(json_nh, "Tunnel Source",
                    json_new_string_or_null(inet_ntop(nh->nhr_family,
                            &nh->nhr_tun_dip, addr, sizeof(addr))));
        else if (nh->nhr_family == AF_INET6)
            json_object_object_add(json_nh, "Tunnel Source",
                    json_new_string_or_null(inet_ntop(nh->nhr_family,
                            nh->nhr_tun_dip6, addr, sizeof(addr))));
        else
            json_object_object_add(json_nh, "Tunnel Source", NULL);
        break;

    case NH_COMPOSITE:
        if (nh->nhr_flags & NH_FLAG_COMPOSITE_ECMP) {
            json_ecmp = json_object_new_array();
            for (i = 0; i < nh->nhr_nh_list_size; i++) {
                if (i >= FLOW_COMPONENT_NH_COUNT)
                    break;
                json_object_array_add(json_ecmp,
                        json_object_new_int(nh->nhr_nh_list[i]));
            }
            json_object_object_add(json_nh, "ECMP", json_ecmp);
            json_object_object_add(json_nh, "ECMP Index", (ecmp_index >= 0) ?
                    json_object_new_int(ecmp_index) : NULL);
            json_object_object_add(json_nh, "ECMP NextHop", (ecmp_index >= 0) ?
                    flow_nexthop_json(flow_get_nexthop(nh->nhr_nh_list[ecmp_index])) :
                    NULL);
        }
        break;

    default:
        break;
    }

    return json_nh;
}

/* JSON counterpart of flow_dump_mirror() */
static json_object *
flow_mirror_json(vr_nexthop_req *req)
{
    char addr[INET6_ADDRSTRLEN];
    const char *dst = NULL, *src = NULL;
    json_object *json_mirr;

    if (!req)
        return NULL;

    json_mirr = json_object_new_object();
    json_object_object_add(json_mirr, "NextHop", json_object_new_int(req->nhr_id));

    if (req->nhr_type != NH_TUNNEL) {
        json_object_object_add(json_mirr, "Type",
                json_object_new_string(vr_nexthop_type_string(req)));
        return json_mirr;
    }

    if (req->nhr_family == AF_INET)
        dst = inet_ntop(req->nhr_family, &req->nhr_tun_dip, addr, sizeof(addr));
    else if (req->nhr_family == AF_INET6)
        dst = inet_ntop(req->nhr_family, req->nhr_tun_dip6, addr, sizeof(addr));
    json_object_object_add(json_mirr, "To Destination", json_new_string_or_null(dst));
    json_object_object_add(json_mirr, "VRF", json_object_new_int(req->nhr_vrf));

    json_object_object_add(json_mirr, "Tunnel Source IP From Packet",
            json_object_new_boolean(!!(req->nhr_flags & NH_FLAG_TUNNEL_SIP_COPY)));
    if (!(req->nhr_flags & NH_FLAG_TUNNEL_SIP_COPY)) {
        if (req->nhr_family == AF_INET)
            src = inet_ntop(req->nhr_family, &req->nhr_tun_sip, addr, sizeof(addr));
        else if (req->nhr_family == AF_INET6)
            src = inet_ntop(req->nhr_family, req->nhr_tun_sip6, addr, sizeof(addr));
    }
    json_object_object_add(json_mirr, "Tunnel Source IP", json_new_string_or_null(src));

    return json_mirr;
}

static json_object *
flow_mirror_index_json(struct vr_flow_entry *fe)
{
    json_object *json_mirr_idx = json_object_new_array();

    if (fe->fe_flags & VR_FLOW_FLAG_MIRROR) {
        if (fe->fe_mirror_id < VR_MAX_MIRROR_INDICES)
            json_object_array_add(json_mirr_idx,
                    json_object_new_int(fe->fe_mirror_id));
        if (fe->fe_sec_mirror_id < VR_MAX_MIRROR_INDICES)
            json_object_array_add(json_mirr_idx,
                    json_object_new_int(fe->fe_sec_mirror_id));
    }

    return json_mirr_idx;
}

/*
 * JSON counterpart of flow_dump_nexthop(): adds the "NextHop",
 * "Ingress/Egress Interface" and "Interface Statistics" sections to json_obj
 */
static void
flow_nexthop_sections_json(json_object *json_obj, vr_nexthop_req *nh,
        vr_interface_req *vif, char *vif_name, bool ingress)
{
    json_object_object_add(json_obj, "NextHop", flow_nexthop_json(nh));
    json_object_object_add(json_obj,
            ingress ? "Ingress Interface" : "Egress Interface",
            flow_vif_json(vif, vif_name));
    json_object_object_add(json_obj, "Interface Statistics",
            flow_vif_stats_json(vif));
}

/* Source/Destination Information of flow_dump_entry() */
static json_object *
flow_route_info_json(vr_route_req *l3_rt, vr_nexthop_req *l3_nh,
        vr_interface_req *l3_vif, char *l3_vif_name,
        vr_route_req *l2_rt, vr_nexthop_req *l2_nh,
        vr_interface_req *l2_vif, char *l2_vif_name,
        const char *mac_key, bool ingress)
{
    char in_rt[INET6_ADDRSTRLEN], route[INET6_ADDRSTRLEN + 8];
    const char *prefix;
    json_object *json_info, *json_l3, *json_l2 = NULL;

    if (!l3_rt)
        return NULL;

    json_info = json_object_new_object();
    json_object_object_add(json_info, "VRF", json_object_new_int(l3_rt->rtr_vrf_id));

    address_mask(l3_rt->rtr_prefix, l3_rt->rtr_prefix_len, l3_rt->rtr_family);
    prefix = inet_ntop(l3_rt->rtr_family, l3_rt->rtr_prefix, in_rt, sizeof(in_rt));
    snprintf(route, sizeof(route), "%s/%d", prefix ? prefix : "",
            l3_rt->rtr_prefix_len);

    json_l3 = json_object_new_object();
    json_object_object_add(json_l3, "Matching Route", json_object_new_string(route));
    flow_nexthop_sections_json(json_l3, l3_nh, l3_vif, l3_vif_name, ingress);
    json_object_object_add(json_info, "Layer 3 Route Information", json_l3);

    if (l3_rt->rtr_mac) {
        json_l2 = json_object_new_object();
        json_object_object_add(json_l2, mac_key,
                json_object_new_string(ether_ntoa((struct ether_addr *)
                        (l3_rt->rtr_mac))));
        if (l2_rt)
            flow_nexthop_sections_json(json_l2, l2_nh, l2_vif, l2_vif_name,
                    ingress);
        else
            flow_nexthop_sections_json(json_l2, NULL, NULL, NULL, ingress);
    }
    json_object_object_add(json_info, "Layer 2 Route Information", json_l2);

    return json_info;
}

/*
 * JSON counterpart of flow_dump_entry(): builds the JSON object of the
 * flow entry for --get. Must not print anything.
 */
static void
flow_dump_entry_json(struct vr_flow_entry *fe)
{
    char in_src[INET6_ADDRSTRLEN], in_dest[INET6_ADDRSTRLEN];
    char in_rsrc[INET6_ADDRSTRLEN] = {0}, in_rdest[INET6_ADDRSTRLEN] = {0};
    bool is_ip;
    struct vr_flow_entry *rfe = NULL;
    json_object *json_fe, *json_nat, *json_obj;

    json_fe = json_object_new_object();

    json_object_object_add(json_fe, "Flow Index", json_object_new_int64(flow_index));
    json_object_object_add(json_fe, "Flow Generation ID",
            json_object_new_int(fe->fe_gen_id));

    if ((fe->fe_flags & VR_RFLOW_VALID) && (fe->fe_rflow >= 0)) {
        json_object_object_add(json_fe, "Reverse Flow Index",
                json_object_new_int(fe->fe_rflow));
        rfe = flow_get(fe->fe_rflow);
        if (rfe)
            flow_entry_addresses(rfe, in_rsrc, in_rdest);
    } else {
        json_object_object_add(json_fe, "Reverse Flow Index", json_object_new_int(-1));
    }

    is_ip = flow_entry_addresses(fe, in_src, in_dest);

    json_object_object_add(json_fe, "VRF", json_object_new_int(fe->fe_vrf));
    json_object_object_add(json_fe, "Destination VRF",
            json_object_new_int((fe->fe_flags & VR_FLOW_FLAG_VRFT) ?
                fe->fe_dvrf : fe->fe_vrf));

    json_object_object_add(json_fe, "Flow Source", is_ip ?
            json_new_addr_port(in_src, ntohs(fe->fe_key.flow_sport)) : NULL);
    json_object_object_add(json_fe, "Flow Destination", is_ip ?
            json_new_addr_port(in_dest, ntohs(fe->fe_key.flow_dport)) : NULL);
    json_object_object_add(json_fe, "Flow Protocol",
            json_new_string_or_null(vr_proto_string(fe->fe_key.flow_proto)));
    json_object_object_add(json_fe, "Flow Underlay ECMP Index",
            (fe->fe_underlay_ecmp_index >= 0) ?
            json_object_new_int(fe->fe_underlay_ecmp_index) : NULL);

    /* Flow Action, Drop Reason, NAT */
    json_object_object_add(json_fe, "Flow Action",
            json_object_new_string(flow_action_name(fe->fe_action, true)));
    json_object_object_add(json_fe, "Drop Reason",
            (fe->fe_action == VR_FLOW_ACTION_DROP) ?
            json_new_string_or_null(flow_get_drop_reason(fe->fe_drop_reason)) : NULL);
    json_object_object_add(json_fe, "NAT",
            flow_flags_json(flow_nat_flags, FLOW_ARRAY_SIZE(flow_nat_flags),
                (fe->fe_action == VR_FLOW_ACTION_NAT) ? fe->fe_flags : 0, true));

    json_nat = NULL;
    if ((fe->fe_action == VR_FLOW_ACTION_NAT) && rfe) {
        json_nat = json_object_new_object();
        json_object_object_add(json_nat, "Source", json_new_addr_port(
                    (fe->fe_flags & VR_FLOW_FLAG_SNAT) ? in_rdest : in_src,
                    (fe->fe_flags & VR_FLOW_FLAG_SPAT) ?
                    ntohs(rfe->fe_key.flow_dport) : ntohs(fe->fe_key.flow_sport)));
        json_object_object_add(json_nat, "Destination", json_new_addr_port(
                    (fe->fe_flags & VR_FLOW_FLAG_DNAT) ? in_rsrc : in_dest,
                    (fe->fe_flags & VR_FLOW_FLAG_DPAT) ?
                    ntohs(rfe->fe_key.flow_sport) : ntohs(fe->fe_key.flow_dport)));
    }
    json_object_object_add(json_fe, "NAT(Source, Destination)", json_nat);

    /* Source and destination information */
    json_obj = NULL;
    if (src_nh) {
        json_obj = json_object_new_object();
        flow_nexthop_sections_json(json_obj, src_nh, src_vif, src_vif_name,
                true);
    }
    json_object_object_add(json_fe, "Expected Source", json_obj);
    json_object_object_add(json_fe, "Source Information",
            flow_route_info_json(src_l3_rt, src_l3_nh, src_l3_vif, src_l3_vif_name,
                src_l2_rt, src_l2_nh, src_l2_vif, src_l2_vif_name,
                "SourceMAC", true));
    json_object_object_add(json_fe, "Destination Information",
            flow_route_info_json(dst_l3_rt, dst_l3_nh, dst_l3_vif, dst_l3_vif_name,
                dst_l2_rt, dst_l2_nh, dst_l2_vif, dst_l2_vif_name,
                "DestinationMAC", false));

    json_object_object_add(json_fe, "Flow Flags",
            flow_flags_json(flow_entry_flags, FLOW_ARRAY_SIZE(flow_entry_flags),
                fe->fe_flags, true));
    json_object_object_add(json_fe, "TCP FLAGS",
            flow_flags_json(flow_tcp_flags, FLOW_ARRAY_SIZE(flow_tcp_flags),
                (fe->fe_key.flow_proto == VR_IP_PROTO_TCP) ? fe->fe_tcp_flags : 0,
                true));

    json_object_object_add(json_fe, "UDP Source Port",
            json_object_new_int(fe->fe_udp_src_port));

    /* Mirror */
    json_object_object_add(json_fe, "Mirror Index", flow_mirror_index_json(fe));
    json_object_object_add(json_fe, "Primary Mirror",
            (fe->fe_flags & VR_FLOW_FLAG_MIRROR) ? flow_mirror_json(mirror_nh) : NULL);
    json_object_object_add(json_fe, "Secondary Mirror",
            (fe->fe_flags & VR_FLOW_FLAG_MIRROR) ? flow_mirror_json(mirror1_nh) : NULL);

    /* Statistics */
    json_object_object_add(json_fe, "Flow Statistics",
            json_new_packets_bytes(fe->fe_stats.flow_packets,
                fe->fe_stats.flow_bytes));
    json_object_object_add(json_fe, "System Wide Packet Drops", global_ds ?
            json_object_new_int64(vr_sum_drop_stats(global_ds)) : NULL);
    json_object_object_add(json_fe, "Reverse Path Failures", global_ds ?
            json_object_new_int64(global_ds->vds_invalid_source) : NULL);
    json_object_object_add(json_fe, "Flow Block Drops", global_ds ?
            json_object_new_int64(flow_sum_drops_stats(global_ds)) : NULL);

    json_object_object_add(json_root, table_name, json_fe);

    return;
}

static void
flow_get_routes(struct vr_flow_entry *fe)
{
    unsigned int vrf;
    unsigned int family = VR_FLOW_FAMILY(fe->fe_type);
    struct vr_flow_entry *rfe;

    if (fe->fe_action == VR_FLOW_ACTION_NAT) {
        if (!(fe->fe_flags & VR_RFLOW_VALID))
            return;
        rfe = flow_get(fe->fe_rflow);
        if (!rfe)
            return;

    }

    vrf = fe->fe_vrf;
    src_l3_rt = flow_get_route(family, vrf, fe->fe_key.flow_ip);
    if (src_l3_rt) {
        src_l3_nh = flow_get_nexthop(src_l3_rt->rtr_nh_id);
        if (src_l3_nh) {
            if (vr_nexthop_req_has_vif(src_l3_nh)) {
                src_l3_vif = flow_get_vif(src_l3_nh->nhr_encap_oif_id[0]);
                if_indextoname(src_l3_vif->vifr_os_idx, src_l3_vif_name);
            }
        }

        if (vr_valid_mac_address(src_l3_rt->rtr_mac)) {
            src_l2_rt = flow_get_route(AF_BRIDGE, vrf, src_l3_rt->rtr_mac);
            if (src_l2_rt) {
                src_l2_nh = flow_get_nexthop(src_l2_rt->rtr_nh_id);
                if (vr_nexthop_req_has_vif(src_l2_nh)) {
                    src_l2_vif = flow_get_vif(src_l2_nh->nhr_encap_oif_id[0]);
                    if_indextoname(src_l2_vif->vifr_os_idx, src_l2_vif_name);
                }
            }
        }
    }

    if (fe->fe_flags & VR_FLOW_FLAG_VRFT)
        vrf = fe->fe_dvrf;

    if (fe->fe_flags & VR_FLOW_FLAG_DNAT) {
        dst_l3_rt = flow_get_route(family, vrf, rfe->fe_key.flow_ip);
    } else {
        dst_l3_rt = flow_get_route(family, vrf,
                &fe->fe_key.flow_ip[VR_IP_ADDR_SIZE(fe->fe_type)]);
    }

    if (dst_l3_rt) {
        dst_l3_nh = flow_get_nexthop(dst_l3_rt->rtr_nh_id);
        if (dst_l3_nh) {
            if (vr_nexthop_req_has_vif(dst_l3_nh)) {
                dst_l3_vif = flow_get_vif(dst_l3_nh->nhr_encap_oif_id[0]);
                if_indextoname(dst_l3_vif->vifr_os_idx, dst_l3_vif_name);
            }
        }

        if (vr_valid_mac_address(dst_l3_rt->rtr_mac)) {
            dst_l2_rt = flow_get_route(AF_BRIDGE, vrf, dst_l3_rt->rtr_mac);
            if (dst_l2_rt) {
                dst_l2_nh = flow_get_nexthop(dst_l2_rt->rtr_nh_id);
                if (vr_nexthop_req_has_vif(dst_l2_nh)) {
                    dst_l2_vif = flow_get_vif(dst_l2_nh->nhr_encap_oif_id[0]);
                    if_indextoname(dst_l2_vif->vifr_os_idx, dst_l2_vif_name);
                }
            }
        }
    }

    return;
}

static void
flow_get_source(struct vr_flow_entry *fe)
{
    int i;
    struct vr_flow_entry *rfe;

    if (fe->fe_src_nh_index >= 0) {
        src_nh = flow_get_nexthop(fe->fe_src_nh_index);
        if (src_nh) {
            switch (src_nh->nhr_type) {
            case NH_TUNNEL:
                if (fe->fe_underlay_ecmp_index >= 0)
                    src_vif = flow_get_vif(fe->fe_underlay_ecmp_index);
                else
                    src_vif = flow_get_vif(src_nh->nhr_encap_oif_id[0]);
                if (src_vif->vifr_os_idx > 0)
                    if_indextoname(src_vif->vifr_os_idx, src_vif_name);
                break;
            case NH_ENCAP:
            case NH_RCV:
                src_vif = flow_get_vif(src_nh->nhr_encap_oif_id[0]);
                if (src_vif->vifr_os_idx > 0)
                    if_indextoname(src_vif->vifr_os_idx, src_vif_name);
                break;

            case NH_COMPOSITE:
                if ((src_nh->nhr_flags & NH_FLAG_COMPOSITE_ECMP)) {
                    if (fe->fe_flags & VR_RFLOW_VALID) {
                        rfe = flow_get(fe->fe_rflow);
                        if (rfe && (rfe->fe_flags & VR_FLOW_FLAG_ACTIVE))
                            ecmp_index = rfe->fe_ecmp_nh_index;
                    }

                    if (src_nh->nhr_nh_list) {
                        for (i = 0; i < src_nh->nhr_nh_list_size; i++) {
                            if (i >= FLOW_COMPONENT_NH_COUNT)
                                break;

                            component_nh[i] =
                                flow_get_nexthop(src_nh->nhr_nh_list[i]);
                        }
                    }
                }

                break;

            default:
                break;
            }
        }
    }

    return;
}

/*
 * cleanup - release all the memory that we allocated for
 * the get operation
 */
static void
flow_get_cleanup(void)
{
    unsigned int i;

    vr_interface_req_destroy(src_vif);
    vr_interface_req_destroy(src_l3_vif);
    vr_interface_req_destroy(src_l2_vif);
    vr_interface_req_destroy(dst_l3_vif);
    vr_interface_req_destroy(dst_l2_vif);
    src_vif = src_l3_vif = src_l2_vif = dst_l3_vif = dst_l2_vif = NULL;

    for (i = 0; i < FLOW_COMPONENT_NH_COUNT; i++) {
        vr_nexthop_req_destroy(component_nh[i]);
        component_nh[i] = NULL;
    }
    vr_nexthop_req_destroy(src_nh);
    vr_nexthop_req_destroy(src_l3_nh);
    vr_nexthop_req_destroy(src_l2_nh);
    vr_nexthop_req_destroy(dst_l3_nh);
    vr_nexthop_req_destroy(dst_l2_nh);
    vr_nexthop_req_destroy(mirror_nh);
    vr_nexthop_req_destroy(mirror1_nh);
    src_nh = src_l3_nh = src_l2_nh = dst_l3_nh = dst_l2_nh = NULL;

    vr_route_req_destroy(src_l3_rt);
    vr_route_req_destroy(src_l2_rt);
    vr_route_req_destroy(dst_l3_rt);
    vr_route_req_destroy(dst_l2_rt);
    src_l3_rt = src_l2_rt = dst_l3_rt = dst_l2_rt = NULL;

    vr_drop_stats_req_destroy(global_ds);
    global_ds = NULL;

    return;
}

static void
flow_get_entry(struct vr_flow_entry *fe)
{
    /*
     * first step is to get all the information we need, such as
     * nexthops, routes and interfaces
     */

    /* get the source nexthop information */
    flow_get_source(fe);
    /* if the flow has mirror configuration, get the mirror nexthops */
    if (fe->fe_flags & VR_FLOW_FLAG_MIRROR) {
        mirror_nh = flow_get_mirror_nh(fe->fe_mirror_id);
        mirror1_nh = flow_get_mirror_nh(fe->fe_sec_mirror_id);
    }

    /* routes for flow source and destination */
    flow_get_routes(fe);
    /* get the system wide dropstats */
    global_ds = flow_get_dropstats();
    /* we are now ready to dump the flow entry */
    flow_dump_entry(fe);
    if (json_set)
        flow_dump_entry_json(fe);
    /* ...and finally cleanup the memory we allocated */
    flow_get_cleanup();

    return;
}

static inline int
print_new_line_if_required(int printed, int max_print)
{
    if (printed >= max_print) {
        if_printf(!json_set, "\n");
        return 0;
    }

    return printed;
}

static void
flow_dump_table(struct flow_table *ft)
{
    unsigned int i, j, k, next_index, need_flag_print = 0, printed = 0;
    struct vr_flow_entry *fe, *ofe;
    char action, flag_string[sizeof(fe->fe_flags) * 8 + 32];
    unsigned int need_drop_reason = 0;
    const char *drop_reason = NULL;
    char in_src[INET6_ADDRSTRLEN], in_dest[INET6_ADDRSTRLEN];
    char addr[INET6_ADDRSTRLEN];

    if_printf(!json_set, "Flow table(size %" PRIu64 ", entries %u)\n\n", ft->ft_span,
            ft->ft_num_entries);
    if_printf(!json_set, "Entries: Created %" PRIu64 " Added %" PRIu64 " Deleted %" PRIu64 " Changed %" PRIu64 "Processed %" PRIu64 " Used Overflow entries %u\n",
            ft->ft_created, ft->ft_added, ft->ft_deleted, ft->ft_changed,
            ft->ft_processed, ft->ft_oflow_entries);

    if_printf(!json_set, "(Created Flows/CPU: ");
    for (i = 0; i < ft->ft_hold_stat_count; i++) {
        if_printf(!json_set, "%u", ft->ft_hold_stat[i]);
        if (i != (ft->ft_hold_stat_count - 1))
            if_printf(!json_set, " ");
    }
    if_printf(!json_set, ")(oflows %u)\n\n", ft->ft_hold_oflows);

    flow_dump_legend();

    if (match_family || (match_proto > 0) || (match_vrf > 0)) {
        if_printf(!json_set, "Listing flows matching (");
        if (match_ip1_set) {
            if (match_ip1) {
                inet_ntop(match_family, match_ip1, addr, INET6_ADDRSTRLEN);
                printed += if_printf(!json_set, "[%s]", addr);
            } else {
                printed += if_printf(!json_set, "[*]");
            }

            if (match_port1 >= 0)
                printed += if_printf(!json_set, ":%u", match_port1);
            else
                printed += if_printf(!json_set, ":*");
        }

        if (match_ip2_set) {
            if (printed)
                if_printf(!json_set, ", ");

            if (match_ip2) {
                inet_ntop(match_family, match_ip2, addr, INET6_ADDRSTRLEN);
                printed += if_printf(!json_set, "[%s]", addr);
            } else {
                printed += if_printf(!json_set, "[*]");
            }

            if (match_port2 >= 0)
                printed += if_printf(!json_set, ":%u", match_port2);
            else
                printed += if_printf(!json_set, ":*");
        }

        if (match_proto >= 0) {
            if (printed)
                if_printf(!json_set, ", ");
            printed += if_printf(!json_set, "Protocol %s", vr_proto_string(match_proto));
        }

        if (match_vrf >= 0) {
            if (printed)
                if_printf(!json_set, ", ");
            if_printf(!json_set, "VRF %d", match_vrf);
        }

        if_printf(!json_set, ")");
        printed = 0;
        if_printf(!json_set, "\n\n");
    }

    if_printf(!json_set, "    Index            ");
    /* inter field gap */
    if_printf(!json_set, "%4c", ' ');
    /* 40 byte address field - middled header */
    if_printf(!json_set, "Source:Port/Destination:Port                  ");
    /* inter field gap */
    if_printf(!json_set, "%4c", ' ');
    if_printf(!json_set, "Proto(V)\n");
    if_printf(!json_set, "-----------------------------------------------------------------");
    if_printf(!json_set, "------------------\n");
    for (i = 0; i < ft->ft_num_entries; i++) {
        memset(flag_string, 0, sizeof(flag_string));
        need_flag_print = 0;
        need_drop_reason = 0;
        fe = (struct vr_flow_entry *)((char *)ft->ft_entries + (i * sizeof(*fe)));
        if (fe->fe_flags & VR_FLOW_FLAG_ACTIVE) {

            if (!flow_entry_is_listed(fe))
                continue;


            flow_entry_addresses(fe, in_src, in_dest);

            if_printf(!json_set, "%9d", i);
            if (fe->fe_rflow >= 0)
                if_printf(!json_set, "<=>%-9d", fe->fe_rflow);
            else
                if_printf(!json_set, "%12c", ' ');

            if_printf(!json_set, "%4c", ' ');
            if (fe->fe_type == VP_TYPE_IP) {
                printed = if_printf(!json_set, "%s:%-5d", in_src, ntohs(fe->fe_key.flow_sport));
                for (k = printed; k < 46; k++)
                    if_printf(!json_set, " ");
                if_printf(!json_set, "%4c", ' ');
                if_printf(!json_set, "%3d (%d", fe->fe_key.flow_proto, fe->fe_vrf);
                if (fe->fe_flags & VR_FLOW_FLAG_VRFT)
                    if_printf(!json_set, "->%d", fe->fe_dvrf);
                if_printf(!json_set, ")\n");
                if_printf(!json_set, "%25c", ' ');
                if_printf(!json_set, "%s:%-5d", in_dest, ntohs(fe->fe_key.flow_dport));
            } else if (fe->fe_type == VP_TYPE_IP6) {
                printed = if_printf(!json_set, "%s:%-5d    ", in_src, ntohs(fe->fe_key.flow_sport));
                for (k = printed; k < 46; k++)
                    if_printf(!json_set, " ");
                if_printf(!json_set, "%4c", ' ');
                if_printf(!json_set, "%3d (%d", fe->fe_key.flow_proto, fe->fe_vrf);
                if (fe->fe_flags & VR_FLOW_FLAG_VRFT)
                    if_printf(!json_set, "->%d", fe->fe_dvrf);
                if_printf(!json_set, ")\n");
                if_printf(!json_set, "%25c", ' ');
                if_printf(!json_set, "%s:%-5d    ", in_dest, ntohs(fe->fe_key.flow_dport));
            }

            if_printf(!json_set, "\n");

            action = flow_action_name(fe->fe_action, false)[0];
            if (fe->fe_action == VR_FLOW_ACTION_DROP) {
                need_drop_reason = 1;
                drop_reason = flow_get_drop_reason(fe->fe_drop_reason);
            } else if (fe->fe_action == VR_FLOW_ACTION_NAT) {
                need_flag_print = 1;
                flow_flags_string(flow_nat_flags, FLOW_ARRAY_SIZE(flow_nat_flags),
                        fe->fe_flags, flag_string, sizeof(flag_string));
            }

            printed = if_printf(!json_set, "(");
            printed += if_printf(!json_set, "Gen: %u, ", fe->fe_gen_id);
            if ((fe->fe_type == VP_TYPE_IP) || (fe->fe_type == VP_TYPE_IP6))
                printed += if_printf(!json_set, "K(nh):%u, ", fe->fe_key.flow_nh_id);

            printed += if_printf(!json_set, "Action:%c", action);
            if (need_flag_print)
                printed += if_printf(!json_set, "(%s)", flag_string);
            if (need_drop_reason) {
                if (drop_reason != NULL)
                    printed += if_printf(!json_set, "(%s)", drop_reason);
                else
                    printed += if_printf(!json_set, "(%u)", fe->fe_drop_reason);
            }

            printed += if_printf(!json_set, ", ");
            printed += if_printf(!json_set, "Flags:");
            printed += flow_print_flags(flow_entry_flags,
                    FLOW_ARRAY_SIZE(flow_entry_flags), fe->fe_flags, false, "");

            printed += if_printf(!json_set, ", ");
            if (fe->fe_key.flow4_proto == VR_IP_PROTO_TCP) {
                printed += if_printf(!json_set, "TCP:");
                printed += flow_print_flags(flow_tcp_flags,
                        FLOW_ARRAY_SIZE(flow_tcp_flags), fe->fe_tcp_flags,
                        false, "");

                printed += if_printf(!json_set, ", ");
            }

            if (fe->fe_ecmp_nh_index >= 0)
                printed += if_printf(!json_set, "E:%d, ", fe->fe_ecmp_nh_index);

            printed += if_printf(!json_set, "QOS:%d, ", fe->fe_qos_id);
            printed += if_printf(!json_set, "S(nh):%u, ", fe->fe_src_nh_index);
            printed = print_new_line_if_required(printed, 70);
            printed += if_printf(!json_set, " Stats:%u/%u, ", fe->fe_stats.flow_packets,
                    fe->fe_stats.flow_bytes);
            printed = print_new_line_if_required(printed, 70);

            if (fe->fe_flags & VR_FLOW_FLAG_MIRROR) {
                printed += if_printf(!json_set, " Mirror Index :");
                if (fe->fe_mirror_id < VR_MAX_MIRROR_INDICES)
                    printed += if_printf(!json_set, " %d", fe->fe_mirror_id);
                if (fe->fe_sec_mirror_id < VR_MAX_MIRROR_INDICES)
                    printed += if_printf(!json_set, ", %d, ", fe->fe_sec_mirror_id);
                printed = print_new_line_if_required(printed, 70);
            }
            printed += if_printf(!json_set, " SPort %d,", fe->fe_udp_src_port);
            printed = print_new_line_if_required(printed, 70);
            if_printf(!json_set, " TTL %d,", fe->fe_ttl);
            printed = print_new_line_if_required(printed, 70);
            if(fe->fe_underlay_ecmp_index >= 0) {
                if_printf(!json_set, " UnderlayEcmpIdx:%d,", fe->fe_underlay_ecmp_index);
                printed = print_new_line_if_required(printed, 70);
            }
            if (fe->fe_flags1 & VR_FLOW_FLAG1_HBS_LEFT)
                printed += if_printf(!json_set, " HbsLeft,");
            else if (fe->fe_flags1 & VR_FLOW_FLAG1_HBS_RIGHT)
                printed += if_printf(!json_set, " HbsRight,");
            inet_ntop(AF_INET, &fe->fe_src_info, in_dest, sizeof(in_dest));
            if_printf(!json_set, " Sinfo %s", in_dest);
            if_printf(!json_set, ")");
        }

        j = -1;
        next_index = fe->fe_hentry.hentry_next_index;
        while (next_index != VR_INVALID_HENTRY_INDEX) {
            ofe = (struct vr_flow_entry *)((char *)ft->ft_entries +
                        (next_index * sizeof(*fe)));
            if (j == -1) {
                if (!(fe->fe_flags & VR_FLOW_FLAG_ACTIVE))
                    if_printf(!json_set, "%6d", i);

                if_printf(!json_set, "\n     Oflow entries:\n\t");
                j = 0;
            }
            j += if_printf(!json_set, " %d", ofe->fe_hentry.hentry_index);
            if (j > 65) {
                if_printf(!json_set, "\n     ");
                j = 0;
            }

            next_index = ofe->fe_hentry.hentry_next_index;
            /* CEM-24972: memory mapped area for flow is pointing to incorrect memory location so next_index coming as 0 */
            if(!next_index) {
                if_printf(!json_set, "\nERROR:flow file corrupted,reload vRouter module to recover\n");
                return;
            }
        }

        if ((fe->fe_flags & VR_FLOW_FLAG_ACTIVE) || (j != -1))
            if_printf(!json_set, "\n\n");
    }

    return;
}

/* "Listing flows matching (...)" of flow_dump_table() */
static json_object *
flow_match_json(void)
{
    char addr[INET6_ADDRSTRLEN];
    json_object *json_match, *json_endpoints, *json_ep;

    if (!(match_family || (match_proto > 0) || (match_vrf > 0)))
        return NULL;

    json_match = json_object_new_object();
    json_endpoints = json_object_new_array();

    /* "*" in the text output is null here */
    if (match_ip1_set) {
        json_ep = json_object_new_object();
        json_object_object_add(json_ep, "Address", match_ip1 ?
                json_new_string_or_null(inet_ntop(match_family, match_ip1,
                        addr, INET6_ADDRSTRLEN)) : NULL);
        json_object_object_add(json_ep, "Port", (match_port1 >= 0) ?
                json_object_new_int(match_port1) : NULL);
        json_object_array_add(json_endpoints, json_ep);
    }

    if (match_ip2_set) {
        json_ep = json_object_new_object();
        json_object_object_add(json_ep, "Address", match_ip2 ?
                json_new_string_or_null(inet_ntop(match_family, match_ip2,
                        addr, INET6_ADDRSTRLEN)) : NULL);
        json_object_object_add(json_ep, "Port", (match_port2 >= 0) ?
                json_object_new_int(match_port2) : NULL);
        json_object_array_add(json_endpoints, json_ep);
    }

    json_object_object_add(json_match, "Endpoints", json_endpoints);
    json_object_object_add(json_match, "Protocol", (match_proto >= 0) ?
            json_new_string_or_null(vr_proto_string(match_proto)) : NULL);
    json_object_object_add(json_match, "VRF", (match_vrf >= 0) ?
            json_object_new_int(match_vrf) : NULL);

    return json_match;
}

/* One active entry of flow_dump_table() */
static json_object *
flow_list_entry_json(unsigned int i, struct vr_flow_entry *fe)
{
    char in_src[INET6_ADDRSTRLEN], in_dest[INET6_ADDRSTRLEN];
    const char *drop_reason;
    bool is_ip;
    json_object *json_fe;

    is_ip = flow_entry_addresses(fe, in_src, in_dest);

    json_fe = json_object_new_object();
    json_object_object_add(json_fe, "Index", json_object_new_int(i));
    json_object_object_add(json_fe, "Reverse Index", (fe->fe_rflow >= 0) ?
            json_object_new_int(fe->fe_rflow) : NULL);
    json_object_object_add(json_fe, "Source", is_ip ?
            json_new_addr_port(in_src, ntohs(fe->fe_key.flow_sport)) : NULL);
    json_object_object_add(json_fe, "Destination", is_ip ?
            json_new_addr_port(in_dest, ntohs(fe->fe_key.flow_dport)) : NULL);
    json_object_object_add(json_fe, "Proto",
            json_object_new_int(fe->fe_key.flow_proto));
    json_object_object_add(json_fe, "VRF", json_object_new_int(fe->fe_vrf));
    json_object_object_add(json_fe, "Destination VRF",
            (fe->fe_flags & VR_FLOW_FLAG_VRFT) ?
            json_object_new_int(fe->fe_dvrf) : NULL);

    json_object_object_add(json_fe, "Gen", json_object_new_int(fe->fe_gen_id));
    json_object_object_add(json_fe, "K(nh)", is_ip ?
            json_object_new_int(fe->fe_key.flow_nh_id) : NULL);

    /* Action, NAT flags, drop reason */
    json_object_object_add(json_fe, "Action",
            json_object_new_string(flow_action_name(fe->fe_action, false)));
    json_object_object_add(json_fe, "NAT",
            flow_flags_json(flow_nat_flags, FLOW_ARRAY_SIZE(flow_nat_flags),
                (fe->fe_action == VR_FLOW_ACTION_NAT) ? fe->fe_flags : 0, false));

    if (fe->fe_action == VR_FLOW_ACTION_DROP) {
        drop_reason = flow_get_drop_reason(fe->fe_drop_reason);
        json_object_object_add(json_fe, "Drop Reason", drop_reason ?
                json_object_new_string(drop_reason) :
                json_object_new_int(fe->fe_drop_reason));
    } else {
        json_object_object_add(json_fe, "Drop Reason", NULL);
    }

    json_object_object_add(json_fe, "Flags",
            flow_flags_json(flow_entry_flags, FLOW_ARRAY_SIZE(flow_entry_flags),
                fe->fe_flags, false));
    json_object_object_add(json_fe, "TCP",
            flow_flags_json(flow_tcp_flags, FLOW_ARRAY_SIZE(flow_tcp_flags),
                (fe->fe_key.flow4_proto == VR_IP_PROTO_TCP) ? fe->fe_tcp_flags : 0,
                false));

    json_object_object_add(json_fe, "E", (fe->fe_ecmp_nh_index >= 0) ?
            json_object_new_int(fe->fe_ecmp_nh_index) : NULL);
    json_object_object_add(json_fe, "QOS", json_object_new_int(fe->fe_qos_id));
    json_object_object_add(json_fe, "S(nh)",
            json_object_new_int(fe->fe_src_nh_index));
    json_object_object_add(json_fe, "Stats",
            json_new_packets_bytes(fe->fe_stats.flow_packets,
                fe->fe_stats.flow_bytes));
    json_object_object_add(json_fe, "Mirror Index", flow_mirror_index_json(fe));
    json_object_object_add(json_fe, "SPort",
            json_object_new_int(fe->fe_udp_src_port));
    json_object_object_add(json_fe, "TTL", json_object_new_int(fe->fe_ttl));
    json_object_object_add(json_fe, "UnderlayEcmpIdx",
            (fe->fe_underlay_ecmp_index >= 0) ?
            json_object_new_int(fe->fe_underlay_ecmp_index) : NULL);

    if (fe->fe_flags1 & VR_FLOW_FLAG1_HBS_LEFT)
        json_object_object_add(json_fe, "Hbs", json_object_new_string("Left"));
    else if (fe->fe_flags1 & VR_FLOW_FLAG1_HBS_RIGHT)
        json_object_object_add(json_fe, "Hbs", json_object_new_string("Right"));
    else
        json_object_object_add(json_fe, "Hbs", NULL);

    json_object_object_add(json_fe, "Sinfo",
            json_new_string_or_null(inet_ntop(AF_INET, &fe->fe_src_info,
                    in_dest, sizeof(in_dest))));

    return json_fe;
}

/*
 * JSON counterpart of flow_dump_table(): builds the JSON object of the
 * flow table for -l/--dump/--match. Must not print anything.
 */
static void
flow_dump_table_json(struct flow_table *ft)
{
    unsigned int i, next_index;
    bool corrupted = false;
    struct vr_flow_entry *fe, *ofe;
    json_object *json_obj, *json_arr, *json_rows, *json_fe, *json_oflow;

    /* Flow table(size ..., entries ...) */
    json_obj = json_object_new_object();
    json_object_object_add(json_obj, "size", json_object_new_int64(ft->ft_span));
    json_object_object_add(json_obj, "entries",
            json_object_new_int64(ft->ft_num_entries));
    json_object_object_add(json_root, "Flow table", json_obj);

    /* Entries: Created ... */
    json_obj = json_object_new_object();
    json_object_object_add(json_obj, "Created", json_object_new_int64(ft->ft_created));
    json_object_object_add(json_obj, "Added", json_object_new_int64(ft->ft_added));
    json_object_object_add(json_obj, "Deleted", json_object_new_int64(ft->ft_deleted));
    json_object_object_add(json_obj, "Changed", json_object_new_int64(ft->ft_changed));
    json_object_object_add(json_obj, "Processed",
            json_object_new_int64(ft->ft_processed));
    json_object_object_add(json_obj, "Used Overflow entries",
            json_object_new_int64(ft->ft_oflow_entries));
    json_object_object_add(json_root, "Entries", json_obj);

    /* (Created Flows/CPU: ...)(oflows ...) */
    json_arr = json_object_new_array();
    for (i = 0; i < ft->ft_hold_stat_count; i++)
        json_object_array_add(json_arr, json_object_new_int64(ft->ft_hold_stat[i]));
    json_object_object_add(json_root, "Created Flows/CPU", json_arr);
    json_object_object_add(json_root, "oflows",
            json_object_new_int64(ft->ft_hold_oflows));

    json_object_object_add(json_root, "Listing flows matching", flow_match_json());

    json_rows = json_object_new_array();
    json_object_object_add(json_root, table_name, json_rows);

    for (i = 0; i < ft->ft_num_entries; i++) {
        fe = (struct vr_flow_entry *)((char *)ft->ft_entries + (i * sizeof(*fe)));
        json_fe = NULL;

        if (fe->fe_flags & VR_FLOW_FLAG_ACTIVE) {
            if (!flow_entry_is_listed(fe))
                continue;
            json_fe = flow_list_entry_json(i, fe);
        }

        /* Oflow entries */
        json_oflow = json_object_new_array();
        next_index = fe->fe_hentry.hentry_next_index;
        while (next_index != VR_INVALID_HENTRY_INDEX) {
            ofe = (struct vr_flow_entry *)((char *)ft->ft_entries +
                        (next_index * sizeof(*fe)));
            json_object_array_add(json_oflow,
                    json_object_new_int(ofe->fe_hentry.hentry_index));

            next_index = ofe->fe_hentry.hentry_next_index;
            /* CEM-24972: see flow_dump_table() */
            if (!next_index) {
                json_object_object_add(json_root, "Error",
                        json_object_new_string("flow file corrupted, "
                            "reload vRouter module to recover"));
                corrupted = true;
                break;
            }
        }

        /* Inactive entries are listed only if they head an overflow chain */
        if (!json_fe && json_object_array_length(json_oflow)) {
            json_fe = json_object_new_object();
            json_object_object_add(json_fe, "Index", json_object_new_int(i));
        }

        if (json_fe) {
            json_object_object_add(json_fe, "Oflow entries", json_oflow);
            json_object_array_add(json_rows, json_fe);
        } else {
            json_object_put(json_oflow);
        }

        if (corrupted)
            return;
    }

    return;
}

static void
flow_list(void)
{
    flow_dump_table(&main_table);
    if (json_set)
        flow_dump_table_json(&main_table);
    return;
}

static void
flow_stats(void)
{
    struct flow_table *ft = &main_table;
    unsigned int i, iteration = 0;
    struct vr_flow_entry *fe;
    struct timeval now;
    struct timeval last_time;
    int active_entries = 0;
    int hold_entries = 0;
    int prev_active_entries = 0;
    int prev_hold_entries = 0;
    int total_entries = 0;
    int prev_total_entries = 0;
    int diff_ms;
    int rate;
    uint64_t avg_setup_rate = 0;
    uint64_t avg_teardown_rate = 0;
    uint64_t setup_time = 0;
    uint64_t teardown_time = 0;
    int total_rate;
    int flow_action_drop = 0;
    int flow_action_fwd = 0;
    int flow_action_nat = 0;

    gettimeofday(&last_time, NULL);
    while (1) {
        active_entries = 0;
        total_entries = 0;
        hold_entries = 0;
        flow_action_drop = 0;
        flow_action_fwd = 0;
        flow_action_nat = 0;
        usleep(500000);
        for (i = 0; i < ft->ft_num_entries; i++) {
            fe = (struct vr_flow_entry *)((char *)ft->ft_entries +
                                          (i * sizeof(*fe)));
            if (fe->fe_flags & VR_FLOW_FLAG_ACTIVE) {
                if (fe->fe_flags & VR_FLOW_FLAG_EVICTED) {
                    continue;
                }
                total_entries++;
                if (fe->fe_action != VR_FLOW_ACTION_HOLD) {
                    active_entries++;
                }
                if (fe->fe_action == VR_FLOW_ACTION_DROP) {
                    flow_action_drop++;
                } else if (fe->fe_action == VR_FLOW_ACTION_FORWARD) {
                    flow_action_fwd++;
                } else if (fe->fe_action == VR_FLOW_ACTION_NAT) {
                    flow_action_nat++;
                }
            }
        }
        hold_entries = ft->ft_hold_entries;
        gettimeofday(&now, NULL);
        /* calc time difference and rate */
        diff_ms = (now.tv_sec - last_time.tv_sec) * 1000;
        diff_ms += (now.tv_usec - last_time.tv_usec) / 1000;
        assert(diff_ms > 0 );
        rate = (active_entries - prev_active_entries) * 1000;
        rate /= diff_ms;
        total_rate = (total_entries - prev_total_entries) * 1000;
        total_rate /= diff_ms;
        if (iteration == 0) {
            rate = 0;
            total_rate = 0;
            iteration = 1;
        }

        if (rate != 0 || total_rate != 0) {
            if (rate < -1000) {
                avg_teardown_rate = avg_teardown_rate * teardown_time -
                    (active_entries - prev_active_entries) * 1000;
                teardown_time += diff_ms;
                avg_teardown_rate /= teardown_time;
            }

            if (rate > 1000) {
                avg_setup_rate = avg_setup_rate * setup_time +
                    (active_entries - prev_active_entries) * 1000;
                setup_time += diff_ms;
                avg_setup_rate /= setup_time;
            }
        }

        /* On Ubuntu system() is declared with warn_unused_result
         * attribute, so we suppress the warning
         */
        if (system(CLEAN_SCREEN_CMD) == -1) {
            printf("Error: system() failed\n");
        }

        time_t secs = now.tv_sec;
        struct tm *tm;
        char fmt[64], buf[64];
        if((tm = localtime(&secs)) != NULL)
        {
            strftime(fmt, sizeof fmt, "%Y-%m-%d %H:%M:%S %z", tm);
            snprintf(buf, sizeof buf, fmt, now.tv_usec);
            printf("%s\n", buf);
        }

        printf("Flow Statistics\n");
        printf("---------------\n");
        printf("    Total  Entries  --- Total = %7d, new = %7d \n",
                total_entries, (total_entries - prev_total_entries));
        printf("    Active Entries  --- Total = %7d, new = %7d \n",
                active_entries, (active_entries - prev_active_entries));
        printf("    Hold   Entries  --- Total = %7d, new = %7d \n",
                hold_entries, (hold_entries - prev_hold_entries));
        printf("    Fwd flow Entries  - Total = %7d\n", flow_action_fwd);
        printf("    drop flow Entries - Total = %7d\n", flow_action_drop);
        printf("    NAT flow Entries  - Total = %7d\n\n", flow_action_nat);
        printf("    Rate of change of Active Entries\n");
        printf("    --------------------------------\n");
        printf("        current rate      = %8d\n", rate);
        printf("        Avg setup rate    = %8zu\n", avg_setup_rate);
        printf("        Avg teardown rate = %8zu\n", avg_teardown_rate);
        printf("    Rate of change of Flow Entries\n");
        printf("    ------------------------------\n");
        printf("        current rate      = %8d\n", total_rate);

        last_time = now;
        prev_active_entries = active_entries;
        prev_total_entries = total_entries;
        prev_hold_entries = hold_entries;
    }
}

static void
flow_rate(void)
{
    struct flow_table *ft = &main_table;
    struct vr_flow_entry *fe;
    struct timeval now;
    struct timeval last_time;
    int diff_ms;
    int hold_count_old = 0;
    int processed_count_old = 0;
    int added_count_old = 0;
    int deleted_count_old = 0;

    gettimeofday(&last_time, NULL);
    while (1) {
        int hold_rate = 0;
        int hold_count = 0;

        int processed_rate = 0;
        int processed_count = 0;

        int added_rate = 0;
        int added_count = 0;

        int deleted_rate = 0;
        int deleted_count = 0;

        int flow_op_rate = 0;
        struct tm *tm;

        usleep(500000);
        flow_table_get();
        gettimeofday(&now, NULL);

        /* calc time difference and rate */
        diff_ms = (now.tv_sec - last_time.tv_sec) * 1000;
        diff_ms += (now.tv_usec - last_time.tv_usec) / 1000;
        assert(diff_ms > 0 );

        hold_count = ft->ft_hold_entries;
        hold_rate = hold_count * 1000 / diff_ms;

        processed_count = ft->ft_processed - processed_count_old;
        processed_rate = processed_count * 1000 / diff_ms;

        added_count = ft->ft_added - added_count_old;
        added_rate = added_count * 1000 / diff_ms;

        deleted_count = ft->ft_deleted - deleted_count_old;
        deleted_rate = deleted_count * 1000 / diff_ms;

        flow_op_rate = processed_rate + added_rate + deleted_rate;

        char fmt[64];
        time_t secs = now.tv_sec;
        tm = localtime(&secs);
        strftime(fmt, sizeof fmt, "%Y-%m-%d %H:%M:%S", tm);

        if (hold_rate || processed_rate || added_rate || deleted_rate) {
            printf ("%s.%03d:  Entries = %8d "
                    "Rate = %6d (Fwd = %8d Rev = %8d Del = %8d) "
                    "Hold = %8d Free Burst Tokens = %8d Total Hold Entries %8d\n",
                    fmt, (int)now.tv_usec/1000,
                    (int)ft->ft_total_entries, flow_op_rate, processed_count,
                    added_count, deleted_count, hold_count,
                    ft->ft_burst_free_tokens,
                    ft->ft_hold_entries);
            fflush(stdout);
        }

        last_time = now;
        hold_count_old = hold_count;
        processed_count_old = ft->ft_processed;
        added_count_old = ft->ft_added;
        deleted_count_old = ft->ft_deleted;
    }
}

static int
get_flow_table_map_counts(vr_flow_table_data *table, struct flow_table *ft)
{
    ft->ft_processed = table->ftable_processed;
    ft->ft_created = table->ftable_created;
    ft->ft_hold_oflows = table->ftable_hold_oflows;
    ft->ft_added = table->ftable_added;
    ft->ft_oflow_entries = table->ftable_oflow_entries;
    ft->ft_deleted = table->ftable_deleted;
    ft->ft_changed = table->ftable_changed;
    ft->ft_total_entries = table->ftable_used_entries;
    ft->ft_burst_free_tokens = table->ftable_burst_free_tokens;
    ft->ft_hold_entries = table->ftable_hold_entries;


    return 0;
}

static int
flow_table_map(vr_flow_table_data *table)
{
    const char *mmap_error_msg;
    int ret;
    unsigned int i;
    struct flow_table *ft = &main_table;
    const char *flow_path;

    if (table->ftable_dev < 0)
        exit(ENODEV);

    if (ft->ft_entries != 0) {
        get_flow_table_map_counts(table, ft);
        return ft->ft_num_entries;
    }

    mmap_error_msg = vr_table_map(table->ftable_dev, VR_MEM_FLOW_TABLE_OBJECT,
        table->ftable_file_path, table->ftable_size, (void **)&ft->ft_entries);

    if (mmap_error_msg) {
        printf("%s\n", mmap_error_msg);
        exit(1);
    }

    ft->ft_span = table->ftable_size;
    ft->ft_num_entries = ft->ft_span / sizeof(struct vr_flow_entry);
    ft->ft_processed = table->ftable_processed;
    ft->ft_created = table->ftable_created;
    ft->ft_hold_oflows = table->ftable_hold_oflows;
    ft->ft_added = table->ftable_added;
    ft->ft_cpus = table->ftable_cpus;
    ft->ft_oflow_entries = table->ftable_oflow_entries;
    ft->ft_deleted = table->ftable_deleted;
    ft->ft_changed = table->ftable_changed;
    ft->ft_burst_free_tokens = table->ftable_burst_free_tokens;
    ft->ft_hold_entries = table->ftable_hold_entries;


    if (table->ftable_hold_stat && table->ftable_hold_stat_size) {
        ft->ft_hold_stat_count = table->ftable_hold_stat_size;
        for (i = 0; i < table->ftable_hold_stat_size; i++) {
            if (i ==
                    (sizeof(ft->ft_hold_stat) / sizeof(ft->ft_hold_stat[0]))) {
                ft->ft_hold_stat_count = i;
                break;
            }

            ft->ft_hold_stat[i] = table->ftable_hold_stat[i];
        }
    } else {
        ft->ft_hold_stat_count = 0;
        memset(ft->ft_hold_stat, 0, sizeof(ft->ft_hold_stat));
    }

    return ft->ft_num_entries;
}

static int
flow_make_flow_req(void *req, char *flow_str)
{
    int ret;

    ret = vr_sendmsg(cl, req, flow_str);
    if (ret <= 0)
        return ret;

    ret = vr_recvmsg(cl, false);
    if (ret <= 0)
        return ret;

    cl->cl_buf_offset = 0;
    return ret;
}

static int
flow_table_get(void)
{
    /* get the kernel's view of the flow table */
    memset(&ftable, 0, sizeof(ftable));
    ftable.ftable_op = FLOW_OP_FLOW_TABLE_GET;

    return flow_make_flow_req(&ftable, "vr_flow_table_data");
}

static int
flow_table_setup(void)
{
    int ret = 0;

    if (sock_dir_set) {
        set_platform_vtest();
    }
    cl = vr_get_nl_client(VR_NETLINK_PROTO_DEFAULT);
    if (cl == NULL)
        return -ENOMEM;

    cl->cl_buf_offset = 0;
    return ret;
}

static int
fill_flow_req(vr_flow_req *req, unsigned long flow_index, char action,
        bool flush)
{
    struct vr_flow_entry *fe;

    memset(req, 0, sizeof(*req));
    fe = flow_get(flow_index);
    if (!fe) {
        printf("Invalid flow index value %lu\n", flow_index);
        return -1;
    }

    if (action == 'g') {
        if (!(fe->fe_flags & VR_FLOW_FLAG_ACTIVE)) {
            printf("Flow index %lu is not active\n", flow_index);
            return -1;
        }

        if (!show_evicted_set && (fe->fe_flags & VR_FLOW_FLAG_EVICTED)) {
            printf("Flow at index %lu is EVICTED. Use --show-evicted\n",
                    flow_index);
            return -1;
        }

        flow_get_entry(fe);
        return -1;
    }

    if ((fe->fe_type != VP_TYPE_IP) && (fe->fe_type != VP_TYPE_IP6))
        return -1;

    req->fr_op = FLOW_OP_FLOW_SET;
    req->fr_index = flow_index;
    req->fr_family = VR_FLOW_FAMILY(fe->fe_type);
    req->fr_flags = VR_FLOW_FLAG_ACTIVE;
    if (fe->fe_type == VP_TYPE_IP) {
        req->fr_flow_sip_l = fe->fe_key.flow4_sip;
        req->fr_flow_dip_l = fe->fe_key.flow4_dip;
    } else {
        memcpy(&req->fr_flow_sip_u, fe->fe_key.flow6_sip, sizeof(uint64_t));
        memcpy(&req->fr_flow_sip_l, (fe->fe_key.flow6_sip + sizeof(uint64_t)),
               sizeof(uint64_t));
        memcpy(&req->fr_flow_dip_u, fe->fe_key.flow6_dip, sizeof(uint64_t));
        memcpy(&req->fr_flow_dip_l, (fe->fe_key.flow6_dip + sizeof(uint64_t)),
               sizeof(uint64_t));
    }

    req->fr_flow_proto = fe->fe_key.flow_proto;
    req->fr_flow_sport = fe->fe_key.flow_sport;
    req->fr_flow_dport = fe->fe_key.flow_dport;
    req->fr_flow_nh_id = fe->fe_key.flow_nh_id;
    req->fr_gen_id     = fe->fe_gen_id;

    switch (action) {
    case 'd':
        req->fr_action = VR_FLOW_ACTION_DROP;
        break;

    case 'f':
        req->fr_action = VR_FLOW_ACTION_FORWARD;
        break;

    case 'i':
        if (fe->fe_flags & VR_FLOW_FLAG_EVICTED) {
            if (!flush)
                printf("Flow %lu is evicted!\n", flow_index);
            return -1;
        }
        req->fr_flags = VR_FLOW_FLAG_ACTIVE ^ VR_FLOW_FLAG_ACTIVE;
        req->fr_action = VR_FLOW_ACTION_DROP;
        break;

    case 'e':
        req->fr_extflags = VR_FLOW_EXT_FLAG_FORCE_EVICT;
        break;

    default:
        return -1;
    }

    if (mirror >= 0) {
        req->fr_mir_id = mirror;
        req->fr_flags |= VR_FLOW_FLAG_MIRROR;
    } else
        req->fr_flags &= ~VR_FLOW_FLAG_MIRROR;

    return 0;
}

static void
flow_do_op(unsigned long flow_index, char action)
{
    if (fill_flow_req(&flow_req, flow_index, action, false))
        return;
    flow_make_flow_req(&flow_req, "vr_flow_req");
    return;
}

static void
flow_process_response()
{
    int ret;
    struct nl_response *resp;

    cl->cl_buf_offset = 0;
    if ((ret = nl_recvmsg(cl)) > 0) {
        resp = nl_parse_reply(cl);
        if (resp->nl_op == SANDESH_REQUEST) {
            sandesh_decode(resp->nl_data, resp->nl_len, vr_find_sandesh_info, &ret);
        }
    }
}

static int
flow_make_flow_req_perf(vr_flow_req *req)
{
    int ret, attr_len, error;
    struct nl_response *resp;
    static int count = 0;
    static struct iovec iov[MAX_FLOW_NL_MSG_BUNCH];
    uint8_t *base;

    base = nl_get_buf_ptr(cl);

    if (!count) {
        ret = nl_build_nlh(cl, cl->cl_genl_family_id, NLM_F_REQUEST);
        if (ret)
            return ret;

        ret = nl_build_genlh(cl, SANDESH_REQUEST, 0);
        if (ret)
            return ret;

        attr_len = nl_get_attr_hdr_size();
    } else {
        attr_len = 0;
    }

    error = 0;
    ret = sandesh_encode(req, "vr_flow_req", vr_find_sandesh_info,
                         (nl_get_buf_ptr(cl) + attr_len),
                         (nl_get_buf_len(cl) - attr_len), &error);

    if ((ret <= 0) || error)
        return ret;

    if (!count) {
        nl_build_attr(cl, ret, NL_ATTR_VR_MESSAGE_PROTOCOL);
    } else {
        nl_update_attr_len(cl, ret);
    }

    nl_update_nlh(cl);

    iov[count].iov_base = base;
    iov[count].iov_len = nl_get_buf_ptr(cl) - base;
    count++;
    if (bunch != count && more)
        return 0;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
#if defined (__linux__)
    msg.msg_name = cl->cl_sa;
    msg.msg_namelen = cl->cl_sa_len;
#endif

    msg.msg_iov = iov;
    msg.msg_iovlen = count;

    ret = sendmsg(cl->cl_sock, &msg, 0);
    if (ret <= 0)
        return ret;

    cl->cl_buf_offset = 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK)
        ret = 0;

    while (count != 0) {
        count--;
        flow_process_response();
     }

    cl->cl_buf_offset = 0;

    return ret;
}

void
run_perf(void)
{
    struct vr_flow_entry *fe;
    uint32_t sip = inet_addr("1.1.1.1");
    uint32_t dip = inet_addr("2.2.2.2");
    int ret;
    uint8_t proto = 0xFF;
    uint16_t sport = 1000;
    uint16_t nhid = 1;

    memset(&flow_req, 0, sizeof(flow_req));
    flow_req.fr_family = AF_INET;
    flow_req.fr_op = FLOW_OP_FLOW_SET;
    flow_req.fr_flags = VR_FLOW_FLAG_ACTIVE;
    flow_req.fr_flow_sip_l = sip;
    flow_req.fr_flow_dip_l = dip;
    flow_req.fr_flow_proto = proto;
    flow_req.fr_flow_nh_id = nhid;
    flow_req.fr_gen_id = 0;

    struct timeval last_time;
    gettimeofday(&last_time, NULL);

    int i = 0;
    for (i = 0; i < perf; i++) {
        more = false;
        array_index = i;
        flow_req.fr_action = VR_FLOW_ACTION_HOLD;
        flow_req.fr_flow_sport = htons(sport + (i / 65535));
        flow_req.fr_flow_dport = htons(i % 65535);
        flow_req.fr_index = -1;
        flow_make_flow_req_perf(&flow_req);
    }
    cl->cl_buf_offset = 0;

    struct timeval now;
    gettimeofday(&now, NULL);
    int diff_ms;
    diff_ms = (now.tv_sec - last_time.tv_sec) * 1000;
    diff_ms += (now.tv_usec - last_time.tv_usec) / 1000;
    printf("Created %d HOLD entries in %d msec\n", perf, diff_ms);

    gettimeofday(&last_time, NULL);
    for (i = 0; i < perf; i++) {
        array_index = -1;
        flow_req.fr_flow_sip_l = dip;
        flow_req.fr_flow_dip_l = sip;
        flow_req.fr_flow_sport = htons(i % 65535);
        flow_req.fr_flow_dport = htons(sport + (i / 65535));
        flow_req.fr_index = -1;
        flow_req.fr_action = VR_FLOW_ACTION_FORWARD;
        flow_req.fr_gen_id = 0;
        more = true;
        flow_make_flow_req_perf(&flow_req);

        flow_req.fr_flow_sip_l = sip;
        flow_req.fr_flow_dip_l = dip;
        flow_req.fr_flow_sport = htons(sport + (i / 65535));
        flow_req.fr_flow_dport = htons(i % 65535);
        flow_req.fr_action = VR_FLOW_ACTION_FORWARD;
        flow_req.fr_index = flow_md_mem[i].fmd_index;
        flow_req.fr_gen_id = flow_md_mem[i].fmd_gen_id;
        if (i == (perf - 1)) {
            more = false;
        }
        flow_make_flow_req_perf(&flow_req);
    }

    gettimeofday(&now, NULL);
    diff_ms = (now.tv_sec - last_time.tv_sec) * 1000;
    diff_ms += (now.tv_usec - last_time.tv_usec) / 1000;
    printf("Created %d HOLD and %d FWD entries in %d msec\n",
            perf, perf, diff_ms);

}

void
run_flush(void)
{
    int i;
    int diff_ms;
    int count = 0;
    struct vr_flow_entry *fe;
    struct flow_table *ft = &main_table;
    struct timeval now;
    struct timeval last_time;
    vr_flow_req *table = malloc(sizeof(vr_flow_req) * ft->ft_num_entries);

    printf("Scanning flow table\n");
    gettimeofday(&last_time, NULL);
    for (i = 0; i < ft->ft_num_entries; i++) {
        if (fill_flow_req(&table[count], i, 'i', true))
            continue;
        count++;
    }
    gettimeofday(&now, NULL);
    diff_ms = (now.tv_sec - last_time.tv_sec) * 1000;
    diff_ms += (now.tv_usec - last_time.tv_usec) / 1000;
    printf("Found %d entries in %d msec\n", count, diff_ms);

    printf("Deleting %d entries in flow-table\n", count);
    gettimeofday(&last_time, NULL);
    for (i = 0; i < count; i++) {
        flow_make_flow_req(&table[i], "vr_flow_req");
        flow_process_response();
    }

    gettimeofday(&now, NULL);
    diff_ms = (now.tv_sec - last_time.tv_sec) * 1000;
    diff_ms += (now.tv_usec - last_time.tv_usec) / 1000;
    printf("Deleted %d entries in %d msec\n", count, diff_ms);
    free(table);
}

static void
Usage(void)
{
    printf("Usage:flow [-f flow_index]\n");
    printf("           [-d flow_index]\n");
    printf("           [-i flow_index]\n");
    printf("           [-e flow_index]\n");
    printf("           [--sock-dir <netlink socket dir>\n");
    printf("           [--mirror=mirror table index]\n");
    printf("           [--match \"match_string\"\n");
    printf("           [-l|--dump]\n");
    printf("           [--show-evicted]\n");
    printf("           [-r]\n");
    printf("           [-s]\n");
    printf("           [-p flow_count]\n");
    printf("           [-b bunch_count]\n");
    printf("           [-F]\n");
    printf("           [--json]\n");
    printf("\n");

    printf("-f <flow_index>  Set forward action for flow at flow_index <flow_index>\n");
    printf("-d <flow_index>  Set drop action for flow at flow_index <flow_index>\n");
    printf("-i <flow_index>  Invalidate flow at flow_index <flow_index>\n");
    printf("-e <flow_index>  force evict flow at flow_index <flow_index>\n");
    printf("-p <flow_count>  Profile time to add/delete flow entries\n");
    printf("-b <bunch_count> Bunch flow messages in one netlink message\n");
    printf("-F               Flush all the flows\n");
    printf("--get            Get and print flow entry in a particular index\n");
    printf("                 e.g.: --get <flow_index>\n");
    printf("--mirror         Mirror index to mirror to\n");
    printf("--match          Match criteria separated by a '&'; IP:PORT separated by a ','\n");
    printf("                 e.g.: --match 1.1.1.1:20\n");
    printf("                       --match \"1.1.1.1:20,2.2.2.2:22\"\n");
    printf("                       --match \"[fe80::225:90ff:fec3:afa]:22\"\n");
    printf("                       --match \"10.204.217.10:56910 & vrf 0 & proto tcp\"\n");
    printf("                       --match \"10.204.217.10:56910,169.254.0.3:22 & vrf 0 & proto tcp\"\n");
    printf("                               proto {tcp, udp, icmp, icmp6, sctp}\n");
    printf("-l, --dump       List flows\n");
    printf("--show-evicted   Show evicted flows too\n");
    printf("-r               Start dumping flow setup rate\n");
    printf("-s               Start dumping flow stats\n");
    printf("--json           Formats the output as a JSON\n");
    printf("                 (only with -l, --dump, --match and --get)\n");
    printf("--help           Print this help\n");

    exit(-EINVAL);
}

enum opt_flow_index {
    DVRF_OPT_INDEX,
    GET_OPT_INDEX,
    MIRROR_OPT_INDEX,
    SHOW_EVICTED_OPT_INDEX,
    MATCH_OPT_INDEX,
    HELP_OPT_INDEX,
    FORCE_EVICT_OPT_INDEX,
    SOCK_DIR_OPT_INDEX,
    JSON_OPT_INDEX,
    DUMP_OPT_INDEX,
    MAX_OPT_INDEX
};

static struct option long_options[] = {
    [DVRF_OPT_INDEX]            = {"dvrf",          required_argument, &dvrf_set,           1},
    [GET_OPT_INDEX]             = {"get",           required_argument, &get_set,            1},
    [MIRROR_OPT_INDEX]          = {"mirror",        required_argument, &mir_set,            1},
    [SHOW_EVICTED_OPT_INDEX]    = {"show-evicted",  no_argument,       &show_evicted_set,   1},
    [MATCH_OPT_INDEX]           = {"match",         required_argument, &match_set,          1},
    [HELP_OPT_INDEX]            = {"help",          no_argument,       &help_set,           1},
    [FORCE_EVICT_OPT_INDEX]     = {"force-evict",   required_argument, &force_evict_set,    1},
    [SOCK_DIR_OPT_INDEX]        = {"sock-dir",      required_argument, &sock_dir_set,       1},
    [JSON_OPT_INDEX]            = {"json",          no_argument,       &json_set,           1},
    /* --dump is an alias of -l */
    [DUMP_OPT_INDEX]            = {"dump",          no_argument,       &list,               1},
    [MAX_OPT_INDEX]             = { NULL,           0,                 0,                   0}
};

static void
validate_options(void)
{
    if (!flow_index && !list && !rate && !stats && !match_set
        && !perf && !flush)
        Usage();

    if (show_evicted_set && !list)
        Usage();

    /* --json is valid only for listing (-l, --dump, --match) and --get */
    if (json_set) {
        if (rate || stats || perf || flush)
            Usage();
        if (!list && (flow_cmd != 'g'))
            Usage();
    }

    return;
}

static int
flow_set_family(unsigned int family, char *addr, const char *port)
{
    uint8_t ip[VR_IP6_ADDRESS_LEN];
    uint8_t *mem = NULL, mem_size;

    if (match_ip1_set && match_ip2_set && (addr || port)) {
        printf("match: Why do you specify \"[%s]:%s\" when both ends of "
                "the flow are already specified\n", addr, port ? port : NULL);
        return -EINVAL;
    }

    switch (family) {
    case AF_INET:
        mem_size = VR_IP_ADDRESS_LEN;
        if (!vr_valid_ipv4_address(addr))
            return -EINVAL;
        break;

    case AF_INET6:
        mem_size = VR_IP6_ADDRESS_LEN;
        if (!vr_valid_ipv6_address(addr))
            return -EINVAL;
        break;

    default:
        printf("match: Internal logic failure. Family is not one of inet/inet6\n");
        return -EINVAL;
    }

    if (match_family && (match_family != family)) {
        printf("match: You are trying to match v4 and v6 flow together\n");
        printf("match: It does not make sense to me at this point of time\n");

        return -EINVAL;
    }

    if (!match_family) {
        match_family = family;
        match_family_size = mem_size;
    }

    if (strlen(addr) != strlen("*")) {
        inet_pton(family, addr, ip);
        mem = malloc(mem_size);
        if (!mem) {
            printf("match: Memory Allocation failure. Try again\n");
            return -ENOMEM;
        }
        memcpy(mem, ip, mem_size);
    }

    if (!match_ip1_set) {
        match_ip1 = mem;
        if (port) {
            if (strncmp(port, "*", 1))
                match_port1 = strtoul(port, NULL, 0);
        }
        match_ip1_set = true;
    } else if (!match_ip2_set) {
        match_ip2 = mem;
        if (port) {
            if (strncmp(port, "*", 1))
                match_port2 = strtoul(port, NULL, 0);
        }
        match_ip2_set = true;
    }

    return 0;
}

/*
 * Separate out the individual (ip, port) combination
 *
 * For ipv4, the flow will be specified as
 * a.a.a.a:p OR a.a.a.a
 *
 * For ipv6, the corresponding format will be
 * [a:a::a:a]:p OR a:a::a:a
 */
static int
flow_set_tuple(char *ip_port)
{
    unsigned int len = strlen(ip_port);
    unsigned int address_len;

    char *f_colon_sep, *b_colon_sep, *bracket_sep;

    /* for ipv6 addresses starting with '[' */
    bracket_sep = strchr(ip_port, '[');
    if (bracket_sep) {
        /* ...look for closing bracket */
        bracket_sep = strrchr(ip_port, ']');
        if (!bracket_sep) {
            printf("match: No closing ']'\n");
            return -EINVAL;
        }


        address_len = bracket_sep - ip_port + 1;
        /* post ']', we should have a ':' and a port number */
        if (((len - address_len) < 2) ||
                (ip_port[address_len] != ':')) {
            printf("match: match string should be in "
                    "[aa:aa::aa:aa]:p format\n");
            return -EINVAL;
        }

        /* replace the ']' with NULL */
        ip_port[address_len - 1] = '\0';
        /* the address string is already terminated with NULL */
        if (flow_set_family(AF_INET6, ip_port + 1, ip_port + address_len + 1))
            return -EINVAL;

    } else {
        f_colon_sep = strchr(ip_port, ':');
        /*
         * if it is an ipv6 address, we expect to see at least two different
         * ':'
         */
        if (f_colon_sep) {
            b_colon_sep = strrchr(ip_port, ':');
            if (b_colon_sep != f_colon_sep) {
                /* ...hence ipv6 */
                flow_set_family(AF_INET6, ip_port, NULL);
            } else {
                /*
                 * if they are the same, then it has to be v4 and the
                 * ':' is a port separator
                 */
                ip_port[f_colon_sep - ip_port] = '\0';
                if (flow_set_family(AF_INET, ip_port,
                        ip_port + (f_colon_sep - ip_port) + 1))
                    return -EINVAL;
            }
        } else {
            /* ...and if there are no ':', then the address is an ipv4 one */
            if (flow_set_family(AF_INET, ip_port, NULL))
                return -EINVAL;
        }
    }

    return 0;
}

static int
flow_set_ip(char *match_string)
{
    int ret = 0;
    unsigned int length = strlen(match_string), token_length;

    char *token, *string = match_string;

    do {
        token = vr_extract_token(match_string, ',');
        if (token) {
            token_length = strlen(token) + 1;
            /* ...and use it to set the match tuple */
            if (ret = flow_set_tuple(token))
                return ret;
        } else {
            token = vr_extract_token(match_string, '&');
            if (token) {
                token_length = strlen(token) + 1;
                if (ret = flow_set_tuple(token))
                    return ret;
            }
        }

        if (token)
          match_string = token + token_length;

    } while (!ret && token && ((match_string - string) < length));

    return 0;
}

static int
flow_set_vrf(char *string)
{
    if (!strlen(string))
        return -EINVAL;

    errno = 0;
    match_vrf = strtoul(string, NULL, 0);
    if (errno)
        return -errno;

    return 0;
}

static int
flow_set_proto(char *string)
{
    if (!strlen(string))
        return -EINVAL;

    if (!strncmp(string, "tcp", strlen("tcp"))) {
        match_proto = VR_IP_PROTO_TCP;
    } else if (!strncmp(string, "udp", strlen("udp"))) {
        match_proto = VR_IP_PROTO_UDP;
    } else if (!strncmp(string, "icmp6", strlen("icmp6"))) {
        match_proto =  VR_IP_PROTO_ICMP6;
    } else if (!strncmp(string, "icmp", strlen("icmp"))) {
        match_proto = VR_IP_PROTO_ICMP;
    } else if (!strncmp(string, "sctp", strlen("sctp"))) {
        match_proto = VR_IP_PROTO_SCTP;
    } else {
        printf("Unsupported protocol \"%s\"\n", string);
        return -EINVAL;
    }

    return 0;
}

static int
flow_set_match(char *match_string)
{
    int ret = 0;
    unsigned int length = strlen(match_string), token_length;
    char *token, *string = match_string;

    do {
        token = vr_extract_token(match_string, '&');
        if (token) {
            token_length = strlen(token) + 1;
            if (!strncmp(token, "proto", strlen("proto"))) {
                ret = flow_set_proto(token + strlen("proto") + 1);
            } else if (!strncmp(token, "vrf", strlen("vrf"))) {
                ret = flow_set_vrf(token + strlen("vrf") + 1);
                ret = flow_set_vrf(token + strlen("vrf") + 1);
            } else {
                ret = flow_set_ip(token);
            }
            match_string = token + token_length;
        }
    } while (!ret && token && ((match_string - string) < length));

    return ret;
}

static void
parse_long_opts(int opt_flow_index, char *opt_arg)
{
    errno = 0;
    switch (opt_flow_index) {
    case DVRF_OPT_INDEX:
        dvrf = strtoul(opt_arg, NULL, 0);
        if (errno)
            Usage();
        break;

    case GET_OPT_INDEX:
        flow_index = strtoul(opt_arg, NULL, 0);
        if (errno)
            Usage();

        flow_cmd = 'g';
        break;

    case MIRROR_OPT_INDEX:
        mirror = strtoul(opt_arg, NULL, 0);
        if (errno)
            Usage();
        break;

    case MATCH_OPT_INDEX:
        if (flow_set_match(opt_arg))
            exit(-EINVAL);
        list = 1;
        break;

    case SHOW_EVICTED_OPT_INDEX:
        break;

    case JSON_OPT_INDEX:
    case DUMP_OPT_INDEX:
        break;

    case FORCE_EVICT_OPT_INDEX:
        flow_index = strtoul(opt_arg, NULL, 0);
        if (errno)
            Usage();

        flow_cmd = 'e';
        break;

    case SOCK_DIR_OPT_INDEX:
        vr_socket_dir = opt_arg;
        break;

    case HELP_OPT_INDEX:
    default:
        Usage();
    }

    return;
}

int
main(int argc, char *argv[])
{
    char opt;
    int ret;
    int option_index;

    flow_fill_nl_callbacks();

    while ((opt = getopt_long(argc, argv, "d:f:g:i:e:p:u:b:jlrsF",
                    long_options, &option_index)) >= 0) {
        switch (opt) {
        case 'f':
        case 'g':
        case 'd':
        case 'i':
        case 'e':
            flow_cmd = opt;
            flow_index = strtoul(optarg, NULL, 0);
            break;

        case 'j':
            json_set = 1;
            break;

        case 'l':
            list = 1;
            break;

        case 'r':
            rate = 1;
            break;

        case 's':
            stats = 1;
            break;

        case 'F':
            flush = 1;
            break;

        case 'p':
            perf = strtoul(optarg, NULL, 0);
            if (perf > MAX_FLOWS) {
                printf("Invalid perf count %d. Max value %d\n", perf,
                       MAX_FLOWS);
                exit(-1);
            }
            break;

        case 'b' :
            bunch = strtoul(optarg, NULL, 0);
            if (bunch < 1) {
                bunch = 1;
            }
            if (bunch > MAX_FLOW_NL_MSG_BUNCH) {
                printf("Max NETLINK messages in a bunch cannot exceed %u.\n",
                        MAX_FLOW_NL_MSG_BUNCH);
                bunch = MAX_FLOW_NL_MSG_BUNCH;
            }
            break;
        case 'u':
            sock_dir_set = 1;
            parse_long_opts(SOCK_DIR_OPT_INDEX, optarg);
            break;

        case 0:
            parse_long_opts(option_index, optarg);
            break;

        default:
            Usage();
        }
    }

    validate_options();

    if (json_set) {
        json_root = json_object_new_object();

        if (atexit(flush_json)) {
            printf ("Failed to set JSON flush function\n");
        }
    }

    ret = flow_table_setup();
    if (ret < 0)
        return ret;

    ret = flow_table_get();
    if (ret < 0)
        return ret;

    if (list) {
        flow_list();
    } else if (rate) {
        flow_rate();
    } else if (stats) {
        flow_stats();
    } else if (perf) {
        run_perf();
    } else if (flush) {
        run_flush();
    } else {
        if (flow_index >= main_table.ft_num_entries) {
            printf("Flow index %lu is greater than available indices (%u)\n",
                    flow_index, main_table.ft_num_entries - 1);
            return -1;
        }

        flow_do_op(flow_index, flow_cmd);
    }

    return 0;
}
