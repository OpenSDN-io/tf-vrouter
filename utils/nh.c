/*
 * nh.c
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
#include <stdbool.h>
#include <getopt.h>

#include <sys/types.h>
#include <sys/socket.h>

#include <net/if.h>

#if defined(__linux__)
#include <netinet/ether.h>
#endif

#include <json-c/json.h>

#include "vr_types.h"
#include "vr_nexthop.h"
#include "vr_os.h"
#include "nl_util.h"
#include "ini_parser.h"

static int8_t src_mac[3][6], dst_mac[3][6], l3_vxlan_mac[6];
static uint16_t sport, dport;
static uint32_t nh_id, if_id[3] = {-1, -1, -1}, vrf_id, flags;
static int nh_set, command, type, dump_marker = -1;
static int family = AF_INET, count = 0;

static bool dump_pending = false;
static int comp_nh[32], lbl[32];
static int comp_nh_ind = 0, lbl_ind = 0;

static struct in_addr sip, dip;
static struct nl_client *cl;

static int json_set = 0;
static json_object *json_root = NULL;
static json_object *json_rows = NULL;
/* Array that receives the nexthops expanded by --get, NULL at top level */
static json_object *json_nh_target = NULL;
const char *table_name = "nh";

#define if_printf(cond, ...) \
    ((cond) ? printf(__VA_ARGS__) : 0)

static int
vr_nh_op(struct nl_client *cl, int command, int type, uint32_t nh_id,
        uint32_t *if_id, uint32_t vrf_id, int8_t dst[][6], int8_t src[][6],
        struct in_addr sip, struct in_addr dip, uint32_t flags);

char *
nh_type(uint32_t type)
{
    switch (type) {
    case NH_DEAD:
        return "Dead";

    case NH_RCV:
        return "Receive";

    case NH_L2_RCV:
        return "L2 Receive";

    case NH_ENCAP:
        return "Encap";

    case NH_TUNNEL:
        return "Tunnel";

    case NH_DISCARD:
        return "Drop";

    case NH_RESOLVE:
        return "Resolve";

    case NH_COMPOSITE:
        return "Composite";

    case NH_VRF_TRANSLATE:
        return "Vrf_Translate";

    default:
        return "Invalid";
    }

    return NULL;
}

/*
 * Name of one ECMP hash bit, and the separator that follows it in the
 * text output. NULL for a bit that is not set.
 */
static const char *
nh_ecmp_config_hash_name(uint8_t bit, const char **sep)
{
    *sep = ",";

    switch (bit) {
    case 0:
        return NULL;
    case NH_ECMP_CONFIG_HASH_PROTO:
        return "Proto";
    case NH_ECMP_CONFIG_HASH_SRC_IP:
        return "SrcIP";
    case NH_ECMP_CONFIG_HASH_SRC_PORT:
        return "SrcPort";
    case NH_ECMP_CONFIG_HASH_DST_IP:
        return "DstIp";
    case NH_ECMP_CONFIG_HASH_DST_PORT:
        *sep = "";
        return "DstPort";
    default:
        return "Invalid";
    }
}

char *
nh_ecmp_config_hash_str(uint8_t hash, char *ptr)
{
    int i;
    const char *name, *sep;

    strcpy(ptr,"");
    hash = hash & ((1 << NH_ECMP_CONFIG_HASH_BITS) - 1);
    for (i = 0; i < NH_ECMP_CONFIG_HASH_BITS; i++) {
        name = nh_ecmp_config_hash_name(hash & (1 << i), &sep);
        if (name) {
            strcat(ptr, name);
            strcat(ptr, sep);
        }
    }

    return ptr;
}

/*
 * Name of one nexthop flag bit of a nexthop of the given type, NULL if the
 * bit is not set or not shown for this type. buf is used for the names
 * that depend on other flags.
 */
static const char *
nh_flag_name(uint32_t flag, uint32_t flags, uint8_t type, char *buf,
        size_t size)
{
    switch (flag) {
    case NH_FLAG_VALID:
        return "Valid";

    case NH_FLAG_POLICY_ENABLED:
        return "Policy";

    case NH_FLAG_RELAXED_POLICY:
        return "Policy(R)";

    case NH_FLAG_FLOW_LOOKUP:
        return "Flow Lookup";

    case NH_FLAG_TUNNEL_GRE:
        if (type != NH_TUNNEL)
            return NULL;
        snprintf(buf, size, "%sMPLSoGRE",
                (flags & NH_FLAG_TUNNEL_MPLS_O_MPLS) ? "MPLSo" : "");
        return buf;

    case NH_FLAG_TUNNEL_UDP_MPLS:
        if (type != NH_TUNNEL)
            return NULL;
        snprintf(buf, size, "%sMPLSoUDP",
                (flags & NH_FLAG_TUNNEL_MPLS_O_MPLS) ? "MPLSo" : "");
        return buf;

    case NH_FLAG_TUNNEL_UDP:
        return (type == NH_TUNNEL) ? "Udp" : NULL;

    case NH_FLAG_COMPOSITE_ECMP:
        return (type == NH_COMPOSITE) ? "Ecmp" : NULL;

    case NH_FLAG_COMPOSITE_FABRIC:
        return (type == NH_COMPOSITE) ? "Fabric" : NULL;

    case NH_FLAG_COMPOSITE_EVPN:
        return (type == NH_COMPOSITE) ? "Evpn" : NULL;

    case NH_FLAG_COMPOSITE_TOR:
        return (type == NH_COMPOSITE) ? "Tor" : NULL;

    case NH_FLAG_COMPOSITE_ENCAP:
        return (type == NH_COMPOSITE) ? "Encap" : NULL;

    case NH_FLAG_MCAST:
        return "Multicast";

    case NH_FLAG_ROUTE_LOOKUP:
        return "RouteLookup";

    case NH_FLAG_L3_VXLAN:
        return "l3_vxlan";

    case NH_FLAG_TUNNEL_VXLAN:
        return "Vxlan";

    case NH_FLAG_UNKNOWN_UC_FLOOD:
        return "Unicast Flood";

    case NH_FLAG_TUNNEL_SIP_COPY:
        return "Copy SIP";

    case NH_FLAG_TUNNEL_PBB:
        return "Pbb";

    case NH_FLAG_INDIRECT:
        return "Indirect";

    case NH_FLAG_ETREE_ROOT:
        return "Etree Root";

    case NH_FLAG_MAC_LEARN:
        return "Mac Learn";

    case NH_FLAG_L2_CONTROL_DATA:
        return "Evpn Control Word";

    case NH_FLAG_CRYPT_TRAFFIC:
        return "Encrypt Traffic";

    case NH_FLAG_TUNNEL_UNDERLAY_ECMP:
        return "Underlay Ecmp";
    }

    return NULL;
}

char *
nh_flags(uint32_t flags, uint8_t type, char *ptr)
{
    int i;
    uint32_t mask;
    char name_buf[32];
    const char *name;

    if (!flags) {
        strcpy(ptr, "None");
        return ptr;
    }


    strcpy(ptr,"");
    for (i = 0, mask = 1; (i < 32); i++, mask = mask << 1) {
        name = nh_flag_name(flags & mask, flags, type, name_buf,
                sizeof(name_buf));
        if (name) {
            strcat(ptr, name);
            strcat(ptr, ", ");
        }
    }

    return ptr;
}

static void
nh_print_newline_header(void)
{
    if_printf(!json_set, "\n%14c", ' ');
    return;
}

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

/* Encap bytes as a list of hex strings, as they are printed */
static json_object *
nh_encap_data_json(const void *data, unsigned int len)
{
    unsigned int i;
    char byte[4];
    const unsigned char *bytes = (const unsigned char *)data;
    json_object *json_data = json_object_new_array();

    for (i = 0; i < len; i++) {
        snprintf(byte, sizeof(byte), "%02x", bytes[i]);
        json_object_array_add(json_data, json_object_new_string(byte));
    }

    return json_data;
}

/* "<nh>(<label>)" pair: the label is null when it is not present */
static json_object *
nh_label_pair_json(int nh, int label)
{
    json_object *json_pair = json_object_new_object();

    json_object_object_add(json_pair, "NH", json_object_new_int(nh));
    json_object_object_add(json_pair, "Label",
            (label >= 0) ? json_object_new_int(label) : NULL);

    return json_pair;
}

/* Puts a nexthop into the JSON output */
static void
nh_add_to_json(json_object *json_nh)
{
    if (json_nh_target) {
        json_object_array_add(json_nh_target, json_nh);
    } else if (command == SANDESH_OP_GET) {
        json_object_object_add(json_root, table_name, json_nh);
    } else if (command == SANDESH_OP_DUMP) {
        json_object_array_add(json_rows, json_nh);
    }
}

/*
 * JSON counterpart of the printing part of nexthop_req_process(). Must not
 * print anything.
 */
static json_object *
nexthop_req_json(vr_nexthop_req *req)
{
    unsigned int i;
    int label;
    struct in_addr a;
    uint32_t mask;
    char name_buf[32], mac[32];
    char in6_addr[INET6_ADDRSTRLEN];
    const char *fam, *name, *sep;
    json_object *json_nh, *json_arr, *json_encap;

    if (req->nhr_family == AF_INET)
        fam = "AF_INET";
    else if (req->nhr_family == AF_INET6)
        fam = "AF_INET6";
    else if (req->nhr_family == AF_BRIDGE)
        fam = "AF_BRIDGE";
    else if (req->nhr_family == AF_UNSPEC)
        fam = "AF_UNSPEC";
    else
        fam = "N/A";

    json_nh = json_object_new_object();
    json_object_object_add(json_nh, "Id", json_object_new_int(req->nhr_id));
    json_object_object_add(json_nh, "Type",
            json_object_new_string(nh_type(req->nhr_type)));
    json_object_object_add(json_nh, "Fmly", json_object_new_string(fam));
    json_object_object_add(json_nh, "Rid", json_object_new_int(req->nhr_rid));
    json_object_object_add(json_nh, "Ref_cnt", json_object_new_int(req->nhr_ref_cnt));
    json_object_object_add(json_nh, "Vrf", json_object_new_int(req->nhr_vrf));

    /* "None" in the text output is an empty list here */
    json_arr = json_object_new_array();
    for (i = 0, mask = 1; i < 32; i++, mask = mask << 1) {
        name = nh_flag_name(req->nhr_flags & mask, req->nhr_flags,
                req->nhr_type, name_buf, sizeof(name_buf));
        if (name)
            json_object_array_add(json_arr, json_object_new_string(name));
    }
    json_object_object_add(json_nh, "Flags", json_arr);

    if ((req->nhr_flags & NH_FLAG_INDIRECT) && (req->nhr_nh_list_size)) {
        label = -1;
        if (req->nhr_label_list_size)
            label = req->nhr_label_list[0];
        json_object_object_add(json_nh, "Direct NH(label)",
                nh_label_pair_json(req->nhr_nh_list[0], label));
    } else {
        json_object_object_add(json_nh, "Direct NH(label)", NULL);
    }

    if (req->nhr_type == NH_RCV) {
        json_object_object_add(json_nh, "Oif",
                json_object_new_int(req->nhr_encap_oif_id[0]));
    } else if (req->nhr_type == NH_ENCAP) {
        snprintf(name_buf, sizeof(name_buf), "%04x", req->nhr_encap_family);
        json_object_object_add(json_nh, "EncapFmly", json_object_new_string(name_buf));
        json_object_object_add(json_nh, "Oif",
                json_object_new_int(req->nhr_encap_oif_id[0]));
        json_object_object_add(json_nh, "Len", json_object_new_int(req->nhr_encap_size));
        json_object_object_add(json_nh, "Encap Data",
                nh_encap_data_json(req->nhr_encap, req->nhr_encap_size));
    } else if (req->nhr_type == NH_TUNNEL) {
        if (!(req->nhr_flags & NH_FLAG_TUNNEL_PBB)) {
            if (req->nhr_flags & NH_FLAG_TUNNEL_UNDERLAY_ECMP) {
                /* One encap per underlay interface */
                json_arr = json_object_new_array();
                for (i = 0; i < req->nhr_encap_oif_id_size; i++) {
                    json_encap = json_object_new_object();
                    json_object_object_add(json_encap, "Oif",
                            json_object_new_int(req->nhr_encap_oif_id[i]));
                    json_object_object_add(json_encap, "EncapValid",
                            json_object_new_int(req->nhr_encap_valid[i]));
                    if (req->nhr_encap_valid[i]) {
                        json_object_object_add(json_encap, "Len",
                                json_object_new_int(req->nhr_encap_len));
                        json_object_object_add(json_encap, "Data",
                                nh_encap_data_json(
                                    &req->nhr_encap[i * req->nhr_encap_len],
                                    req->nhr_encap_len));
                    } else {
                        json_object_object_add(json_encap, "Len",
                                json_object_new_int(0));
                        json_object_object_add(json_encap, "Data", NULL);
                    }
                    json_object_array_add(json_arr, json_encap);
                }
                json_object_object_add(json_nh, "Encap", json_arr);
            } else {
                json_object_object_add(json_nh, "Oif",
                        json_object_new_int(req->nhr_encap_oif_id[0]));
                json_object_object_add(json_nh, "Len",
                        json_object_new_int(req->nhr_encap_size));
                json_object_object_add(json_nh, "Data",
                        nh_encap_data_json(req->nhr_encap, req->nhr_encap_size));
            }

            if (req->nhr_family == AF_INET) {
                a.s_addr = req->nhr_tun_sip;
                json_object_object_add(json_nh, "Sip",
                        json_object_new_string(inet_ntoa(a)));
                a.s_addr = req->nhr_tun_dip;
                json_object_object_add(json_nh, "Dip",
                        json_object_new_string(inet_ntoa(a)));
            } else if (req->nhr_family == AF_INET6) {
                json_object_object_add(json_nh, "Sip",
                        json_new_string_or_null(inet_ntop(AF_INET6,
                                (struct in6_addr *)req->nhr_tun_sip6,
                                in6_addr, sizeof(in6_addr))));
                json_object_object_add(json_nh, "Dip",
                        json_new_string_or_null(inet_ntop(AF_INET6,
                                (struct in6_addr *)req->nhr_tun_dip6,
                                in6_addr, sizeof(in6_addr))));
            } else {
                json_object_object_add(json_nh, "Sip", NULL);
                json_object_object_add(json_nh, "Dip", NULL);
            }
        }

        if (req->nhr_flags & NH_FLAG_TUNNEL_UDP) {
            json_object_object_add(json_nh, "Sport",
                    json_object_new_int(ntohs(req->nhr_tun_sport)));
            json_object_object_add(json_nh, "Dport",
                    json_object_new_int(ntohs(req->nhr_tun_dport)));
        } else {
            json_object_object_add(json_nh, "Sport", NULL);
            json_object_object_add(json_nh, "Dport", NULL);
        }

        if (req->nhr_flags & NH_FLAG_L3_VXLAN) {
            snprintf(mac, sizeof(mac), MAC_FORMAT,
                    MAC_VALUE((uint8_t *)req->nhr_rw_dst_mac));
            json_object_object_add(json_nh, "L3_Vxlan_Mac",
                    json_object_new_string(mac));
        } else {
            json_object_object_add(json_nh, "L3_Vxlan_Mac", NULL);
        }

        if (req->nhr_flags & NH_FLAG_TUNNEL_PBB) {
            label = -1;
            if (req->nhr_label_list_size)
                label = req->nhr_label_list[0];
            snprintf(mac, sizeof(mac), MAC_FORMAT,
                    MAC_VALUE((uint8_t *)req->nhr_pbb_mac));
            json_object_object_add(json_nh, "Bmac", json_object_new_string(mac));
            json_object_object_add(json_nh, "Label",
                    (label >= 0) ? json_object_new_int(label) : NULL);
        }

        json_object_object_add(json_nh, "Transport Label",
                (req->nhr_flags & NH_FLAG_TUNNEL_MPLS_O_MPLS) ?
                json_object_new_int64(req->nhr_transport_label) : NULL);
        json_object_object_add(json_nh, "CryptOif",
                ((req->nhr_encap_crypt_oif_id != (int)-1) &&
                 (req->nhr_encap_crypt_oif_id != 0)) ?
                json_object_new_int(req->nhr_encap_crypt_oif_id) : NULL);
    } else if (req->nhr_type == NH_COMPOSITE) {
        /* Valid Hash Key Parameters */
        json_arr = json_object_new_array();
        if ((req->nhr_flags & NH_FLAG_COMPOSITE_ECMP) &&
                req->nhr_ecmp_config_hash) {
            for (i = 0; i < NH_ECMP_CONFIG_HASH_BITS; i++) {
                name = nh_ecmp_config_hash_name(req->nhr_ecmp_config_hash &
                        NH_ECMP_CONFIG_HASH_MASK & (1 << i), &sep);
                if (name)
                    json_object_array_add(json_arr, json_object_new_string(name));
            }
        }
        json_object_object_add(json_nh, "Valid Hash Key Parameters", json_arr);

        json_arr = json_object_new_array();
        for (i = 0; i < req->nhr_nh_list_size; i++) {
            json_object_array_add(json_arr,
                    nh_label_pair_json(req->nhr_nh_list[i], req->nhr_label_list[i]));
        }
        json_object_object_add(json_nh, "Sub NH(label)", json_arr);

        /*
         * Components left out of "Sub NH(label)": the Forwarder lists at most
         * VR_NEXTHOP_COMPONENT_DUMP_LIMIT components in a dump (--list), and
         * all of them for --get
         */
        json_object_object_add(json_nh, "More Components",
                json_object_new_int(req->nhr_nh_count - req->nhr_nh_list_size));
    }
    /* NH_VRF_TRANSLATE prints "Vrf" once more: it is already in the object */

    return json_nh;
}

static void
nexthop_req_process(void *s_req)
{
    unsigned int i, j, printed = 0;
    struct in_addr a;
    json_object *json_nh = NULL, *json_saved_target = NULL;
    char flags_mem[500];
    char fam[100];
    char in6_dst[INET6_ADDRSTRLEN] = { 0 };

    vr_nexthop_req *req = (vr_nexthop_req *)(s_req);

    if (req->nhr_family == AF_INET)
        strcpy(fam, "AF_INET");
    else if (req->nhr_family == AF_INET6)
        strcpy(fam, "AF_INET6");
    else if (req->nhr_family == AF_BRIDGE)
        strcpy(fam, "AF_BRIDGE");
    else if (req->nhr_family == AF_UNSPEC)
        strcpy(fam, "AF_UNSPEC");
    else
        strcpy(fam, "N/A");

    if_printf(!json_set, "Id:%-9d  Type:%-13s  Fmly:%8s  Rid:%d  Ref_cnt:%-10d Vrf:%d",
                req->nhr_id, nh_type(req->nhr_type), fam,
                req->nhr_rid, req->nhr_ref_cnt, req->nhr_vrf);
    nh_print_newline_header();
    if_printf(!json_set, "Flags:%s",
            nh_flags(req->nhr_flags, req->nhr_type, flags_mem));

    if ((req->nhr_flags & NH_FLAG_INDIRECT) && (req->nhr_nh_list_size)) {
        i = -1;
        if (req->nhr_label_list_size)
            i = req->nhr_label_list[0];
        nh_print_newline_header();
        if_printf(!json_set, "Direct NH(label): %d(%d)", req->nhr_nh_list[0], i);
    }

    if (req->nhr_type == NH_RCV) {
        nh_print_newline_header();
        if_printf(!json_set, "Oif:%d", req->nhr_encap_oif_id[0]);
    } else if (req->nhr_type == NH_ENCAP) {
        nh_print_newline_header();
        if_printf(!json_set, "EncapFmly:%04x Oif:%d Len:%d", req->nhr_encap_family,
                req->nhr_encap_oif_id[0], req->nhr_encap_size);
        nh_print_newline_header();
        if_printf(!json_set, "Encap Data: ");
        for (i = 0; i< req->nhr_encap_size; i++) {
            if_printf(!json_set, "%02x ", (unsigned char)req->nhr_encap[i]);
        }
    } else if (req->nhr_type == NH_TUNNEL) {
        nh_print_newline_header();
        if (!(req->nhr_flags & NH_FLAG_TUNNEL_PBB)) {
            if (req->nhr_flags & NH_FLAG_TUNNEL_UNDERLAY_ECMP) {
                for (i = 0; i < req->nhr_encap_oif_id_size; i++) {
                    if_printf(!json_set, "Oif:%d EncapValid:%d ",
                            req->nhr_encap_oif_id[i], req->nhr_encap_valid[i]);
                    if (req->nhr_encap_valid[i]) {
                        if_printf(!json_set, "Len:%d Data:", req->nhr_encap_len);
                        for (j = 0; j < req->nhr_encap_len; j++) {
                            if_printf(!json_set, "%02x ",
                        (unsigned char)req->nhr_encap[i*req->nhr_encap_len+j]);
                        }
                    } else
                        if_printf(!json_set, "Len:0 Data:NULL");
                    nh_print_newline_header();
                }
            } else {
                if_printf(!json_set, "Oif:%d Len:%d Data:",
                        req->nhr_encap_oif_id[0], req->nhr_encap_size);
                for (i = 0; i< req->nhr_encap_size; i++) {
                    if_printf(!json_set, "%02x ", (unsigned char)req->nhr_encap[i]);
                }
                nh_print_newline_header();
            }
        }
        if (!(req->nhr_flags & NH_FLAG_TUNNEL_PBB)) {
            if (req->nhr_family == AF_INET) {
                a.s_addr = req->nhr_tun_sip;
                if_printf(!json_set, "Sip:%s", inet_ntoa(a));
                a.s_addr = req->nhr_tun_dip;
                if_printf(!json_set, " Dip:%s", inet_ntoa(a));
            } else if (req->nhr_family == AF_INET6) {
                if_printf(!json_set, "Sip: %s",
                    inet_ntop(AF_INET6, (struct in6_addr *)req->nhr_tun_sip6,
                    in6_dst, sizeof(in6_dst)));
                if_printf(!json_set, " Dip: %s",
                    inet_ntop(AF_INET6, (struct in6_addr *)req->nhr_tun_dip6,
                    in6_dst, sizeof(in6_dst)));
            }
        }

        if (req->nhr_flags & NH_FLAG_TUNNEL_UDP) {
            nh_print_newline_header();
            if_printf(!json_set, "Sport:%d Dport:%d\n", ntohs(req->nhr_tun_sport),
                                                  ntohs(req->nhr_tun_dport));
        }

        if (req->nhr_flags & NH_FLAG_L3_VXLAN)
            if_printf(!json_set, " L3_Vxlan_Mac: "MAC_FORMAT,
                    MAC_VALUE((uint8_t*)req->nhr_rw_dst_mac));

        if (req->nhr_flags & NH_FLAG_TUNNEL_PBB) {
            i = -1;
            if (req->nhr_label_list_size)
                i = req->nhr_label_list[0];
            if_printf(!json_set, "Bmac:"MAC_FORMAT " Label:%d",
                    MAC_VALUE((uint8_t *)req->nhr_pbb_mac), i);
        }
        if(req->nhr_flags & NH_FLAG_TUNNEL_MPLS_O_MPLS) {
            if_printf(!json_set, " Transport Label:%u", req->nhr_transport_label);
        }
        if (req->nhr_encap_crypt_oif_id != (int)-1 &&
            req->nhr_encap_crypt_oif_id != 0) {
            nh_print_newline_header();
            if_printf(!json_set, "CryptOif:%d\n", req->nhr_encap_crypt_oif_id);
        }
    } else if (req->nhr_type == NH_VRF_TRANSLATE) {
        nh_print_newline_header();
        if_printf(!json_set, "Vrf:%d", req->nhr_vrf);
    } else if (req->nhr_type == NH_COMPOSITE) {
        if (req->nhr_flags & NH_FLAG_COMPOSITE_ECMP) {
            if (req->nhr_ecmp_config_hash) {
                nh_print_newline_header();
                nh_ecmp_config_hash_str(req->nhr_ecmp_config_hash, flags_mem);
                if_printf(!json_set, "Valid Hash Key Parameters: %s", flags_mem);
            }
        }
        nh_print_newline_header();
        if_printf(!json_set, "Sub NH(label):");
        for (i = 0; i < req->nhr_nh_list_size; i++) {
            if (printed > 60) {
                nh_print_newline_header();
                if_printf(!json_set, "%14c", ' ');
                printed = 0;
            }
            printed += if_printf(!json_set, " %d", req->nhr_nh_list[i]);
            if (req->nhr_label_list[i] >= 0)
                printed += if_printf(!json_set, "(%d)", req->nhr_label_list[i]);
        }

        if (req->nhr_nh_count &&
                (req->nhr_nh_count - req->nhr_nh_list_size)) {
            if_printf(!json_set, " and %u more components...\n",
                    req->nhr_nh_count - req->nhr_nh_list_size);
        }
    }

    if (command == SANDESH_OP_DUMP) {
        dump_marker = req->nhr_id;
    }

    if_printf(!json_set, "\n\n");

    if (json_set) {
        json_nh = nexthop_req_json(req);
        nh_add_to_json(json_nh);
    }

    if (command == SANDESH_OP_GET) {
        /* The nexthops expanded below go into this nexthop's JSON object */
        if (json_set) {
            json_saved_target = json_nh_target;
            json_nh_target = json_object_new_array();
            json_object_object_add(json_nh, "Expanded NHs", json_nh_target);
        }

        if (req->nhr_type == NH_COMPOSITE) {
            for (i = 0; i < req->nhr_nh_list_size; i++) {
                // Skip expanding sub-nh for -1 index
                if (req->nhr_nh_list[i] == -1)
                    continue;
                vr_nh_op(cl, command, type, req->nhr_nh_list[i], if_id, vrf_id,
                             dst_mac, src_mac, sip, dip, flags);
            }
        }

        if ((req->nhr_flags & NH_FLAG_INDIRECT) && (req->nhr_nh_list_size)) {
            vr_nh_op(cl, command, type, req->nhr_nh_list[0], if_id, vrf_id,
                         dst_mac, src_mac, sip, dip, flags);
        }

        if (json_set)
            json_nh_target = json_saved_target;
    }
}

static void
response_process(void *s)
{
    vr_response_common_process((vr_response *)s, &dump_pending);
    return;
}

static void
nh_fill_nl_callbacks()
{
    nl_cb.vr_response_process = response_process;
    nl_cb.vr_nexthop_req_process = nexthop_req_process;
}

static int
vr_nh_op(struct nl_client *cl, int command, int type, uint32_t nh_id,
        uint32_t *if_id, uint32_t vrf_id, int8_t dst[][6], int8_t src[][6],
        struct in_addr sip, struct in_addr dip, uint32_t flags)
{
    int ret;
    bool dump = false;

op_retry:
    switch (command) {
    case SANDESH_OP_ADD:
        if (flags & NH_FLAG_TUNNEL_PBB) {
            ret = vr_send_pbb_tunnel_add(cl, 0, nh_id, flags,
                    vrf_id, dst[0], comp_nh[0], lbl[0]);
        } else if ((type == NH_ENCAP) || (type == NH_TUNNEL)) {
            ret = vr_send_nexthop_encap_tunnel_add(cl, 0, type, nh_id,
                    flags, vrf_id, if_id, src, dst, sip, dip, sport, dport, l3_vxlan_mac, family, count);
        } else if (type == NH_COMPOSITE) {
            ret = vr_send_nexthop_composite_add(cl, 0, nh_id, flags, vrf_id,
                    comp_nh_ind, comp_nh, lbl, family);
        } else {
            ret = vr_send_nexthop_add(cl, 0, type, nh_id, flags, vrf_id, if_id, family);
        }

        break;

    case SANDESH_OP_DEL:
        ret = vr_send_nexthop_delete(cl, 0, nh_id);
        break;

    case SANDESH_OP_DUMP:
        dump = true;
        ret = vr_send_nexthop_dump(cl, 0, dump_marker);
       break;

    case SANDESH_OP_GET:
        ret = vr_send_nexthop_get(cl, 0, nh_id);
        break;

    default:
        ret = -EINVAL;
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

void
cmd_usage()
{
    printf("Usage: [--create <nhid> create nexthop\n"
           "       [--delete <nhid> delete nexthop\n"
           "       [--vrf <vrf_id> ]\n"
           "       [--pol NH with policy]\n"
           "       [--rpol NH with relaxed policy]\n"
           "       [--l2 NH with family bridge]\n"
           "       [--root NH is an Etree Root]\n"
           "       [--rlkup Force Route Lookup]\n"
           "       [--type <type> type of the tunnel 1 - rcv, 2 - encap \n"
           "                       3 - tunnel, 4 - resolve, 5 - discard, 6 - Composite\n"
           "                       7 - VRF Translate, 8 - L2 Rcv NH] \n"
           "                [RCV_NH options]\n"
           "                    [--oif <if_id> out going interface index]\n"
           "                [L2RCV_NH options]\n"
           "                    [--oif <if_id> out going interface index]\n"
           "                [ENCAP_NH optionsi - default L3]\n"
           "                    [--mc multicast nh]\n"
           "                    [--smac <xx:xx:xx:xx:xx:xx> source mac ]\n"
           "                    [--dmac <xx:xx:xx:xx:xx:xx> destination mac ]\n"
           "                    [--oif = out going interface index]\n"
           "                [TUNNEL_NH options - default Gre]\n"
           "                    [--pbb PBB tunnel options]\n"
           "                        [--cni <nh_id> direct nh member id]\n"
           "                        [--lbl <lbl> Evpn label for PBB tunnel]\n"
           "                        [--dmac <xx:xx:xx:xx:xx:xx> destination Bmac]\n"
           "                        [--ind indirect flag]\n"
           "                    [--oif <if_id1,if_id2,...> comma seperated list of out going interface indices(max 3 in case of L3 multihoming)]\n"
           "                    [--smac <xx:xx:xx:xx:xx:xx,xx:xx:xx:xx:xx:xx,...> comma seperated list of source mac(max 3 in case of L3 multihoming)]\n"
           "                    [--dmac <xx:xx:xx:xx:xx:xx,xx:xx:xx:xx:xx:xx,...> comma seperated list of destination mac(max 3 in case of L3 multihoming)]\n"
           "                    [--sip <x.x.x.x> source ip of tunnel] \n"
           "                    [--dip <x.x.x.x> destination ip of tunnel ]\n"
           "                    [--udp Udptunnel ]\n"
           "                        [--sport <port> source port of udp tunnel]\n"
           "                        [--dport <port> destination port of udp tunnel]\n"
           "                    [--vxlan Vxlan Tunnel]\n"
           "                        [--sport <port> source port of vxlan tunnel]\n"
           "                        [--dport <port> destination port of vxlan tunnel]\n"
           "                        [--l3_vxlan <xx:xx:xx:xx:xx:xx> Remote EVPN-5 vRouter mac]\n"
           "                [RESOLVE_NH options]\n"
           "                [DISCARD_NH options]\n"
           "                [COMPOSITE_NH options]\n"
           "                    [--cni <nh_id> composite nexthop member id]\n"
           "                    [--cmc composite multicast nexhop]\n"
           "                    [--cfa composit fabric ]\n"
           "                    [--cen composit encap ]\n"
           "                    [--cevpn composit evpn ]\n"
           "                        [--lbl <lbl> label for composit fabric ]\n"
           "                    [--tor composit tor ]\n"
           "                        [--lbl <lbl> label for composit fabric ]\n"
           "                    [--ecmp composite ecmp nexthop]\n"
           "                [VRF Translate options]\n"
           "                    [--vxlan Vxlan VRF Translation]\n"
           "                    [--uucf Unknown Unicast Flood]\n");
    exit(-EINVAL);
}

void
usage()
{
    printf("Usage: nh --list|--dump [--json]\n"
           "       nh --get <nh_id> [--json]\n"
           "       nh --help\n"
           "       nh --help-advanced\n\n"
           "--list Lists All Nexthops\n"
           "--dump Same as --list\n"
           "--get  <nh_id> Displays nexthop corresponding to <nh_id>\n"
           "--sock-dir <netlink sock dir>\n"
           "--json Formats the output as a JSON\n"
           "--help Displays this help message\n"
           "--help-advanced Displays the options that modify nexthops\n\n");

    exit(-EINVAL);
}

enum opt_index {
    OIF_OPT_IND,
    SMAC_OPT_IND,
    DMAC_OPT_IND,
    VRF_OPT_IND,
    TYPE_OPT_IND,
    SIP_OPT_IND,
    DIP_OPT_IND,
    POL_OPT_IND,
    RPOL_OPT_IND,
    L2_OPT_IND,
    SPORT_OPT_IND,
    DPORT_OPT_IND,
    L3_VXLAN_OPT_IND,
    UDP_OPT_IND,
    VXLAN_OPT_IND,
    CNI_OPT_IND,
    CMC_OPT_IND,
    CFA_OPT_IND,
    MC_OPT_IND,
    CEN_OPT_IND,
    CEVPN_OPT_IND,
    TOR_OPT_IND,
    RLKUP_OPT_IND,
    LBL_OPT_IND,
    UUCF_OPT_IND,
    LST_OPT_IND,
    GET_OPT_IND,
    CRT_OPT_IND,
    DEL_OPT_IND,
    CMD_OPT_IND,
    IND_OPT_IND,
    PBB_OPT_IND,
    ROOT_OPT_IND,
    ML_OPT_IND,
    HLP_OPT_IND,
    HLP_ADV_OPT_IND,
    SOCK_DIR_OPT_IND,
    ECMP_OPT_IND,
    JSON_OPT_IND,
    DUMP_OPT_IND,
    MAX_OPT_IND
};

static int opt[MAX_OPT_IND], zero_opt[MAX_OPT_IND];

static bool
opt_set(int ind)
{
    if (ind < 0 || ind >= MAX_OPT_IND)
        return false;

    if (opt[ind]) {
        opt[ind] = 0;
        return true;
    }

    return false;
}

static struct option long_options[] = {
    [OIF_OPT_IND]       = {"oif",   required_argument,  &opt[OIF_OPT_IND],      1},
    [SMAC_OPT_IND]      = {"smac",  required_argument,  &opt[SMAC_OPT_IND],     1},
    [DMAC_OPT_IND]      = {"dmac",  required_argument,  &opt[DMAC_OPT_IND],     1},
    [VRF_OPT_IND]       = {"vrf",   required_argument,  &opt[VRF_OPT_IND],      1},
    [TYPE_OPT_IND]      = {"type",  required_argument,  &opt[TYPE_OPT_IND],     1},
    [SIP_OPT_IND]       = {"sip",   required_argument,  &opt[SIP_OPT_IND],      1},
    [DIP_OPT_IND]       = {"dip",   required_argument,  &opt[DIP_OPT_IND],      1},
    [POL_OPT_IND]       = {"pol",   no_argument,        &opt[POL_OPT_IND],      1},
    [RPOL_OPT_IND]      = {"rpol",  no_argument,        &opt[RPOL_OPT_IND],     1},
    [L2_OPT_IND]        = {"l2",    no_argument,        &opt[L2_OPT_IND],       1},
    [SPORT_OPT_IND]     = {"sport", required_argument,  &opt[SPORT_OPT_IND],    1},
    [DPORT_OPT_IND]     = {"dport", required_argument,  &opt[DPORT_OPT_IND],    1},
    [L3_VXLAN_OPT_IND]  = {"l3_vxlan", required_argument, &opt[L3_VXLAN_OPT_IND], 1},
    [UDP_OPT_IND]       = {"udp",   no_argument,        &opt[UDP_OPT_IND],      1},
    [VXLAN_OPT_IND]     = {"vxlan", no_argument,        &opt[VXLAN_OPT_IND],    1},
    [CNI_OPT_IND]       = {"cni",   required_argument,  &opt[CNI_OPT_IND],      1},
    [CMC_OPT_IND]       = {"cmc",   no_argument,        &opt[CMC_OPT_IND],      1},
    [CFA_OPT_IND]       = {"cfa",   no_argument,        &opt[CFA_OPT_IND],      1},
    [MC_OPT_IND]        = {"mc",    no_argument,        &opt[MC_OPT_IND],       1},
    [CEN_OPT_IND]       = {"cen",   no_argument,        &opt[CEN_OPT_IND],      1},
    [CEVPN_OPT_IND]     = {"cevpn", no_argument,        &opt[CEVPN_OPT_IND],    1},
    [TOR_OPT_IND]       = {"tor",   no_argument,        &opt[TOR_OPT_IND],      1},
    [RLKUP_OPT_IND]     = {"rlkup", no_argument,        &opt[RLKUP_OPT_IND],    1},
    [LBL_OPT_IND]       = {"lbl",   required_argument,  &opt[LBL_OPT_IND],      1},
    [UUCF_OPT_IND]      = {"uucf",  no_argument,        &opt[UUCF_OPT_IND],     1},
    [LST_OPT_IND]       = {"list",  no_argument,        &opt[LST_OPT_IND],      1},
    [GET_OPT_IND]       = {"get",   required_argument,  &opt[GET_OPT_IND],      1},
    [CRT_OPT_IND]       = {"create", required_argument, &opt[CRT_OPT_IND],      1},
    [DEL_OPT_IND]       = {"delete", required_argument, &opt[DEL_OPT_IND],      1},
    [CMD_OPT_IND]       = {"cmd",   no_argument,        &opt[CMD_OPT_IND],      1},
    [IND_OPT_IND]       = {"ind",   no_argument,        &opt[IND_OPT_IND],      1},
    [PBB_OPT_IND]       = {"pbb",   no_argument,        &opt[PBB_OPT_IND],      1},
    [ROOT_OPT_IND]      = {"root",  no_argument,        &opt[ROOT_OPT_IND],     1},
    [ML_OPT_IND]        = {"ml",    no_argument,        &opt[ML_OPT_IND],       1},
    [HLP_OPT_IND]       = {"help",  no_argument,        &opt[HLP_OPT_IND],      1},
    [HLP_ADV_OPT_IND]   = {"help-advanced", no_argument, &opt[CMD_OPT_IND],  1},
    [SOCK_DIR_OPT_IND]  = {"sock-dir", required_argument, &opt[SOCK_DIR_OPT_IND], 1},
    [ECMP_OPT_IND]      = {"ecmp", no_argument,         &opt[ECMP_OPT_IND],     1},
    [JSON_OPT_IND]      = {"json",  no_argument,        &opt[JSON_OPT_IND],     1},
    /* --dump is an alias of --list: it sets the same option */
    [DUMP_OPT_IND]      = {"dump",  no_argument,        &opt[LST_OPT_IND],      1},
    [MAX_OPT_IND]       = { NULL,   0,                  0,                      0}
};

static void
parse_long_opts(int ind, char *opt_arg)
{
    int errno, i;
    char *c;
    struct ether_addr *mac;

    errno = 0;
    switch (ind) {
    case CMD_OPT_IND:
    case HLP_ADV_OPT_IND:
        cmd_usage();
        break;

    case HLP_OPT_IND:
        usage();
        break;

    case GET_OPT_IND:
    case CRT_OPT_IND:
    case DEL_OPT_IND:
        nh_id = strtoul(opt_arg, NULL, 0);
        if (errno)
            usage();
        nh_set = 1;
        break;

    case OIF_OPT_IND:
        count = 0;
        i = 0;
        c = strtok(opt_arg, ",");
        while (c != NULL) {
            if_id[i++] = atoi(c);
            c = strtok(NULL, ",");
        }
        count = i;
        if (errno)
            usage();
        break;

    case SMAC_OPT_IND:
        c = NULL;
        i = 0;
        c = strtok(opt_arg, ",");
        while (c != NULL) {
            mac = ether_aton(c);
            if (mac)
                memcpy(src_mac[i], mac, sizeof(src_mac[i]));
            else
                cmd_usage();
            c = strtok(NULL, ",");
            i++;
            mac = NULL;
        }
        break;

    case DMAC_OPT_IND:
        c = NULL;
        i = 0;
        c = strtok(opt_arg, ",");
        while (c != NULL) {
            mac = ether_aton(c);
            if (mac)
                memcpy(dst_mac[i], mac, sizeof(dst_mac[i]));
            else
                cmd_usage();
            c = strtok(NULL, ",");
            i++;
            mac = NULL;
        }
        break;

    case VRF_OPT_IND:
        vrf_id = strtoul(opt_arg, NULL, 0);
        if (errno)
            usage();
        break;

    case TYPE_OPT_IND:
        type = strtoul(opt_arg, NULL, 0);
        if (errno)
            usage();
        break;

    case SIP_OPT_IND:
        inet_aton(opt_arg, &sip);
        break;

    case DIP_OPT_IND:
        inet_aton(opt_arg, &dip);
        break;

    case SPORT_OPT_IND:
        sport = strtoul(opt_arg, NULL, 0);
        if (errno)
            usage();
        break;

    case CNI_OPT_IND:
        comp_nh[comp_nh_ind++] = strtoul(opt_arg, NULL, 0);
        if (errno)
            usage();
        break;

    case LBL_OPT_IND:
        lbl[lbl_ind++] = strtoul(opt_arg, NULL, 0);
        if (errno)
            usage();
        break;

    case DPORT_OPT_IND:
        dport = strtoul(opt_arg, NULL, 0);
        if (errno)
            usage();
        break;
    case L3_VXLAN_OPT_IND:
        mac = ether_aton(opt_arg);
        if (mac)
            memcpy(l3_vxlan_mac, mac, sizeof(l3_vxlan_mac));
        else
            cmd_usage();
        break;
    case SOCK_DIR_OPT_IND:
        vr_socket_dir = opt_arg;
        break;
    }

    return;
}

static void
validate_options(void)
{
    if (opt_set(CRT_OPT_IND)) {
        command = SANDESH_OP_ADD;
    } else if (opt_set(DEL_OPT_IND)) {
        command = SANDESH_OP_DEL;
    } else if (opt_set(GET_OPT_IND)) {
        command = SANDESH_OP_GET;
    } else if (opt_set(LST_OPT_IND)) {
        command = SANDESH_OP_DUMP;
    } else {
        usage();
        return;
    }

    /* --json is valid only with --list/--dump and --get */
    if (json_set && (command != SANDESH_OP_DUMP) && (command != SANDESH_OP_GET))
        usage();

    switch (command) {
    case SANDESH_OP_ADD:
        if (!nh_set)
            cmd_usage();

        flags |= NH_FLAG_VALID;
        if (!opt_set(TYPE_OPT_IND))
            cmd_usage();

         if(!opt_set(VRF_OPT_IND))
            cmd_usage();

        if (opt_set(MC_OPT_IND))
            flags |= NH_FLAG_MCAST;

        if (opt_set(POL_OPT_IND))
            flags |= NH_FLAG_POLICY_ENABLED;

        if (opt_set(IND_OPT_IND))
            flags |= NH_FLAG_INDIRECT;

        if (opt_set(RPOL_OPT_IND))
            flags |= NH_FLAG_RELAXED_POLICY;

        if (opt_set(L2_OPT_IND))
            family = AF_BRIDGE;

        if (opt_set(RLKUP_OPT_IND))
            flags |= NH_FLAG_ROUTE_LOOKUP;

        if (opt_set(ML_OPT_IND))
            flags |= NH_FLAG_MAC_LEARN;

        if (opt_set(ROOT_OPT_IND))
            flags |= NH_FLAG_ETREE_ROOT;

        if (type == NH_RCV) {
            if (!opt_set(OIF_OPT_IND))
                cmd_usage();

            if (memcmp(opt, zero_opt, sizeof(opt)))
                cmd_usage();
        } else if (type == NH_L2_RCV) {
            if (memcmp(opt, zero_opt, sizeof(opt)))
                cmd_usage();
        } else if (type == NH_ENCAP) {
            if (!opt_set(OIF_OPT_IND))
                cmd_usage();

            if (family == AF_INET) {
                if (!opt_set(SMAC_OPT_IND) || !opt_set(DMAC_OPT_IND))
                    cmd_usage();

                if (opt_set(L3_VXLAN_OPT_IND))
                    flags |= NH_FLAG_L3_VXLAN;

                if (memcmp(opt, zero_opt, sizeof(opt)))
                    cmd_usage();
            }

        } else if (type == NH_TUNNEL) {

            if (count > 1)
                flags |= NH_FLAG_TUNNEL_UNDERLAY_ECMP;

            if (opt_set(PBB_OPT_IND)) {
                if (!opt_set(CNI_OPT_IND)) {
                    cmd_usage();
                }

                if (comp_nh_ind != 1)
                    cmd_usage();

                if (!opt_set(LBL_OPT_IND) || !opt_set(DMAC_OPT_IND))
                    cmd_usage();

                flags |= NH_FLAG_TUNNEL_PBB;

            } else if (!opt_set(OIF_OPT_IND) || !opt_set(SMAC_OPT_IND) ||
                    !opt_set(DMAC_OPT_IND) || !opt_set(SIP_OPT_IND) ||
                    !opt_set(DIP_OPT_IND)) {
                cmd_usage();
            }

            if (opt_set(UDP_OPT_IND)) {
                if (!opt_set(SPORT_OPT_IND) || !opt_set(DPORT_OPT_IND))
                    flags |= NH_FLAG_TUNNEL_UDP_MPLS;
                else
                    flags |= NH_FLAG_TUNNEL_UDP;
            } else if (opt_set(VXLAN_OPT_IND)) {
                flags |= NH_FLAG_TUNNEL_VXLAN;
                if (!opt_set(SPORT_OPT_IND) || !opt_set(DPORT_OPT_IND))
                    cmd_usage();
                if (opt_set(L3_VXLAN_OPT_IND))
                    flags |= NH_FLAG_L3_VXLAN;
            }

            if (!(flags & (NH_FLAG_TUNNEL_UDP_MPLS | NH_FLAG_TUNNEL_UDP |
                        NH_FLAG_TUNNEL_VXLAN | NH_FLAG_TUNNEL_PBB)))
                flags |= NH_FLAG_TUNNEL_GRE;

            if (memcmp(opt, zero_opt, sizeof(opt)))
                cmd_usage();
        } else if (type == NH_RESOLVE) {
            if (memcmp(opt, zero_opt, sizeof(opt)))
                cmd_usage();
        } else if (type == NH_DISCARD) {
            if (memcmp(opt, zero_opt, sizeof(opt)))
                cmd_usage();
        } else if (type == NH_COMPOSITE) {
            if (!opt_set(CNI_OPT_IND))
                cmd_usage();

            if (opt_set(CMC_OPT_IND)) {
                flags |= NH_FLAG_MCAST;
            }

            if (opt_set(CFA_OPT_IND))
                flags |= NH_FLAG_COMPOSITE_FABRIC;

            if (opt_set(CEN_OPT_IND))
                flags |= NH_FLAG_COMPOSITE_ENCAP;

            if (opt_set(CEVPN_OPT_IND)) {
                flags |= NH_FLAG_COMPOSITE_EVPN;

                if (!opt_set(LBL_OPT_IND))
                    cmd_usage();
            }

            if (opt_set(TOR_OPT_IND)) {
                flags |= NH_FLAG_COMPOSITE_TOR;

                if (!opt_set(LBL_OPT_IND))
                    cmd_usage();
            }

            if (opt_set(ECMP_OPT_IND)) {
                flags |= NH_FLAG_COMPOSITE_ECMP;
            }

            if (memcmp(opt, zero_opt, sizeof(opt)))
                cmd_usage();

        } else if (type == NH_VRF_TRANSLATE) {
            if (opt_set(UUCF_OPT_IND))
                flags |= NH_FLAG_UNKNOWN_UC_FLOOD;
        } else {
            cmd_usage();
        }

        break;

    case SANDESH_OP_DEL:
        if (!nh_set)
            cmd_usage();

        if (memcmp(opt, zero_opt, sizeof(opt)))
            cmd_usage();
        break;

    case SANDESH_OP_DUMP:
    case SANDESH_OP_GET:
        if (memcmp(opt, zero_opt, sizeof(opt)))
            usage();
        break;
    }

    return;
}


int
main(int argc, char *argv[])
{
    int opt, ind;

    nh_fill_nl_callbacks();

    while ((opt = getopt_long(argc, argv, "j",
                    long_options, &ind)) >= 0) {
        switch (opt) {
        case 0:
            parse_long_opts(ind, optarg);
            break;

        case 'j':
            json_set = 1;
            break;

        default:
            usage();
        }
    }

    if (opt_set(SOCK_DIR_OPT_IND)) {
        set_platform_vtest();
    }
    /* --json only changes the output: consume it before validation */
    if (opt_set(JSON_OPT_IND))
        json_set = 1;
    validate_options();

    if (json_set) {
        json_root = json_object_new_object();
        if (command == SANDESH_OP_DUMP) {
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

    vr_nh_op(cl, command, type, nh_id, if_id, vrf_id, dst_mac,
            src_mac, sip, dip, flags);

    return 0;
}
