/*
 * InFlow: corrected version
 * Target: BMv2 V1Model
 */
#include <core.p4>
#include <v1model.p4>

// --- 1. Constants ---

const bit<16> ETHERTYPE_INFLOW = 0x88B5;
const bit<16> ETHERTYPE_IPV4   = 0x0800;
const bit<16> ETHERTYPE_ARP    = 0x0806;

// --- 2. Header Definitions ---

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ifc_t {
    bit<16> conf_mask;
    bit<16> integ_mask;
    bit<8>  auth;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

struct headers_t {
    ethernet_t eth;
    ifc_t      ifc;
    ipv4_t     ipv4;
}

struct metadata_t {
    bit<1> verify_auth;
    bit<1> ingress_is_host;
}

// --- 3. Parser ---

parser InFlowParser(packet_in packet,
                    out headers_t hdr,
                    inout metadata_t meta,
                    inout standard_metadata_t std_meta) {

    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.eth);
        transition select(hdr.eth.etherType) {
            ETHERTYPE_INFLOW: parse_ifc;
            ETHERTYPE_IPV4:   parse_ipv4;
            default:          accept;
        }
    }

    state parse_ifc {
        packet.extract(hdr.ifc);
        transition parse_ipv4;
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }
}

// --- 4. Ingress Control ---

control InFlowIngress(inout headers_t hdr,
                      inout metadata_t meta,
                      inout standard_metadata_t std_meta) {

    // --- Actions ---

    action drop() {
        mark_to_drop(std_meta);
    }

    action ipv4_forward(bit<48> dstAddr, bit<9> port) {
        hdr.eth.srcAddr = hdr.eth.dstAddr;
        hdr.eth.dstAddr = dstAddr;
        std_meta.egress_spec = port;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    action l2_forward(bit<9> port) {
        std_meta.egress_spec = port;
    }

    // Edge tagging: only for plain IPv4 coming from host-side ingress
    action inflow_tag(bit<16> conf, bit<16> integ, bit<8> auth) {
        hdr.ifc.setValid();
        hdr.ifc.conf_mask = conf;
        hdr.ifc.integ_mask = integ;
        hdr.ifc.auth = auth;
        hdr.eth.etherType = ETHERTYPE_INFLOW;
    }

    // Destination edge: remove InFlow before delivery to final host
    action inflow_declassify() {
        hdr.ifc.setInvalid();
        hdr.eth.etherType = ETHERTYPE_IPV4;
    }

    // Transit switch requests token validation
    action inflow_transit() {
        meta.verify_auth = 1;
    }

    action auth_match() {
        /* no-op */
    }

    action set_ingress_host() {
        meta.ingress_is_host = 1;
    }

    action set_ingress_transit() {
        meta.ingress_is_host = 0;
    }

    // --- Tables ---

    table ingress_port_role {
        key = {
            std_meta.ingress_port: exact;
        }
        actions = {
            set_ingress_host;
            set_ingress_transit;
            NoAction;
        }
        size = 16;
        default_action = set_ingress_transit();
    }

    table ipv4_lpm {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            ipv4_forward;
            drop;
            NoAction;
        }
        size = 1024;
        default_action = drop();
    }

    // Used only when the packet arrives already carrying InFlow.
    // Typical use:
    // - S2 ingress from transit link -> inflow_transit
    // - S3 ingress from transit link -> inflow_declassify
    table inflow_op {
        key = {
            std_meta.ingress_port: exact;
        }
        actions = {
            inflow_declassify;
            inflow_transit;
            NoAction;
        }
        size = 1024;
        default_action = NoAction();
    }

    // Used only for plain IPv4 packets, typically at source edge host port.
    table inflow_edge_tag {
        key = {
            std_meta.ingress_port: exact;
        }
        actions = {
            inflow_tag;
            NoAction;
        }
        size = 1024;
        default_action = NoAction();
    }

    table l2_fwd {
        key = {
            std_meta.ingress_port: exact;
        }
        actions = {
            l2_forward;
            drop;
        }
        size = 1024;
        default_action = drop();
    }

    table auth_check {
        key = {
            hdr.ifc.conf_mask:  exact;
            hdr.ifc.integ_mask: exact;
            hdr.ifc.auth:       exact;
        }
        actions = {
            auth_match;
            drop;
        }
        size = 1024;
        default_action = drop();
    }

    // --- Pipeline Logic ---

    apply {
        meta.verify_auth = 0;
        meta.ingress_is_host = 0;

        ingress_port_role.apply();

        if (hdr.eth.etherType == ETHERTYPE_ARP) {
            l2_fwd.apply();
        } else if (hdr.ifc.isValid() && hdr.ipv4.isValid()) {
            // Security fix:
            // a host-facing ingress port must never accept a packet
            // that is already encapsulated with InFlow.
            if (meta.ingress_is_host == 1) {
                drop();
            } else {
                inflow_op.apply();

                if (meta.verify_auth == 1) {
                    auth_check.apply();
                }

                ipv4_lpm.apply();
            }
        } else if ((!hdr.ifc.isValid()) && hdr.ipv4.isValid()) {
            // Plain IPv4 packet: edge switch may tag it, transit switches usually NoAction
            inflow_edge_tag.apply();
            ipv4_lpm.apply();
        }
    }
}

// --- 5. Egress Control ---

control InFlowEgress(inout headers_t hdr,
                     inout metadata_t meta,
                     inout standard_metadata_t std_meta) {
    apply { }
}

// --- 6. Deparser ---

control InFlowDeparser(packet_out packet, in headers_t hdr) {
    apply {
        packet.emit(hdr.eth);
        packet.emit(hdr.ifc);
        packet.emit(hdr.ipv4);
    }
}

// --- 7. Checksum Controls ---

control InFlowVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply {
        verify_checksum(
            hdr.ipv4.isValid(),
            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.totalLen,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragOffset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr
            },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16
        );
    }
}

control InFlowComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.totalLen,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragOffset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr
            },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16
        );
    }
}

// --- 8. Switch Instantiation ---

V1Switch(
    InFlowParser(),
    InFlowVerifyChecksum(),
    InFlowIngress(),
    InFlowEgress(),
    InFlowComputeChecksum(),
    InFlowDeparser()
) main;