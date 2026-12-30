//! Integration contract tests for `mado-ebpf-common` ABI key layouts,
//! protocol constants, `IpFamily` specialization, and validation boundaries
//! (`docs/design/abi-and-proto.md §2`, `spec: crds.md §1`,
//! `spec: datapath.md §1`, `spec: datapath.md §3.2`).

#![forbid(unsafe_code)]

use core::error::Error as CoreError;
use core::fmt::Debug;
use core::hash::Hash;
use core::mem::{align_of, size_of};

use mado_ebpf_common::{
    ADDRESS_FAMILY_IPV4, ADDRESS_FAMILY_IPV6, AbiValidationError, BLACKHOLE_POOL_ID,
    FLOW_TUPLE_FLAGS_NONE, FlowTupleIpv4, FlowTupleIpv6, IpFamily, Ipv4, Ipv6, LpmKey, LpmPrefix,
    NetworkPort, QUIC_TUNNEL_UDP_PORT, Result as AbiResult, RoutePolicyDataIpv4,
    RoutePolicyDataIpv6,
};
use rstest::rstest;

const PROTOCOL_ICMP: u8 = 1;
const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_UDP: u8 = 17;
const PROTOCOL_ICMPV6: u8 = 58;

const IPV4_MINIMUM_PREFIX_BITS: u32 = 32;
const IPV4_MAXIMUM_PREFIX_BITS: u32 = 64;
const IPV4_MAXIMUM_DESTINATION_PREFIX_LENGTH: u8 = 32;

const IPV6_MINIMUM_PREFIX_BITS: u32 = 32;
const IPV6_MAXIMUM_PREFIX_BITS: u32 = 160;
const IPV6_MAXIMUM_DESTINATION_PREFIX_LENGTH: u8 = 128;

const fn assert_abi_value_traits<Type: Debug + Clone + Copy + PartialEq + Eq + Hash>() {}
const fn assert_marker_traits<Type: Debug + Default + Clone + Copy + PartialEq + Eq + Hash>() {}

// spec: docs/design/abi-and-proto.md §2
const _: () = {
    assert!(size_of::<NetworkPort>() == 2);
    assert!(align_of::<NetworkPort>() == 2);

    assert!(size_of::<FlowTupleIpv4>() == 16);
    assert!(align_of::<FlowTupleIpv4>() == 2);
    assert!(size_of::<FlowTupleIpv6>() == 40);
    assert!(align_of::<FlowTupleIpv6>() == 2);

    assert!(size_of::<RoutePolicyDataIpv4>() == 8);
    assert!(align_of::<RoutePolicyDataIpv4>() == 1);
    assert!(size_of::<RoutePolicyDataIpv6>() == 20);
    assert!(align_of::<RoutePolicyDataIpv6>() == 1);

    assert!(size_of::<LpmKey<RoutePolicyDataIpv4>>() == 12);
    assert!(align_of::<LpmKey<RoutePolicyDataIpv4>>() == 4);
    assert!(size_of::<LpmKey<RoutePolicyDataIpv6>>() == 24);
    assert!(align_of::<LpmKey<RoutePolicyDataIpv6>>() == 4);

    assert_marker_traits::<Ipv4>();
    assert_marker_traits::<Ipv6>();

    assert_abi_value_traits::<NetworkPort>();
    assert_abi_value_traits::<AbiValidationError>();
    assert_abi_value_traits::<FlowTupleIpv4>();
    assert_abi_value_traits::<FlowTupleIpv6>();
    assert_abi_value_traits::<RoutePolicyDataIpv4>();
    assert_abi_value_traits::<RoutePolicyDataIpv6>();
    assert_abi_value_traits::<LpmKey<RoutePolicyDataIpv4>>();
    assert_abi_value_traits::<LpmKey<RoutePolicyDataIpv6>>();
};

fn assert_implements_core_error<ErrorType: CoreError>(error: &ErrorType) {
    assert!(!error.to_string().trim().is_empty());
}

fn validate_ipv4_lpm_key_via_result_alias(
    prefix_length: u32,
    data: RoutePolicyDataIpv4,
) -> AbiResult<()> {
    let key = LpmKey::new(prefix_length, data)?;
    key.validate()
}

fn encode_flow_tuple_ipv4_bytes(
    client_ip: [u8; 4],
    external_ip: [u8; 4],
    client_port: NetworkPort,
    external_port: NetworkPort,
    protocol: u8,
    flags: u8,
    padding: [u8; 2],
) -> [u8; 16] {
    let [client_0, client_1, client_2, client_3] = client_ip;
    let [external_0, external_1, external_2, external_3] = external_ip;
    let [client_port_0, client_port_1] = client_port.to_network_bytes();
    let [external_port_0, external_port_1] = external_port.to_network_bytes();
    let [padding_0, padding_1] = padding;

    [
        client_0,
        client_1,
        client_2,
        client_3,
        external_0,
        external_1,
        external_2,
        external_3,
        client_port_0,
        client_port_1,
        external_port_0,
        external_port_1,
        protocol,
        flags,
        padding_0,
        padding_1,
    ]
}

fn encode_flow_tuple_ipv6_bytes(
    client_ip: [u8; 16],
    external_ip: [u8; 16],
    client_port: NetworkPort,
    external_port: NetworkPort,
    protocol: u8,
    flags: u8,
    padding: [u8; 2],
) -> [u8; 40] {
    let [
        client_0,
        client_1,
        client_2,
        client_3,
        client_4,
        client_5,
        client_6,
        client_7,
        client_8,
        client_9,
        client_10,
        client_11,
        client_12,
        client_13,
        client_14,
        client_15,
    ] = client_ip;
    let [
        external_0,
        external_1,
        external_2,
        external_3,
        external_4,
        external_5,
        external_6,
        external_7,
        external_8,
        external_9,
        external_10,
        external_11,
        external_12,
        external_13,
        external_14,
        external_15,
    ] = external_ip;
    let [client_port_0, client_port_1] = client_port.to_network_bytes();
    let [external_port_0, external_port_1] = external_port.to_network_bytes();
    let [padding_0, padding_1] = padding;

    [
        client_0,
        client_1,
        client_2,
        client_3,
        client_4,
        client_5,
        client_6,
        client_7,
        client_8,
        client_9,
        client_10,
        client_11,
        client_12,
        client_13,
        client_14,
        client_15,
        external_0,
        external_1,
        external_2,
        external_3,
        external_4,
        external_5,
        external_6,
        external_7,
        external_8,
        external_9,
        external_10,
        external_11,
        external_12,
        external_13,
        external_14,
        external_15,
        client_port_0,
        client_port_1,
        external_port_0,
        external_port_1,
        protocol,
        flags,
        padding_0,
        padding_1,
    ]
}

fn encode_route_policy_data_ipv4_bytes(policy_group_id: u32, destination_ip: [u8; 4]) -> [u8; 8] {
    let [group_0, group_1, group_2, group_3] = policy_group_id.to_be_bytes();
    let [destination_0, destination_1, destination_2, destination_3] = destination_ip;

    [
        group_0,
        group_1,
        group_2,
        group_3,
        destination_0,
        destination_1,
        destination_2,
        destination_3,
    ]
}

fn encode_route_policy_data_ipv6_bytes(policy_group_id: u32, destination_ip: [u8; 16]) -> [u8; 20] {
    let [group_0, group_1, group_2, group_3] = policy_group_id.to_be_bytes();
    let [
        destination_0,
        destination_1,
        destination_2,
        destination_3,
        destination_4,
        destination_5,
        destination_6,
        destination_7,
        destination_8,
        destination_9,
        destination_10,
        destination_11,
        destination_12,
        destination_13,
        destination_14,
        destination_15,
    ] = destination_ip;

    [
        group_0,
        group_1,
        group_2,
        group_3,
        destination_0,
        destination_1,
        destination_2,
        destination_3,
        destination_4,
        destination_5,
        destination_6,
        destination_7,
        destination_8,
        destination_9,
        destination_10,
        destination_11,
        destination_12,
        destination_13,
        destination_14,
        destination_15,
    ]
}

fn encode_lpm_key_ipv4_bytes(
    prefix_length: u32,
    policy_group_id: u32,
    destination_ip: [u8; 4],
) -> [u8; 12] {
    let [prefix_0, prefix_1, prefix_2, prefix_3] = prefix_length.to_ne_bytes();
    let [
        data_0,
        data_1,
        data_2,
        data_3,
        data_4,
        data_5,
        data_6,
        data_7,
    ] = encode_route_policy_data_ipv4_bytes(policy_group_id, destination_ip);

    [
        prefix_0, prefix_1, prefix_2, prefix_3, data_0, data_1, data_2, data_3, data_4, data_5,
        data_6, data_7,
    ]
}

fn encode_lpm_key_ipv6_bytes(
    prefix_length: u32,
    policy_group_id: u32,
    destination_ip: [u8; 16],
) -> [u8; 24] {
    let [prefix_0, prefix_1, prefix_2, prefix_3] = prefix_length.to_ne_bytes();
    let [
        data_0,
        data_1,
        data_2,
        data_3,
        data_4,
        data_5,
        data_6,
        data_7,
        data_8,
        data_9,
        data_10,
        data_11,
        data_12,
        data_13,
        data_14,
        data_15,
        data_16,
        data_17,
        data_18,
        data_19,
    ] = encode_route_policy_data_ipv6_bytes(policy_group_id, destination_ip);

    [
        prefix_0, prefix_1, prefix_2, prefix_3, data_0, data_1, data_2, data_3, data_4, data_5,
        data_6, data_7, data_8, data_9, data_10, data_11, data_12, data_13, data_14, data_15,
        data_16, data_17, data_18, data_19,
    ]
}

struct IpFamilyContractCase<Family: IpFamily> {
    expected_address_family: u8,
    expected_minimum_prefix_bits: u32,
    expected_maximum_prefix_bits: u32,
    client_ip: Family::Address,
    external_ip: Family::Address,
    client_port: NetworkPort,
    external_port: NetworkPort,
    protocol: u8,
    policy_group_id: u32,
    expected_flow_tuple: Family::FlowTuple,
    expected_route_policy_data: Family::RoutePolicyKeyData,
}

fn verify_ip_family_contract<Family>(contract_case: IpFamilyContractCase<Family>)
where
    Family: IpFamily,
    Family::FlowTuple: Eq + Debug,
    Family::RoutePolicyKeyData: Eq + Debug,
{
    assert_eq!(
        Family::ADDRESS_FAMILY,
        contract_case.expected_address_family
    );
    assert_eq!(
        <Family::RoutePolicyKeyData as LpmPrefix>::MIN_PREFIX_BITS,
        contract_case.expected_minimum_prefix_bits
    );
    assert_eq!(
        <Family::RoutePolicyKeyData as LpmPrefix>::MAX_PREFIX_BITS,
        contract_case.expected_maximum_prefix_bits
    );

    let flow_tuple = Family::new_flow_tuple(
        contract_case.client_ip,
        contract_case.external_ip,
        contract_case.client_port,
        contract_case.external_port,
        contract_case.protocol,
    );
    assert_eq!(flow_tuple, contract_case.expected_flow_tuple);

    let route_policy_data =
        Family::new_route_policy_data(contract_case.policy_group_id, contract_case.external_ip);
    assert_eq!(route_policy_data, contract_case.expected_route_policy_data);
}

// spec: crds.md §1, spec: datapath.md §1, spec: datapath.md §3.2, docs/design/abi-and-proto.md §2
#[test]
fn protocol_constants_match_canonical_values() {
    assert_eq!(QUIC_TUNNEL_UDP_PORT, 4433);
    assert_eq!(BLACKHOLE_POOL_ID, 0);
    assert_eq!(ADDRESS_FAMILY_IPV4, 2);
    assert_eq!(ADDRESS_FAMILY_IPV6, 10);
    assert_eq!(FLOW_TUPLE_FLAGS_NONE, 0);
}

// spec: docs/design/abi-and-proto.md §2
#[rstest]
#[case::zero_port(0, [0x00, 0x00])]
#[case::http_port(80, [0x00, 0x50])]
#[case::https_port(443, [0x01, 0xbb])]
#[case::quic_tunnel_port(QUIC_TUNNEL_UDP_PORT, [0x11, 0x51])]
#[case::maximum_port(u16::MAX, [0xff, 0xff])]
fn network_port_preserves_byte_order_and_formats_host_order(
    #[case] host_port: u16,
    #[case] expected_network_bytes: [u8; 2],
) {
    let from_host = NetworkPort::from_host_order(host_port);
    let from_bytes = NetworkPort::from_network_bytes(expected_network_bytes);

    assert_eq!(from_host, from_bytes);
    assert_eq!(from_host.to_host_order(), host_port);
    assert_eq!(from_bytes.to_host_order(), host_port);
    assert_eq!(from_host.to_network_bytes(), expected_network_bytes);
    assert_eq!(from_bytes.to_network_bytes(), expected_network_bytes);

    let expected_decimal = host_port.to_string();
    assert_eq!(format!("{from_host}"), expected_decimal);

    let debug_output = format!("{from_host:?}");
    assert!(debug_output.contains(&expected_decimal));

    let swapped_host_port = host_port.swap_bytes();
    if swapped_host_port != host_port {
        let swapped_decimal = swapped_host_port.to_string();
        assert!(!debug_output.contains(&swapped_decimal));
    }
}

// spec: docs/design/abi-and-proto.md §2
#[test]
fn network_port_zero_matches_zero_host_and_bytes() {
    assert_eq!(NetworkPort::ZERO.to_host_order(), 0);
    assert_eq!(NetworkPort::ZERO.to_network_bytes(), [0, 0]);
    assert_eq!(NetworkPort::ZERO, NetworkPort::from_host_order(0));
}

// spec: docs/design/abi-and-proto.md §2
#[test]
fn ip_family_monomorphization_covers_ipv4_and_ipv6() {
    let ipv4_client = [10, 244, 1, 15];
    let ipv4_external = [203, 0, 113, 42];
    let ipv6_client = [
        0xfd, 0x00, 0x10, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x15,
    ];
    let ipv6_external = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x42,
    ];
    let client_port = NetworkPort::from_host_order(51_234);
    let external_port = NetworkPort::from_host_order(443);
    let policy_group_id = 0x0102_0304;

    verify_ip_family_contract::<Ipv4>(IpFamilyContractCase {
        expected_address_family: ADDRESS_FAMILY_IPV4,
        expected_minimum_prefix_bits: IPV4_MINIMUM_PREFIX_BITS,
        expected_maximum_prefix_bits: IPV4_MAXIMUM_PREFIX_BITS,
        client_ip: ipv4_client,
        external_ip: ipv4_external,
        client_port,
        external_port,
        protocol: PROTOCOL_TCP,
        policy_group_id,
        expected_flow_tuple: FlowTupleIpv4::new(
            ipv4_client,
            ipv4_external,
            client_port,
            external_port,
            PROTOCOL_TCP,
        ),
        expected_route_policy_data: RoutePolicyDataIpv4::new(policy_group_id, ipv4_external),
    });

    verify_ip_family_contract::<Ipv6>(IpFamilyContractCase {
        expected_address_family: ADDRESS_FAMILY_IPV6,
        expected_minimum_prefix_bits: IPV6_MINIMUM_PREFIX_BITS,
        expected_maximum_prefix_bits: IPV6_MAXIMUM_PREFIX_BITS,
        client_ip: ipv6_client,
        external_ip: ipv6_external,
        client_port,
        external_port,
        protocol: PROTOCOL_UDP,
        policy_group_id,
        expected_flow_tuple: FlowTupleIpv6::new(
            ipv6_client,
            ipv6_external,
            client_port,
            external_port,
            PROTOCOL_UDP,
        ),
        expected_route_policy_data: RoutePolicyDataIpv6::new(policy_group_id, ipv6_external),
    });
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::tcp(54_321, 443, PROTOCOL_TCP)]
#[case::udp_quic(49_152, QUIC_TUNNEL_UDP_PORT, PROTOCOL_UDP)]
#[case::icmp_zero_ports(0, 0, PROTOCOL_ICMP)]
fn flow_tuple_ipv4_constructor_layout_and_round_trip(
    #[case] client_port_host: u16,
    #[case] external_port_host: u16,
    #[case] protocol: u8,
) {
    let client_ip = [10, 16, 4, 9];
    let external_ip = [198, 51, 100, 77];
    let client_port = NetworkPort::from_host_order(client_port_host);
    let external_port = NetworkPort::from_host_order(external_port_host);

    let tuple = FlowTupleIpv4::new(client_ip, external_ip, client_port, external_port, protocol);

    assert_eq!(tuple.client_ip(), client_ip);
    assert_eq!(tuple.external_ip(), external_ip);
    assert_eq!(tuple.client_port(), client_port);
    assert_eq!(tuple.external_port(), external_port);
    assert_eq!(tuple.protocol(), protocol);
    assert_eq!(tuple.flags(), FLOW_TUPLE_FLAGS_NONE);
    assert_eq!(tuple.padding(), [0, 0]);
    assert_eq!(tuple.validate(), Ok(()));

    let expected_bytes = encode_flow_tuple_ipv4_bytes(
        client_ip,
        external_ip,
        client_port,
        external_port,
        protocol,
        FLOW_TUPLE_FLAGS_NONE,
        [0, 0],
    );
    let encoded_bytes: [u8; 16] = tuple.into();
    assert_eq!(encoded_bytes, expected_bytes);

    let decoded_tuple = FlowTupleIpv4::try_from(encoded_bytes);
    assert_eq!(decoded_tuple, Ok(tuple));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::lowest_bit(0x01)]
#[case::high_bit(0x80)]
#[case::all_bits(0xff)]
fn flow_tuple_ipv4_rejects_unknown_flags(#[case] invalid_flags: u8) {
    let bytes = encode_flow_tuple_ipv4_bytes(
        [10, 0, 0, 1],
        [198, 51, 100, 2],
        NetworkPort::from_host_order(12_345),
        NetworkPort::from_host_order(443),
        PROTOCOL_TCP,
        invalid_flags,
        [0, 0],
    );

    assert_eq!(
        FlowTupleIpv4::try_from(bytes),
        Err(AbiValidationError::UnknownFlowTupleFlags {
            flags: invalid_flags,
        })
    );
}

// spec: docs/design/abi-and-proto.md §2
#[rstest]
#[case::first_byte_non_zero([0x01, 0x00])]
#[case::second_byte_non_zero([0x00, 0x01])]
#[case::both_bytes_non_zero([0xff, 0xff])]
fn flow_tuple_ipv4_rejects_non_zero_padding(#[case] invalid_padding: [u8; 2]) {
    let bytes = encode_flow_tuple_ipv4_bytes(
        [10, 0, 0, 1],
        [198, 51, 100, 2],
        NetworkPort::from_host_order(12_345),
        NetworkPort::from_host_order(443),
        PROTOCOL_TCP,
        FLOW_TUPLE_FLAGS_NONE,
        invalid_padding,
    );

    assert_eq!(
        FlowTupleIpv4::try_from(bytes),
        Err(AbiValidationError::NonZeroPadding {
            padding: invalid_padding,
        })
    );
}

// spec: docs/design/abi-and-proto.md §2
#[test]
fn flow_tuple_ipv4_rejects_combined_invalid_flags_and_padding() {
    let bytes = encode_flow_tuple_ipv4_bytes(
        [10, 0, 0, 1],
        [198, 51, 100, 2],
        NetworkPort::from_host_order(12_345),
        NetworkPort::from_host_order(443),
        PROTOCOL_TCP,
        0x01,
        [0x02, 0x03],
    );

    assert!(matches!(
        FlowTupleIpv4::try_from(bytes),
        Err(AbiValidationError::UnknownFlowTupleFlags { flags: 0x01 }
            | AbiValidationError::NonZeroPadding {
                padding: [0x02, 0x03]
            })
    ));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::tcp(54_321, 443, PROTOCOL_TCP)]
#[case::udp_quic(49_152, QUIC_TUNNEL_UDP_PORT, PROTOCOL_UDP)]
#[case::icmpv6_zero_ports(0, 0, PROTOCOL_ICMPV6)]
fn flow_tuple_ipv6_constructor_layout_and_round_trip(
    #[case] client_port_host: u16,
    #[case] external_port_host: u16,
    #[case] protocol: u8,
) {
    let client_ip = [
        0xfd, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let external_ip = [
        0x20, 0x01, 0x0d, 0xb8, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0,
        0xc0,
    ];
    let client_port = NetworkPort::from_host_order(client_port_host);
    let external_port = NetworkPort::from_host_order(external_port_host);

    let tuple = FlowTupleIpv6::new(client_ip, external_ip, client_port, external_port, protocol);

    assert_eq!(tuple.client_ip(), client_ip);
    assert_eq!(tuple.external_ip(), external_ip);
    assert_eq!(tuple.client_port(), client_port);
    assert_eq!(tuple.external_port(), external_port);
    assert_eq!(tuple.protocol(), protocol);
    assert_eq!(tuple.flags(), FLOW_TUPLE_FLAGS_NONE);
    assert_eq!(tuple.padding(), [0, 0]);
    assert_eq!(tuple.validate(), Ok(()));

    let expected_bytes = encode_flow_tuple_ipv6_bytes(
        client_ip,
        external_ip,
        client_port,
        external_port,
        protocol,
        FLOW_TUPLE_FLAGS_NONE,
        [0, 0],
    );
    let encoded_bytes: [u8; 40] = tuple.into();
    assert_eq!(encoded_bytes, expected_bytes);

    let decoded_tuple = FlowTupleIpv6::try_from(encoded_bytes);
    assert_eq!(decoded_tuple, Ok(tuple));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::lowest_bit(0x01)]
#[case::high_bit(0x80)]
#[case::all_bits(0xff)]
fn flow_tuple_ipv6_rejects_unknown_flags(#[case] invalid_flags: u8) {
    let bytes = encode_flow_tuple_ipv6_bytes(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        NetworkPort::from_host_order(12_345),
        NetworkPort::from_host_order(443),
        PROTOCOL_TCP,
        invalid_flags,
        [0, 0],
    );

    assert_eq!(
        FlowTupleIpv6::try_from(bytes),
        Err(AbiValidationError::UnknownFlowTupleFlags {
            flags: invalid_flags,
        })
    );
}

// spec: docs/design/abi-and-proto.md §2
#[rstest]
#[case::first_byte_non_zero([0x01, 0x00])]
#[case::second_byte_non_zero([0x00, 0x01])]
#[case::both_bytes_non_zero([0xff, 0xff])]
fn flow_tuple_ipv6_rejects_non_zero_padding(#[case] invalid_padding: [u8; 2]) {
    let bytes = encode_flow_tuple_ipv6_bytes(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        NetworkPort::from_host_order(12_345),
        NetworkPort::from_host_order(443),
        PROTOCOL_TCP,
        FLOW_TUPLE_FLAGS_NONE,
        invalid_padding,
    );

    assert_eq!(
        FlowTupleIpv6::try_from(bytes),
        Err(AbiValidationError::NonZeroPadding {
            padding: invalid_padding,
        })
    );
}

// spec: docs/design/abi-and-proto.md §2
#[test]
fn flow_tuple_ipv6_rejects_combined_invalid_flags_and_padding() {
    let bytes = encode_flow_tuple_ipv6_bytes(
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        NetworkPort::from_host_order(12_345),
        NetworkPort::from_host_order(443),
        PROTOCOL_TCP,
        0x01,
        [0x02, 0x03],
    );

    assert!(matches!(
        FlowTupleIpv6::try_from(bytes),
        Err(AbiValidationError::UnknownFlowTupleFlags { flags: 0x01 }
            | AbiValidationError::NonZeroPadding {
                padding: [0x02, 0x03]
            })
    ));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[test]
fn route_policy_data_ipv4_uses_big_endian_policy_group_id_and_round_trips() {
    let policy_group_id = 0x0102_0304;
    let destination_ip = [203, 0, 113, 9];
    let data = RoutePolicyDataIpv4::new(policy_group_id, destination_ip);

    assert_eq!(data.policy_group_id(), policy_group_id);
    assert_eq!(data.destination_ip(), destination_ip);

    let encoded_bytes: [u8; 8] = data.into();
    assert_eq!(encoded_bytes, [0x01, 0x02, 0x03, 0x04, 203, 0, 113, 9]);

    let decoded = RoutePolicyDataIpv4::from(encoded_bytes);
    assert_eq!(decoded, data);
    assert_eq!(decoded.policy_group_id(), policy_group_id);
    assert_eq!(decoded.destination_ip(), destination_ip);
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[test]
fn route_policy_data_ipv6_uses_big_endian_policy_group_id_and_round_trips() {
    let policy_group_id = 0x0102_0304;
    let destination_ip = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00,
        0x06,
    ];
    let data = RoutePolicyDataIpv6::new(policy_group_id, destination_ip);

    assert_eq!(data.policy_group_id(), policy_group_id);
    assert_eq!(data.destination_ip(), destination_ip);

    let encoded_bytes: [u8; 20] = data.into();
    let expected_bytes = encode_route_policy_data_ipv6_bytes(policy_group_id, destination_ip);
    assert_eq!(encoded_bytes, expected_bytes);

    let decoded = RoutePolicyDataIpv6::from(encoded_bytes);
    assert_eq!(decoded, data);
    assert_eq!(decoded.policy_group_id(), policy_group_id);
    assert_eq!(decoded.destination_ip(), destination_ip);
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::slash_0([0, 0, 0, 0], 0)]
#[case::slash_1_high_bit_set([0x80, 0, 0, 0], 1)]
#[case::slash_8([10, 0, 0, 0], 8)]
#[case::slash_24([192, 168, 1, 0], 24)]
#[case::slash_25_high_bit_set([192, 168, 1, 0x80], 25)]
#[case::slash_31([192, 168, 1, 2], 31)]
#[case::slash_32([203, 0, 113, 255], 32)]
fn route_policy_data_ipv4_cidr_lpm_key_accepts_canonical_prefixes(
    #[case] destination_ip: [u8; 4],
    #[case] destination_prefix_length: u8,
) {
    let policy_group_id = 0x0a0b_0c0d;
    let expected_prefix_length = IPV4_MINIMUM_PREFIX_BITS + u32::from(destination_prefix_length);
    let key = RoutePolicyDataIpv4::cidr_lpm_key(
        policy_group_id,
        destination_ip,
        destination_prefix_length,
    );

    let Ok(valid_key) = key else {
        assert_eq!(key.err(), None);
        return;
    };

    assert_eq!(valid_key.prefix_length(), expected_prefix_length);
    assert_eq!(
        valid_key.data(),
        RoutePolicyDataIpv4::new(policy_group_id, destination_ip)
    );
    assert_eq!(valid_key.validate(), Ok(()));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::slash_33(33)]
#[case::slash_255(u8::MAX)]
fn route_policy_data_ipv4_cidr_lpm_key_rejects_out_of_range_prefix(
    #[case] destination_prefix_length: u8,
) {
    assert_eq!(
        RoutePolicyDataIpv4::cidr_lpm_key(7, [0, 0, 0, 0], destination_prefix_length),
        Err(AbiValidationError::DestinationPrefixLengthOutOfRange {
            prefix_length: destination_prefix_length,
            maximum: IPV4_MAXIMUM_DESTINATION_PREFIX_LENGTH,
        })
    );
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::slash_0_lowest_bit([0, 0, 0, 1], 0)]
#[case::slash_1_second_bit([0xc0, 0, 0, 0], 1)]
#[case::slash_8_boundary_high_bit([10, 0x80, 0, 0], 8)]
#[case::slash_8_next_octet([10, 1, 0, 0], 8)]
#[case::slash_24_boundary_high_bit([192, 168, 1, 0x80], 24)]
#[case::slash_24_lowest_bit([192, 168, 1, 1], 24)]
#[case::slash_25_next_bit([192, 168, 1, 0x40], 25)]
#[case::slash_31_lowest_bit([192, 168, 1, 1], 31)]
fn route_policy_data_ipv4_cidr_lpm_key_rejects_non_zero_host_bits(
    #[case] destination_ip: [u8; 4],
    #[case] destination_prefix_length: u8,
) {
    let expected_prefix_length = IPV4_MINIMUM_PREFIX_BITS + u32::from(destination_prefix_length);
    assert_eq!(
        RoutePolicyDataIpv4::cidr_lpm_key(42, destination_ip, destination_prefix_length),
        Err(AbiValidationError::NonZeroHostBits {
            prefix_length: expected_prefix_length,
        })
    );
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::slash_0([0; 16], 0)]
#[case::slash_1_high_bit_set([0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 1)]
#[case::slash_32([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32)]
#[case::slash_64([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0], 64)]
#[case::slash_113_high_bit_set([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0], 113)]
#[case::slash_127([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02], 127)]
#[case::slash_128([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff], 128)]
fn route_policy_data_ipv6_cidr_lpm_key_accepts_canonical_prefixes(
    #[case] destination_ip: [u8; 16],
    #[case] destination_prefix_length: u8,
) {
    let policy_group_id = 0x0a0b_0c0d;
    let expected_prefix_length = IPV6_MINIMUM_PREFIX_BITS + u32::from(destination_prefix_length);
    let key = RoutePolicyDataIpv6::cidr_lpm_key(
        policy_group_id,
        destination_ip,
        destination_prefix_length,
    );

    let Ok(valid_key) = key else {
        assert_eq!(key.err(), None);
        return;
    };

    assert_eq!(valid_key.prefix_length(), expected_prefix_length);
    assert_eq!(
        valid_key.data(),
        RoutePolicyDataIpv6::new(policy_group_id, destination_ip)
    );
    assert_eq!(valid_key.validate(), Ok(()));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::slash_129(129)]
#[case::slash_255(u8::MAX)]
fn route_policy_data_ipv6_cidr_lpm_key_rejects_out_of_range_prefix(
    #[case] destination_prefix_length: u8,
) {
    assert_eq!(
        RoutePolicyDataIpv6::cidr_lpm_key(7, [0; 16], destination_prefix_length),
        Err(AbiValidationError::DestinationPrefixLengthOutOfRange {
            prefix_length: destination_prefix_length,
            maximum: IPV6_MAXIMUM_DESTINATION_PREFIX_LENGTH,
        })
    );
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::slash_0_lowest_bit([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 0)]
#[case::slash_1_second_bit([0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 1)]
#[case::slash_32_next_hextet([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32)]
#[case::slash_64_boundary_high_bit([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0], 64)]
#[case::slash_64_lowest_bit([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 64)]
#[case::slash_112_boundary_high_bit([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0], 112)]
#[case::slash_113_next_bit([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0], 113)]
#[case::slash_127_lowest_bit([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 127)]
fn route_policy_data_ipv6_cidr_lpm_key_rejects_non_zero_host_bits(
    #[case] destination_ip: [u8; 16],
    #[case] destination_prefix_length: u8,
) {
    let expected_prefix_length = IPV6_MINIMUM_PREFIX_BITS + u32::from(destination_prefix_length);
    assert_eq!(
        RoutePolicyDataIpv6::cidr_lpm_key(42, destination_ip, destination_prefix_length),
        Err(AbiValidationError::NonZeroHostBits {
            prefix_length: expected_prefix_length,
        })
    );
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[test]
fn lpm_key_exact_accepts_arbitrary_host_bits_for_ipv4_and_ipv6() {
    let ipv4_data = RoutePolicyDataIpv4::new(0xdead_beef, [255, 255, 255, 255]);
    let ipv4_key = LpmKey::exact(ipv4_data);
    assert_eq!(ipv4_key.prefix_length(), IPV4_MAXIMUM_PREFIX_BITS);
    assert_eq!(ipv4_key.data(), ipv4_data);
    assert_eq!(ipv4_key.validate(), Ok(()));

    let ipv6_data = RoutePolicyDataIpv6::new(0xdead_beef, [0xff; 16]);
    let ipv6_key = LpmKey::exact(ipv6_data);
    assert_eq!(ipv6_key.prefix_length(), IPV6_MAXIMUM_PREFIX_BITS);
    assert_eq!(ipv6_key.data(), ipv6_data);
    assert_eq!(ipv6_key.validate(), Ok(()));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::minimum_wildcard_destination(32, 0x0102_0304, [0, 0, 0, 0])]
#[case::minimum_all_ones_policy_group(32, u32::MAX, [0, 0, 0, 0])]
#[case::prefix_33_high_bit(33, 0x0102_0304, [0x80, 0, 0, 0])]
#[case::prefix_39_seven_bits(39, 0x0102_0304, [0xfe, 0, 0, 0])]
#[case::prefix_40_first_octet(40, 0x0102_0304, [10, 0, 0, 0])]
#[case::prefix_56_three_octets(56, 0x0102_0304, [192, 168, 1, 0])]
#[case::prefix_64_exact(64, 0x0102_0304, [203, 0, 113, 255])]
fn lpm_key_ipv4_new_layout_and_round_trip(
    #[case] prefix_length: u32,
    #[case] policy_group_id: u32,
    #[case] destination_ip: [u8; 4],
) {
    let data = RoutePolicyDataIpv4::new(policy_group_id, destination_ip);
    let key_result = LpmKey::new(prefix_length, data);
    let Ok(key) = key_result else {
        assert_eq!(key_result.err(), None);
        return;
    };

    assert_eq!(key.prefix_length(), prefix_length);
    assert_eq!(key.data(), data);
    assert_eq!(key.validate(), Ok(()));
    assert_eq!(
        validate_ipv4_lpm_key_via_result_alias(prefix_length, data),
        Ok(())
    );

    let expected_bytes = encode_lpm_key_ipv4_bytes(prefix_length, policy_group_id, destination_ip);
    let encoded_bytes: [u8; 12] = key.into();
    assert_eq!(encoded_bytes, expected_bytes);

    let decoded = LpmKey::<RoutePolicyDataIpv4>::try_from(encoded_bytes);
    assert_eq!(decoded, Ok(key));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::zero_prefix(0)]
#[case::one_prefix(1)]
#[case::just_below_minimum(31)]
#[case::just_above_maximum(65)]
#[case::u32_maximum(u32::MAX)]
fn lpm_key_ipv4_rejects_out_of_range_prefix_in_new_and_try_from(
    #[case] invalid_prefix_length: u32,
) {
    let expected_error = AbiValidationError::PrefixLengthOutOfRange {
        prefix_length: invalid_prefix_length,
        minimum: IPV4_MINIMUM_PREFIX_BITS,
        maximum: IPV4_MAXIMUM_PREFIX_BITS,
    };
    let data = RoutePolicyDataIpv4::new(0x0102_0304, [0, 0, 0, 0]);

    assert_eq!(
        LpmKey::new(invalid_prefix_length, data),
        Err(expected_error)
    );
    assert_eq!(
        validate_ipv4_lpm_key_via_result_alias(invalid_prefix_length, data),
        Err(expected_error)
    );

    let raw_bytes = encode_lpm_key_ipv4_bytes(invalid_prefix_length, 0x0102_0304, [0, 0, 0, 0]);
    assert_eq!(
        LpmKey::<RoutePolicyDataIpv4>::try_from(raw_bytes),
        Err(expected_error)
    );
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::prefix_32_host_bit_set(32, [0, 0, 0, 1])]
#[case::prefix_33_second_bit_set(33, [0x40, 0, 0, 0])]
#[case::prefix_39_lowest_bit_of_first_octet(39, [0xff, 0, 0, 0])]
#[case::prefix_56_boundary_high_bit(56, [192, 168, 1, 0x80])]
#[case::prefix_63_lowest_bit(63, [192, 168, 1, 1])]
fn lpm_key_ipv4_rejects_non_zero_host_bits_in_new_and_try_from(
    #[case] prefix_length: u32,
    #[case] destination_ip: [u8; 4],
) {
    let expected_error = AbiValidationError::NonZeroHostBits { prefix_length };
    let data = RoutePolicyDataIpv4::new(0x0102_0304, destination_ip);

    assert_eq!(LpmKey::new(prefix_length, data), Err(expected_error));

    let raw_bytes = encode_lpm_key_ipv4_bytes(prefix_length, 0x0102_0304, destination_ip);
    assert_eq!(
        LpmKey::<RoutePolicyDataIpv4>::try_from(raw_bytes),
        Err(expected_error)
    );
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::minimum_wildcard_destination(32, 0x0102_0304, [0; 16])]
#[case::minimum_all_ones_policy_group(32, u32::MAX, [0; 16])]
#[case::prefix_33_high_bit(33, 0x0102_0304, [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])]
#[case::prefix_64(64, 0x0102_0304, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])]
#[case::prefix_96(96, 0x0102_0304, [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0])]
#[case::prefix_160_exact(160, 0x0102_0304, [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 0xff])]
fn lpm_key_ipv6_new_layout_and_round_trip(
    #[case] prefix_length: u32,
    #[case] policy_group_id: u32,
    #[case] destination_ip: [u8; 16],
) {
    let data = RoutePolicyDataIpv6::new(policy_group_id, destination_ip);
    let key_result = LpmKey::new(prefix_length, data);
    let Ok(key) = key_result else {
        assert_eq!(key_result.err(), None);
        return;
    };

    assert_eq!(key.prefix_length(), prefix_length);
    assert_eq!(key.data(), data);
    assert_eq!(key.validate(), Ok(()));

    let expected_bytes = encode_lpm_key_ipv6_bytes(prefix_length, policy_group_id, destination_ip);
    let encoded_bytes: [u8; 24] = key.into();
    assert_eq!(encoded_bytes, expected_bytes);

    let decoded = LpmKey::<RoutePolicyDataIpv6>::try_from(encoded_bytes);
    assert_eq!(decoded, Ok(key));
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::zero_prefix(0)]
#[case::one_prefix(1)]
#[case::just_below_minimum(31)]
#[case::just_above_maximum(161)]
#[case::u32_maximum(u32::MAX)]
fn lpm_key_ipv6_rejects_out_of_range_prefix_in_new_and_try_from(
    #[case] invalid_prefix_length: u32,
) {
    let expected_error = AbiValidationError::PrefixLengthOutOfRange {
        prefix_length: invalid_prefix_length,
        minimum: IPV6_MINIMUM_PREFIX_BITS,
        maximum: IPV6_MAXIMUM_PREFIX_BITS,
    };
    let data = RoutePolicyDataIpv6::new(0x0102_0304, [0; 16]);

    assert_eq!(
        LpmKey::new(invalid_prefix_length, data),
        Err(expected_error)
    );

    let raw_bytes = encode_lpm_key_ipv6_bytes(invalid_prefix_length, 0x0102_0304, [0; 16]);
    assert_eq!(
        LpmKey::<RoutePolicyDataIpv6>::try_from(raw_bytes),
        Err(expected_error)
    );
}

// spec: datapath.md §1, docs/design/abi-and-proto.md §2
#[rstest]
#[case::prefix_32_host_bit_set(32, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]
#[case::prefix_33_second_bit_set(33, [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])]
#[case::prefix_64_host_bit_set(64, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]
#[case::prefix_96_boundary_high_bit(96, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0])]
#[case::prefix_159_lowest_bit(159, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]
fn lpm_key_ipv6_rejects_non_zero_host_bits_in_new_and_try_from(
    #[case] prefix_length: u32,
    #[case] destination_ip: [u8; 16],
) {
    let expected_error = AbiValidationError::NonZeroHostBits { prefix_length };
    let data = RoutePolicyDataIpv6::new(0x0102_0304, destination_ip);

    assert_eq!(LpmKey::new(prefix_length, data), Err(expected_error));

    let raw_bytes = encode_lpm_key_ipv6_bytes(prefix_length, 0x0102_0304, destination_ip);
    assert_eq!(
        LpmKey::<RoutePolicyDataIpv6>::try_from(raw_bytes),
        Err(expected_error)
    );
}

// spec: docs/design/abi-and-proto.md §2
#[rstest]
#[case::prefix_length_out_of_range(
    AbiValidationError::PrefixLengthOutOfRange {
        prefix_length: 31,
        minimum: 32,
        maximum: 64,
    },
    &["31", "32", "64"]
)]
#[case::destination_prefix_length_out_of_range(
    AbiValidationError::DestinationPrefixLengthOutOfRange {
        prefix_length: 33,
        maximum: 32,
    },
    &["33", "32"]
)]
#[case::non_zero_host_bits(
    AbiValidationError::NonZeroHostBits { prefix_length: 56 },
    &["56"]
)]
#[case::non_zero_padding(
    AbiValidationError::NonZeroPadding { padding: [5, 9] },
    &["5", "9"]
)]
#[case::unknown_flow_tuple_flags(
    AbiValidationError::UnknownFlowTupleFlags { flags: 7 },
    &["7"]
)]
fn abi_validation_error_implements_core_error_and_displays_context(
    #[case] error: AbiValidationError,
    #[case] expected_substrings: &[&str],
) {
    assert_implements_core_error(&error);

    let formatted = error.to_string();
    assert!(!formatted.trim().is_empty());
    for expected_substring in expected_substrings {
        assert!(
            formatted.contains(expected_substring),
            "expected formatted error `{formatted}` to contain `{expected_substring}`"
        );
    }
}
