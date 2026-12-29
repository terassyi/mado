//! Shared `no_std` eBPF ABI types for Mado host and router programs.
//!
//! All BPF-shared structs defined in this crate are `#[repr(C)]` with explicit
//! padding, private fields, compile-time layout assertions, and zero external
//! dependencies (`docs/design/abi-and-proto.md §2`, `spec: datapath.md §1`,
//! `spec: operations.md §1`).

#![no_std]
#![forbid(unsafe_code)]

use core::error::Error;
use core::fmt::{self, Debug, Display, Formatter};
use core::hash::Hash;
use core::mem::{align_of, offset_of, size_of};

/// Standard QUIC / HTTP/3 / RFC 9484 CONNECT-IP UDP port (`spec: crds.md §1`,
/// `spec: datapath.md §3.2`).
pub const QUIC_TUNNEL_UDP_PORT: u16 = 4433;

/// Policy blackhole sentinel pool identifier (`spec: datapath.md §1`).
pub const BLACKHOLE_POOL_ID: u32 = 0;

/// Linux `AF_INET` address family discriminator (`docs/design/abi-and-proto.md §2`).
pub const ADDRESS_FAMILY_IPV4: u8 = 2;

/// Linux `AF_INET6` address family discriminator (`docs/design/abi-and-proto.md §2`).
pub const ADDRESS_FAMILY_IPV6: u8 = 10;

/// Canonical empty flag value for [`FlowTupleIpv4`] and [`FlowTupleIpv6`].
pub const FLOW_TUPLE_FLAGS_NONE: u8 = 0;

const POLICY_GROUP_ID_BITS: u32 = 32;
const IPV4_ADDRESS_BITS: u32 = 32;
const IPV6_ADDRESS_BITS: u32 = 128;
const IPV4_MAXIMUM_DESTINATION_PREFIX_LENGTH: u8 = 32;
const IPV6_MAXIMUM_DESTINATION_PREFIX_LENGTH: u8 = 128;
const IPV4_MINIMUM_PREFIX_BITS: u32 = POLICY_GROUP_ID_BITS;
const IPV4_MAXIMUM_PREFIX_BITS: u32 = POLICY_GROUP_ID_BITS + IPV4_ADDRESS_BITS;
const IPV6_MINIMUM_PREFIX_BITS: u32 = POLICY_GROUP_ID_BITS;
const IPV6_MAXIMUM_PREFIX_BITS: u32 = POLICY_GROUP_ID_BITS + IPV6_ADDRESS_BITS;

/// Result alias for fallible ABI validation and byte-decoding operations.
pub type Result<T> = core::result::Result<T, AbiValidationError>;

/// Validation errors returned when constructing or decoding eBPF ABI keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbiValidationError {
    /// An LPM key prefix length fell outside the valid `[minimum, maximum]` bit range.
    PrefixLengthOutOfRange {
        /// Supplied total LPM prefix length in bits.
        prefix_length: u32,
        /// Minimum allowed prefix length in bits.
        minimum: u32,
        /// Maximum allowed prefix length in bits.
        maximum: u32,
    },
    /// A destination CIDR prefix length exceeded the IP address width.
    DestinationPrefixLengthOutOfRange {
        /// Supplied destination CIDR prefix length in bits.
        prefix_length: u8,
        /// Maximum allowed destination CIDR prefix length in bits.
        maximum: u8,
    },
    /// Host bits beyond `prefix_length` were non-zero in an LPM key.
    NonZeroHostBits {
        /// Total LPM prefix length in bits against which host bits were checked.
        prefix_length: u32,
    },
    /// Reserved padding bytes in a decoded ABI struct were non-zero.
    NonZeroPadding {
        /// Observed padding byte values.
        padding: [u8; 2],
    },
    /// A decoded flow tuple carried undefined flag bits.
    UnknownFlowTupleFlags {
        /// Observed raw flags byte.
        flags: u8,
    },
}

impl Display for AbiValidationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::PrefixLengthOutOfRange {
                prefix_length,
                minimum,
                maximum,
            } => write!(
                formatter,
                "LPM prefix length {prefix_length} is out of range [{minimum}, {maximum}]"
            ),
            Self::DestinationPrefixLengthOutOfRange {
                prefix_length,
                maximum,
            } => write!(
                formatter,
                "destination prefix length {prefix_length} exceeds maximum {maximum}"
            ),
            Self::NonZeroHostBits { prefix_length } => write!(
                formatter,
                "LPM key contains non-zero host bits beyond prefix length {prefix_length}"
            ),
            Self::NonZeroPadding { padding } => {
                let [first_byte, second_byte] = padding;
                write!(
                    formatter,
                    "ABI padding bytes must be zero, got [{first_byte}, {second_byte}]"
                )
            }
            Self::UnknownFlowTupleFlags { flags } => {
                write!(formatter, "unknown flow tuple flags value {flags}")
            }
        }
    }
}

impl Error for AbiValidationError {}

/// Transport port stored in network byte order (`__be16` wire representation).
///
/// Storing the big-endian representation prevents accidental host/network byte
/// order confusion in BPF map keys while preserving a 2-byte transparent ABI
/// layout. `From<u16>`, `Default`, `PartialOrd`, and `Ord` are intentionally
/// omitted so callers state byte order explicitly and never sort raw wire bytes.
/// Both `Debug` and `Display` format the port value in host byte order.
///
/// # Examples
///
/// ```
/// use mado_ebpf_common::{NetworkPort, QUIC_TUNNEL_UDP_PORT};
///
/// let port = NetworkPort::from_host_order(QUIC_TUNNEL_UDP_PORT);
/// assert_eq!(port.to_network_bytes(), [0x11, 0x51]);
/// assert_eq!(port.to_host_order(), QUIC_TUNNEL_UDP_PORT);
/// assert_eq!(port.to_string(), "4433");
/// ```
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkPort(u16);

impl NetworkPort {
    /// Port zero (used for protocols without transport ports such as ICMP).
    pub const ZERO: Self = Self(0);

    /// Wraps a host-byte-order port value in network byte order.
    #[must_use]
    pub const fn from_host_order(port: u16) -> Self {
        Self(port.to_be())
    }

    /// Returns the port value converted to host byte order.
    #[must_use]
    pub const fn to_host_order(self) -> u16 {
        u16::from_be(self.0)
    }

    /// Constructs a port directly from big-endian network bytes.
    #[must_use]
    pub const fn from_network_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_ne_bytes(bytes))
    }

    /// Returns the big-endian network bytes of this port.
    #[must_use]
    pub const fn to_network_bytes(self) -> [u8; 2] {
        self.0.to_ne_bytes()
    }
}

impl Debug for NetworkPort {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("NetworkPort")
            .field(&self.to_host_order())
            .finish()
    }
}

impl Display for NetworkPort {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.to_host_order(), formatter)
    }
}

mod sealed {
    pub trait Sealed {}

    pub trait LpmPrefixValidation: Sealed {
        fn has_non_zero_host_bits(&self, prefix_length: u32) -> bool;
    }
}

/// Compile-time prefix bounds for data payloads embedded in [`LpmKey`].
///
/// This trait is sealed so only ABI-verified key payloads can be placed inside
/// [`LpmKey`].
pub trait LpmPrefix:
    sealed::Sealed + sealed::LpmPrefixValidation + Copy + Eq + Hash + Debug + 'static
{
    /// Minimum valid total LPM prefix length in bits.
    const MIN_PREFIX_BITS: u32;

    /// Maximum valid total LPM prefix length in bits.
    const MAX_PREFIX_BITS: u32;
}

/// Zero-sized marker for IPv4 datapath specialization.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4;

/// Zero-sized marker for IPv6 datapath specialization.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6;

/// Zero-cost abstraction unifying IPv4 and IPv6 datapath key types via
/// monomorphization (`docs/design/abi-and-proto.md §1`).
///
/// This trait is sealed to the canonical IPv4 and IPv6 address families.
pub trait IpFamily: sealed::Sealed + Copy + Eq + Hash + Debug + 'static {
    /// Linux address family discriminator (`AF_INET` or `AF_INET6`).
    const ADDRESS_FAMILY: u8;

    /// Fixed-width raw network-order IP address bytes.
    type Address: Copy + Eq + Hash + Debug + 'static;

    /// Canonicalized 5-tuple key type for this address family.
    type FlowTuple: Copy + Eq + Hash + Debug + 'static;

    /// Route policy LPM payload type for this address family.
    type RoutePolicyKeyData: LpmPrefix;

    /// Constructs a canonicalized flow tuple for this address family.
    fn new_flow_tuple(
        client_ip: Self::Address,
        external_ip: Self::Address,
        client_port: NetworkPort,
        external_port: NetworkPort,
        protocol: u8,
    ) -> Self::FlowTuple;

    /// Constructs a route policy LPM key payload for this address family.
    ///
    /// `policy_group_id` is supplied in host byte order and stored in
    /// big-endian wire order inside the returned payload.
    fn new_route_policy_data(
        policy_group_id: u32,
        destination_ip: Self::Address,
    ) -> Self::RoutePolicyKeyData;
}

impl sealed::Sealed for Ipv4 {}
impl sealed::Sealed for Ipv6 {}

impl IpFamily for Ipv4 {
    const ADDRESS_FAMILY: u8 = ADDRESS_FAMILY_IPV4;
    type Address = [u8; 4];
    type FlowTuple = FlowTupleIpv4;
    type RoutePolicyKeyData = RoutePolicyDataIpv4;

    fn new_flow_tuple(
        client_ip: Self::Address,
        external_ip: Self::Address,
        client_port: NetworkPort,
        external_port: NetworkPort,
        protocol: u8,
    ) -> Self::FlowTuple {
        FlowTupleIpv4::new(client_ip, external_ip, client_port, external_port, protocol)
    }

    fn new_route_policy_data(
        policy_group_id: u32,
        destination_ip: Self::Address,
    ) -> Self::RoutePolicyKeyData {
        RoutePolicyDataIpv4::new(policy_group_id, destination_ip)
    }
}

impl IpFamily for Ipv6 {
    const ADDRESS_FAMILY: u8 = ADDRESS_FAMILY_IPV6;
    type Address = [u8; 16];
    type FlowTuple = FlowTupleIpv6;
    type RoutePolicyKeyData = RoutePolicyDataIpv6;

    fn new_flow_tuple(
        client_ip: Self::Address,
        external_ip: Self::Address,
        client_port: NetworkPort,
        external_port: NetworkPort,
        protocol: u8,
    ) -> Self::FlowTuple {
        FlowTupleIpv6::new(client_ip, external_ip, client_port, external_port, protocol)
    }

    fn new_route_policy_data(
        policy_group_id: u32,
        destination_ip: Self::Address,
    ) -> Self::RoutePolicyKeyData {
        RoutePolicyDataIpv6::new(policy_group_id, destination_ip)
    }
}

/// Generic Linux `BPF_MAP_TYPE_LPM_TRIE` key layout (`prefix_length` followed
/// by MSB-first key data bytes; `spec: datapath.md §1`,
/// `docs/design/abi-and-proto.md §2`).
///
/// The `prefix_length` field uses native endianness to match kernel
/// `struct bpf_lpm_trie_key.__u32 prefixlen`, while `data` stores MSB-first
/// bytes for kernel prefix matching.
///
/// Note for `aya` and `aya-ebpf` map definitions: both crates wrap `K` in
/// their own `#[repr(C, packed)]` `Key<K>` (`align = 1`, matching the size and
/// field offsets of `LpmKey` and kernel `struct bpf_lpm_trie_key`, though with
/// alignment 1 rather than 4). Passing `LpmKey<...>` as `K` would therefore
/// duplicate the prefix-length header:
///
/// - In kernel-side `aya-ebpf` (`LpmTrie<K, V>`, no `Pod` bound), declare
///   `K = RoutePolicyDataIpv4` / `RoutePolicyDataIpv6` (or `[u8; 8]` / `[u8; 20]`)
///   and construct `aya_ebpf::maps::lpm_trie::Key::new(key.prefix_length(), key.data())`.
/// - In userspace `aya` (`LpmTrie<T, K, V>`, requires `K: aya::Pod`), this
///   zero-dependency `#![forbid(unsafe_code)]` crate does not implement `aya::Pod`
///   and the orphan rule prevents downstream crates from implementing it on
///   `RoutePolicyDataIpv4` / `RoutePolicyDataIpv6`. Declare `K = [u8; 8]` /
///   `[u8; 20]` and construct
///   `aya::maps::lpm_trie::Key::new(key.prefix_length(), key.data().into())`
///   (or wrap the bytes in a crate-local `#[repr(transparent)]` `Pod` newtype).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LpmKey<Data: LpmPrefix> {
    prefix_length: u32,
    data: Data,
}

impl<Data: LpmPrefix> LpmKey<Data> {
    /// Constructs an exact-match LPM key using `Data::MAX_PREFIX_BITS`.
    #[must_use]
    pub const fn exact(data: Data) -> Self {
        Self {
            prefix_length: Data::MAX_PREFIX_BITS,
            data,
        }
    }

    /// Constructs a validated LPM key.
    ///
    /// # Errors
    ///
    /// Returns [`AbiValidationError::PrefixLengthOutOfRange`] when
    /// `prefix_length` is outside `[Data::MIN_PREFIX_BITS, Data::MAX_PREFIX_BITS]`,
    /// or [`AbiValidationError::NonZeroHostBits`] when any host bit beyond
    /// `prefix_length` is set.
    ///
    /// # Examples
    ///
    /// ```
    /// use mado_ebpf_common::{LpmKey, RoutePolicyDataIpv4};
    ///
    /// fn main() -> mado_ebpf_common::Result<()> {
    ///     let data = RoutePolicyDataIpv4::new(7, [192, 168, 1, 0]);
    ///     let key = LpmKey::new(56, data)?;
    ///     assert_eq!(key.prefix_length(), 56);
    ///     Ok(())
    /// }
    /// ```
    pub fn new(prefix_length: u32, data: Data) -> Result<Self> {
        let key = Self {
            prefix_length,
            data,
        };
        key.validate()?;
        Ok(key)
    }

    /// Validates the prefix range and canonical zeroed host bits of this key.
    ///
    /// Keys created through [`Self::new`] always pass this check; it is mainly
    /// intended for keys produced via [`Self::exact`] or raw BPF map reads.
    ///
    /// # Errors
    ///
    /// Returns [`AbiValidationError::PrefixLengthOutOfRange`] when
    /// `prefix_length` is outside `[Data::MIN_PREFIX_BITS, Data::MAX_PREFIX_BITS]`,
    /// or [`AbiValidationError::NonZeroHostBits`] when any host bit beyond
    /// `prefix_length` is set.
    pub fn validate(&self) -> Result<()> {
        if self.prefix_length < Data::MIN_PREFIX_BITS || self.prefix_length > Data::MAX_PREFIX_BITS
        {
            return Err(AbiValidationError::PrefixLengthOutOfRange {
                prefix_length: self.prefix_length,
                minimum: Data::MIN_PREFIX_BITS,
                maximum: Data::MAX_PREFIX_BITS,
            });
        }

        if self.data.has_non_zero_host_bits(self.prefix_length) {
            return Err(AbiValidationError::NonZeroHostBits {
                prefix_length: self.prefix_length,
            });
        }

        Ok(())
    }

    /// Returns the total LPM prefix length in bits.
    #[must_use]
    pub const fn prefix_length(&self) -> u32 {
        self.prefix_length
    }

    /// Returns the MSB-first key payload.
    #[must_use]
    pub const fn data(&self) -> Data {
        self.data
    }
}

/// Canonicalized IPv4 5-tuple key ordered `Client -> External` in both traffic
/// directions (`spec: datapath.md §1`, `spec: datapath.md §2.1`,
/// `spec: datapath.md §2.2`, `docs/design/abi-and-proto.md §2`).
///
/// The `protocol` field carries any IANA IP protocol number; protocol
/// authorization belongs to `RoutePolicyEntry::allowed_protocols`.
///
/// # Examples
///
/// ```
/// use mado_ebpf_common::{FlowTupleIpv4, NetworkPort};
///
/// fn main() -> mado_ebpf_common::Result<()> {
///     let tuple = FlowTupleIpv4::new(
///         [10, 0, 0, 2],
///         [203, 0, 113, 10],
///         NetworkPort::from_host_order(50_000),
///         NetworkPort::from_host_order(443),
///         6,
///     );
///     let encoded: [u8; 16] = tuple.into();
///     let decoded = FlowTupleIpv4::try_from(encoded)?;
///     assert_eq!(decoded, tuple);
///     Ok(())
/// }
/// ```
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowTupleIpv4 {
    client_ip: [u8; 4],
    external_ip: [u8; 4],
    client_port: NetworkPort,
    external_port: NetworkPort,
    protocol: u8,
    flags: u8,
    padding: [u8; 2],
}

impl FlowTupleIpv4 {
    /// Constructs a canonicalized IPv4 5-tuple with cleared flags and padding.
    #[must_use]
    pub const fn new(
        client_ip: [u8; 4],
        external_ip: [u8; 4],
        client_port: NetworkPort,
        external_port: NetworkPort,
        protocol: u8,
    ) -> Self {
        Self {
            client_ip,
            external_ip,
            client_port,
            external_port,
            protocol,
            flags: FLOW_TUPLE_FLAGS_NONE,
            padding: [0, 0],
        }
    }

    /// Validates that reserved flags and explicit padding bytes are zero.
    ///
    /// Tuples constructed with [`Self::new`] always pass this check; it is
    /// mainly intended for raw BPF map reads and byte-level decoding boundaries.
    ///
    /// # Errors
    ///
    /// Returns [`AbiValidationError::UnknownFlowTupleFlags`] when `flags` is
    /// non-zero, or [`AbiValidationError::NonZeroPadding`] when `padding` is
    /// non-zero.
    pub const fn validate(&self) -> Result<()> {
        if self.flags != FLOW_TUPLE_FLAGS_NONE {
            return Err(AbiValidationError::UnknownFlowTupleFlags { flags: self.flags });
        }

        let [padding_0, padding_1] = self.padding;
        if padding_0 != 0 || padding_1 != 0 {
            return Err(AbiValidationError::NonZeroPadding {
                padding: self.padding,
            });
        }

        Ok(())
    }

    /// Returns the client IPv4 address bytes in network order.
    #[must_use]
    pub const fn client_ip(&self) -> [u8; 4] {
        self.client_ip
    }

    /// Returns the external destination IPv4 address bytes in network order.
    #[must_use]
    pub const fn external_ip(&self) -> [u8; 4] {
        self.external_ip
    }

    /// Returns the client transport port in network byte order.
    #[must_use]
    pub const fn client_port(&self) -> NetworkPort {
        self.client_port
    }

    /// Returns the external transport port in network byte order.
    #[must_use]
    pub const fn external_port(&self) -> NetworkPort {
        self.external_port
    }

    /// Returns the IANA IP protocol number.
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        self.protocol
    }

    /// Returns the flow tuple flags byte.
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns the explicit trailing padding bytes.
    #[must_use]
    pub const fn padding(&self) -> [u8; 2] {
        self.padding
    }
}

impl From<FlowTupleIpv4> for [u8; 16] {
    fn from(tuple: FlowTupleIpv4) -> Self {
        let [client_0, client_1, client_2, client_3] = tuple.client_ip;
        let [external_0, external_1, external_2, external_3] = tuple.external_ip;
        let [client_port_0, client_port_1] = tuple.client_port.to_network_bytes();
        let [external_port_0, external_port_1] = tuple.external_port.to_network_bytes();
        let [padding_0, padding_1] = tuple.padding;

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
            tuple.protocol,
            tuple.flags,
            padding_0,
            padding_1,
        ]
    }
}

impl TryFrom<[u8; 16]> for FlowTupleIpv4 {
    type Error = AbiValidationError;

    fn try_from(bytes: [u8; 16]) -> Result<Self> {
        let [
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
        ] = bytes;

        let tuple = Self {
            client_ip: [client_0, client_1, client_2, client_3],
            external_ip: [external_0, external_1, external_2, external_3],
            client_port: NetworkPort::from_network_bytes([client_port_0, client_port_1]),
            external_port: NetworkPort::from_network_bytes([external_port_0, external_port_1]),
            protocol,
            flags,
            padding: [padding_0, padding_1],
        };
        tuple.validate()?;
        Ok(tuple)
    }
}

/// Canonicalized IPv6 5-tuple key ordered `Client -> External` in both traffic
/// directions (`spec: datapath.md §1`, `spec: datapath.md §2.1`,
/// `spec: datapath.md §2.2`, `docs/design/abi-and-proto.md §2`).
///
/// The `protocol` field carries any IANA IP protocol number; protocol
/// authorization belongs to `RoutePolicyEntry::allowed_protocols`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowTupleIpv6 {
    client_ip: [u8; 16],
    external_ip: [u8; 16],
    client_port: NetworkPort,
    external_port: NetworkPort,
    protocol: u8,
    flags: u8,
    padding: [u8; 2],
}

impl FlowTupleIpv6 {
    /// Constructs a canonicalized IPv6 5-tuple with cleared flags and padding.
    #[must_use]
    pub const fn new(
        client_ip: [u8; 16],
        external_ip: [u8; 16],
        client_port: NetworkPort,
        external_port: NetworkPort,
        protocol: u8,
    ) -> Self {
        Self {
            client_ip,
            external_ip,
            client_port,
            external_port,
            protocol,
            flags: FLOW_TUPLE_FLAGS_NONE,
            padding: [0, 0],
        }
    }

    /// Validates that reserved flags and explicit padding bytes are zero.
    ///
    /// Tuples constructed with [`Self::new`] always pass this check; it is
    /// mainly intended for raw BPF map reads and byte-level decoding boundaries.
    ///
    /// # Errors
    ///
    /// Returns [`AbiValidationError::UnknownFlowTupleFlags`] when `flags` is
    /// non-zero, or [`AbiValidationError::NonZeroPadding`] when `padding` is
    /// non-zero.
    pub const fn validate(&self) -> Result<()> {
        if self.flags != FLOW_TUPLE_FLAGS_NONE {
            return Err(AbiValidationError::UnknownFlowTupleFlags { flags: self.flags });
        }

        let [padding_0, padding_1] = self.padding;
        if padding_0 != 0 || padding_1 != 0 {
            return Err(AbiValidationError::NonZeroPadding {
                padding: self.padding,
            });
        }

        Ok(())
    }

    /// Returns the client IPv6 address bytes in network order.
    #[must_use]
    pub const fn client_ip(&self) -> [u8; 16] {
        self.client_ip
    }

    /// Returns the external destination IPv6 address bytes in network order.
    #[must_use]
    pub const fn external_ip(&self) -> [u8; 16] {
        self.external_ip
    }

    /// Returns the client transport port in network byte order.
    #[must_use]
    pub const fn client_port(&self) -> NetworkPort {
        self.client_port
    }

    /// Returns the external transport port in network byte order.
    #[must_use]
    pub const fn external_port(&self) -> NetworkPort {
        self.external_port
    }

    /// Returns the IANA IP protocol number.
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        self.protocol
    }

    /// Returns the flow tuple flags byte.
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns the explicit trailing padding bytes.
    #[must_use]
    pub const fn padding(&self) -> [u8; 2] {
        self.padding
    }
}

impl From<FlowTupleIpv6> for [u8; 40] {
    fn from(tuple: FlowTupleIpv6) -> Self {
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
        ] = tuple.client_ip;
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
        ] = tuple.external_ip;
        let [client_port_0, client_port_1] = tuple.client_port.to_network_bytes();
        let [external_port_0, external_port_1] = tuple.external_port.to_network_bytes();
        let [padding_0, padding_1] = tuple.padding;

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
            tuple.protocol,
            tuple.flags,
            padding_0,
            padding_1,
        ]
    }
}

impl TryFrom<[u8; 40]> for FlowTupleIpv6 {
    type Error = AbiValidationError;

    fn try_from(bytes: [u8; 40]) -> Result<Self> {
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
        ] = bytes;

        let tuple = Self {
            client_ip: [
                client_0, client_1, client_2, client_3, client_4, client_5, client_6, client_7,
                client_8, client_9, client_10, client_11, client_12, client_13, client_14,
                client_15,
            ],
            external_ip: [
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
            ],
            client_port: NetworkPort::from_network_bytes([client_port_0, client_port_1]),
            external_port: NetworkPort::from_network_bytes([external_port_0, external_port_1]),
            protocol,
            flags,
            padding: [padding_0, padding_1],
        };
        tuple.validate()?;
        Ok(tuple)
    }
}

/// Router single-lookup IPv4 LPM payload: fixed big-endian `policy_group_id`
/// (32 bits) followed by destination IPv4 prefix bytes (`spec: datapath.md §1`,
/// `docs/design/abi-and-proto.md §2`).
///
/// Storing `policy_group_id` as big-endian `[u8; 4]` keeps the payload byte
/// order MSB-first for Linux `BPF_MAP_TYPE_LPM_TRIE` bit-prefix matching and
/// maintains 1-byte alignment (`LpmKey<RoutePolicyDataIpv4>` has size 12 and
/// alignment 4).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RoutePolicyDataIpv4 {
    policy_group_id: [u8; 4],
    destination_ip: [u8; 4],
}

impl RoutePolicyDataIpv4 {
    /// Constructs an IPv4 route policy LPM payload with a big-endian policy group ID.
    #[must_use]
    pub const fn new(policy_group_id: u32, destination_ip: [u8; 4]) -> Self {
        Self {
            policy_group_id: policy_group_id.to_be_bytes(),
            destination_ip,
        }
    }

    /// Builds a validated IPv4 route policy LPM key from a destination CIDR prefix length.
    ///
    /// # Errors
    ///
    /// Returns [`AbiValidationError::DestinationPrefixLengthOutOfRange`] when
    /// `destination_prefix_length` exceeds `32`, or
    /// [`AbiValidationError::NonZeroHostBits`] when host bits beyond the
    /// destination prefix length are non-zero. In the latter case,
    /// `NonZeroHostBits::prefix_length` holds the total LPM prefix length
    /// (`32 + destination_prefix_length`).
    ///
    /// # Examples
    ///
    /// ```
    /// use mado_ebpf_common::RoutePolicyDataIpv4;
    ///
    /// fn main() -> mado_ebpf_common::Result<()> {
    ///     let key = RoutePolicyDataIpv4::cidr_lpm_key(42, [10, 0, 0, 0], 8)?;
    ///     assert_eq!(key.prefix_length(), 40);
    ///     Ok(())
    /// }
    /// ```
    pub fn cidr_lpm_key(
        policy_group_id: u32,
        destination_ip: [u8; 4],
        destination_prefix_length: u8,
    ) -> Result<LpmKey<Self>> {
        if destination_prefix_length > IPV4_MAXIMUM_DESTINATION_PREFIX_LENGTH {
            return Err(AbiValidationError::DestinationPrefixLengthOutOfRange {
                prefix_length: destination_prefix_length,
                maximum: IPV4_MAXIMUM_DESTINATION_PREFIX_LENGTH,
            });
        }

        let total_prefix_length = POLICY_GROUP_ID_BITS + u32::from(destination_prefix_length);
        LpmKey::new(
            total_prefix_length,
            Self::new(policy_group_id, destination_ip),
        )
    }

    /// Returns the policy group identifier in host byte order.
    #[must_use]
    pub const fn policy_group_id(&self) -> u32 {
        u32::from_be_bytes(self.policy_group_id)
    }

    /// Returns the destination IPv4 address bytes in network order.
    #[must_use]
    pub const fn destination_ip(&self) -> [u8; 4] {
        self.destination_ip
    }
}

impl sealed::Sealed for RoutePolicyDataIpv4 {}

impl sealed::LpmPrefixValidation for RoutePolicyDataIpv4 {
    fn has_non_zero_host_bits(&self, prefix_length: u32) -> bool {
        has_non_zero_ipv4_host_bits(self.destination_ip, prefix_length)
    }
}

impl LpmPrefix for RoutePolicyDataIpv4 {
    const MIN_PREFIX_BITS: u32 = IPV4_MINIMUM_PREFIX_BITS;
    const MAX_PREFIX_BITS: u32 = IPV4_MAXIMUM_PREFIX_BITS;
}

impl From<RoutePolicyDataIpv4> for [u8; 8] {
    fn from(data: RoutePolicyDataIpv4) -> Self {
        let [group_0, group_1, group_2, group_3] = data.policy_group_id;
        let [destination_0, destination_1, destination_2, destination_3] = data.destination_ip;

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
}

impl From<[u8; 8]> for RoutePolicyDataIpv4 {
    fn from(bytes: [u8; 8]) -> Self {
        let [
            group_0,
            group_1,
            group_2,
            group_3,
            destination_0,
            destination_1,
            destination_2,
            destination_3,
        ] = bytes;

        Self {
            policy_group_id: [group_0, group_1, group_2, group_3],
            destination_ip: [destination_0, destination_1, destination_2, destination_3],
        }
    }
}

impl From<LpmKey<RoutePolicyDataIpv4>> for [u8; 12] {
    fn from(key: LpmKey<RoutePolicyDataIpv4>) -> Self {
        let [prefix_0, prefix_1, prefix_2, prefix_3] = key.prefix_length.to_ne_bytes();
        let data_bytes: [u8; 8] = key.data.into();
        let [
            data_0,
            data_1,
            data_2,
            data_3,
            data_4,
            data_5,
            data_6,
            data_7,
        ] = data_bytes;

        [
            prefix_0, prefix_1, prefix_2, prefix_3, data_0, data_1, data_2, data_3, data_4, data_5,
            data_6, data_7,
        ]
    }
}

impl TryFrom<[u8; 12]> for LpmKey<RoutePolicyDataIpv4> {
    type Error = AbiValidationError;

    fn try_from(bytes: [u8; 12]) -> Result<Self> {
        let [
            prefix_0,
            prefix_1,
            prefix_2,
            prefix_3,
            data_0,
            data_1,
            data_2,
            data_3,
            data_4,
            data_5,
            data_6,
            data_7,
        ] = bytes;

        let prefix_length = u32::from_ne_bytes([prefix_0, prefix_1, prefix_2, prefix_3]);
        let data = RoutePolicyDataIpv4::from([
            data_0, data_1, data_2, data_3, data_4, data_5, data_6, data_7,
        ]);
        Self::new(prefix_length, data)
    }
}

/// Router single-lookup IPv6 LPM payload: fixed big-endian `policy_group_id`
/// (32 bits) followed by destination IPv6 prefix bytes (`spec: datapath.md §1`,
/// `docs/design/abi-and-proto.md §2`).
///
/// Storing `policy_group_id` as big-endian `[u8; 4]` keeps the payload byte
/// order MSB-first for Linux `BPF_MAP_TYPE_LPM_TRIE` bit-prefix matching and
/// maintains 1-byte alignment (`LpmKey<RoutePolicyDataIpv6>` has size 24 and
/// alignment 4).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RoutePolicyDataIpv6 {
    policy_group_id: [u8; 4],
    destination_ip: [u8; 16],
}

impl RoutePolicyDataIpv6 {
    /// Constructs an IPv6 route policy LPM payload with a big-endian policy group ID.
    #[must_use]
    pub const fn new(policy_group_id: u32, destination_ip: [u8; 16]) -> Self {
        Self {
            policy_group_id: policy_group_id.to_be_bytes(),
            destination_ip,
        }
    }

    /// Builds a validated IPv6 route policy LPM key from a destination CIDR prefix length.
    ///
    /// # Errors
    ///
    /// Returns [`AbiValidationError::DestinationPrefixLengthOutOfRange`] when
    /// `destination_prefix_length` exceeds `128`, or
    /// [`AbiValidationError::NonZeroHostBits`] when host bits beyond the
    /// destination prefix length are non-zero. In the latter case,
    /// `NonZeroHostBits::prefix_length` holds the total LPM prefix length
    /// (`32 + destination_prefix_length`).
    pub fn cidr_lpm_key(
        policy_group_id: u32,
        destination_ip: [u8; 16],
        destination_prefix_length: u8,
    ) -> Result<LpmKey<Self>> {
        if destination_prefix_length > IPV6_MAXIMUM_DESTINATION_PREFIX_LENGTH {
            return Err(AbiValidationError::DestinationPrefixLengthOutOfRange {
                prefix_length: destination_prefix_length,
                maximum: IPV6_MAXIMUM_DESTINATION_PREFIX_LENGTH,
            });
        }

        let total_prefix_length = POLICY_GROUP_ID_BITS + u32::from(destination_prefix_length);
        LpmKey::new(
            total_prefix_length,
            Self::new(policy_group_id, destination_ip),
        )
    }

    /// Returns the policy group identifier in host byte order.
    #[must_use]
    pub const fn policy_group_id(&self) -> u32 {
        u32::from_be_bytes(self.policy_group_id)
    }

    /// Returns the destination IPv6 address bytes in network order.
    #[must_use]
    pub const fn destination_ip(&self) -> [u8; 16] {
        self.destination_ip
    }
}

impl sealed::Sealed for RoutePolicyDataIpv6 {}

impl sealed::LpmPrefixValidation for RoutePolicyDataIpv6 {
    fn has_non_zero_host_bits(&self, prefix_length: u32) -> bool {
        has_non_zero_ipv6_host_bits(self.destination_ip, prefix_length)
    }
}

impl LpmPrefix for RoutePolicyDataIpv6 {
    const MIN_PREFIX_BITS: u32 = IPV6_MINIMUM_PREFIX_BITS;
    const MAX_PREFIX_BITS: u32 = IPV6_MAXIMUM_PREFIX_BITS;
}

impl From<RoutePolicyDataIpv6> for [u8; 20] {
    fn from(data: RoutePolicyDataIpv6) -> Self {
        let [group_0, group_1, group_2, group_3] = data.policy_group_id;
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
        ] = data.destination_ip;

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
}

impl From<[u8; 20]> for RoutePolicyDataIpv6 {
    fn from(bytes: [u8; 20]) -> Self {
        let [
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
        ] = bytes;

        Self {
            policy_group_id: [group_0, group_1, group_2, group_3],
            destination_ip: [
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
            ],
        }
    }
}

impl From<LpmKey<RoutePolicyDataIpv6>> for [u8; 24] {
    fn from(key: LpmKey<RoutePolicyDataIpv6>) -> Self {
        let [prefix_0, prefix_1, prefix_2, prefix_3] = key.prefix_length.to_ne_bytes();
        let data_bytes: [u8; 20] = key.data.into();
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
        ] = data_bytes;

        [
            prefix_0, prefix_1, prefix_2, prefix_3, data_0, data_1, data_2, data_3, data_4, data_5,
            data_6, data_7, data_8, data_9, data_10, data_11, data_12, data_13, data_14, data_15,
            data_16, data_17, data_18, data_19,
        ]
    }
}

impl TryFrom<[u8; 24]> for LpmKey<RoutePolicyDataIpv6> {
    type Error = AbiValidationError;

    fn try_from(bytes: [u8; 24]) -> Result<Self> {
        let [
            prefix_0,
            prefix_1,
            prefix_2,
            prefix_3,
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
        ] = bytes;

        let prefix_length = u32::from_ne_bytes([prefix_0, prefix_1, prefix_2, prefix_3]);
        let data = RoutePolicyDataIpv6::from([
            data_0, data_1, data_2, data_3, data_4, data_5, data_6, data_7, data_8, data_9,
            data_10, data_11, data_12, data_13, data_14, data_15, data_16, data_17, data_18,
            data_19,
        ]);
        Self::new(prefix_length, data)
    }
}

fn has_non_zero_ipv4_host_bits(destination_ip: [u8; 4], prefix_length: u32) -> bool {
    let destination_prefix_length = prefix_length.saturating_sub(POLICY_GROUP_ID_BITS);
    if destination_prefix_length >= IPV4_ADDRESS_BITS {
        return false;
    }

    let address = u32::from_be_bytes(destination_ip);
    if destination_prefix_length == 0 {
        return address != 0;
    }

    let host_mask = u32::MAX >> destination_prefix_length;
    (address & host_mask) != 0
}

fn has_non_zero_ipv6_host_bits(destination_ip: [u8; 16], prefix_length: u32) -> bool {
    let destination_prefix_length = prefix_length.saturating_sub(POLICY_GROUP_ID_BITS);
    if destination_prefix_length >= IPV6_ADDRESS_BITS {
        return false;
    }

    let address = u128::from_be_bytes(destination_ip);
    if destination_prefix_length == 0 {
        return address != 0;
    }

    let host_mask = u128::MAX >> destination_prefix_length;
    (address & host_mask) != 0
}

// Compile-time ABI layout proofs ensuring zero implicit padding and exact BPF alignment.
// spec: docs/design/abi-and-proto.md §2, spec: datapath.md §1
const _: () = {
    assert!(size_of::<NetworkPort>() == 2);
    assert!(align_of::<NetworkPort>() == 2);
    assert!(offset_of!(NetworkPort, 0) == 0);
    assert!(size_of::<u16>() == size_of::<NetworkPort>());

    assert!(size_of::<FlowTupleIpv4>() == 16);
    assert!(align_of::<FlowTupleIpv4>() == 2);
    assert!(offset_of!(FlowTupleIpv4, client_ip) == 0);
    assert!(offset_of!(FlowTupleIpv4, external_ip) == 4);
    assert!(offset_of!(FlowTupleIpv4, client_port) == 8);
    assert!(offset_of!(FlowTupleIpv4, external_port) == 10);
    assert!(offset_of!(FlowTupleIpv4, protocol) == 12);
    assert!(offset_of!(FlowTupleIpv4, flags) == 13);
    assert!(offset_of!(FlowTupleIpv4, padding) == 14);
    assert!(
        size_of::<[u8; 4]>()
            + size_of::<[u8; 4]>()
            + size_of::<NetworkPort>()
            + size_of::<NetworkPort>()
            + size_of::<u8>()
            + size_of::<u8>()
            + size_of::<[u8; 2]>()
            == size_of::<FlowTupleIpv4>()
    );

    assert!(size_of::<FlowTupleIpv6>() == 40);
    assert!(align_of::<FlowTupleIpv6>() == 2);
    assert!(offset_of!(FlowTupleIpv6, client_ip) == 0);
    assert!(offset_of!(FlowTupleIpv6, external_ip) == 16);
    assert!(offset_of!(FlowTupleIpv6, client_port) == 32);
    assert!(offset_of!(FlowTupleIpv6, external_port) == 34);
    assert!(offset_of!(FlowTupleIpv6, protocol) == 36);
    assert!(offset_of!(FlowTupleIpv6, flags) == 37);
    assert!(offset_of!(FlowTupleIpv6, padding) == 38);
    assert!(
        size_of::<[u8; 16]>()
            + size_of::<[u8; 16]>()
            + size_of::<NetworkPort>()
            + size_of::<NetworkPort>()
            + size_of::<u8>()
            + size_of::<u8>()
            + size_of::<[u8; 2]>()
            == size_of::<FlowTupleIpv6>()
    );

    assert!(size_of::<RoutePolicyDataIpv4>() == 8);
    assert!(align_of::<RoutePolicyDataIpv4>() == 1);
    assert!(align_of::<RoutePolicyDataIpv4>() <= 4);
    assert!(offset_of!(RoutePolicyDataIpv4, policy_group_id) == 0);
    assert!(offset_of!(RoutePolicyDataIpv4, destination_ip) == 4);
    assert!(size_of::<[u8; 4]>() + size_of::<[u8; 4]>() == size_of::<RoutePolicyDataIpv4>());
    assert!(
        <RoutePolicyDataIpv4 as LpmPrefix>::MAX_PREFIX_BITS as usize
            == size_of::<RoutePolicyDataIpv4>() * 8
    );

    assert!(size_of::<RoutePolicyDataIpv6>() == 20);
    assert!(align_of::<RoutePolicyDataIpv6>() == 1);
    assert!(align_of::<RoutePolicyDataIpv6>() <= 4);
    assert!(offset_of!(RoutePolicyDataIpv6, policy_group_id) == 0);
    assert!(offset_of!(RoutePolicyDataIpv6, destination_ip) == 4);
    assert!(size_of::<[u8; 4]>() + size_of::<[u8; 16]>() == size_of::<RoutePolicyDataIpv6>());
    assert!(
        <RoutePolicyDataIpv6 as LpmPrefix>::MAX_PREFIX_BITS as usize
            == size_of::<RoutePolicyDataIpv6>() * 8
    );

    assert!(size_of::<LpmKey<RoutePolicyDataIpv4>>() == 12);
    assert!(align_of::<LpmKey<RoutePolicyDataIpv4>>() == 4);
    assert!(offset_of!(LpmKey<RoutePolicyDataIpv4>, prefix_length) == 0);
    assert!(offset_of!(LpmKey<RoutePolicyDataIpv4>, data) == 4);
    assert!(
        size_of::<u32>() + size_of::<RoutePolicyDataIpv4>()
            == size_of::<LpmKey<RoutePolicyDataIpv4>>()
    );

    assert!(size_of::<LpmKey<RoutePolicyDataIpv6>>() == 24);
    assert!(align_of::<LpmKey<RoutePolicyDataIpv6>>() == 4);
    assert!(offset_of!(LpmKey<RoutePolicyDataIpv6>, prefix_length) == 0);
    assert!(offset_of!(LpmKey<RoutePolicyDataIpv6>, data) == 4);
    assert!(
        size_of::<u32>() + size_of::<RoutePolicyDataIpv6>()
            == size_of::<LpmKey<RoutePolicyDataIpv6>>()
    );
};

// spec: docs/development/testing.md §3.5
#[cfg(kani)]
mod verification_smoke {
    const UPPER_BOUND: u8 = 8;

    #[kani::proof]
    fn verify_smoke_bounded_increment_holds() {
        let value: u8 = kani::any();
        kani::assume(value < UPPER_BOUND);

        let incremented = value + 1;

        kani::assert(
            incremented <= UPPER_BOUND,
            "incremented value must remain within UPPER_BOUND",
        );
        kani::cover!(
            incremented == UPPER_BOUND,
            "upper boundary must remain reachable after kani::assume"
        );
    }

    #[kani::proof]
    #[kani::should_panic]
    fn verify_smoke_intentional_violation_fails() {
        let value: u8 = kani::any();
        kani::assume(value == UPPER_BOUND - 1);

        let incremented = value + 1;

        core::assert!(incremented < UPPER_BOUND);
    }
}

// spec: docs/design/abi-and-proto.md §2, spec: datapath.md §1
#[cfg(kani)]
mod verification_abi_keys {
    use super::{
        AbiValidationError, FLOW_TUPLE_FLAGS_NONE, FlowTupleIpv4, FlowTupleIpv6, IPV4_ADDRESS_BITS,
        IPV4_MAXIMUM_DESTINATION_PREFIX_LENGTH, IPV4_MAXIMUM_PREFIX_BITS, IPV4_MINIMUM_PREFIX_BITS,
        IPV6_ADDRESS_BITS, IPV6_MAXIMUM_DESTINATION_PREFIX_LENGTH, IPV6_MAXIMUM_PREFIX_BITS,
        IPV6_MINIMUM_PREFIX_BITS, LpmKey, NetworkPort, POLICY_GROUP_ID_BITS, QUIC_TUNNEL_UDP_PORT,
        RoutePolicyDataIpv4, RoutePolicyDataIpv6,
    };

    fn ipv4_has_non_zero_host_bits_via_shift(
        destination_ip: [u8; 4],
        destination_prefix_length: u32,
    ) -> bool {
        let address = u32::from_be_bytes(destination_ip);
        if destination_prefix_length == 0 {
            address != 0
        } else if destination_prefix_length >= IPV4_ADDRESS_BITS {
            false
        } else {
            address.wrapping_shl(destination_prefix_length) != 0
        }
    }

    fn ipv6_has_non_zero_host_bits_via_shift(
        destination_ip: [u8; 16],
        destination_prefix_length: u32,
    ) -> bool {
        let address = u128::from_be_bytes(destination_ip);
        if destination_prefix_length == 0 {
            address != 0
        } else if destination_prefix_length >= IPV6_ADDRESS_BITS {
            false
        } else {
            address.wrapping_shl(destination_prefix_length) != 0
        }
    }

    #[kani::proof]
    fn verify_network_port_round_trips_all_values() {
        let host_port: u16 = kani::any();
        let network_bytes: [u8; 2] = kani::any();

        let from_host = NetworkPort::from_host_order(host_port);
        kani::assert(
            from_host.to_host_order() == host_port,
            "NetworkPort host-order round trip must preserve value",
        );

        let from_bytes = NetworkPort::from_network_bytes(network_bytes);
        kani::assert(
            from_bytes.to_network_bytes() == network_bytes,
            "NetworkPort network-bytes round trip must preserve bytes",
        );

        kani::assert(
            from_host == NetworkPort::from_network_bytes(host_port.to_be_bytes()),
            "NetworkPort host and big-endian byte constructors must agree",
        );

        kani::cover!(host_port == 0, "port zero reachable");
        kani::cover!(
            host_port == QUIC_TUNNEL_UDP_PORT,
            "QUIC tunnel port reachable"
        );
        kani::cover!(host_port == u16::MAX, "maximum port reachable");
    }

    #[kani::proof]
    fn verify_lpm_key_ipv4_new_validation_and_round_trip() {
        let prefix_length: u32 = kani::any();
        let policy_group_id: u32 = kani::any();
        let destination_ip: [u8; 4] = kani::any();
        let data = RoutePolicyDataIpv4::new(policy_group_id, destination_ip);

        let result = LpmKey::new(prefix_length, data);
        if prefix_length < IPV4_MINIMUM_PREFIX_BITS || prefix_length > IPV4_MAXIMUM_PREFIX_BITS {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::PrefixLengthOutOfRange {
                        prefix_length: actual,
                        minimum: IPV4_MINIMUM_PREFIX_BITS,
                        maximum: IPV4_MAXIMUM_PREFIX_BITS,
                    }) if actual == prefix_length
                ),
                "out-of-range IPv4 LPM prefix length must be rejected",
            );
            kani::cover!(
                prefix_length < IPV4_MINIMUM_PREFIX_BITS,
                "IPv4 prefix below minimum reachable"
            );
            kani::cover!(
                prefix_length > IPV4_MAXIMUM_PREFIX_BITS,
                "IPv4 prefix above maximum reachable"
            );
        } else if ipv4_has_non_zero_host_bits_via_shift(
            destination_ip,
            prefix_length - POLICY_GROUP_ID_BITS,
        ) {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::NonZeroHostBits {
                        prefix_length: actual,
                    }) if actual == prefix_length
                ),
                "IPv4 LPM key with non-zero host bits must be rejected",
            );
            kani::cover!(true, "IPv4 non-zero host bits rejection reachable");
        } else {
            let is_valid = match result {
                Ok(key) => {
                    let encoded: [u8; 12] = key.into();
                    let decoded = LpmKey::<RoutePolicyDataIpv4>::try_from(encoded);
                    key.prefix_length() == prefix_length
                        && key.data() == data
                        && key.validate() == Ok(())
                        && decoded == Ok(key)
                }
                Err(_) => false,
            };
            kani::assert(
                is_valid,
                "valid IPv4 LPM key must succeed and round-trip through bytes",
            );
            kani::cover!(true, "IPv4 valid LPM key reachable");
        }
    }

    #[kani::proof]
    fn verify_lpm_key_ipv6_new_validation_and_round_trip() {
        let prefix_length: u32 = kani::any();
        let policy_group_id: u32 = kani::any();
        let destination_ip: [u8; 16] = kani::any();
        let data = RoutePolicyDataIpv6::new(policy_group_id, destination_ip);

        let result = LpmKey::new(prefix_length, data);
        if prefix_length < IPV6_MINIMUM_PREFIX_BITS || prefix_length > IPV6_MAXIMUM_PREFIX_BITS {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::PrefixLengthOutOfRange {
                        prefix_length: actual,
                        minimum: IPV6_MINIMUM_PREFIX_BITS,
                        maximum: IPV6_MAXIMUM_PREFIX_BITS,
                    }) if actual == prefix_length
                ),
                "out-of-range IPv6 LPM prefix length must be rejected",
            );
            kani::cover!(
                prefix_length < IPV6_MINIMUM_PREFIX_BITS,
                "IPv6 prefix below minimum reachable"
            );
            kani::cover!(
                prefix_length > IPV6_MAXIMUM_PREFIX_BITS,
                "IPv6 prefix above maximum reachable"
            );
        } else if ipv6_has_non_zero_host_bits_via_shift(
            destination_ip,
            prefix_length - POLICY_GROUP_ID_BITS,
        ) {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::NonZeroHostBits {
                        prefix_length: actual,
                    }) if actual == prefix_length
                ),
                "IPv6 LPM key with non-zero host bits must be rejected",
            );
            kani::cover!(true, "IPv6 non-zero host bits rejection reachable");
        } else {
            let is_valid = match result {
                Ok(key) => {
                    let encoded: [u8; 24] = key.into();
                    let decoded = LpmKey::<RoutePolicyDataIpv6>::try_from(encoded);
                    key.prefix_length() == prefix_length
                        && key.data() == data
                        && key.validate() == Ok(())
                        && decoded == Ok(key)
                }
                Err(_) => false,
            };
            kani::assert(
                is_valid,
                "valid IPv6 LPM key must succeed and round-trip through bytes",
            );
            kani::cover!(true, "IPv6 valid LPM key reachable");
        }
    }

    #[kani::proof]
    fn verify_route_policy_data_ipv4_cidr_lpm_key() {
        let policy_group_id: u32 = kani::any();
        let destination_ip: [u8; 4] = kani::any();
        let destination_prefix_length: u8 = kani::any();

        let result = RoutePolicyDataIpv4::cidr_lpm_key(
            policy_group_id,
            destination_ip,
            destination_prefix_length,
        );
        if destination_prefix_length > IPV4_MAXIMUM_DESTINATION_PREFIX_LENGTH {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::DestinationPrefixLengthOutOfRange {
                        prefix_length: actual,
                        maximum: IPV4_MAXIMUM_DESTINATION_PREFIX_LENGTH,
                    }) if actual == destination_prefix_length
                ),
                "IPv4 destination prefix length above 32 must be rejected",
            );
            kani::cover!(true, "IPv4 destination prefix overflow rejected");
        } else if ipv4_has_non_zero_host_bits_via_shift(
            destination_ip,
            u32::from(destination_prefix_length),
        ) {
            let expected_total = POLICY_GROUP_ID_BITS + u32::from(destination_prefix_length);
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::NonZeroHostBits {
                        prefix_length: actual,
                    }) if actual == expected_total
                ),
                "IPv4 CIDR key with non-zero host bits must be rejected",
            );
            kani::cover!(true, "IPv4 CIDR non-zero host bits rejected");
        } else {
            let expected_total = POLICY_GROUP_ID_BITS + u32::from(destination_prefix_length);
            let expected_data = RoutePolicyDataIpv4::new(policy_group_id, destination_ip);
            let is_valid = matches!(
                result,
                Ok(key) if key.prefix_length() == expected_total
                    && key.prefix_length() >= IPV4_MINIMUM_PREFIX_BITS
                    && key.prefix_length() <= IPV4_MAXIMUM_PREFIX_BITS
                    && key.data() == expected_data
            );
            kani::assert(
                is_valid,
                "valid IPv4 CIDR key must preserve payload and carry prefix length in [32, 64]",
            );
            kani::cover!(true, "IPv4 valid CIDR key reachable");
        }
    }

    #[kani::proof]
    fn verify_route_policy_data_ipv6_cidr_lpm_key() {
        let policy_group_id: u32 = kani::any();
        let destination_ip: [u8; 16] = kani::any();
        let destination_prefix_length: u8 = kani::any();

        let result = RoutePolicyDataIpv6::cidr_lpm_key(
            policy_group_id,
            destination_ip,
            destination_prefix_length,
        );
        if destination_prefix_length > IPV6_MAXIMUM_DESTINATION_PREFIX_LENGTH {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::DestinationPrefixLengthOutOfRange {
                        prefix_length: actual,
                        maximum: IPV6_MAXIMUM_DESTINATION_PREFIX_LENGTH,
                    }) if actual == destination_prefix_length
                ),
                "IPv6 destination prefix length above 128 must be rejected",
            );
            kani::cover!(true, "IPv6 destination prefix overflow rejected");
        } else if ipv6_has_non_zero_host_bits_via_shift(
            destination_ip,
            u32::from(destination_prefix_length),
        ) {
            let expected_total = POLICY_GROUP_ID_BITS + u32::from(destination_prefix_length);
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::NonZeroHostBits {
                        prefix_length: actual,
                    }) if actual == expected_total
                ),
                "IPv6 CIDR key with non-zero host bits must be rejected",
            );
            kani::cover!(true, "IPv6 CIDR non-zero host bits rejected");
        } else {
            let expected_total = POLICY_GROUP_ID_BITS + u32::from(destination_prefix_length);
            let expected_data = RoutePolicyDataIpv6::new(policy_group_id, destination_ip);
            let is_valid = matches!(
                result,
                Ok(key) if key.prefix_length() == expected_total
                    && key.prefix_length() >= IPV6_MINIMUM_PREFIX_BITS
                    && key.prefix_length() <= IPV6_MAXIMUM_PREFIX_BITS
                    && key.data() == expected_data
            );
            kani::assert(
                is_valid,
                "valid IPv6 CIDR key must preserve payload and carry prefix length in [32, 160]",
            );
            kani::cover!(true, "IPv6 valid CIDR key reachable");
        }
    }

    #[kani::proof]
    fn verify_flow_tuple_ipv4_try_from_validation_and_round_trip() {
        let raw_bytes: [u8; 16] = kani::any();
        let [
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            flags,
            padding_0,
            padding_1,
        ] = raw_bytes;

        let result = FlowTupleIpv4::try_from(raw_bytes);
        if flags != FLOW_TUPLE_FLAGS_NONE {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::UnknownFlowTupleFlags { flags: actual })
                        if actual == flags
                ),
                "IPv4 flow tuple with non-zero flags must be rejected",
            );
            kani::cover!(true, "IPv4 unknown flags rejection reachable");
        } else if padding_0 != 0 || padding_1 != 0 {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::NonZeroPadding { padding: actual })
                        if actual == [padding_0, padding_1]
                ),
                "IPv4 flow tuple with non-zero padding must be rejected",
            );
            kani::cover!(true, "IPv4 non-zero padding rejection reachable");
        } else {
            let is_valid = match result {
                Ok(tuple) => {
                    let encoded: [u8; 16] = tuple.into();
                    tuple.validate() == Ok(()) && encoded == raw_bytes
                }
                Err(_) => false,
            };
            kani::assert(
                is_valid,
                "valid IPv4 flow tuple bytes must decode and round-trip identically",
            );
            kani::cover!(true, "IPv4 valid flow tuple reachable");
        }
    }

    #[kani::proof]
    fn verify_flow_tuple_ipv6_try_from_validation_and_round_trip() {
        let raw_bytes: [u8; 40] = kani::any();
        let [
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            flags,
            padding_0,
            padding_1,
        ] = raw_bytes;

        let result = FlowTupleIpv6::try_from(raw_bytes);
        if flags != FLOW_TUPLE_FLAGS_NONE {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::UnknownFlowTupleFlags { flags: actual })
                        if actual == flags
                ),
                "IPv6 flow tuple with non-zero flags must be rejected",
            );
            kani::cover!(true, "IPv6 unknown flags rejection reachable");
        } else if padding_0 != 0 || padding_1 != 0 {
            kani::assert(
                matches!(
                    result,
                    Err(AbiValidationError::NonZeroPadding { padding: actual })
                        if actual == [padding_0, padding_1]
                ),
                "IPv6 flow tuple with non-zero padding must be rejected",
            );
            kani::cover!(true, "IPv6 non-zero padding rejection reachable");
        } else {
            let is_valid = match result {
                Ok(tuple) => {
                    let encoded: [u8; 40] = tuple.into();
                    tuple.validate() == Ok(()) && encoded == raw_bytes
                }
                Err(_) => false,
            };
            kani::assert(
                is_valid,
                "valid IPv6 flow tuple bytes must decode and round-trip identically",
            );
            kani::cover!(true, "IPv6 valid flow tuple reachable");
        }
    }
}
