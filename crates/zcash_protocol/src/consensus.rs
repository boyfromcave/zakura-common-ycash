//! Consensus logic and parameters.

use core::cmp::{Ord, Ordering};
use core::convert::TryFrom;
use core::fmt;
use core::num::TryFromIntError;
use core::ops::{Add, Bound, RangeBounds, Sub};

use crate::constants::{mainnet, regtest, testnet};

/// A wrapper type representing blockchain heights.
///
/// Safe conversion from various integer types, as well as addition and subtraction, are provided.
/// Subtraction of block heights, and of deltas to block heights, are always saturating.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockHeight(u32);

/// The height of the genesis block on a network.
pub const H0: BlockHeight = BlockHeight(0);

/// The target time between blocks, in seconds (the post-Blossom target spacing).
pub const SECONDS_PER_BLOCK: u32 = 75;

/// The approximate number of blocks produced per hour at [`SECONDS_PER_BLOCK`].
pub const BLOCKS_PER_HOUR: u32 = 3600 / SECONDS_PER_BLOCK;

/// The factor by which NU7 divides the target block spacing, from 75 seconds to 25 seconds
/// ([ZIP 218]'s `NU7PoWTargetSpacingRatio`).
///
/// A duration that spans `n` blocks before NU7 activation spans `n` times this ratio after it.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218
pub const NU7_POW_TARGET_SPACING_RATIO: u32 = 3;

/// The maximum combined number of Sapling spends and outputs in a block from NU7.
///
/// Specified by [ZIP 218] as `SaplingBlockIOLimit`.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
pub const NU7_SAPLING_BLOCK_IO_LIMIT: usize = 300;

/// The maximum number of actions in each of the Orchard and Ironwood pools in a
/// block from NU7.
///
/// Specified by [ZIP 218] as `OrchardProtocolBlockActionLimit`.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
pub const NU7_ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT: usize = 330;

/// The maximum combined shielded cost in a block from NU7: one unit for each
/// Sapling spend or output and each Orchard or Ironwood action.
///
/// Specified by [ZIP 218] as `GlobalShieldedBudget`.
///
/// [ZIP 218]: https://zips.z.cash/zip-0218#shielded-pool-action-limits
pub const NU7_GLOBAL_SHIELDED_BUDGET: usize = 330;

impl BlockHeight {
    pub const fn from_u32(v: u32) -> BlockHeight {
        BlockHeight(v)
    }

    /// Subtracts the provided value from this height, returning [`H0`] if this would result in
    /// underflow of the wrapped `u32`.
    pub fn saturating_sub(self, v: u32) -> BlockHeight {
        BlockHeight(self.0.saturating_sub(v))
    }
}

impl fmt::Display for BlockHeight {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Ord for BlockHeight {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for BlockHeight {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl From<u32> for BlockHeight {
    fn from(value: u32) -> Self {
        BlockHeight(value)
    }
}

impl From<BlockHeight> for u32 {
    fn from(value: BlockHeight) -> u32 {
        value.0
    }
}

impl TryFrom<u64> for BlockHeight {
    type Error = core::num::TryFromIntError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        u32::try_from(value).map(BlockHeight)
    }
}

impl From<BlockHeight> for u64 {
    fn from(value: BlockHeight) -> u64 {
        u64::from(value.0)
    }
}

impl TryFrom<i32> for BlockHeight {
    type Error = core::num::TryFromIntError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        u32::try_from(value).map(BlockHeight)
    }
}

impl TryFrom<i64> for BlockHeight {
    type Error = core::num::TryFromIntError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        u32::try_from(value).map(BlockHeight)
    }
}

impl From<BlockHeight> for i64 {
    fn from(value: BlockHeight) -> i64 {
        i64::from(value.0)
    }
}

impl Add<u32> for BlockHeight {
    type Output = Self;

    fn add(self, other: u32) -> Self {
        BlockHeight(self.0.saturating_add(other))
    }
}

impl Sub<u32> for BlockHeight {
    type Output = Self;

    fn sub(self, other: u32) -> Self {
        BlockHeight(self.0.saturating_sub(other))
    }
}

impl Sub<BlockHeight> for BlockHeight {
    type Output = u32;

    fn sub(self, other: BlockHeight) -> u32 {
        self.0.saturating_sub(other.0)
    }
}

/// A wrapper type the index of a transaction within a block.
///
/// Safe conversion from various integer types are provided.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TxIndex(u16);

impl From<TxIndex> for u16 {
    fn from(value: TxIndex) -> Self {
        value.0
    }
}

impl From<TxIndex> for u32 {
    fn from(value: TxIndex) -> Self {
        value.0.into()
    }
}

impl From<TxIndex> for u64 {
    fn from(value: TxIndex) -> Self {
        value.0.into()
    }
}

impl From<u16> for TxIndex {
    fn from(value: u16) -> Self {
        TxIndex(value)
    }
}

impl TryFrom<u32> for TxIndex {
    type Error = TryFromIntError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Ok(TxIndex(u16::try_from(value)?))
    }
}

impl TryFrom<u64> for TxIndex {
    type Error = TryFromIntError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Ok(TxIndex(u16::try_from(value)?))
    }
}

impl TryFrom<usize> for TxIndex {
    type Error = TryFromIntError;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        Ok(TxIndex(u16::try_from(value)?))
    }
}

/// The enumeration of known Zcash network types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetworkType {
    /// Zcash Mainnet.
    Main,
    /// Zcash Testnet.
    Test,
    /// Private integration / regression testing, used in `zcashd`.
    ///
    /// For some address types there is no distinction between test and regtest encodings;
    /// those will always be parsed as `Network::Test`.
    Regtest,
}

pub(crate) mod private {
    pub trait Sealed {}
}

/// Constants associated with a given Zcash network.
pub trait NetworkConstants: private::Sealed + Clone {
    /// The coin type for ZEC, as defined by [SLIP 44].
    ///
    /// [SLIP 44]: https://github.com/satoshilabs/slips/blob/master/slip-0044.md
    fn coin_type(&self) -> u32;

    /// Returns the human-readable prefix for Bech32-encoded Sapling extended spending keys
    /// for the network to which this NetworkConstants value applies.
    ///
    /// Defined in [ZIP 32].
    ///
    /// [ZIP 32]: https://github.com/zcash/zips/blob/main/zips/zip-0032.rst
    fn hrp_sapling_extended_spending_key(&self) -> &'static str;

    /// Returns the human-readable prefix for Bech32-encoded Sapling extended full
    /// viewing keys for the network to which this NetworkConstants value applies.
    ///
    /// Defined in [ZIP 32].
    ///
    /// [ZIP 32]: https://github.com/zcash/zips/blob/master/zip-0032.rst
    fn hrp_sapling_extended_full_viewing_key(&self) -> &'static str;

    /// Returns the Bech32-encoded human-readable prefix for Sapling payment addresses
    /// for the network to which this NetworkConstants value applies.
    ///
    /// Defined in section 5.6.4 of the [Zcash Protocol Specification].
    ///
    /// [Zcash Protocol Specification]: https://github.com/zcash/zips/blob/main/rendered/protocol/protocol.pdf
    fn hrp_sapling_payment_address(&self) -> &'static str;

    /// Returns the human-readable prefix for Base58Check-encoded Sprout
    /// payment addresses for the network to which this NetworkConstants value
    /// applies.
    ///
    /// Defined in the [Zcash Protocol Specification section 5.6.3][sproutpaymentaddrencoding].
    ///
    /// [sproutpaymentaddrencoding]: https://zips.z.cash/protocol/protocol.pdf#sproutpaymentaddrencoding
    fn b58_sprout_address_prefix(&self) -> [u8; 2];

    /// Returns the human-readable prefix for Base58Check-encoded transparent
    /// pay-to-public-key-hash payment addresses for the network to which this NetworkConstants value
    /// applies.
    fn b58_pubkey_address_prefix(&self) -> [u8; 2];

    /// Returns the human-readable prefix for Base58Check-encoded transparent secret key for the
    /// network to which this NetworkConstants value applies.
    fn b58_secret_key_prefix(&self) -> [u8; 1];

    /// Returns the human-readable prefix for Base58Check-encoded transparent pay-to-script-hash
    /// payment addresses for the network to which this NetworkConstants value applies.
    fn b58_script_address_prefix(&self) -> [u8; 2];

    /// Returns the Bech32-encoded human-readable prefix for TEX addresses, for the
    /// network to which this `NetworkConstants` value applies.
    ///
    /// Defined in [ZIP 320].
    ///
    /// [ZIP 320]: https://zips.z.cash/zip-0320
    fn hrp_tex_address(&self) -> &'static str;

    /// The HRP for a Bech32m-encoded mainnet Unified Address.
    ///
    /// Defined in [ZIP 316][zip-0316].
    ///
    /// [zip-0316]: https://zips.z.cash/zip-0316
    fn hrp_unified_address(&self) -> &'static str;

    /// The HRP for a Bech32m-encoded mainnet Unified FVK.
    ///
    /// Defined in [ZIP 316][zip-0316].
    ///
    /// [zip-0316]: https://zips.z.cash/zip-0316
    fn hrp_unified_fvk(&self) -> &'static str;

    /// The HRP for a Bech32m-encoded mainnet Unified IVK.
    ///
    /// Defined in [ZIP 316][zip-0316].
    ///
    /// [zip-0316]: https://zips.z.cash/zip-0316
    fn hrp_unified_ivk(&self) -> &'static str;
}

impl private::Sealed for NetworkType {}

impl NetworkConstants for NetworkType {
    fn coin_type(&self) -> u32 {
        match self {
            NetworkType::Main => mainnet::COIN_TYPE,
            NetworkType::Test => testnet::COIN_TYPE,
            NetworkType::Regtest => regtest::COIN_TYPE,
        }
    }

    fn hrp_sapling_extended_spending_key(&self) -> &'static str {
        match self {
            NetworkType::Main => mainnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
            NetworkType::Test => testnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
            NetworkType::Regtest => regtest::HRP_SAPLING_EXTENDED_SPENDING_KEY,
        }
    }

    fn hrp_sapling_extended_full_viewing_key(&self) -> &'static str {
        match self {
            NetworkType::Main => mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
            NetworkType::Test => testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
            NetworkType::Regtest => regtest::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
        }
    }

    fn hrp_sapling_payment_address(&self) -> &'static str {
        match self {
            NetworkType::Main => mainnet::HRP_SAPLING_PAYMENT_ADDRESS,
            NetworkType::Test => testnet::HRP_SAPLING_PAYMENT_ADDRESS,
            NetworkType::Regtest => regtest::HRP_SAPLING_PAYMENT_ADDRESS,
        }
    }

    fn b58_sprout_address_prefix(&self) -> [u8; 2] {
        match self {
            NetworkType::Main => mainnet::B58_SPROUT_ADDRESS_PREFIX,
            NetworkType::Test => testnet::B58_SPROUT_ADDRESS_PREFIX,
            NetworkType::Regtest => regtest::B58_SPROUT_ADDRESS_PREFIX,
        }
    }

    fn b58_pubkey_address_prefix(&self) -> [u8; 2] {
        match self {
            NetworkType::Main => mainnet::B58_PUBKEY_ADDRESS_PREFIX,
            NetworkType::Test => testnet::B58_PUBKEY_ADDRESS_PREFIX,
            NetworkType::Regtest => regtest::B58_PUBKEY_ADDRESS_PREFIX,
        }
    }

    fn b58_secret_key_prefix(&self) -> [u8; 1] {
        match self {
            NetworkType::Main => mainnet::B58_SECRET_KEY_PREFIX,
            NetworkType::Test => testnet::B58_SECRET_KEY_PREFIX,
            NetworkType::Regtest => regtest::B58_SECRET_KEY_PREFIX,
        }
    }

    fn b58_script_address_prefix(&self) -> [u8; 2] {
        match self {
            NetworkType::Main => mainnet::B58_SCRIPT_ADDRESS_PREFIX,
            NetworkType::Test => testnet::B58_SCRIPT_ADDRESS_PREFIX,
            NetworkType::Regtest => regtest::B58_SCRIPT_ADDRESS_PREFIX,
        }
    }

    fn hrp_tex_address(&self) -> &'static str {
        match self {
            NetworkType::Main => mainnet::HRP_TEX_ADDRESS,
            NetworkType::Test => testnet::HRP_TEX_ADDRESS,
            NetworkType::Regtest => regtest::HRP_TEX_ADDRESS,
        }
    }

    fn hrp_unified_address(&self) -> &'static str {
        match self {
            NetworkType::Main => mainnet::HRP_UNIFIED_ADDRESS,
            NetworkType::Test => testnet::HRP_UNIFIED_ADDRESS,
            NetworkType::Regtest => regtest::HRP_UNIFIED_ADDRESS,
        }
    }

    fn hrp_unified_fvk(&self) -> &'static str {
        match self {
            NetworkType::Main => mainnet::HRP_UNIFIED_FVK,
            NetworkType::Test => testnet::HRP_UNIFIED_FVK,
            NetworkType::Regtest => regtest::HRP_UNIFIED_FVK,
        }
    }

    fn hrp_unified_ivk(&self) -> &'static str {
        match self {
            NetworkType::Main => mainnet::HRP_UNIFIED_IVK,
            NetworkType::Test => testnet::HRP_UNIFIED_IVK,
            NetworkType::Regtest => regtest::HRP_UNIFIED_IVK,
        }
    }
}

/// Zcash consensus parameters.
pub trait Parameters: Clone {
    /// Returns the type of network configured by this set of consensus parameters.
    fn network_type(&self) -> NetworkType;

    /// Returns the activation height for a particular network upgrade,
    /// if an activation height has been set.
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight>;

    /// Determines whether the specified network upgrade is active as of the
    /// provided block height on the network to which this Parameters value applies.
    fn is_nu_active(&self, nu: NetworkUpgrade, height: BlockHeight) -> bool {
        self.activation_height(nu).is_some_and(|h| h <= height)
    }
}

impl<P: Parameters> Parameters for &P {
    fn network_type(&self) -> NetworkType {
        (*self).network_type()
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        (*self).activation_height(nu)
    }
}

impl<P: Parameters> private::Sealed for P {}

impl<P: Parameters> NetworkConstants for P {
    fn coin_type(&self) -> u32 {
        self.network_type().coin_type()
    }

    fn hrp_sapling_extended_spending_key(&self) -> &'static str {
        self.network_type().hrp_sapling_extended_spending_key()
    }

    fn hrp_sapling_extended_full_viewing_key(&self) -> &'static str {
        self.network_type().hrp_sapling_extended_full_viewing_key()
    }

    fn hrp_sapling_payment_address(&self) -> &'static str {
        self.network_type().hrp_sapling_payment_address()
    }

    fn b58_sprout_address_prefix(&self) -> [u8; 2] {
        self.network_type().b58_sprout_address_prefix()
    }

    fn b58_pubkey_address_prefix(&self) -> [u8; 2] {
        self.network_type().b58_pubkey_address_prefix()
    }

    fn b58_secret_key_prefix(&self) -> [u8; 1] {
        self.network_type().b58_secret_key_prefix()
    }

    fn b58_script_address_prefix(&self) -> [u8; 2] {
        self.network_type().b58_script_address_prefix()
    }

    fn hrp_tex_address(&self) -> &'static str {
        self.network_type().hrp_tex_address()
    }

    fn hrp_unified_address(&self) -> &'static str {
        self.network_type().hrp_unified_address()
    }

    fn hrp_unified_fvk(&self) -> &'static str {
        self.network_type().hrp_unified_fvk()
    }

    fn hrp_unified_ivk(&self) -> &'static str {
        self.network_type().hrp_unified_ivk()
    }
}

/// Marker struct for the production network.
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
pub struct MainNetwork;

/// The production network.
pub const MAIN_NETWORK: MainNetwork = MainNetwork;

impl Parameters for MainNetwork {
    fn network_type(&self) -> NetworkType {
        NetworkType::Main
    }

    #[cfg(not(feature = "ycash"))]
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Overwinter => Some(BlockHeight(347_500)),
            NetworkUpgrade::Sapling => Some(BlockHeight(419_200)),
            NetworkUpgrade::Ycash => None,
            NetworkUpgrade::Blossom => Some(BlockHeight(653_600)),
            NetworkUpgrade::Heartwood => Some(BlockHeight(903_000)),
            NetworkUpgrade::Canopy => Some(BlockHeight(1_046_400)),
            NetworkUpgrade::PqReady => None,
            NetworkUpgrade::Vault => None,
            // Yugen (the post-quantum shielded pool): regtest and devnets only.
            NetworkUpgrade::Yugen => None,
            NetworkUpgrade::Nu5 => Some(BlockHeight(1_687_104)),
            NetworkUpgrade::Nu6 => Some(BlockHeight(2_726_400)),
            NetworkUpgrade::Nu6_1 => Some(BlockHeight(3_146_400)),
            NetworkUpgrade::Nu6_2 => Some(BlockHeight(3_364_600)),
            NetworkUpgrade::Nu6_3 => Some(BlockHeight(3_428_143)),
            NetworkUpgrade::Nu7 => Some(BlockHeight(3_543_405)),
        }
    }

    /// Ycash mainnet (`ycashd` `src/chainparams.cpp`, `CMainParams`): Ycash forked
    /// from Zcash at 570,000 and has activated no upgrade after Canopy.
    #[cfg(feature = "ycash")]
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Overwinter => Some(BlockHeight(347_500)),
            NetworkUpgrade::Sapling => Some(BlockHeight(419_200)),
            NetworkUpgrade::Ycash => Some(BlockHeight(570_000)),
            NetworkUpgrade::Blossom => Some(BlockHeight(1_100_000)),
            NetworkUpgrade::Heartwood => Some(BlockHeight(1_100_003)),
            NetworkUpgrade::Canopy => Some(BlockHeight(1_100_006)),
            // PQREADY: no public activation height is set yet.
            NetworkUpgrade::PqReady => None,
            // The vault upgrade: no public activation height is set yet.
            NetworkUpgrade::Vault => None,
            // Yugen (the post-quantum shielded pool): regtest and devnets only.
            NetworkUpgrade::Yugen => None,
            NetworkUpgrade::Nu5
            | NetworkUpgrade::Nu6
            | NetworkUpgrade::Nu6_1
            | NetworkUpgrade::Nu6_2
            | NetworkUpgrade::Nu6_3
            | NetworkUpgrade::Nu7 => None,
        }
    }
}

/// Marker struct for the test network.
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
pub struct TestNetwork;

/// The test network.
pub const TEST_NETWORK: TestNetwork = TestNetwork;

impl Parameters for TestNetwork {
    fn network_type(&self) -> NetworkType {
        NetworkType::Test
    }

    #[cfg(not(feature = "ycash"))]
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Overwinter => Some(BlockHeight(207_500)),
            NetworkUpgrade::Sapling => Some(BlockHeight(280_000)),
            NetworkUpgrade::Ycash => None,
            NetworkUpgrade::Blossom => Some(BlockHeight(584_000)),
            NetworkUpgrade::Heartwood => Some(BlockHeight(903_800)),
            NetworkUpgrade::Canopy => Some(BlockHeight(1_028_500)),
            NetworkUpgrade::PqReady => None,
            NetworkUpgrade::Vault => None,
            // Yugen (the post-quantum shielded pool): regtest and devnets only.
            NetworkUpgrade::Yugen => None,
            NetworkUpgrade::Nu5 => Some(BlockHeight(1_842_420)),
            NetworkUpgrade::Nu6 => Some(BlockHeight(2_976_000)),
            NetworkUpgrade::Nu6_1 => Some(BlockHeight(3_536_500)),
            NetworkUpgrade::Nu6_2 => Some(BlockHeight(4_052_000)),
            NetworkUpgrade::Nu6_3 => Some(BlockHeight(4_134_000)),
            NetworkUpgrade::Nu7 => Some(BlockHeight(4_465_026)),
        }
    }

    /// Ycash testnet (`ycashd` `src/chainparams.cpp`, `CTestNetParams`): the
    /// re-forked testnet, where Blossom, Heartwood and Canopy follow the Ycash
    /// fork block at once, two blocks per epoch.
    #[cfg(feature = "ycash")]
    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Overwinter => Some(BlockHeight(207_500)),
            NetworkUpgrade::Sapling => Some(BlockHeight(280_000)),
            NetworkUpgrade::Ycash => Some(BlockHeight(510_248)),
            NetworkUpgrade::Blossom => Some(BlockHeight(510_250)),
            NetworkUpgrade::Heartwood => Some(BlockHeight(510_252)),
            NetworkUpgrade::Canopy => Some(BlockHeight(510_254)),
            NetworkUpgrade::PqReady => None,
            NetworkUpgrade::Vault => None,
            // Yugen (the post-quantum shielded pool): regtest and devnets only.
            NetworkUpgrade::Yugen => None,
            NetworkUpgrade::Nu5
            | NetworkUpgrade::Nu6
            | NetworkUpgrade::Nu6_1
            | NetworkUpgrade::Nu6_2
            | NetworkUpgrade::Nu6_3
            | NetworkUpgrade::Nu7 => None,
        }
    }
}

/// The enumeration of known Zcash networks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    /// Zcash Mainnet.
    MainNetwork,
    /// Zcash Testnet.
    TestNetwork,
}

impl Parameters for Network {
    fn network_type(&self) -> NetworkType {
        match self {
            Network::MainNetwork => NetworkType::Main,
            Network::TestNetwork => NetworkType::Test,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            Network::MainNetwork => MAIN_NETWORK.activation_height(nu),
            Network::TestNetwork => TEST_NETWORK.activation_height(nu),
        }
    }
}

/// An event that occurs at a specified height on the Zcash chain, at which point the
/// consensus rules enforced by the network are altered.
///
/// See [ZIP 200](https://zips.z.cash/zip-0200) for more details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkUpgrade {
    /// The [Overwinter] network upgrade.
    ///
    /// [Overwinter]: https://z.cash/upgrade/overwinter/
    Overwinter,
    /// The [Sapling] network upgrade.
    ///
    /// [Sapling]: https://z.cash/upgrade/sapling/
    Sapling,
    /// The Ycash network upgrade: Ycash's fork from Zcash (`ycashd`
    /// `UPGRADE_YCASH`, branch ID `0x374d694f`).
    ///
    /// Always present, so the enum has one shape in every build; it has an
    /// activation height only on the Ycash networks (feature `ycash`).
    Ycash,
    /// The [Blossom] network upgrade.
    ///
    /// [Blossom]: https://z.cash/upgrade/blossom/
    Blossom,
    /// The [Heartwood] network upgrade.
    ///
    /// [Heartwood]: https://z.cash/upgrade/heartwood/
    Heartwood,
    /// The [Canopy] network upgrade.
    ///
    /// [Canopy]: https://z.cash/upgrade/canopy/
    Canopy,
    /// The Ycash PQREADY network upgrade: post-quantum signatures and addresses
    /// (`ycashd` `UPGRADE_PQREADY`, branch ID `0x50515231`, ASCII "PQR1").
    ///
    /// Right before [`NetworkUpgrade::Vault`]: a v4-only, Sapling-era epoch on a
    /// Canopy-era chain. It carries `OP_CHECKPQSIG` and the post-quantum
    /// templates; the vault primitive stays with Vault. It has no height on any
    /// public network; local networks schedule it. When it shares a height with
    /// Vault, Vault's branch ID is the one in force.
    PqReady,
    /// The Ycash Vault network upgrade: the vault lock/unlock primitive
    /// (`ycashd` `UPGRADE_VAULT`, branch ID `0x6d5b7a31`).
    ///
    /// Ordered before [`NetworkUpgrade::Nu5`] (Yellowback plan K-1): Ycash
    /// activates it on a Canopy-era chain, so every "at or after NU5" gate
    /// reads as before NU5 under it. A v4-only, Sapling-era epoch. It has no
    /// height on any public network; local networks schedule it.
    Vault,
    /// The Ycash Yugen network upgrade: the post-quantum shielded pool
    /// (`ycashd` `UPGRADE_YUGEN`, branch ID `0x59474e30`, ASCII "YGN0").
    ///
    /// Right after [`NetworkUpgrade::Vault`] and before [`NetworkUpgrade::Nu5`]:
    /// a v4-only, Sapling-era epoch on a Vault chain. Its transactions are v4
    /// under their own version group ([`crate::constants::YUGEN_VERSION_GROUP_ID`]).
    /// It has no height on any public network; local networks schedule it.
    Yugen,
    /// The [Nu5] network upgrade.
    ///
    /// [Nu5]: https://z.cash/upgrade/nu5/
    Nu5,
    /// The [Nu6] network upgrade.
    ///
    /// [Nu6]: https://z.cash/upgrade/nu6/
    Nu6,
    /// The [Nu6.1] network upgrade.
    ///
    /// [Nu6.1]: https://z.cash/upgrade/nu6.1/
    Nu6_1,
    /// The [Nu6.2] network upgrade.
    ///
    /// [Nu6.2]: https://z.cash/upgrade/nu6.2/
    Nu6_2,
    /// The Ironwood / NU6.3 network upgrade.
    Nu6_3,
    /// The [Nu7] network upgrade.
    ///
    /// [Nu7]: https://z.cash/upgrade/nu7/
    Nu7,
}

impl fmt::Display for NetworkUpgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkUpgrade::Overwinter => write!(f, "Overwinter"),
            NetworkUpgrade::Sapling => write!(f, "Sapling"),
            NetworkUpgrade::Ycash => write!(f, "Ycash"),
            NetworkUpgrade::Blossom => write!(f, "Blossom"),
            NetworkUpgrade::Heartwood => write!(f, "Heartwood"),
            NetworkUpgrade::Canopy => write!(f, "Canopy"),
            NetworkUpgrade::PqReady => write!(f, "PqReady"),
            NetworkUpgrade::Vault => write!(f, "Vault"),
            NetworkUpgrade::Yugen => write!(f, "Yugen"),
            NetworkUpgrade::Nu5 => write!(f, "Nu5"),
            NetworkUpgrade::Nu6 => write!(f, "Nu6"),
            NetworkUpgrade::Nu6_1 => write!(f, "Nu6.1"),
            NetworkUpgrade::Nu6_2 => write!(f, "Nu6.2"),
            NetworkUpgrade::Nu6_3 => write!(f, "Nu6.3"),
            NetworkUpgrade::Nu7 => write!(f, "Nu7"),
        }
    }
}

impl NetworkUpgrade {
    /// Returns the consensus branch ID activated by this network upgrade.
    ///
    /// This is the inverse of [`BranchId::network_upgrade`].
    pub fn branch_id(self) -> BranchId {
        match self {
            NetworkUpgrade::Overwinter => BranchId::Overwinter,
            NetworkUpgrade::Sapling => BranchId::Sapling,
            NetworkUpgrade::Ycash => BranchId::Ycash,
            NetworkUpgrade::Blossom => BranchId::Blossom,
            NetworkUpgrade::Heartwood => BranchId::Heartwood,
            NetworkUpgrade::Canopy => BranchId::Canopy,
            NetworkUpgrade::PqReady => BranchId::PqReady,
            NetworkUpgrade::Vault => BranchId::Vault,
            NetworkUpgrade::Yugen => BranchId::Yugen,
            NetworkUpgrade::Nu5 => BranchId::Nu5,
            NetworkUpgrade::Nu6 => BranchId::Nu6,
            NetworkUpgrade::Nu6_1 => BranchId::Nu6_1,
            NetworkUpgrade::Nu6_2 => BranchId::Nu6_2,
            NetworkUpgrade::Nu6_3 => BranchId::Nu6_3,
            NetworkUpgrade::Nu7 => BranchId::Nu7,
        }
    }
}

/// The network upgrades on the Zcash chain in order of activation.
///
/// This order corresponds to the activation heights, but because Rust enums are
/// full-fledged algebraic data types, we need to define it manually.
const UPGRADES_IN_ORDER: &[NetworkUpgrade] = &[
    NetworkUpgrade::Overwinter,
    NetworkUpgrade::Sapling,
    NetworkUpgrade::Ycash,
    NetworkUpgrade::Blossom,
    NetworkUpgrade::Heartwood,
    NetworkUpgrade::Canopy,
    NetworkUpgrade::PqReady,
    NetworkUpgrade::Vault,
    NetworkUpgrade::Yugen,
    NetworkUpgrade::Nu5,
    NetworkUpgrade::Nu6,
    NetworkUpgrade::Nu6_1,
    NetworkUpgrade::Nu6_2,
    NetworkUpgrade::Nu6_3,
    NetworkUpgrade::Nu7,
];

/// The "grace period" defined in [ZIP 212].
///
/// [ZIP 212]: https://zips.z.cash/zip-0212#changes-to-the-process-of-receiving-sapling-or-orchard-notes
#[cfg(not(feature = "ycash"))]
pub const ZIP212_GRACE_PERIOD: u32 = 32256;

/// The "grace period" defined in [ZIP 212], as Ycash sets it (`ycashd`
/// `ZIP212_GRACE_PERIOD`, `src/consensus/consensus.h`).
///
/// [ZIP 212]: https://zips.z.cash/zip-0212#changes-to-the-process-of-receiving-sapling-or-orchard-notes
#[cfg(feature = "ycash")]
pub const ZIP212_GRACE_PERIOD: u32 = 3;

/// The number of blocks after which a coinbase output is considered mature and spendable.
///
/// From [§ 7.1.2 of the Zcash Protocol Specification][txnconsensus]:
/// > A transaction MUST NOT spend a transparent output of a coinbase transaction from a
/// > block less than 100 blocks prior to the spend.
///
/// [txnconsensus]: https://zips.z.cash/protocol/protocol.pdf#txnconsensus
pub const COINBASE_MATURITY_BLOCKS: u32 = 100;

/// A globally-unique identifier for a set of consensus rules within the Zcash chain.
///
/// Each branch ID in this enum corresponds to one of the epochs between a pair of Zcash
/// network upgrades. For example, `BranchId::Overwinter` corresponds to the blocks
/// starting at Overwinter activation, and ending the block before Sapling activation.
///
/// The main use of the branch ID is in signature generation: transactions commit to a
/// specific branch ID by including it as part of [`signature_hash`]. This ensures
/// two-way replay protection for transactions across network upgrades.
///
/// See [ZIP 200](https://zips.z.cash/zip-0200) for more details.
///
/// [`signature_hash`]: https://docs.rs/zcash_primitives/latest/zcash_primitives/transaction/sighash/fn.signature_hash.html
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchId {
    /// The consensus rules at the launch of Zcash.
    Sprout,
    /// The consensus rules deployed by [`NetworkUpgrade::Overwinter`].
    Overwinter,
    /// The consensus rules deployed by [`NetworkUpgrade::Sapling`].
    Sapling,
    /// The consensus rules deployed by [`NetworkUpgrade::Ycash`].
    Ycash,
    /// The consensus rules deployed by [`NetworkUpgrade::Blossom`].
    Blossom,
    /// The consensus rules deployed by [`NetworkUpgrade::Heartwood`].
    Heartwood,
    /// The consensus rules deployed by [`NetworkUpgrade::Canopy`].
    Canopy,
    /// The consensus rules deployed by [`NetworkUpgrade::PqReady`].
    PqReady,
    /// The consensus rules deployed by [`NetworkUpgrade::Vault`].
    Vault,
    /// The consensus rules deployed by [`NetworkUpgrade::Yugen`].
    Yugen,
    /// testnet-yb-slow after the shadow split: Canopy's rules under `0x57a24d5d`.
    ///
    /// Signatures commit to this id. [`BranchId::rules`] is [`BranchId::Canopy`].
    SlowShadow,
    /// testnet-legacy after the shadow split: Canopy's rules under `0x35706728`.
    ///
    /// Signatures commit to this id. [`BranchId::rules`] is [`BranchId::Canopy`].
    LegacyShadow,
    /// testnet-yb-slow's PQREADY epoch: PQREADY's rules under `0xca64035f`, never mainnet's
    /// `0x50515231`.
    ///
    /// [`BranchId::rules`] is [`BranchId::PqReady`].
    SlowPqReady,
    /// testnet-yb-slow's Vault epoch: Vault's rules under `0xe1f1cc08`, never mainnet's
    /// `0x6d5b7a31`.
    ///
    /// [`BranchId::rules`] is [`BranchId::Vault`].
    SlowVault,
    /// The consensus rules deployed by [`NetworkUpgrade::Nu5`].
    Nu5,
    /// The consensus rules deployed by [`NetworkUpgrade::Nu6`].
    Nu6,
    /// The consensus rules deployed by [`NetworkUpgrade::Nu6_1`].
    Nu6_1,
    /// The consensus rules deployed by [`NetworkUpgrade::Nu6_2`].
    Nu6_2,
    /// The consensus rules to be deployed by [`NetworkUpgrade::Nu6_3`].
    Nu6_3,
    /// The consensus rules to be deployed by [`NetworkUpgrade::Nu7`].
    Nu7,
}

const NU7_BRANCH_ID: u32 = 0x7719_0ad9;

/// Ycash's fork upgrade (`ycashd` `src/consensus/upgrades.cpp`). Recognised in
/// every build; no Zcash network schedules it.
const YCASH_BRANCH_ID: u32 = 0x374d_694f;

/// Ycash's PQREADY upgrade (`ycashd` `UPGRADE_PQREADY`, ASCII "PQR1").
/// Recognised in every build; no public network schedules it.
const PQREADY_BRANCH_ID: u32 = 0x5051_5231;

/// Ycash's vault upgrade (`ycashd` `UPGRADE_VAULT`, Yellowback upgrade plan).
/// Recognised in every build; no public network schedules it.
const VAULT_BRANCH_ID: u32 = 0x6d5b_7a31;

/// Ycash's Yugen upgrade (`ycashd` `UPGRADE_YUGEN`, ASCII "YGN0", yugen-spec
/// §2 `BRANCH_ID`). Recognised in every build; no public network schedules it.
const YUGEN_BRANCH_ID: u32 = 0x5947_4e30;

/// testnet-yb-slow `UPGRADE_SHADOW` (`ycashd` `SLOW_SHADOW_BRANCH_ID`).
const SLOW_SHADOW_BRANCH_ID: u32 = 0x57a2_4d5d;
/// testnet-legacy `UPGRADE_SHADOW` (`ycashd` `LEGACY_SHADOW_BRANCH_ID`).
const LEGACY_SHADOW_BRANCH_ID: u32 = 0x3570_6728;
/// testnet-yb-slow `UPGRADE_PQREADY` (`ycashd` `SLOW_PQREADY_BRANCH_ID`).
const SLOW_PQREADY_BRANCH_ID: u32 = 0xca64_035f;
/// testnet-yb-slow `UPGRADE_VAULT` (`ycashd` `SLOW_VAULT_BRANCH_ID`).
const SLOW_VAULT_BRANCH_ID: u32 = 0xe1f1_cc08;

// Ycash gave the upgrades after its fork their own branch IDs
// (`ycashd` `src/consensus/upgrades.cpp`); Overwinter, Sapling and NU6 onward
// keep Zcash's.
#[cfg(not(feature = "ycash"))]
const BLOSSOM_BRANCH_ID: u32 = 0x2bb4_0e60;
#[cfg(not(feature = "ycash"))]
const HEARTWOOD_BRANCH_ID: u32 = 0xf5b9_230b;
#[cfg(not(feature = "ycash"))]
const CANOPY_BRANCH_ID: u32 = 0xe9ff_75a6;
#[cfg(not(feature = "ycash"))]
const NU5_BRANCH_ID: u32 = 0xc2d6_d0b4;
#[cfg(feature = "ycash")]
const BLOSSOM_BRANCH_ID: u32 = 0x8e47_1bd6;
#[cfg(feature = "ycash")]
const HEARTWOOD_BRANCH_ID: u32 = 0x6631_4da3;
#[cfg(feature = "ycash")]
const CANOPY_BRANCH_ID: u32 = 0x19bd_2d2f;
#[cfg(feature = "ycash")]
const NU5_BRANCH_ID: u32 = 0xf919_a198;

impl TryFrom<u32> for BranchId {
    type Error = &'static str;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(BranchId::Sprout),
            0x5ba8_1b19 => Ok(BranchId::Overwinter),
            0x76b8_09bb => Ok(BranchId::Sapling),
            YCASH_BRANCH_ID => Ok(BranchId::Ycash),
            BLOSSOM_BRANCH_ID => Ok(BranchId::Blossom),
            HEARTWOOD_BRANCH_ID => Ok(BranchId::Heartwood),
            CANOPY_BRANCH_ID => Ok(BranchId::Canopy),
            PQREADY_BRANCH_ID => Ok(BranchId::PqReady),
            VAULT_BRANCH_ID => Ok(BranchId::Vault),
            YUGEN_BRANCH_ID => Ok(BranchId::Yugen),
            SLOW_SHADOW_BRANCH_ID => Ok(BranchId::SlowShadow),
            LEGACY_SHADOW_BRANCH_ID => Ok(BranchId::LegacyShadow),
            SLOW_PQREADY_BRANCH_ID => Ok(BranchId::SlowPqReady),
            SLOW_VAULT_BRANCH_ID => Ok(BranchId::SlowVault),
            NU5_BRANCH_ID => Ok(BranchId::Nu5),
            0xc8e7_1055 => Ok(BranchId::Nu6),
            0x4dec_4df0 => Ok(BranchId::Nu6_1),
            0x5437_f330 => Ok(BranchId::Nu6_2),
            0x37a5_165b => Ok(BranchId::Nu6_3),
            NU7_BRANCH_ID => Ok(BranchId::Nu7),
            _ => Err("Unknown consensus branch ID"),
        }
    }
}

impl From<BranchId> for u32 {
    fn from(consensus_branch_id: BranchId) -> u32 {
        match consensus_branch_id {
            BranchId::Sprout => 0,
            BranchId::Overwinter => 0x5ba8_1b19,
            BranchId::Sapling => 0x76b8_09bb,
            BranchId::Ycash => YCASH_BRANCH_ID,
            BranchId::Blossom => BLOSSOM_BRANCH_ID,
            BranchId::Heartwood => HEARTWOOD_BRANCH_ID,
            BranchId::Canopy => CANOPY_BRANCH_ID,
            BranchId::PqReady => PQREADY_BRANCH_ID,
            BranchId::Vault => VAULT_BRANCH_ID,
            BranchId::Yugen => YUGEN_BRANCH_ID,
            BranchId::SlowShadow => SLOW_SHADOW_BRANCH_ID,
            BranchId::LegacyShadow => LEGACY_SHADOW_BRANCH_ID,
            BranchId::SlowPqReady => SLOW_PQREADY_BRANCH_ID,
            BranchId::SlowVault => SLOW_VAULT_BRANCH_ID,
            BranchId::Nu5 => NU5_BRANCH_ID,
            BranchId::Nu6 => 0xc8e7_1055,
            BranchId::Nu6_1 => 0x4dec_4df0,
            BranchId::Nu6_2 => 0x5437_f330,
            BranchId::Nu6_3 => 0x37a5_165b,
            BranchId::Nu7 => NU7_BRANCH_ID,
        }
    }
}

impl BranchId {
    /// Returns the branch ID corresponding to the consensus rule set that is active at
    /// the given height.
    ///
    /// This is the branch ID that should be used when creating transactions.
    pub fn for_height<P: Parameters>(parameters: &P, height: BlockHeight) -> Self {
        for nu in UPGRADES_IN_ORDER.iter().rev() {
            if parameters.is_nu_active(*nu, height) {
                return nu.branch_id();
            }
        }

        // Sprout rules apply before any network upgrade
        BranchId::Sprout
    }

    /// The consensus rules this id stands for.
    ///
    /// The shadow-fork ids commit to themselves in signatures and stand for Canopy, PQREADY
    /// or Vault.
    pub fn rules(self) -> Self {
        match self {
            BranchId::SlowShadow | BranchId::LegacyShadow => BranchId::Canopy,
            BranchId::SlowPqReady => BranchId::PqReady,
            BranchId::SlowVault => BranchId::Vault,
            other => other,
        }
    }

    /// Returns the network upgrade that activates this set of consensus rules, or
    /// `None` for the pre-Overwinter Sprout rules, which have no activation height.
    ///
    /// This is the inverse of [`NetworkUpgrade::branch_id`].
    pub fn network_upgrade(&self) -> Option<NetworkUpgrade> {
        Some(match self {
            BranchId::Sprout => return None,
            BranchId::Overwinter => NetworkUpgrade::Overwinter,
            BranchId::Sapling => NetworkUpgrade::Sapling,
            BranchId::Ycash => NetworkUpgrade::Ycash,
            BranchId::Blossom => NetworkUpgrade::Blossom,
            BranchId::Heartwood => NetworkUpgrade::Heartwood,
            BranchId::Canopy => NetworkUpgrade::Canopy,
            BranchId::PqReady => NetworkUpgrade::PqReady,
            BranchId::Vault => NetworkUpgrade::Vault,
            BranchId::Yugen => NetworkUpgrade::Yugen,
            // The rules epoch. There is no separate network-upgrade variant for these ids.
            BranchId::SlowShadow | BranchId::LegacyShadow => NetworkUpgrade::Canopy,
            BranchId::SlowPqReady => NetworkUpgrade::PqReady,
            BranchId::SlowVault => NetworkUpgrade::Vault,
            BranchId::Nu5 => NetworkUpgrade::Nu5,
            BranchId::Nu6 => NetworkUpgrade::Nu6,
            BranchId::Nu6_1 => NetworkUpgrade::Nu6_1,
            BranchId::Nu6_2 => NetworkUpgrade::Nu6_2,
            BranchId::Nu6_3 => NetworkUpgrade::Nu6_3,
            BranchId::Nu7 => NetworkUpgrade::Nu7,
        })
    }

    /// Returns the range of heights for the consensus epoch associated with this branch id.
    ///
    /// The resulting tuple implements the [`RangeBounds<BlockHeight>`] trait.
    pub fn height_range<P: Parameters>(&self, params: &P) -> Option<impl RangeBounds<BlockHeight>> {
        self.height_bounds(params).map(|(lower, upper)| {
            (
                Bound::Included(lower),
                upper.map_or(Bound::Unbounded, Bound::Excluded),
            )
        })
    }

    /// Returns the range of heights for the consensus epoch associated with this branch id.
    ///
    /// The return type of this value is slightly more precise than [`Self::height_range`]:
    /// - `Some((x, Some(y)))` means that the consensus rules corresponding to this branch id
    ///   are in effect for the range `x..y`
    /// - `Some((x, None))` means that the consensus rules corresponding to this branch id are
    ///   in effect for the range `x..`
    /// - `None` means that the consensus rules corresponding to this branch id are never in effect.
    pub fn height_bounds<P: Parameters>(
        &self,
        params: &P,
    ) -> Option<(BlockHeight, Option<BlockHeight>)> {
        let mut later = UPGRADES_IN_ORDER.iter().copied();
        let lower = if *self == BranchId::Sprout {
            BlockHeight(0)
        } else {
            let upgrade = later.find(|upgrade| upgrade.branch_id() == *self)?;
            params.activation_height(upgrade)?
        };
        let upper = later
            .filter_map(|upgrade| params.activation_height(upgrade))
            .min();
        if upper.is_some_and(|upper| upper <= lower) {
            None
        } else {
            Some((lower, upper))
        }
    }

    pub fn sprout_uses_groth_proofs(&self) -> bool {
        !matches!(self, BranchId::Sprout | BranchId::Overwinter)
    }

    // Returns `true` for consensus branches that support the Sprout protocol, `false` otherwise..
    pub fn has_sprout(&self) -> bool {
        use BranchId::*;
        match self {
            Sprout | Overwinter | Sapling | Ycash | Blossom | Heartwood | Canopy | PqReady
            | Vault | Yugen | SlowShadow | LegacyShadow | SlowPqReady | SlowVault | Nu5 | Nu6
            | Nu6_1 | Nu6_2 => true,
            BranchId::Nu6_3 => true,
            BranchId::Nu7 => false,
        }
    }

    // Returns `true` for consensus branches that support the Sapling protocol, `false` otherwise..
    pub fn has_sapling(&self) -> bool {
        use BranchId::*;
        match self {
            Sprout | Overwinter => false,
            Sapling | Ycash | Blossom | Heartwood | Canopy | PqReady | Vault | Yugen
            | SlowShadow | LegacyShadow | SlowPqReady | SlowVault | Nu5 | Nu6 | Nu6_1 | Nu6_2 => {
                true
            }
            BranchId::Nu6_3 => true,
            BranchId::Nu7 => true,
        }
    }

    // Returns `true` for consensus branches that support the Orchard protocol, `false` otherwise.
    pub fn has_orchard(&self) -> bool {
        use BranchId::*;
        match self {
            // PQREADY, Vault and Yugen: Sapling-era (v4) epochs on Ycash, without Orchard.
            Sprout | Overwinter | Sapling | Ycash | Blossom | Heartwood | Canopy | PqReady
            | Vault | Yugen | SlowShadow | LegacyShadow | SlowPqReady | SlowVault => false,
            Nu5 | Nu6 | Nu6_1 | Nu6_2 => true,
            BranchId::Nu6_3 => true,
            BranchId::Nu7 => true,
        }
    }

    /// Returns the revision of the Orchard protocol in effect under this consensus
    /// branch, or `None` for branches that predate NU5 (under which the Orchard
    /// protocol is not supported).
    pub fn orchard_protocol_revision(&self) -> Option<OrchardProtocolRevision> {
        use BranchId::*;
        match self {
            Sprout | Overwinter | Sapling | Ycash | Blossom | Heartwood | Canopy | PqReady
            | Vault | Yugen | SlowShadow | LegacyShadow | SlowPqReady | SlowVault => None,
            Nu5 | Nu6 | Nu6_1 => Some(OrchardProtocolRevision::InsecureV1),
            Nu6_2 => Some(OrchardProtocolRevision::V2),
            Nu6_3 => Some(OrchardProtocolRevision::V3),
            Nu7 => Some(OrchardProtocolRevision::V3),
        }
    }
}

/// The revision of the Orchard protocol deployed by a network upgrade.
///
/// The revisions correspond one-to-one to the `orchard` crate's `ProtocolVersion`;
/// this type exists so that crates that do not depend on `orchard` can express which
/// protocol revision a consensus branch selects. Use
/// [`BranchId::orchard_protocol_revision`] to obtain the revision in effect under a
/// given consensus branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrchardProtocolRevision {
    /// The original revision of the Orchard protocol, deployed at NU5 and used prior
    /// to NU6.2. Uses the historical unsound Orchard circuit; cross-address transfers
    /// are permitted.
    InsecureV1,
    /// The revision of the Orchard protocol deployed at NU6.2. Uses the post-NU6.2
    /// fixed circuit; cross-address transfers are permitted.
    V2,
    /// The revision of the Orchard protocol deployed at NU6.3, which introduces the
    /// Ironwood value pool. Uses the post-NU6.3 circuit; cross-address transfers are
    /// prohibited for the Orchard value pool and permitted for the Ironwood value
    /// pool.
    V3,
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::sample::select;
    use proptest::strategy::{Just, Strategy};

    use super::{BlockHeight, BranchId, Parameters};

    pub fn arb_branch_id() -> impl Strategy<Value = BranchId> {
        select(vec![
            BranchId::Sprout,
            BranchId::Overwinter,
            BranchId::Sapling,
            BranchId::Ycash,
            BranchId::Blossom,
            BranchId::Heartwood,
            BranchId::Canopy,
            BranchId::PqReady,
            BranchId::Vault,
            BranchId::Yugen,
            BranchId::SlowShadow,
            BranchId::LegacyShadow,
            BranchId::SlowPqReady,
            BranchId::SlowVault,
            BranchId::Nu5,
            BranchId::Nu6,
            BranchId::Nu6_1,
            BranchId::Nu6_2,
            BranchId::Nu6_3,
            BranchId::Nu7,
        ])
    }

    /// An arbitrary [`BlockHeight`], within the range heights realistically take.
    pub fn arb_block_height() -> impl Strategy<Value = BlockHeight> {
        (0u32..5_000_000).prop_map(BlockHeight::from_u32)
    }

    /// An arbitrary [`BlockHeight`], within the range of heights for the given consensus branch on
    /// the specified network.
    pub fn arb_height_for_branch<P: Parameters>(
        branch_id: BranchId,
        params: &P,
    ) -> impl Strategy<Value = Option<BlockHeight>> {
        branch_id
            .height_bounds(params)
            .map_or(Strategy::boxed(Just(None)), |(lower, upper)| {
                Strategy::boxed(
                    (lower.0..upper.map_or(u32::MAX, |u| u.0)).prop_map(|h| Some(BlockHeight(h))),
                )
            })
    }

    /// An arbitrary [`BlockHeight`], within the range of heights for the given consensus branch on
    /// the specified network.
    #[deprecated(note = "Use arb_height_for_branch instead.")]
    pub fn arb_height<P: Parameters>(
        branch_id: BranchId,
        params: &P,
    ) -> impl Strategy<Value = Option<BlockHeight>> {
        arb_height_for_branch(branch_id, params)
    }

    #[cfg(feature = "test-dependencies")]
    impl incrementalmerkletree_testing::TestCheckpoint for BlockHeight {
        fn from_u64(value: u64) -> Self {
            BlockHeight(u32::try_from(value).expect("Test checkpoint ids do not exceed 32 bits"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BlockHeight, BranchId, MAIN_NETWORK, Network, NetworkUpgrade, Parameters, TEST_NETWORK,
        UPGRADES_IN_ORDER,
    };

    #[test]
    #[cfg(feature = "local-consensus")]
    fn local_epoch_bounds_match_branch_selection() {
        use crate::local_consensus::LocalNetwork;

        for nu6_3 in [None, Some(BlockHeight(10)), Some(BlockHeight(30))] {
            let network = LocalNetwork {
                overwinter: None,
                sapling: None,
                ycash: None,
                blossom: None,
                heartwood: None,
                canopy: None,
                pqready: None,
                vault: None,
                yugen: None,
                nu5: None,
                nu6: None,
                nu6_1: None,
                nu6_2: Some(BlockHeight(5)),
                nu6_3,
                nu7: Some(BlockHeight(20)),
            };
            for branch in core::iter::once(BranchId::Sprout)
                .chain(UPGRADES_IN_ORDER.iter().map(|upgrade| upgrade.branch_id()))
            {
                for height in (0..40).map(BlockHeight) {
                    let contains = branch
                        .height_bounds(&network)
                        .is_some_and(|(lower, upper)| {
                            height >= lower && upper.is_none_or(|upper| height < upper)
                        });
                    assert_eq!(
                        contains,
                        BranchId::for_height(&network, height) == branch,
                        "branch {branch:?}, height {height:?}, network {network:?}"
                    );
                }
            }
        }
    }

    /// Upgrades that exist in every build but that no network of this build
    /// schedules: PQREADY, Vault and Yugen everywhere, and in a Zcash build Ycash too.
    #[cfg(not(feature = "ycash"))]
    const UNSCHEDULED: &[NetworkUpgrade] = &[
        NetworkUpgrade::Ycash,
        NetworkUpgrade::PqReady,
        NetworkUpgrade::Vault,
        NetworkUpgrade::Yugen,
    ];
    #[cfg(feature = "ycash")]
    const UNSCHEDULED: &[NetworkUpgrade] = &[
        NetworkUpgrade::PqReady,
        NetworkUpgrade::Vault,
        NetworkUpgrade::Yugen,
    ];

    #[test]
    fn nu_ordering() {
        // Ycash: the unscheduled upgrades sit between scheduled ones in
        // UPGRADES_IN_ORDER, so they are left out of the pairwise check.
        let mut scheduled = UPGRADES_IN_ORDER.to_vec();
        scheduled.retain(|nu| !UNSCHEDULED.contains(nu));
        for network in [Network::MainNetwork, Network::TestNetwork] {
            for nu in UNSCHEDULED {
                assert_eq!(network.activation_height(*nu), None);
            }
            for i in 1..scheduled.len() {
                let nu_a = scheduled[i - 1];
                let nu_b = scheduled[i];
                match (
                    network.activation_height(nu_a),
                    network.activation_height(nu_b),
                ) {
                    (Some(a), Some(b)) if a < b => (),
                    (Some(_), None) => (),
                    (None, None) => (),
                    _ => panic!(
                        "{} should not be before {} in UPGRADES_IN_ORDER on {:?}",
                        nu_a, nu_b, network
                    ),
                }
            }
        }
    }

    #[test]
    fn nu_is_active() {
        assert!(!MAIN_NETWORK.is_nu_active(NetworkUpgrade::Overwinter, BlockHeight(0)));
        assert!(!MAIN_NETWORK.is_nu_active(NetworkUpgrade::Overwinter, BlockHeight(347_499)));
        assert!(MAIN_NETWORK.is_nu_active(NetworkUpgrade::Overwinter, BlockHeight(347_500)));
    }

    #[test]
    fn branch_id_from_u32() {
        assert_eq!(BranchId::try_from(0), Ok(BranchId::Sprout));
        assert_eq!(BranchId::try_from(0x7719_0ad9), Ok(BranchId::Nu7));
        assert_eq!(u32::from(BranchId::Nu7), 0x7719_0ad9);
        assert!(BranchId::try_from(0x7719_0ad8).is_err());
        assert!(BranchId::try_from(1).is_err());
    }

    #[test]
    #[cfg(not(feature = "ycash"))]
    fn nu7_mainnet_activation_height() {
        assert_eq!(
            MAIN_NETWORK.activation_height(NetworkUpgrade::Nu7),
            Some(BlockHeight(3_543_405)),
        );
        assert!(!MAIN_NETWORK.is_nu_active(NetworkUpgrade::Nu7, BlockHeight(3_543_404)));
        assert!(MAIN_NETWORK.is_nu_active(NetworkUpgrade::Nu7, BlockHeight(3_543_405)));
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_543_404)),
            BranchId::Nu6_3,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_543_405)),
            BranchId::Nu7,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(u32::MAX)),
            BranchId::Nu7,
        );
        assert_eq!(
            BranchId::Nu6_3.height_bounds(&MAIN_NETWORK),
            Some((BlockHeight(3_428_143), Some(BlockHeight(3_543_405)))),
        );
        assert_eq!(
            BranchId::Nu7.height_bounds(&MAIN_NETWORK),
            Some((BlockHeight(3_543_405), None)),
        );
    }

    #[test]
    #[cfg(not(feature = "ycash"))]
    fn nu7_testnet_activation_height() {
        assert_eq!(
            TEST_NETWORK.activation_height(NetworkUpgrade::Nu7),
            Some(BlockHeight(4_465_026)),
        );
        assert!(!TEST_NETWORK.is_nu_active(NetworkUpgrade::Nu7, BlockHeight(4_465_025)));
        assert!(TEST_NETWORK.is_nu_active(NetworkUpgrade::Nu7, BlockHeight(4_465_026)));
        assert_eq!(
            BranchId::for_height(&TEST_NETWORK, BlockHeight(4_465_025)),
            BranchId::Nu6_3,
        );
        assert_eq!(
            BranchId::for_height(&TEST_NETWORK, BlockHeight(4_465_026)),
            BranchId::Nu7,
        );
        assert_eq!(
            BranchId::for_height(&TEST_NETWORK, BlockHeight(u32::MAX)),
            BranchId::Nu7,
        );
        assert_eq!(
            BranchId::Nu6_3.height_bounds(&TEST_NETWORK),
            Some((BlockHeight(4_134_000), Some(BlockHeight(4_465_026)))),
        );
        assert_eq!(
            BranchId::Nu7.height_bounds(&TEST_NETWORK),
            Some((BlockHeight(4_465_026), None)),
        );
    }

    #[test]
    fn orchard_protocol_revision() {
        use super::OrchardProtocolRevision;

        assert_eq!(BranchId::Canopy.orchard_protocol_revision(), None);
        assert_eq!(
            BranchId::Nu5.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::InsecureV1)
        );
        assert_eq!(
            BranchId::Nu6_1.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::InsecureV1)
        );
        assert_eq!(
            BranchId::Nu6_2.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V2)
        );
        assert_eq!(
            BranchId::Nu6_3.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V3)
        );
        assert_eq!(
            BranchId::Nu7.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V3)
        );
    }

    #[test]
    #[cfg(not(feature = "ycash"))]
    fn branch_id_for_height() {
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(0)),
            BranchId::Sprout,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(419_199)),
            BranchId::Overwinter,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(419_200)),
            BranchId::Sapling,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(903_000)),
            BranchId::Heartwood,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(1_046_400)),
            BranchId::Canopy,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(1_687_104)),
            BranchId::Nu5,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(2_726_399)),
            BranchId::Nu5,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(2_726_400)),
            BranchId::Nu6,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_146_400)),
            BranchId::Nu6_1,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_364_599)),
            BranchId::Nu6_1,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_364_600)),
            BranchId::Nu6_2,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_428_142)),
            BranchId::Nu6_2,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_428_143)),
            BranchId::Nu6_3,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_543_404)),
            BranchId::Nu6_3,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(3_543_405)),
            BranchId::Nu7,
        );
        assert_eq!(
            BranchId::for_height(&MAIN_NETWORK, BlockHeight(5_000_000)),
            BranchId::Nu7,
        );
    }

    /// The Ycash epoch is a Sapling-era (v4) epoch: Sprout and Sapling, no
    /// Orchard (`ycashd` `src/consensus/upgrades.cpp`, `UPGRADE_YCASH`).
    #[test]
    fn ycash_epoch_is_sapling_era() {
        assert!(BranchId::Ycash.has_sprout());
        assert!(BranchId::Ycash.has_sapling());
        assert!(!BranchId::Ycash.has_orchard());
        assert_eq!(BranchId::Ycash.orchard_protocol_revision(), None);
        assert!(BranchId::Ycash.sprout_uses_groth_proofs());
        assert_eq!(
            BranchId::Ycash.network_upgrade(),
            Some(NetworkUpgrade::Ycash)
        );
        assert_eq!(NetworkUpgrade::Ycash.branch_id(), BranchId::Ycash);
        assert_eq!(BranchId::try_from(0x374d_694f), Ok(BranchId::Ycash));
        assert_eq!(u32::from(BranchId::Ycash), 0x374d_694f);
    }

    /// In a Zcash build the Ycash row is inert: its ID parses, but no Zcash
    /// network schedules it, and Zcash's own IDs and epochs are unchanged.
    #[test]
    #[cfg(not(feature = "ycash"))]
    fn ycash_upgrade_is_inert_on_zcash() {
        for (id, branch) in [
            (0x2bb4_0e60, BranchId::Blossom),
            (0xf5b9_230b, BranchId::Heartwood),
            (0xe9ff_75a6, BranchId::Canopy),
            (0xc2d6_d0b4, BranchId::Nu5),
        ] {
            assert_eq!(BranchId::try_from(id), Ok(branch));
            assert_eq!(u32::from(branch), id);
        }
        for network in [Network::MainNetwork, Network::TestNetwork] {
            assert_eq!(network.activation_height(NetworkUpgrade::Ycash), None);
            assert_eq!(BranchId::Ycash.height_bounds(&network), None);
        }
        assert_eq!(
            BranchId::Sapling.height_bounds(&MAIN_NETWORK),
            Some((BlockHeight(419_200), Some(BlockHeight(653_600)))),
        );
        assert_eq!(super::ZIP212_GRACE_PERIOD, 32256);
    }

    /// The branch-ID table equals `ycashd`'s (`src/consensus/upgrades.cpp:23-80`
    /// at ycash6 040894344b): every row round-trips, and Zcash's own IDs for the
    /// upgrades Ycash renumbered are not recognised.
    #[test]
    #[cfg(feature = "ycash")]
    fn ycash_branch_ids_match_ycashd() {
        let table = [
            (
                0x5ba8_1b19,
                BranchId::Overwinter,
                NetworkUpgrade::Overwinter,
            ),
            (0x76b8_09bb, BranchId::Sapling, NetworkUpgrade::Sapling),
            (0x374d_694f, BranchId::Ycash, NetworkUpgrade::Ycash),
            (0x8e47_1bd6, BranchId::Blossom, NetworkUpgrade::Blossom),
            (0x6631_4da3, BranchId::Heartwood, NetworkUpgrade::Heartwood),
            (0x19bd_2d2f, BranchId::Canopy, NetworkUpgrade::Canopy),
            (0xf919_a198, BranchId::Nu5, NetworkUpgrade::Nu5),
            (0xc8e7_1055, BranchId::Nu6, NetworkUpgrade::Nu6),
            (0x4dec_4df0, BranchId::Nu6_1, NetworkUpgrade::Nu6_1),
            (0x5437_f330, BranchId::Nu6_2, NetworkUpgrade::Nu6_2),
        ];
        for (id, branch, nu) in table {
            assert_eq!(BranchId::try_from(id), Ok(branch), "{id:#010x}");
            assert_eq!(u32::from(branch), id);
            assert_eq!(nu.branch_id(), branch);
            assert_eq!(branch.network_upgrade(), Some(nu));
        }
        assert_eq!(BranchId::try_from(0), Ok(BranchId::Sprout));
        for zcash_id in [0x2bb4_0e60, 0xf5b9_230b, 0xe9ff_75a6, 0xc2d6_d0b4] {
            assert!(BranchId::try_from(zcash_id).is_err(), "{zcash_id:#010x}");
        }
        assert_eq!(super::ZIP212_GRACE_PERIOD, 3);
    }

    /// The activation heights equal `ycashd`'s (`src/chainparams.cpp`,
    /// `CMainParams` 122-138 and `CTestNetParams` 429-448, at ycash6 65cb4ae0f):
    /// every scheduled upgrade of both networks, and nothing after Canopy.
    /// The testnet rows are the re-forked testnet's (Blossom, Heartwood and
    /// Canopy at 510,250 / 510,252 / 510,254), not the old Ycash testnet's
    /// 661,610 / 661,622 / 661,634.
    #[test]
    #[cfg(feature = "ycash")]
    fn ycash_activation_heights_match_ycashd() {
        let table = [
            (
                Network::MainNetwork,
                [
                    (NetworkUpgrade::Overwinter, 347_500),
                    (NetworkUpgrade::Sapling, 419_200),
                    (NetworkUpgrade::Ycash, 570_000),
                    (NetworkUpgrade::Blossom, 1_100_000),
                    (NetworkUpgrade::Heartwood, 1_100_003),
                    (NetworkUpgrade::Canopy, 1_100_006),
                ],
            ),
            (
                Network::TestNetwork,
                [
                    (NetworkUpgrade::Overwinter, 207_500),
                    (NetworkUpgrade::Sapling, 280_000),
                    (NetworkUpgrade::Ycash, 510_248),
                    (NetworkUpgrade::Blossom, 510_250),
                    (NetworkUpgrade::Heartwood, 510_252),
                    (NetworkUpgrade::Canopy, 510_254),
                ],
            ),
        ];
        for (network, rows) in table {
            for (nu, height) in rows {
                assert_eq!(
                    network.activation_height(nu),
                    Some(BlockHeight(height)),
                    "{network:?} {nu:?}"
                );
            }
        }
        assert_ne!(
            TEST_NETWORK.activation_height(NetworkUpgrade::Blossom),
            Some(BlockHeight(661_610))
        );
    }

    /// Every height band of Ycash mainnet and testnet (`ycashd`
    /// `src/chainparams.cpp`); no upgrade after Canopy is scheduled.
    #[test]
    #[cfg(feature = "ycash")]
    fn ycash_branch_id_for_height() {
        assert_eq!(
            TEST_NETWORK.activation_height(NetworkUpgrade::Ycash),
            Some(BlockHeight(510_248))
        );
        let bands = [
            (
                Network::MainNetwork,
                [347_500, 419_200, 570_000, 1_100_000, 1_100_003, 1_100_006],
            ),
            (
                Network::TestNetwork,
                [207_500, 280_000, 510_248, 510_250, 510_252, 510_254],
            ),
        ];
        let branches = [
            BranchId::Overwinter,
            BranchId::Sapling,
            BranchId::Ycash,
            BranchId::Blossom,
            BranchId::Heartwood,
            BranchId::Canopy,
        ];
        for (network, heights) in bands {
            assert_eq!(
                BranchId::for_height(&network, BlockHeight(heights[0] - 1)),
                BranchId::Sprout
            );
            for (i, (h, branch)) in heights.iter().zip(branches).enumerate() {
                assert_eq!(BranchId::for_height(&network, BlockHeight(*h)), branch);
                assert_eq!(
                    branch.height_bounds(&network),
                    Some((BlockHeight(*h), heights.get(i + 1).map(|u| BlockHeight(*u)))),
                );
                if i > 0 {
                    assert_eq!(
                        BranchId::for_height(&network, BlockHeight(*h - 1)),
                        branches[i - 1]
                    );
                }
            }
            assert_eq!(
                BranchId::for_height(&network, BlockHeight(u32::MAX)),
                BranchId::Canopy
            );
            assert_eq!(
                network.activation_height(NetworkUpgrade::Ycash),
                Some(BlockHeight(heights[2]))
            );
            for nu in [
                NetworkUpgrade::Nu5,
                NetworkUpgrade::Nu6,
                NetworkUpgrade::Nu6_1,
                NetworkUpgrade::Nu6_2,
                NetworkUpgrade::Nu6_3,
                NetworkUpgrade::Nu7,
            ] {
                assert_eq!(network.activation_height(nu), None);
            }
        }
    }

    /// Vault: branch ID `0x6d5b7a31` round-trips in every build, the epoch is
    /// Sapling-era without Orchard, and no public network schedules it.
    #[test]
    fn vault_is_sapling_era_without_orchard() {
        assert_eq!(BranchId::try_from(0x6d5b_7a31), Ok(BranchId::Vault));
        assert_eq!(u32::from(BranchId::Vault), 0x6d5b_7a31);
        assert_eq!(NetworkUpgrade::Vault.branch_id(), BranchId::Vault);
        assert_eq!(
            BranchId::Vault.network_upgrade(),
            Some(NetworkUpgrade::Vault)
        );
        assert!(BranchId::Vault.has_sprout());
        assert!(BranchId::Vault.has_sapling());
        assert!(!BranchId::Vault.has_orchard());
        assert_eq!(BranchId::Vault.orchard_protocol_revision(), None);
        assert!(BranchId::Vault.sprout_uses_groth_proofs());
        for network in [Network::MainNetwork, Network::TestNetwork] {
            assert_eq!(network.activation_height(NetworkUpgrade::Vault), None);
            assert_eq!(BranchId::Vault.height_bounds(&network), None);
        }
    }

    /// K-1: Vault comes after Canopy and before NU5 in activation order (with
    /// only PQREADY between Canopy and Vault, and only Yugen between Vault and
    /// NU5, `yugen_is_ordered_after_vault`).
    #[test]
    fn vault_is_ordered_before_nu5() {
        let position = |nu| UPGRADES_IN_ORDER.iter().position(|x| *x == nu).unwrap();
        assert_eq!(
            position(NetworkUpgrade::PqReady),
            position(NetworkUpgrade::Canopy) + 1
        );
        assert_eq!(
            position(NetworkUpgrade::Vault),
            position(NetworkUpgrade::PqReady) + 1
        );
        assert!(position(NetworkUpgrade::Vault) < position(NetworkUpgrade::Nu5));
    }

    /// PQREADY: branch ID `0x50515231` ("PQR1") round-trips in every build, the
    /// epoch is Sapling-era without Orchard, and no public network schedules it.
    /// testnet-yb-slow's id stands for the same rules.
    #[test]
    fn pqready_is_sapling_era_without_orchard() {
        assert_eq!(BranchId::try_from(0x5051_5231), Ok(BranchId::PqReady));
        assert_eq!(u32::from(BranchId::PqReady), 0x5051_5231);
        assert_eq!(&u32::from(BranchId::PqReady).to_be_bytes(), b"PQR1");
        assert_eq!(NetworkUpgrade::PqReady.branch_id(), BranchId::PqReady);
        assert_eq!(
            BranchId::PqReady.network_upgrade(),
            Some(NetworkUpgrade::PqReady)
        );
        assert_eq!(BranchId::PqReady.rules(), BranchId::PqReady);
        assert_eq!(alloc::format!("{}", NetworkUpgrade::PqReady), "PqReady");
        assert!(BranchId::PqReady.has_sprout());
        assert!(BranchId::PqReady.has_sapling());
        assert!(!BranchId::PqReady.has_orchard());
        assert_eq!(BranchId::PqReady.orchard_protocol_revision(), None);
        assert!(BranchId::PqReady.sprout_uses_groth_proofs());
        for network in [Network::MainNetwork, Network::TestNetwork] {
            assert_eq!(network.activation_height(NetworkUpgrade::PqReady), None);
            assert_eq!(BranchId::PqReady.height_bounds(&network), None);
        }

        assert_eq!(BranchId::try_from(0xca64_035f), Ok(BranchId::SlowPqReady));
        assert_eq!(u32::from(BranchId::SlowPqReady), 0xca64_035f);
        assert_eq!(BranchId::SlowPqReady.rules(), BranchId::PqReady);
        assert_eq!(
            BranchId::SlowPqReady.network_upgrade(),
            Some(NetworkUpgrade::PqReady)
        );
        assert!(!BranchId::SlowPqReady.has_orchard());
    }

    /// A local network with PQREADY below Vault (by one block and by ten) and at
    /// Vault's height. At a shared height Vault's branch ID is the one in force
    /// and PQREADY has no epoch of its own.
    #[test]
    #[cfg(feature = "local-consensus")]
    fn local_pqready_epoch() {
        use crate::local_consensus::LocalNetwork;

        let network = |pqready: u32, vault: u32| LocalNetwork {
            overwinter: Some(BlockHeight(1)),
            sapling: Some(BlockHeight(1)),
            ycash: Some(BlockHeight(1)),
            blossom: Some(BlockHeight(1)),
            heartwood: Some(BlockHeight(1)),
            canopy: Some(BlockHeight(1)),
            pqready: Some(BlockHeight(pqready)),
            vault: Some(BlockHeight(vault)),
            yugen: None,
            nu5: None,
            nu6: None,
            nu6_1: None,
            nu6_2: None,
            nu6_3: None,
            nu7: None,
        };

        for gap in [1, 10] {
            let network = network(20, 20 + gap);
            assert_eq!(
                BranchId::for_height(&network, BlockHeight(19)),
                BranchId::Canopy
            );
            for height in 20..20 + gap {
                assert_eq!(
                    BranchId::for_height(&network, BlockHeight(height)),
                    BranchId::PqReady
                );
            }
            assert_eq!(
                BranchId::for_height(&network, BlockHeight(20 + gap)),
                BranchId::Vault
            );
            assert_eq!(
                BranchId::PqReady.height_bounds(&network),
                Some((BlockHeight(20), Some(BlockHeight(20 + gap))))
            );
            assert_eq!(
                BranchId::Vault.height_bounds(&network),
                Some((BlockHeight(20 + gap), None))
            );
        }

        let network = network(20, 20);
        assert_eq!(
            BranchId::for_height(&network, BlockHeight(19)),
            BranchId::Canopy
        );
        assert_eq!(
            BranchId::for_height(&network, BlockHeight(20)),
            BranchId::Vault
        );
        assert!(network.is_nu_active(NetworkUpgrade::PqReady, BlockHeight(20)));
        assert_eq!(BranchId::PqReady.height_bounds(&network), None);
        assert_eq!(
            BranchId::Vault.height_bounds(&network),
            Some((BlockHeight(20), None))
        );
    }

    /// A local network with Vault on a Canopy-era chain (the Ycash regtest
    /// shape), and with NU5 scheduled after Vault.
    #[test]
    #[cfg(feature = "local-consensus")]
    fn local_vault_epoch() {
        use crate::local_consensus::LocalNetwork;

        let mut network = LocalNetwork {
            overwinter: Some(BlockHeight(1)),
            sapling: Some(BlockHeight(1)),
            ycash: Some(BlockHeight(1)),
            blossom: Some(BlockHeight(1)),
            heartwood: Some(BlockHeight(1)),
            canopy: Some(BlockHeight(1)),
            pqready: None,
            vault: Some(BlockHeight(10)),
            yugen: None,
            nu5: None,
            nu6: None,
            nu6_1: None,
            nu6_2: None,
            nu6_3: None,
            nu7: None,
        };
        assert_eq!(
            BranchId::for_height(&network, BlockHeight(9)),
            BranchId::Canopy
        );
        assert_eq!(
            BranchId::for_height(&network, BlockHeight(10)),
            BranchId::Vault
        );
        assert_eq!(
            BranchId::Canopy.height_bounds(&network),
            Some((BlockHeight(1), Some(BlockHeight(10))))
        );
        assert_eq!(
            BranchId::Vault.height_bounds(&network),
            Some((BlockHeight(10), None))
        );
        network.nu5 = Some(BlockHeight(20));
        assert_eq!(
            BranchId::for_height(&network, BlockHeight(19)),
            BranchId::Vault
        );
        assert_eq!(
            BranchId::for_height(&network, BlockHeight(20)),
            BranchId::Nu5
        );
        assert_eq!(
            BranchId::Vault.height_bounds(&network),
            Some((BlockHeight(10), Some(BlockHeight(20))))
        );
    }

    /// Yugen: branch ID `0x59474e30` ("YGN0") round-trips in every build, the
    /// epoch is Sapling-era without Orchard, and no public network schedules it
    /// (ycash6 `src/consensus/upgrades.cpp`, librustzcash6 `057511f1`).
    #[test]
    fn yugen_is_sapling_era_without_orchard() {
        assert_eq!(BranchId::try_from(0x5947_4e30), Ok(BranchId::Yugen));
        assert_eq!(u32::from(BranchId::Yugen), 0x5947_4e30);
        assert_eq!(&u32::from(BranchId::Yugen).to_be_bytes(), b"YGN0");
        assert_eq!(
            &crate::constants::YUGEN_VERSION_GROUP_ID.to_be_bytes(),
            b"YGNG"
        );
        assert_eq!(NetworkUpgrade::Yugen.branch_id(), BranchId::Yugen);
        assert_eq!(
            BranchId::Yugen.network_upgrade(),
            Some(NetworkUpgrade::Yugen)
        );
        assert_eq!(BranchId::Yugen.rules(), BranchId::Yugen);
        assert_eq!(alloc::format!("{}", NetworkUpgrade::Yugen), "Yugen");
        assert!(BranchId::Yugen.has_sprout());
        assert!(BranchId::Yugen.has_sapling());
        assert!(!BranchId::Yugen.has_orchard());
        assert_eq!(BranchId::Yugen.orchard_protocol_revision(), None);
        assert!(BranchId::Yugen.sprout_uses_groth_proofs());
        for network in [Network::MainNetwork, Network::TestNetwork] {
            assert_eq!(network.activation_height(NetworkUpgrade::Yugen), None);
            assert_eq!(BranchId::Yugen.height_bounds(&network), None);
        }
    }

    /// Yugen comes right after Vault (ycash6 `UPGRADE_YUGEN` after
    /// `UPGRADE_VAULT`) and before NU5.
    #[test]
    fn yugen_is_ordered_after_vault() {
        let position = |nu| UPGRADES_IN_ORDER.iter().position(|x| *x == nu).unwrap();
        assert_eq!(
            position(NetworkUpgrade::Yugen),
            position(NetworkUpgrade::Vault) + 1
        );
        assert_eq!(
            position(NetworkUpgrade::Nu5),
            position(NetworkUpgrade::Yugen) + 1
        );
    }

    /// A local network with Vault and then Yugen on a Canopy-era chain (the
    /// ycash6 `yugen_activation.py` shape: Vault at 16, Yugen at 32).
    #[test]
    #[cfg(feature = "local-consensus")]
    fn local_yugen_epoch() {
        use crate::local_consensus::LocalNetwork;

        let network = LocalNetwork {
            overwinter: Some(BlockHeight(1)),
            sapling: Some(BlockHeight(1)),
            ycash: Some(BlockHeight(1)),
            blossom: Some(BlockHeight(1)),
            heartwood: Some(BlockHeight(1)),
            canopy: Some(BlockHeight(1)),
            pqready: None,
            vault: Some(BlockHeight(16)),
            yugen: Some(BlockHeight(32)),
            nu5: None,
            nu6: None,
            nu6_1: None,
            nu6_2: None,
            nu6_3: None,
            nu7: None,
        };
        assert_eq!(
            BranchId::for_height(&network, BlockHeight(31)),
            BranchId::Vault
        );
        assert_eq!(
            BranchId::for_height(&network, BlockHeight(32)),
            BranchId::Yugen
        );
        assert_eq!(
            BranchId::Vault.height_bounds(&network),
            Some((BlockHeight(16), Some(BlockHeight(32))))
        );
        assert_eq!(
            BranchId::Yugen.height_bounds(&network),
            Some((BlockHeight(32), None))
        );
    }
}
