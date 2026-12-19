//! Bitcoin PoCX (BTCX) chain parameters — the definition of one coin.
//!
//! Values were read from `bitcoin-pocx/bitcoin/src/kernel/chainparams.cpp`
//! (the `ENABLE_POCX` build). Do not edit without re-checking the source of
//! truth.
//!
//! Note: BTCX **regtest** shares Bitcoin regtest's network magic
//! (`fa bf b5 da`) and default port (18444); test setups must assign
//! explicit distinct ports.

use chain_params::{ChainParams, HeaderFormat, Network};

/// The stable coin id of Bitcoin PoCX.
pub const COIN_ID: &str = "btcx";

/// The registered BIP-32 coin type of the BTCX asset: `0x504F4358` = ASCII
/// "POCX" (matches the node's `POCX` assignment marker).
pub const COIN_BTCX: u32 = 0x504F_4358;

/// The BIP-32 coin type of the BTCX on-chain wallet on `network`.
///
/// Mainnet uses the registered per-asset coin type ([`COIN_BTCX`]); testnet
/// and regtest use the shared SLIP-44 testnet coin type (`1'`), matching
/// Bitcoin Core and the Phoenix wallet. The network params (tprv/tpub,
/// `tb1`/`bcrt1`) already keep the keys apart, so a bespoke per-asset testnet
/// coin type buys nothing and only breaks portability with Core-style
/// tooling.
///
/// Each `BTCX_*` constant carries this value in its `bip32_coin_type`.
pub const fn btcx_coin_type(network: Network) -> u32 {
    match network {
        Network::Mainnet => COIN_BTCX,
        Network::Testnet | Network::Regtest => 1,
    }
}

/// The BTCX parameters for `network`.
pub const fn params(network: Network) -> &'static ChainParams {
    match network {
        Network::Mainnet => &BTCX_MAINNET,
        Network::Testnet => &BTCX_TESTNET,
        Network::Regtest => &BTCX_REGTEST,
    }
}

pub const BTCX_MAINNET: ChainParams = ChainParams {
    coin_id: COIN_ID,
    network: Network::Mainnet,
    header_format: HeaderFormat::Pocx,
    magic: [0xa7, 0x3c, 0x91, 0x5e],
    default_p2p_port: 8338,
    p2pkh_prefix: 0x55,
    p2sh_prefix: 0x5a,
    wif_prefix: 0x80,
    bech32_hrp: "pocx",
    genesis_hash: "6ab422073e327d42a0e5dfaaa26564324ddb225e53c64da89283cd4e3dfb7ac6",
    target_spacing_secs: 120,
    min_feerate_sat_kvb: 100,
    bip32_coin_type: btcx_coin_type(Network::Mainnet),
    dust_floor_sat: 0,
};

pub const BTCX_TESTNET: ChainParams = ChainParams {
    coin_id: COIN_ID,
    network: Network::Testnet,
    header_format: HeaderFormat::Pocx,
    magic: [0x6d, 0xf2, 0x48, 0xb4],
    default_p2p_port: 18338,
    p2pkh_prefix: 0x7f,
    p2sh_prefix: 0x84,
    wif_prefix: 0xef,
    bech32_hrp: "tpocx",
    genesis_hash: "181c51a172fe20c203e463f6f203b7d9be388fa0f1282e507192f94d24a57e81",
    target_spacing_secs: 120,
    min_feerate_sat_kvb: 100,
    bip32_coin_type: btcx_coin_type(Network::Testnet),
    dust_floor_sat: 0,
};

pub const BTCX_REGTEST: ChainParams = ChainParams {
    coin_id: COIN_ID,
    network: Network::Regtest,
    header_format: HeaderFormat::Pocx,
    magic: [0xfa, 0xbf, 0xb5, 0xda],
    default_p2p_port: 18444,
    p2pkh_prefix: 0x6f,
    p2sh_prefix: 0xc4,
    wif_prefix: 0xef,
    bech32_hrp: "rpocx",
    genesis_hash: "2a98a52253aeff06093948b00568d380b7634621bc606403127973c9acbbfde0",
    target_spacing_secs: 120,
    min_feerate_sat_kvb: 100,
    bip32_coin_type: btcx_coin_type(Network::Regtest),
    dust_floor_sat: 0,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Raw regtest genesis header captured from the node
    /// (`getblockheader <hash> false`).
    const REGTEST_GENESIS_HDR: &str = "0100000000000000000000000000000000000000000000000000000000000000000000000be75d2dc2fe8764301873275063cf1a90dc8d1e2b0f5b824bcb5f3963f74ad5dae5494d00000000687c09c2b4c2392a47717f58c468698b998fef0eed2ec9c8f8736d42a1b8c26a88888888888808000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn regtest_genesis_header_hashes_to_the_declared_genesis() {
        let raw = hex::decode(REGTEST_GENESIS_HDR).unwrap();
        assert_eq!(
            BTCX_REGTEST.header_hash(&raw).unwrap(),
            BTCX_REGTEST.genesis_hash
        );
    }

    #[test]
    fn coin_type_is_network_aware() {
        // Mainnet keeps the registered per-asset coin type; test networks
        // use the shared SLIP-44 testnet coin type 1'.
        assert_eq!(btcx_coin_type(Network::Mainnet), COIN_BTCX);
        assert_eq!(btcx_coin_type(Network::Testnet), 1);
        assert_eq!(btcx_coin_type(Network::Regtest), 1);
        for network in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            let p = params(network);
            assert_eq!(p.network, network);
            assert_eq!(p.coin_id, COIN_ID);
            assert_eq!(p.bip32_coin_type, btcx_coin_type(network));
        }
    }
}
