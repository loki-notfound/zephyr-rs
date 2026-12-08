use zephyr_crypto::{
    from_hex, subaddress_public_keys, to_hex, Address, AddressKind, PublicKey, SecretKey,
};
use zephyr_primitives::Network;

const SPEND_PUBLIC: &str = "f724bc5c6cfbb9d97602c300423a2f28641874513a035778a0c1778d833201e9";
const VIEW_PUBLIC: &str = "220939689edf1abd5bc1d031f73ecd6c993add66d6808870456afeb8e7eeb68d";
const ADDRESS: &str = "ZEPHYR3baXVGTeRXgtmtH813WZgwKt9jyEazzfP4BcA2QfrCpAVom6QJVx9UEgenLP9MjPeQczwaLJCf5FvEkv2hXvpYSAQuP1u4V";

fn key(hex: &str) -> PublicKey {
    PublicKey(from_hex(hex).unwrap().try_into().unwrap())
}

#[test]
fn reference_standard_address_roundtrips() {
    let address = Address {
        network: Network::Mainnet,
        kind: AddressKind::Standard,
        spend: key(SPEND_PUBLIC),
        view: key(VIEW_PUBLIC),
        payment_id: None,
    };
    assert_eq!(address.encode(), ADDRESS);

    let decoded = Address::decode(ADDRESS).unwrap();
    assert_eq!(decoded.network, Network::Mainnet);
    assert_eq!(decoded.kind, AddressKind::Standard);
    assert_eq!(decoded.spend, address.spend);
    assert_eq!(decoded.view, address.view);
    assert_eq!(decoded.payment_id, None);
}

#[test]
fn integrated_and_subaddress_prefixes_roundtrip() {
    for network in [Network::Mainnet, Network::Testnet, Network::Stagenet] {
        let subaddress = Address {
            network,
            kind: AddressKind::Subaddress,
            spend: key(SPEND_PUBLIC),
            view: key(VIEW_PUBLIC),
            payment_id: None,
        };
        let text = subaddress.encode();
        assert_eq!(Address::decode(&text).unwrap(), subaddress);

        let integrated = Address {
            network,
            kind: AddressKind::Integrated,
            spend: key(SPEND_PUBLIC),
            view: key(VIEW_PUBLIC),
            payment_id: Some([1, 2, 3, 4, 5, 6, 7, 8]),
        };
        let text = integrated.encode();
        assert_eq!(Address::decode(&text).unwrap(), integrated);
    }
}

#[test]
fn subaddress_secret_is_deterministic() {
    let spend = key(SPEND_PUBLIC);
    let view = SecretKey(
        from_hex("0f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let (d1, c1) = subaddress_public_keys(&spend, &view, 0, 1).unwrap();
    let (d2, c2) = subaddress_public_keys(&spend, &view, 0, 1).unwrap();
    assert_eq!(d1, d2);
    assert_eq!(c1, c2);
    let (d3, _) = subaddress_public_keys(&spend, &view, 0, 2).unwrap();
    assert_ne!(d1, d3);
    assert_eq!(to_hex(&d1.0).len(), 64);
}

#[test]
fn base58_rejects_bad_checksum() {
    let mut text = ADDRESS.to_owned();
    text.replace_range(60..61, "1");
    match Address::decode(&text) {
        Ok(_) => panic!("corrupted address decoded"),
        Err(zephyr_crypto::CryptoError::InvalidChecksum) => {}
        Err(zephyr_crypto::CryptoError::InvalidBase58) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
}
