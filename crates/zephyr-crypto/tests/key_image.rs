use zephyr_crypto::{
    add_secret_keys, derive_secret_key, from_hex, generate_key_image, subaddress_secret_key,
    to_hex, KeyDerivation, PublicKey, SecretKey,
};

const SPEND_SECRET: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0f";
const VIEW_SECRET: &str = "0f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
const DERIVATION: &str = "af97feb0ef4a995661e65cd2fe89fc1f53ead8b3bb95818da9c9c9070bd02cf9";

fn bytes32(value: &str) -> [u8; 32] {
    from_hex(value).unwrap().try_into().unwrap()
}

#[test]
fn reference_key_images_match() {
    let spend_secret = SecretKey(bytes32(SPEND_SECRET));
    let view_secret = SecretKey(bytes32(VIEW_SECRET));
    let derivation = KeyDerivation(bytes32(DERIVATION));
    let subaddress_secret =
        add_secret_keys(&spend_secret, &subaddress_secret_key(&view_secret, 0, 1));

    let cases = [
        (
            &spend_secret,
            0,
            "96f8439c70fb854d2290a0c5efd01b36da9931454d2fc5191f7bf39b260f6bf6",
            "53eb486fc6b7fe73bdceb0766ae60726393555336a4f4e8f8365b5ff01dcb493",
        ),
        (
            &spend_secret,
            1,
            "7947fae42e88c4f460d583daf619fff7ccebbda0921e21fc3b6476602622139a",
            "8f73a516b06a1280e2c2388fd568373a15dc1c0d3672abb89db20dac657d50f7",
        ),
        (
            &subaddress_secret,
            0,
            "2b4dd9591b8aa91005e5beeedc5fb31311b29de7635092f218bc71dfffc3ef2e",
            "cdf7667f9dcaaa8054f109e1d67cdf14757822344c60dc86235277fdaa061b1b",
        ),
        (
            &subaddress_secret,
            1,
            "2d30e9277baba871ec62b0d5b7c06574f1154ea7be00c10046160f2810e3a336",
            "52f5cb99cd36a20ec9d9fcee9e54d989349fc669496fde91d487c7bf0ddf254d",
        ),
    ];

    for (base, index, public, expected) in cases {
        let public = PublicKey(bytes32(public));
        let output_secret = derive_secret_key(&derivation, index, base);
        let image = generate_key_image(&public, &output_secret).unwrap();
        assert_eq!(to_hex(&image.0), expected, "key image at index {index}");
    }
}
