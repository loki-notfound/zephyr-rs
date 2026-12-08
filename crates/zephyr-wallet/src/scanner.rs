//! View-only and spend-key output ownership scanning.

use zephyr_crypto::{
    add_secret_keys, decode_ecdh_v2, derivation_to_secret_key, derive_public_key,
    derive_secret_key, derive_view_tag, generate_key_image, key_derivation, public_key_from_secret,
    subaddress_public_keys, subaddress_secret_key, CryptoError, KeyDerivation, KeyImage, PublicKey,
    SecretKey,
};
use zephyr_primitives::Network;

use crate::transaction::{OwnedOutput, ScannableOutput, ScannableTransaction};
use crate::WalletError;

/// A registered subaddress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subaddress {
    /// Major account index.
    pub major: u32,
    /// Minor address index.
    pub minor: u32,
    /// Derived spend public key.
    pub spend: PublicKey,
    /// Derived view public key.
    pub view: PublicKey,
}

/// A multi-asset wallet view. The view-only constructor stores no spend secret
/// anywhere in memory. The spend constructor additionally enables key images.
#[derive(Debug, Clone)]
pub struct WalletScanner {
    network: Network,
    view_secret: SecretKey,
    spend_public: PublicKey,
    spend_secret: Option<SecretKey>,
    subaddresses: Vec<Subaddress>,
}

impl WalletScanner {
    /// Create a strict view-only scanner for the primary address and the
    /// requested subaddresses `(major, minor)`.
    pub fn new(
        network: Network,
        spend_public: PublicKey,
        view_secret: SecretKey,
        subaddress_indexes: &[(u32, u32)],
    ) -> Self {
        Self::build(network, spend_public, view_secret, None, subaddress_indexes)
    }

    /// Create a spend-key scanner, which can also compute key images for every
    /// owned output. The spend public key is derived from `spend_secret`.
    pub fn new_with_spend_key(
        network: Network,
        spend_secret: SecretKey,
        view_secret: SecretKey,
        subaddress_indexes: &[(u32, u32)],
    ) -> Self {
        let spend_public = public_key_from_secret(&spend_secret);
        Self::build(
            network,
            spend_public,
            view_secret,
            Some(spend_secret),
            subaddress_indexes,
        )
    }

    fn build(
        network: Network,
        spend_public: PublicKey,
        view_secret: SecretKey,
        spend_secret: Option<SecretKey>,
        subaddress_indexes: &[(u32, u32)],
    ) -> Self {
        let mut subaddresses = Vec::with_capacity(subaddress_indexes.len());
        for (major, minor) in subaddress_indexes {
            let (spend, view) = subaddress_public_keys(&spend_public, &view_secret, *major, *minor);
            subaddresses.push(Subaddress {
                major: *major,
                minor: *minor,
                spend,
                view,
            });
        }
        Self {
            network,
            view_secret,
            spend_public,
            spend_secret,
            subaddresses,
        }
    }

    /// Network this scanner operates on.
    #[must_use]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Registered subaddresses.
    #[must_use]
    pub fn subaddresses(&self) -> &[Subaddress] {
        &self.subaddresses
    }

    /// Primary spend public key.
    #[must_use]
    pub const fn spend_public(&self) -> PublicKey {
        self.spend_public
    }

    /// True when no spend secret is held by this scanner.
    #[must_use]
    pub const fn is_view_only(&self) -> bool {
        self.spend_secret.is_none()
    }

    /// Try to claim one output. The view tag is checked first, then the
    /// derived one-time key. RingCT v2 amounts are decrypted only after the
    /// output is known to belong to this wallet.
    pub fn scan_output(
        &self,
        tx: &ScannableTransaction,
        output: &ScannableOutput,
        height: u64,
    ) -> Result<Option<OwnedOutput>, WalletError> {
        let derivation = key_derivation(&tx.tx_public_key, &self.view_secret)?;
        if let Some(found) = self.scan_with_derivation(tx, output, derivation, height)? {
            return Ok(Some(found));
        }
        for additional in &tx.additional_tx_public_keys {
            let derivation = key_derivation(additional, &self.view_secret)?;
            if let Some(found) = self.scan_with_derivation(tx, output, derivation, height)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn scan_with_derivation(
        &self,
        tx: &ScannableTransaction,
        output: &ScannableOutput,
        derivation: KeyDerivation,
        height: u64,
    ) -> Result<Option<OwnedOutput>, WalletError> {
        let expected_tag = derive_view_tag(&derivation, output.index);
        if expected_tag != output.view_tag {
            return Ok(None);
        }

        if derive_public_key(&derivation, output.index, &self.spend_public)? == output.key {
            return self.claim(tx, output, derivation, None, height).map(Some);
        }

        for subaddress in &self.subaddresses {
            if derive_public_key(&derivation, output.index, &subaddress.spend)? == output.key {
                return self
                    .claim(
                        tx,
                        output,
                        derivation,
                        Some((subaddress.major, subaddress.minor)),
                        height,
                    )
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// Scan every output in a transaction.
    pub fn scan_transaction(
        &self,
        tx: &ScannableTransaction,
        height: u64,
    ) -> Result<Vec<OwnedOutput>, WalletError> {
        let mut owned = Vec::new();
        for output in &tx.outputs {
            if let Some(found) = self.scan_output(tx, output, height)? {
                owned.push(found);
            }
        }
        Ok(owned)
    }

    fn claim(
        &self,
        tx: &ScannableTransaction,
        output: &ScannableOutput,
        derivation: KeyDerivation,
        subaddress: Option<(u32, u32)>,
        height: u64,
    ) -> Result<OwnedOutput, WalletError> {
        let amount = match output.rct_amount {
            Some(masked) => {
                decode_ecdh_v2(masked, &derivation_to_secret_key(&derivation, output.index)).amount
            }
            None => output.amount,
        };
        let key_image = self.output_key_image(output, &derivation, subaddress)?;
        Ok(OwnedOutput {
            tx_hash: tx.hash,
            output_index: output.index,
            asset: output.asset,
            amount,
            public_key: output.key,
            derivation,
            subaddress,
            height,
            key_image,
            coinbase: tx.coinbase,
        })
    }

    fn output_key_image(
        &self,
        output: &ScannableOutput,
        derivation: &KeyDerivation,
        subaddress: Option<(u32, u32)>,
    ) -> Result<Option<KeyImage>, CryptoError> {
        let Some(spend_secret) = &self.spend_secret else {
            return Ok(None);
        };
        let base = match subaddress {
            None => spend_secret.clone(),
            Some((major, minor)) => add_secret_keys(
                spend_secret,
                &subaddress_secret_key(&self.view_secret, major, minor),
            ),
        };
        let output_secret = derive_secret_key(derivation, output.index, &base);
        generate_key_image(&output.key, &output_secret).map(Some)
    }
}
