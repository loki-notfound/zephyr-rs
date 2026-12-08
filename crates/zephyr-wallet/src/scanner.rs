//! View-only and spend-key output ownership scanning.

use std::collections::HashMap;

use zephyr_crypto::{
    add_secret_keys, decode_ecdh_v2, derivation_to_secret_key, derive_secret_key, derive_view_tag,
    generate_key_image, key_derivation, public_key_from_secret, spend_key_for_output,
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
    spend_key_lookup: HashMap<PublicKey, Option<(u32, u32)>>,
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
        let mut spend_key_lookup = HashMap::with_capacity(subaddress_indexes.len() + 1);
        spend_key_lookup.insert(spend_public, None);
        for (major, minor) in subaddress_indexes {
            let (spend, view) = subaddress_public_keys(&spend_public, &view_secret, *major, *minor);
            subaddresses.push(Subaddress {
                major: *major,
                minor: *minor,
                spend,
                view,
            });
            spend_key_lookup.insert(spend, Some((*major, *minor)));
        }
        Self {
            network,
            view_secret,
            spend_public,
            spend_secret,
            subaddresses,
            spend_key_lookup,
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

    /// Primary address spend and view public keys.
    #[must_use]
    pub fn primary_address(&self) -> zephyr_crypto::Address {
        zephyr_crypto::Address {
            network: self.network,
            kind: zephyr_crypto::AddressKind::Standard,
            spend: self.spend_public,
            view: public_key_from_secret(&self.view_secret),
            payment_id: None,
        }
    }

    /// Secret view key, for wallet persistence and `query_key`.
    #[must_use]
    pub const fn view_secret(&self) -> &SecretKey {
        &self.view_secret
    }

    /// Secret spend key, if this is not a view-only wallet.
    #[must_use]
    pub const fn spend_secret(&self) -> Option<&SecretKey> {
        self.spend_secret.as_ref()
    }

    /// True when no spend secret is held by this scanner.
    #[must_use]
    pub const fn is_view_only(&self) -> bool {
        self.spend_secret.is_none()
    }

    /// Try to claim one output. The view tag is checked first, then the
    /// derived spend key is looked up in the registered subaddress map.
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
        if let Some(additional) = tx.additional_tx_public_keys.get(output.index as usize) {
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

        let spend = spend_key_for_output(&derivation, output.index, &output.key)?;
        let Some(subaddress) = self.spend_key_lookup.get(&spend).copied() else {
            return Ok(None);
        };
        self.claim(tx, output, derivation, subaddress, height)
            .map(Some)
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

    /// Derive the one-time secret key needed to sign an owned output.
    pub fn output_secret_key(&self, output: &OwnedOutput) -> Result<SecretKey, WalletError> {
        let spend_secret = self
            .spend_secret
            .as_ref()
            .ok_or(WalletError::ViewOnlyWallet)?;
        let base = match output.subaddress {
            None => spend_secret.clone(),
            Some((major, minor)) => add_secret_keys(
                spend_secret,
                &subaddress_secret_key(&self.view_secret, major, minor),
            ),
        };
        Ok(derive_secret_key(
            &output.derivation,
            output.output_index,
            &base,
        ))
    }

    fn claim(
        &self,
        tx: &ScannableTransaction,
        output: &ScannableOutput,
        derivation: KeyDerivation,
        subaddress: Option<(u32, u32)>,
        height: u64,
    ) -> Result<OwnedOutput, WalletError> {
        let shared_secret = derivation_to_secret_key(&derivation, output.index);
        let decoded = output
            .rct_amount
            .map(|masked| decode_ecdh_v2(masked, &shared_secret));
        let amount = decoded.as_ref().map_or(output.amount, |value| value.amount);
        // Non-RingCT (coinbase) outputs commit as zeroCommit(amount) = G + aH,
        // so wallet2 stores `rct::identity()` as their mask.
        let mask = decoded.map_or_else(identity_mask, |value| value.mask);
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
            unlock_time: tx.unlock_time,
            global_output_index: 0,
            asset_output_index: 0,
            mask,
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

/// The scalar one, `rct::identity()` read as a mask.
fn identity_mask() -> SecretKey {
    let mut one = [0_u8; 32];
    one[0] = 1;
    SecretKey(one)
}
