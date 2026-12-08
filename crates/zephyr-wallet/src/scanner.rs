//! View-only and spend-key output ownership scanning.

use std::collections::HashMap;

use zephyr_crypto::pedersen::CommitmentOpening;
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
        let mut scanner = Self {
            network,
            view_secret,
            spend_public,
            spend_secret,
            subaddresses: Vec::with_capacity(subaddress_indexes.len()),
            spend_key_lookup: HashMap::with_capacity(subaddress_indexes.len() + 1),
        };
        scanner.spend_key_lookup.insert(spend_public, None);
        for (major, minor) in subaddress_indexes {
            // An invalid spend public key derives no subaddresses at all,
            // rather than "subaddresses" of the identity point.
            let _ = scanner.register_subaddress(*major, *minor);
        }
        scanner
    }

    /// Spend and view public keys of subaddress `(major, minor)`. Index
    /// `(0, 0)` is the primary address, as in `get_subaddress`.
    pub fn subaddress_keys(
        &self,
        major: u32,
        minor: u32,
    ) -> Result<(PublicKey, PublicKey), WalletError> {
        Ok(subaddress_public_keys(
            &self.spend_public,
            &self.view_secret,
            major,
            minor,
        )?)
    }

    /// Start scanning for subaddress `(major, minor)`. Registering one index
    /// costs one derivation, so growing the lookahead never rebuilds the
    /// whole table. Already registered indexes are left untouched.
    pub fn register_subaddress(&mut self, major: u32, minor: u32) -> Result<(), WalletError> {
        if (major, minor) == (0, 0) {
            return Ok(());
        }
        let (spend, view) = self.subaddress_keys(major, minor)?;
        if self.spend_key_lookup.contains_key(&spend) {
            return Ok(());
        }
        self.subaddresses.push(Subaddress {
            major,
            minor,
            spend,
            view,
        });
        self.spend_key_lookup.insert(spend, Some((major, minor)));
        Ok(())
    }

    /// True when `(major, minor)` is scanned for.
    #[must_use]
    pub fn has_subaddress(&self, major: u32, minor: u32) -> bool {
        (major, minor) == (0, 0)
            || self
                .subaddresses
                .iter()
                .any(|entry| (entry.major, entry.minor) == (major, minor))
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
    ///
    /// A transaction public key that is not a valid point cannot pay this
    /// wallet; like `wallet2` ("failed to generate key derivation, skipping")
    /// it is treated as a non-match, never as a scanning failure.
    pub fn scan_output(
        &self,
        tx: &ScannableTransaction,
        output: &ScannableOutput,
        height: u64,
    ) -> Result<Option<OwnedOutput>, WalletError> {
        if let Ok(derivation) = key_derivation(&tx.tx_public_key, &self.view_secret) {
            if let Some(found) = self.scan_with_derivation(tx, output, derivation, height)? {
                return Ok(Some(found));
            }
        }
        if let Some(additional) = tx.additional_tx_public_keys.get(output.index as usize) {
            if let Ok(derivation) = key_derivation(additional, &self.view_secret) {
                if let Some(found) = self.scan_with_derivation(tx, output, derivation, height)? {
                    return Ok(Some(found));
                }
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

        let Ok(spend) = spend_key_for_output(&derivation, output.index, &output.key) else {
            return Ok(None);
        };
        let Some(subaddress) = self.spend_key_lookup.get(&spend).copied() else {
            return Ok(None);
        };
        self.claim(tx, output, derivation, subaddress, height)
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

    /// Decode the amount of an owned output, following `wallet2::scan_output`
    /// and `decodeRctSimple`. `None` means the output must be ignored:
    ///
    /// * a RingCT amount is accepted only when its commitment opens,
    ///   `mask * G + amount * H == outPk[i]`; otherwise `decodeRctSimple`
    ///   throws "amount decoded incorrectly" and the output is skipped. The
    ///   ECDH field is chosen freely by the sender and is not bound by
    ///   consensus, so without this check anyone could fake a deposit of any
    ///   size against a commitment to one atomic unit;
    /// * a plaintext amount is trusted only for the miner transaction;
    /// * a zero amount is skipped ("Invalid output amount, skipping").
    fn decode_amount(
        tx: &ScannableTransaction,
        output: &ScannableOutput,
        derivation: &KeyDerivation,
    ) -> Option<(u64, SecretKey)> {
        let (amount, mask) = match output.rct_amount {
            Some(masked) => {
                let out_pk = output.out_pk?;
                let shared_secret = derivation_to_secret_key(derivation, output.index);
                let decoded = decode_ecdh_v2(masked, &shared_secret);
                let commitment =
                    CommitmentOpening::new(decoded.mask.clone(), decoded.amount).commitment();
                if commitment != out_pk {
                    return None;
                }
                (decoded.amount, decoded.mask)
            }
            // Miner outputs commit as zeroCommit(amount) = G + aH, so wallet2
            // stores `rct::identity()` as their mask.
            None if tx.coinbase => (output.amount, identity_mask()),
            None => return None,
        };
        (amount != 0).then_some((amount, mask))
    }

    fn claim(
        &self,
        tx: &ScannableTransaction,
        output: &ScannableOutput,
        derivation: KeyDerivation,
        subaddress: Option<(u32, u32)>,
        height: u64,
    ) -> Result<Option<OwnedOutput>, WalletError> {
        let Some((amount, mask)) = Self::decode_amount(tx, output, &derivation) else {
            return Ok(None);
        };
        let key_image = self.output_key_image(output, &derivation, subaddress)?;
        Ok(Some(OwnedOutput {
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
        }))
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
