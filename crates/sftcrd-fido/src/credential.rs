//! FIDO2 credential model, shared WebAuthn CBOR entities, discoverable store,
//! non-resident wrapping, and `authenticatorData`.

use aes::Aes256;
use cipher::block_padding::Pkcs7;
use cipher::{BlockModeDecrypt as _, BlockModeEncrypt as _, KeyIvInit as _};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use sftcrd_key::{EcdsaFormat, RsaSignMode, SlotKey};
use sha2::{Digest as _, Sha256, Sha384};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::cbor;
use crate::cose::{CoseAlg, CoseKey};
use crate::fido::Aaguid;
use crate::pin::hmac_sha256;
use crate::status::{CtapResult, CtapStatus};

const WRAP_VERSION: u8 = 0x01;
const WRAP_IV_LEN: usize = 16;
const WRAP_TAG_LEN: usize = 32;
const WRAP_ENC_DOMAIN: &[u8] = b"sftcrd-fido-wrap-enc-v1";
const WRAP_MAC_DOMAIN: &[u8] = b"sftcrd-fido-wrap-mac-v1";

const ALG_TAG_ES256: u8 = 1;
const ALG_TAG_EDDSA: u8 = 2;
const ALG_TAG_ES384: u8 = 3;
const ALG_TAG_RS256: u8 = 4;

/// DER-encoded `DigestInfo` prefix for SHA-256 (RFC 8017 Section 9.2 Notes 1).
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Opaque FIDO2 credential identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct CredentialId(#[serde(with = "serde_bytes")] Vec<u8>);

impl CredentialId {
    /// Wrap raw bytes as a [`CredentialId`].
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Generate a fresh random 32-byte credential ID for a discoverable credential.
    fn generate_random() -> Self {
        let mut bytes = vec![0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Borrow the raw credential ID bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// SHA-256 hash of a Relying Party identifier (`rpId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RpIdHash([u8; 32]);

impl RpIdHash {
    /// Compute `SHA-256(rp_id)` per WebAuthn / CTAP2.
    pub(crate) fn from_rp_id(rp_id: &str) -> Self {
        Self(Sha256::digest(rp_id.as_bytes()).into())
    }

    /// Construct from 32 raw hash bytes.
    pub(crate) const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32-byte hash.
    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// CTAP 2.1 `credProtect` policy level (Section 12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize_repr, Deserialize_repr)]
#[repr(u8)]
pub(crate) enum CredProtect {
    /// `userVerificationOptional` (`1`).
    Optional = 1,
    /// `userVerificationOptionalWithCredentialIDList` (`2`).
    OptionalWithCredentialIdList = 2,
    /// `userVerificationRequired` (`3`).
    Required = 3,
}

impl CredProtect {
    /// Parse a wire `credProtect` integer (`1`, `2`, or `3`).
    pub(crate) fn from_u8(value: u8) -> CtapResult<Self> {
        match value {
            1 => Ok(Self::Optional),
            2 => Ok(Self::OptionalWithCredentialIdList),
            3 => Ok(Self::Required),
            _ => Err(CtapStatus::InvalidParameter),
        }
    }

    /// Return the wire integer value (`1`, `2`, or `3`).
    pub(crate) const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Return whether a credential with this policy may be returned in `GetAssertion`.
    pub(crate) const fn allows_assertion(self, has_allow_list: bool, uv_performed: bool) -> bool {
        match self {
            Self::Optional => true,
            Self::OptionalWithCredentialIdList => has_allow_list || uv_performed,
            Self::Required => uv_performed,
        }
    }
}

/// WebAuthn `PublicKeyCredentialRpEntity` CBOR wire representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RpEntity {
    pub(crate) id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
}

/// WebAuthn `PublicKeyCredentialUserEntity` CBOR wire representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UserEntity {
    #[serde(with = "serde_bytes")]
    pub(crate) id: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(rename = "displayName", skip_serializing_if = "Option::is_none")]
    pub(crate) display_name: Option<String>,
}

/// WebAuthn `PublicKeyCredentialDescriptor` CBOR wire representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PublicKeyCredentialDescriptor {
    #[serde(rename = "type")]
    pub(crate) cred_type: String,
    pub(crate) id: CredentialId,
}

/// WebAuthn `PublicKeyCredentialParameters` CBOR wire representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PublicKeyCredentialParameters {
    #[serde(rename = "type")]
    pub(crate) cred_type: String,
    pub(crate) alg: i32,
}

/// `authenticatorData` flags byte (WebAuthn Section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct AuthDataFlags(u8);

impl AuthDataFlags {
    const UP: u8 = 0x01;
    const UV: u8 = 0x04;
    const AT: u8 = 0x40;
    const ED: u8 = 0x80;

    /// Empty flags byte (`0x00`).
    pub(crate) const fn new() -> Self {
        Self(0)
    }

    /// Set the User Present (`UP`) bit.
    pub(crate) const fn with_up(self, up: bool) -> Self {
        if up { Self(self.0 | Self::UP) } else { self }
    }

    /// Set the User Verified (`UV`) bit.
    pub(crate) const fn with_uv(self, uv: bool) -> Self {
        if uv { Self(self.0 | Self::UV) } else { self }
    }

    /// Set the Attested Credential Data (`AT`) bit.
    pub(crate) const fn with_at(self, at: bool) -> Self {
        if at { Self(self.0 | Self::AT) } else { self }
    }

    /// Set the Extension Data (`ED`) bit.
    pub(crate) const fn with_ed(self, ed: bool) -> Self {
        if ed { Self(self.0 | Self::ED) } else { self }
    }

    /// Return the encoded flags byte.
    pub(crate) const fn bits(self) -> u8 {
        self.0
    }
}

/// Core FIDO2 credential material shared by resident and non-resident credentials.
pub(crate) struct Credential {
    id: CredentialId,
    key: SlotKey,
    cose_alg: CoseAlg,
    cred_protect: CredProtect,
    hmac_secret_key: Option<Zeroizing<[u8; 32]>>,
}

impl Credential {
    /// Construct a credential with an explicit [`CredentialId`] (for resident/discoverable storage).
    const fn new(
        id: CredentialId,
        key: SlotKey,
        cose_alg: CoseAlg,
        cred_protect: CredProtect,
        hmac_secret_key: Option<Zeroizing<[u8; 32]>>,
    ) -> Self {
        Self {
            id,
            key,
            cose_alg,
            cred_protect,
            hmac_secret_key,
        }
    }

    /// Generate a fresh key for `cose_alg`, encrypt and authenticate it into an opaque wrapped
    /// [`CredentialId`], and return the resulting [`Credential`].
    pub(crate) fn new_wrapped(
        wrapping_secret: &[u8; 32],
        rp_id_hash: RpIdHash,
        cose_alg: CoseAlg,
        cred_protect: CredProtect,
        hmac_secret_key: Option<Zeroizing<[u8; 32]>>,
    ) -> CtapResult<Self> {
        let key = SlotKey::generate(cose_alg.to_key_alg()).map_err(|_| CtapStatus::Other)?;

        // Encrypt and authenticate into an opaque wrapped CredentialId.
        // Format: `version(1) || iv(16) || aes256_cbc_pkcs7(plaintext) || hmac_sha256_tag(32)`.
        let mut plaintext = Zeroizing::new(Vec::with_capacity(128));
        plaintext.extend_from_slice(rp_id_hash.as_bytes());
        plaintext.push(alg_to_tag(cose_alg)?);
        plaintext.push(cred_protect.as_u8());

        if let Some(secret) = hmac_secret_key.as_deref() {
            plaintext.push(1);
            plaintext.extend_from_slice(secret);
        } else {
            plaintext.push(0);
        }

        serialize_private_key(&key, cose_alg, &mut plaintext)?;

        let (enc_key, mac_key) = derive_wrap_keys(wrapping_secret);
        let mut iv = [0u8; WRAP_IV_LEN];
        rand::rng().fill_bytes(&mut iv);

        let ciphertext = cbc::Encryptor::<Aes256>::new((&*enc_key).into(), (&iv).into())
            .encrypt_padded_vec::<Pkcs7>(&plaintext);

        let mut blob = Vec::with_capacity(1 + WRAP_IV_LEN + ciphertext.len() + WRAP_TAG_LEN);
        blob.push(WRAP_VERSION);
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&ciphertext);
        let tag = hmac_sha256(mac_key.as_ref(), &blob);
        blob.extend_from_slice(&tag);

        Ok(Self {
            id: CredentialId::new(blob),
            key,
            cose_alg,
            cred_protect,
            hmac_secret_key,
        })
    }

    /// Encode this credential's public key as a [`CoseKey`].
    pub(crate) fn cose_key(&self) -> CtapResult<CoseKey> {
        CoseKey::from_slot_key_with_alg(&self.key, self.cose_alg)
    }

    /// Borrow this credential's [`CredentialId`].
    pub(crate) const fn id(&self) -> &CredentialId {
        &self.id
    }

    /// Consume this credential and return its [`CredentialId`].
    pub(crate) fn into_id(self) -> CredentialId {
        self.id
    }

    /// Return this credential's [`CredProtect`] policy level.
    pub(crate) const fn cred_protect(&self) -> CredProtect {
        self.cred_protect
    }

    /// Borrow this credential's optional `hmac-secret` key.
    pub(crate) fn hmac_secret_key(&self) -> Option<&[u8; 32]> {
        self.hmac_secret_key.as_deref()
    }

    /// Sign `auth_data || client_data_hash` according to WebAuthn / CTAP2 rules:
    ///
    /// - ES256: SHA-256 + ECDSA P-256 ASN.1 DER
    /// - ES384: SHA-384 + ECDSA P-384 ASN.1 DER
    /// - `EdDSA`: pure Ed25519 over the unhashed message
    /// - RS256: SHA-256 `DigestInfo` + RSASSA-PKCS1-v1_5
    pub(crate) fn sign(&self, auth_data: &[u8], client_data_hash: &[u8]) -> CtapResult<Vec<u8>> {
        let message = [auth_data, client_data_hash].concat();

        match self.cose_alg {
            CoseAlg::Es256 => {
                let digest = Sha256::digest(&message);
                self.key
                    .sign(&digest, RsaSignMode::Pkcs1v15, EcdsaFormat::Der)
                    .map_err(|_| CtapStatus::Other)
            }
            CoseAlg::Es384 => {
                let digest = Sha384::digest(&message);
                self.key
                    .sign(&digest, RsaSignMode::Pkcs1v15, EcdsaFormat::Der)
                    .map_err(|_| CtapStatus::Other)
            }
            CoseAlg::EdDsa => self
                .key
                .sign(&message, RsaSignMode::Pkcs1v15, EcdsaFormat::Der)
                .map_err(|_| CtapStatus::Other),
            CoseAlg::Rs256 => {
                let digest = Sha256::digest(&message);
                let digest_info = [&SHA256_DIGEST_INFO_PREFIX, digest.as_slice()].concat();
                self.key
                    .sign(&digest_info, RsaSignMode::Pkcs1v15, EcdsaFormat::Der)
                    .map_err(|_| CtapStatus::Other)
            }
            CoseAlg::EcdhEsHkdf256 => Err(CtapStatus::UnsupportedAlgorithm),
        }
    }

    /// Authenticate, decrypt, and verify `expected_rp_id_hash` for a wrapped non-resident credential.
    ///
    /// Returns `None` if the blob was not created by this authenticator, was tampered with,
    /// or belongs to a different Relying Party.
    pub(crate) fn from_wrapped(
        wrapping_secret: &[u8; 32],
        cred_id: &[u8],
        expected_rp_id_hash: RpIdHash,
    ) -> Option<Self> {
        let min_len = 1 + WRAP_IV_LEN + 16 + WRAP_TAG_LEN;
        if cred_id.len() < min_len || cred_id[0] != WRAP_VERSION {
            return None;
        }

        let (body, tag) = cred_id.split_at(cred_id.len() - WRAP_TAG_LEN);
        let (enc_key, mac_key) = derive_wrap_keys(wrapping_secret);
        let expected_tag = hmac_sha256(mac_key.as_ref(), body);
        if !bool::from(expected_tag.as_slice().ct_eq(tag)) {
            return None;
        }

        let iv: &[u8; WRAP_IV_LEN] = body[1..=WRAP_IV_LEN].try_into().ok()?;
        let ciphertext = &body[1 + WRAP_IV_LEN..];
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
            return None;
        }

        let plaintext = Zeroizing::new(
            cbc::Decryptor::<Aes256>::new((&*enc_key).into(), iv.into())
                .decrypt_padded_vec::<Pkcs7>(ciphertext)
                .ok()?,
        );

        if plaintext.len() < 35 {
            return None;
        }

        let rp_hash_bytes: [u8; 32] = plaintext[..32].try_into().ok()?;
        if RpIdHash::from_bytes(rp_hash_bytes) != expected_rp_id_hash {
            return None;
        }

        let cose_alg = tag_to_alg(plaintext[32])?;
        let cred_protect = CredProtect::from_u8(plaintext[33]).ok()?;
        let has_hmac = plaintext[34];
        let mut cursor = 35;

        let hmac_secret_key = match has_hmac {
            0 => None,
            1 => {
                if plaintext.len() < cursor + 32 {
                    return None;
                }
                let mut key_bytes = Zeroizing::new([0u8; 32]);
                key_bytes.copy_from_slice(&plaintext[cursor..cursor + 32]);
                cursor += 32;
                Some(key_bytes)
            }
            _ => return None,
        };

        let key = deserialize_private_key(cose_alg, &plaintext[cursor..])?;

        Some(Credential {
            id: CredentialId::new(cred_id.to_vec()),
            key,
            cose_alg,
            cred_protect,
            hmac_secret_key,
        })
    }
}

/// Stored discoverable (resident) FIDO2 credential.
///
/// Constructed exclusively by [`CredentialStore::store_discoverable`].
pub(crate) struct StoredCredential {
    credential: Credential,
    rp_id: String,
    rp_name: Option<String>,
    user_id: Vec<u8>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    sign_count: u32,
    creation_order: u64,
}

impl StoredCredential {
    /// Borrow the underlying [`Credential`].
    pub(crate) const fn credential(&self) -> &Credential {
        &self.credential
    }

    /// Borrow this credential's Relying Party identifier.
    pub(crate) fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Build the [`RpEntity`] describing this credential's Relying Party.
    pub(crate) fn rp_entity(&self) -> RpEntity {
        RpEntity {
            id: self.rp_id.clone(),
            name: self.rp_name.clone(),
        }
    }

    /// Return the monotonic creation sequence number (higher is newer).
    pub(crate) const fn creation_order(&self) -> u64 {
        self.creation_order
    }

    /// Increment and return this credential's signature counter.
    pub(crate) const fn increment_sign_count(&mut self) -> u32 {
        self.sign_count = self.sign_count.saturating_add(1);
        self.sign_count
    }

    /// Update `user_name` and `user_display_name`, verifying `user.id` matches the stored user handle.
    pub(crate) fn update_user(&mut self, user: UserEntity) -> CtapResult<()> {
        if self.user_id != user.id {
            return Err(CtapStatus::InvalidParameter);
        }
        self.user_name = user.name;
        self.user_display_name = user.display_name;
        Ok(())
    }

    /// Build a [`UserEntity`] for assertion responses, redacting `name`/`displayName` unless UV succeeded.
    pub(crate) fn user_entity(&self, uv_performed: bool) -> UserEntity {
        UserEntity {
            id: self.user_id.clone(),
            name: uv_performed.then(|| self.user_name.clone()).flatten(),
            display_name: uv_performed
                .then(|| self.user_display_name.clone())
                .flatten(),
        }
    }
}

/// In-memory store for discoverable (resident) FIDO2 credentials and global counter.
pub(crate) struct CredentialStore {
    discoverable: Vec<StoredCredential>,
    max_discoverable: u32,
    next_creation_order: u64,
    global_sign_count: u32,
}

impl CredentialStore {
    /// Create an empty store with capacity `max_discoverable`.
    pub(crate) const fn new(max_discoverable: u32) -> Self {
        Self {
            discoverable: Vec::new(),
            max_discoverable,
            next_creation_order: 1,
            global_sign_count: 0,
        }
    }

    /// Remove all discoverable credentials and reset counters (called on `Reset`).
    pub(crate) fn clear(&mut self) {
        self.discoverable.clear();
        self.next_creation_order = 1;
        self.global_sign_count = 0;
    }

    /// Return the current number of stored discoverable credentials.
    pub(crate) fn discoverable_count(&self) -> u32 {
        u32::try_from(self.discoverable.len()).unwrap_or(u32::MAX)
    }

    /// Return the remaining number of discoverable credential slots.
    pub(crate) fn remaining_discoverable(&self) -> u32 {
        self.max_discoverable
            .saturating_sub(self.discoverable_count())
    }

    /// Borrow all stored discoverable credentials.
    pub(crate) fn discoverable_credentials(&self) -> &[StoredCredential] {
        &self.discoverable
    }

    /// Delete a discoverable credential by its credential ID, returning `true` if found.
    pub(crate) fn delete_discoverable_by_id(&mut self, cred_id: &[u8]) -> bool {
        if let Some(pos) = self
            .discoverable
            .iter()
            .position(|c| c.credential.id.as_bytes() == cred_id)
        {
            self.discoverable.remove(pos);
            true
        } else {
            false
        }
    }

    /// Mutably borrow a discoverable credential by its credential ID.
    pub(crate) fn find_discoverable_by_id_mut(
        &mut self,
        cred_id: &[u8],
    ) -> Option<&mut StoredCredential> {
        self.discoverable
            .iter_mut()
            .find(|c| c.credential.id.as_bytes() == cred_id)
    }

    /// Allocate the next monotonic creation sequence number.
    const fn next_creation_order(&mut self) -> u64 {
        let order = self.next_creation_order;
        self.next_creation_order = self.next_creation_order.saturating_add(1);
        order
    }

    /// Increment and return the global signature counter (used for non-resident credentials).
    pub(crate) const fn next_global_sign_count(&mut self) -> u32 {
        self.global_sign_count = self.global_sign_count.saturating_add(1);
        self.global_sign_count
    }

    /// Check whether storing a discoverable credential for `(rp_id, user_id)` has capacity.
    ///
    /// Overwriting an existing `(rp_id, user_id)` credential always succeeds even when full.
    pub(crate) fn ensure_capacity(&self, rp_id: &str, user_id: &[u8]) -> CtapResult<()> {
        let exists = self
            .discoverable
            .iter()
            .any(|c| c.rp_id == rp_id && c.user_id == user_id);
        if !exists && self.discoverable.len() >= self.max_discoverable as usize {
            return Err(CtapStatus::KeyStoreFull);
        }
        Ok(())
    }

    /// Generate a fresh key for `cose_alg` and store a new discoverable credential keyed by
    /// `(rp.id, user.id)` with a freshly generated [`CredentialId`].
    pub(crate) fn new_credential(
        &mut self,
        rp: RpEntity,
        user: UserEntity,
        cose_alg: CoseAlg,
        cred_protect: CredProtect,
        hmac_secret_key: Option<Zeroizing<[u8; 32]>>,
    ) -> CtapResult<&StoredCredential> {
        let key = SlotKey::generate(cose_alg.to_key_alg()).map_err(|_| CtapStatus::Other)?;
        self.insert_discoverable(
            CredentialId::generate_random(),
            rp,
            user,
            key,
            cose_alg,
            cred_protect,
            hmac_secret_key,
        )
    }

    /// Create and store a new discoverable credential keyed by `(rp.id, user.id)`
    /// with an optional caller-supplied raw credential ID (randomly generated when `None`).
    pub(crate) fn new_credential_with_id(
        &mut self,
        id: Option<Vec<u8>>,
        rp: RpEntity,
        user: UserEntity,
        key: SlotKey,
        cose_alg: CoseAlg,
        cred_protect: CredProtect,
    ) -> CtapResult<&StoredCredential> {
        let cred_id = id.map_or_else(CredentialId::generate_random, CredentialId::new);
        self.insert_discoverable(cred_id, rp, user, key, cose_alg, cred_protect, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_discoverable(
        &mut self,
        id: CredentialId,
        rp: RpEntity,
        user: UserEntity,
        key: SlotKey,
        cose_alg: CoseAlg,
        cred_protect: CredProtect,
        hmac_secret_key: Option<Zeroizing<[u8; 32]>>,
    ) -> CtapResult<&StoredCredential> {
        let existing_pos = self
            .discoverable
            .iter()
            .position(|c| c.rp_id == rp.id && c.user_id == user.id);
        if existing_pos.is_none() && self.discoverable.len() >= self.max_discoverable as usize {
            return Err(CtapStatus::KeyStoreFull);
        }
        let stored = StoredCredential {
            credential: Credential::new(id, key, cose_alg, cred_protect, hmac_secret_key),
            rp_id: rp.id,
            rp_name: rp.name,
            user_id: user.id,
            user_name: user.name,
            user_display_name: user.display_name,
            sign_count: 0,
            creation_order: self.next_creation_order(),
        };
        let idx = if let Some(pos) = existing_pos {
            self.discoverable[pos] = stored;
            pos
        } else {
            self.discoverable.push(stored);
            self.discoverable.len() - 1
        };
        Ok(&self.discoverable[idx])
    }

    /// Find the index of a discoverable credential matching `rp_id` and `cred_id`.
    pub(crate) fn find_discoverable_by_id(&self, rp_id: &str, cred_id: &[u8]) -> Option<usize> {
        self.discoverable
            .iter()
            .position(|c| c.rp_id == rp_id && c.credential.id.as_bytes() == cred_id)
    }

    /// Return indices of all discoverable credentials for `rp_id`, ordered most-recently-created first.
    pub(crate) fn find_discoverable_for_rp(&self, rp_id: &str) -> Vec<usize> {
        let mut indices: Vec<usize> = self
            .discoverable
            .iter()
            .enumerate()
            .filter_map(|(idx, c)| (c.rp_id == rp_id).then_some(idx))
            .collect();
        indices.sort_by(|&a, &b| {
            self.discoverable[b]
                .creation_order
                .cmp(&self.discoverable[a].creation_order)
        });
        indices
    }

    /// Borrow a discoverable credential by index.
    pub(crate) fn get(&self, index: usize) -> Option<&StoredCredential> {
        self.discoverable.get(index)
    }

    /// Mutably borrow a discoverable credential by index.
    pub(crate) fn get_mut(&mut self, index: usize) -> Option<&mut StoredCredential> {
        self.discoverable.get_mut(index)
    }
}

/// Optional `attestedCredentialData` embedded in `authenticatorData` during `MakeCredential`.
pub(crate) struct AttestedCredentialData<'a> {
    pub(crate) aaguid: Aaguid,
    pub(crate) credential_id: &'a CredentialId,
    pub(crate) cose_key: &'a CoseKey,
}

/// Construct binary `authenticatorData` (`rpIdHash || flags || signCount || [attested] || [extensions]`).
pub(crate) fn build_auth_data<E: Serialize>(
    rp_id_hash: RpIdHash,
    flags: AuthDataFlags,
    sign_count: u32,
    attested: Option<AttestedCredentialData<'_>>,
    extensions: Option<&E>,
) -> CtapResult<Vec<u8>> {
    let flags = flags
        .with_at(attested.is_some())
        .with_ed(extensions.is_some());

    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(rp_id_hash.as_bytes());
    out.push(flags.bits());
    out.extend_from_slice(&sign_count.to_be_bytes());

    if let Some(att) = attested {
        let cred_id_bytes = att.credential_id.as_bytes();
        let cred_id_len =
            u16::try_from(cred_id_bytes.len()).map_err(|_| CtapStatus::InvalidLength)?;
        let pub_key_cbor = att.cose_key.to_cbor_bytes()?;

        out.extend_from_slice(att.aaguid.as_bytes());
        out.extend_from_slice(&cred_id_len.to_be_bytes());
        out.extend_from_slice(cred_id_bytes);
        out.extend_from_slice(&pub_key_cbor);
    }

    if let Some(ext) = extensions {
        out.extend_from_slice(&cbor::encode(ext)?);
    }

    Ok(out)
}

fn derive_wrap_keys(wrapping_secret: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let enc = Zeroizing::new(hmac_sha256(wrapping_secret, WRAP_ENC_DOMAIN));
    let mac = Zeroizing::new(hmac_sha256(wrapping_secret, WRAP_MAC_DOMAIN));
    (enc, mac)
}

fn alg_to_tag(alg: CoseAlg) -> CtapResult<u8> {
    match alg {
        CoseAlg::Es256 => Ok(ALG_TAG_ES256),
        CoseAlg::EdDsa => Ok(ALG_TAG_EDDSA),
        CoseAlg::Es384 => Ok(ALG_TAG_ES384),
        CoseAlg::Rs256 => Ok(ALG_TAG_RS256),
        CoseAlg::EcdhEsHkdf256 => Err(CtapStatus::UnsupportedAlgorithm),
    }
}

const fn tag_to_alg(tag: u8) -> Option<CoseAlg> {
    match tag {
        ALG_TAG_ES256 => Some(CoseAlg::Es256),
        ALG_TAG_EDDSA => Some(CoseAlg::EdDsa),
        ALG_TAG_ES384 => Some(CoseAlg::Es384),
        ALG_TAG_RS256 => Some(CoseAlg::Rs256),
        _ => None,
    }
}

/// Serialize a private key as a standard PKCS#8 `PrivateKeyInfo` DER document.
fn serialize_private_key(key: &SlotKey, _alg: CoseAlg, out: &mut Vec<u8>) -> CtapResult<()> {
    let der = key.to_pkcs8_der().map_err(|_| CtapStatus::Other)?;
    out.extend_from_slice(&der);
    Ok(())
}

/// Deserialize a private key from a PKCS#8 `PrivateKeyInfo` DER document.
///
/// The algorithm is identified by the PKCS#8 `AlgorithmIdentifier` OID, so the
/// `alg` argument is unused and kept only for call-site symmetry.
fn deserialize_private_key(_alg: CoseAlg, data: &[u8]) -> Option<SlotKey> {
    SlotKey::from_pkcs8_der(data).ok()
}
