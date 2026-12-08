//! Cryptographic identity verification, 1-RTT X25519+Ed25519+HKDF-SHA256 handshake,
//! per-packet AES-256-GCM AEAD framing, and 256-packet sliding anti-replay window.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{
    agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey as AgreementPubKey, X25519,
};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey as SigPubKey, ED25519};

use crate::protocol::{
    HandshakeBody, Header, MsgType, ProtocolError, GCM_NONCE_SIZE, GCM_TAG_SIZE,
    HANDSHAKE_INIT_SIZE, HANDSHAKE_RESP_AAD_SIZE, HEADER_SIZE, NONCE_PREFIX_SIZE,
    REPLAY_WINDOW_PACKETS,
};

const HKDF_INFO_C2S: &[u8] = b"WBLK-v1-c2s";
const HKDF_INFO_S2C: &[u8] = b"WBLK-v1-s2c";
const HKDF_INFO_ID: &[u8] = b"WBLK-v1-id";
const TRANSCRIPT_LEN: usize = 32 + 32 + 16; // client_epk || server_epk || client_nonce

/// Proactive re-key threshold before hitting the 2^32 packet counter boundary.
pub const DEFAULT_REKEY_THRESHOLD: u64 = (1u64 << 32) - 65_536;

struct HkdfLen(usize);

impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Debug)]
pub enum CryptoError {
    Io(std::io::Error),
    RingUnspecified,
    Protocol(ProtocolError),
    InvalidSignature,
    UntrustedIdentityKey {
        expected: String,
        actual: String,
    },
    InvalidPubkeyEncoding(String),
    LowOrderSharedSecret,
    CounterExhausted,
    BufferTooSmall,
    InvalidHandshakePacket,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::RingUnspecified => write!(f, "cryptographic primitive failed"),
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::InvalidSignature => write!(f, "Ed25519 handshake signature verification failed"),
            Self::UntrustedIdentityKey { expected, actual } => {
                write!(
                    f,
                    "server identity key mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidPubkeyEncoding(msg) => write!(f, "invalid public key encoding: {msg}"),
            Self::LowOrderSharedSecret => write!(f, "rejected low-order X25519 shared secret"),
            Self::CounterExhausted => write!(f, "session packet counter exhausted"),
            Self::BufferTooSmall => write!(f, "output buffer too small for AEAD frame"),
            Self::InvalidHandshakePacket => write!(f, "malformed handshake packet"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<std::io::Error> for CryptoError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ProtocolError> for CryptoError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

/// Persistent Ed25519 server identity keypair stored as a 32-byte seed (`0600`).
pub struct PersistentIdentityKey {
    keypair: Ed25519KeyPair,
    path: PathBuf,
}

impl PersistentIdentityKey {
    pub fn default_path() -> PathBuf {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        home.join(".config").join("wblk").join("server_ed25519.key")
    }

    pub fn load_or_generate(path: &Path) -> Result<Self, CryptoError> {
        if path.exists() {
            let mut file = OpenOptions::new().read(true).open(path)?;
            let mut seed = [0u8; 32];
            file.read_exact(&mut seed)?;
            if let Ok(meta) = fs::metadata(path) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
                }
            }
            let keypair = Ed25519KeyPair::from_seed_unchecked(&seed)
                .map_err(|_| CryptoError::RingUnspecified)?;
            return Ok(Self {
                keypair,
                path: path.to_path_buf(),
            });
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
        }

        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed).map_err(|_| CryptoError::RingUnspecified)?;
        let keypair =
            Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| CryptoError::RingUnspecified)?;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&seed)?;
        file.sync_all()?;

        Ok(Self {
            keypair,
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(self.keypair.public_key().as_ref());
        pk
    }

    pub fn public_key_base64(&self) -> String {
        encode_pubkey_base64(&self.public_key_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sig = self.keypair.sign(msg);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }

    pub fn process_handshake(
        &self,
        init_packet: &[u8],
        active_drive_id: u16,
        body: &HandshakeBody,
    ) -> Result<(Vec<u8>, SessionCrypto), CryptoError> {
        server_process_handshake_with_keypair(init_packet, &self.keypair, active_drive_id, body)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    Protocol,
    Replay,
    AuthFailed,
}

pub fn parse_pubkey_base64(s: &str) -> Result<[u8; 32], CryptoError> {
    let bytes = BASE64_STANDARD
        .decode(s.trim())
        .map_err(|e| CryptoError::InvalidPubkeyEncoding(e.to_string()))?;
    if bytes.len() != 32 {
        return Err(CryptoError::InvalidPubkeyEncoding(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn encode_pubkey_base64(pk: &[u8; 32]) -> String {
    BASE64_STANDARD.encode(pk)
}

/// 256-packet sliding anti-replay window.
/// Note: `accept()` MUST only be called after AES-256-GCM authentication succeeds.
#[derive(Debug, Clone)]
pub struct AntiReplayWindow {
    highest: u64,
    bitmap: [u64; 4],
}

impl Default for AntiReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl AntiReplayWindow {
    pub fn new() -> Self {
        Self {
            highest: 0,
            bitmap: [0u64; 4],
        }
    }

    #[inline]
    pub fn check(&self, counter: u64) -> bool {
        if counter == 0 {
            return false;
        }
        if counter > self.highest {
            return true;
        }
        let diff = self.highest - counter;
        if diff >= REPLAY_WINDOW_PACKETS {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    /// Marks `counter` as seen. Must be invoked ONLY after AEAD tag verification succeeds.
    #[inline]
    pub fn accept(&mut self, counter: u64) {
        debug_assert!(counter > 0);
        if counter > self.highest {
            let shift = counter - self.highest;
            if shift >= REPLAY_WINDOW_PACKETS {
                self.bitmap = [0u64; 4];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                let mut next = [0u64; 4];
                for (i, &word) in self.bitmap.iter().enumerate() {
                    let dst = i + word_shift;
                    if dst < 4 {
                        next[dst] |= word << bit_shift;
                    }
                    if bit_shift > 0 && dst + 1 < 4 {
                        next[dst + 1] |= word >> (64 - bit_shift);
                    }
                }
                self.bitmap = next;
            }
            self.highest = counter;
            self.bitmap[0] |= 1;
        } else {
            let diff = (self.highest - counter) as usize;
            if diff < REPLAY_WINDOW_PACKETS as usize {
                self.bitmap[diff / 64] |= 1u64 << (diff % 64);
            }
        }
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }
}

#[derive(Clone)]
struct DerivedKeys {
    c2s_key: [u8; 32],
    c2s_prefix: [u8; NONCE_PREFIX_SIZE],
    s2c_key: [u8; 32],
    s2c_prefix: [u8; NONCE_PREFIX_SIZE],
    fingerprint: [u8; 8],
}

fn build_transcript(
    client_epk: &[u8; 32],
    server_epk: &[u8; 32],
    client_nonce: &[u8; 16],
) -> [u8; TRANSCRIPT_LEN] {
    let mut t = [0u8; TRANSCRIPT_LEN];
    t[0..32].copy_from_slice(client_epk);
    t[32..64].copy_from_slice(server_epk);
    t[64..80].copy_from_slice(client_nonce);
    t
}

fn hkdf_expand_into(
    prk: &ring::hkdf::Prk,
    label: &[u8],
    transcript: &[u8; TRANSCRIPT_LEN],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let info = [label, transcript];
    let okm = prk
        .expand(&info, HkdfLen(out.len()))
        .map_err(|_| CryptoError::RingUnspecified)?;
    okm.fill(out).map_err(|_| CryptoError::RingUnspecified)
}

fn derive_session_keys(
    shared_secret: &[u8],
    client_nonce: &[u8; 16],
    transcript: &[u8; TRANSCRIPT_LEN],
) -> Result<DerivedKeys, CryptoError> {
    if shared_secret.iter().all(|&b| b == 0) {
        return Err(CryptoError::LowOrderSharedSecret);
    }
    let salt = Salt::new(HKDF_SHA256, client_nonce);
    let prk = salt.extract(shared_secret);

    let mut c2s_mat = [0u8; 36];
    hkdf_expand_into(&prk, HKDF_INFO_C2S, transcript, &mut c2s_mat)?;

    let mut s2c_mat = [0u8; 36];
    hkdf_expand_into(&prk, HKDF_INFO_S2C, transcript, &mut s2c_mat)?;

    let mut fingerprint = [0u8; 8];
    hkdf_expand_into(&prk, HKDF_INFO_ID, transcript, &mut fingerprint)?;

    let mut c2s_key = [0u8; 32];
    let mut c2s_prefix = [0u8; 4];
    c2s_key.copy_from_slice(&c2s_mat[0..32]);
    c2s_prefix.copy_from_slice(&c2s_mat[32..36]);

    let mut s2c_key = [0u8; 32];
    let mut s2c_prefix = [0u8; 4];
    s2c_key.copy_from_slice(&s2c_mat[0..32]);
    s2c_prefix.copy_from_slice(&s2c_mat[32..36]);

    Ok(DerivedKeys {
        c2s_key,
        c2s_prefix,
        s2c_key,
        s2c_prefix,
        fingerprint,
    })
}

#[inline]
fn build_nonce(prefix: &[u8; 4], counter: u64) -> Nonce {
    let mut nonce = [0u8; GCM_NONCE_SIZE];
    nonce[0..4].copy_from_slice(prefix);
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(nonce)
}

fn make_aead_key(raw: &[u8; 32]) -> Result<LessSafeKey, CryptoError> {
    let unbound = UnboundKey::new(&AES_256_GCM, raw).map_err(|_| CryptoError::RingUnspecified)?;
    Ok(LessSafeKey::new(unbound))
}

/// Active per-session symmetric crypto context.
pub struct SessionCrypto {
    rx_key: LessSafeKey,
    rx_prefix: [u8; 4],
    tx_key: LessSafeKey,
    tx_prefix: [u8; 4],
    tx_counter: u64,
    replay: AntiReplayWindow,
    fingerprint: [u8; 8],
}

impl SessionCrypto {
    pub fn from_client_keys_raw(
        c2s_key: [u8; 32],
        c2s_prefix: [u8; 4],
        s2c_key: [u8; 32],
        s2c_prefix: [u8; 4],
        fingerprint: [u8; 8],
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            rx_key: make_aead_key(&s2c_key)?,
            rx_prefix: s2c_prefix,
            tx_key: make_aead_key(&c2s_key)?,
            tx_prefix: c2s_prefix,
            tx_counter: 1,
            replay: AntiReplayWindow::new(),
            fingerprint,
        })
    }

    fn from_client_keys(keys: &DerivedKeys) -> Result<Self, CryptoError> {
        Self::from_client_keys_raw(
            keys.c2s_key,
            keys.c2s_prefix,
            keys.s2c_key,
            keys.s2c_prefix,
            keys.fingerprint,
        )
    }

    fn from_server_keys(keys: &DerivedKeys) -> Result<Self, CryptoError> {
        Ok(Self {
            rx_key: make_aead_key(&keys.c2s_key)?,
            rx_prefix: keys.c2s_prefix,
            tx_key: make_aead_key(&keys.s2c_key)?,
            tx_prefix: keys.s2c_prefix,
            tx_counter: 1,
            replay: AntiReplayWindow::new(),
            fingerprint: keys.fingerprint,
        })
    }

    pub fn fingerprint_hex(&self) -> String {
        let mut s = String::with_capacity(16);
        for b in &self.fingerprint {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    pub fn next_tx_counter(&self) -> u64 {
        self.tx_counter
    }

    pub fn rx_highest_counter(&self) -> u64 {
        self.replay.highest()
    }

    pub fn needs_rekey(&self, threshold: u64) -> bool {
        self.tx_counter >= threshold || self.replay.highest() >= threshold
    }

    /// Encrypts and authenticates a frame directly into caller-provided `out_buf`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_frame_into(
        &mut self,
        msg_type: MsgType,
        flags: u8,
        chunk_idx: u16,
        seq_id: u32,
        lba: u32,
        plaintext: &[u8],
        out_buf: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let total_len = HEADER_SIZE + plaintext.len() + GCM_TAG_SIZE;
        if out_buf.len() < total_len {
            return Err(CryptoError::BufferTooSmall);
        }
        if self.tx_counter == u64::MAX {
            return Err(CryptoError::CounterExhausted);
        }
        let pkt_counter = self.tx_counter;
        self.tx_counter += 1;

        let hdr = Header::new(msg_type, flags, chunk_idx, seq_id, lba, pkt_counter);
        hdr.write_to(&mut out_buf[..HEADER_SIZE]);

        let payload_end = HEADER_SIZE + plaintext.len();
        out_buf[HEADER_SIZE..payload_end].copy_from_slice(plaintext);

        let (aad_slice, cipher_slice) = out_buf[..payload_end].split_at_mut(HEADER_SIZE);
        let nonce = build_nonce(&self.tx_prefix, pkt_counter);
        let tag = self
            .tx_key
            .seal_in_place_separate_tag(nonce, Aad::from(aad_slice), cipher_slice)
            .map_err(|_| CryptoError::RingUnspecified)?;
        out_buf[payload_end..total_len].copy_from_slice(tag.as_ref());
        Ok(total_len)
    }

    /// Verifies anti-replay window and decrypts/authenticates an incoming frame in place.
    pub fn open_frame_in_place<'a>(
        &mut self,
        packet: &'a mut [u8],
    ) -> Result<(Header, &'a [u8]), OpenError> {
        if packet.len() < HEADER_SIZE + GCM_TAG_SIZE {
            return Err(OpenError::Protocol);
        }
        let hdr = Header::parse(packet).map_err(|_| OpenError::Protocol)?;
        match hdr.msg_type {
            MsgType::ReadReq
            | MsgType::DataChunk
            | MsgType::WriteChunk
            | MsgType::NackBitmap
            | MsgType::WriteAck
            | MsgType::FileReq
            | MsgType::FileResp => {}
            MsgType::HandshakeInit | MsgType::HandshakeResp => return Err(OpenError::Protocol),
        }

        if !self.replay.check(hdr.pkt_counter) {
            return Err(OpenError::Replay);
        }

        let (aad_slice, body_and_tag) = packet.split_at_mut(HEADER_SIZE);
        let nonce = build_nonce(&self.rx_prefix, hdr.pkt_counter);
        let plaintext = self
            .rx_key
            .open_in_place(nonce, Aad::from(aad_slice), body_and_tag)
            .map_err(|_| OpenError::AuthFailed)?;

        // Only advance the anti-replay window AFTER AEAD authentication succeeds.
        self.replay.accept(hdr.pkt_counter);
        Ok((hdr, plaintext))
    }
}

/// Client-side 1-RTT X25519 + Ed25519 handshake state.
pub struct ClientHandshakePending {
    client_eph_priv: EphemeralPrivateKey,
    client_epk: [u8; 32],
    client_nonce: [u8; 16],
}

impl ClientHandshakePending {
    pub fn start(desired_drive_id: u16) -> Result<(Self, [u8; HANDSHAKE_INIT_SIZE]), CryptoError> {
        let rng = SystemRandom::new();
        let client_eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| CryptoError::RingUnspecified)?;
        let client_eph_pub = client_eph_priv
            .compute_public_key()
            .map_err(|_| CryptoError::RingUnspecified)?;
        let mut client_epk = [0u8; 32];
        client_epk.copy_from_slice(client_eph_pub.as_ref());

        let mut client_nonce = [0u8; 16];
        rng.fill(&mut client_nonce)
            .map_err(|_| CryptoError::RingUnspecified)?;

        let mut pkt = [0u8; HANDSHAKE_INIT_SIZE];
        let hdr = Header::new(MsgType::HandshakeInit, 0, desired_drive_id, 0, 0, 0);
        hdr.write_to(&mut pkt[..HEADER_SIZE]);
        pkt[HEADER_SIZE..HEADER_SIZE + 32].copy_from_slice(&client_epk);
        pkt[HEADER_SIZE + 32..HANDSHAKE_INIT_SIZE].copy_from_slice(&client_nonce);

        Ok((
            Self {
                client_eph_priv,
                client_epk,
                client_nonce,
            },
            pkt,
        ))
    }

    /// Completes the 1-RTT handshake, verifies the Ed25519 server identity & signature,
    /// derives directional AES-256-GCM keys, and decrypts `HandshakeBody`.
    ///
    /// When `expected_pk` is `Some(pinned)`, the server's advertised identity key must match
    /// `pinned` exactly. When `None` (explicit TOFU mode), the advertised key is used to verify
    /// the signature and returned so the caller can persist it.
    pub fn finish(
        self,
        resp_packet: &[u8],
        expected_pk: Option<&[u8; 32]>,
    ) -> Result<(SessionCrypto, HandshakeBody, [u8; 32]), CryptoError> {
        if resp_packet.len() < HANDSHAKE_RESP_AAD_SIZE + GCM_TAG_SIZE {
            return Err(CryptoError::InvalidHandshakePacket);
        }
        let hdr = Header::parse(resp_packet)?;
        if hdr.msg_type != MsgType::HandshakeResp || hdr.pkt_counter != 0 {
            return Err(CryptoError::InvalidHandshakePacket);
        }

        let mut server_epk = [0u8; 32];
        let mut server_id_pk = [0u8; 32];
        let mut sig = [0u8; 64];
        server_epk.copy_from_slice(&resp_packet[HEADER_SIZE..HEADER_SIZE + 32]);
        server_id_pk.copy_from_slice(&resp_packet[HEADER_SIZE + 32..HEADER_SIZE + 64]);
        sig.copy_from_slice(&resp_packet[HEADER_SIZE + 64..HANDSHAKE_RESP_AAD_SIZE]);

        let verify_pk = match expected_pk {
            Some(pinned) => {
                if &server_id_pk != pinned {
                    return Err(CryptoError::UntrustedIdentityKey {
                        expected: encode_pubkey_base64(pinned),
                        actual: encode_pubkey_base64(&server_id_pk),
                    });
                }
                pinned
            }
            None => &server_id_pk,
        };

        let transcript = build_transcript(&self.client_epk, &server_epk, &self.client_nonce);
        SigPubKey::new(&ED25519, verify_pk)
            .verify(&transcript, &sig)
            .map_err(|_| CryptoError::InvalidSignature)?;

        let peer_pub = AgreementPubKey::new(&X25519, &server_epk);
        let derived = agree_ephemeral(self.client_eph_priv, &peer_pub, |shared_secret| {
            derive_session_keys(shared_secret, &self.client_nonce, &transcript)
        })
        .map_err(|_| CryptoError::LowOrderSharedSecret)??;

        let mut buf = resp_packet.to_vec();
        let (aad_prefix, body_and_tag) = buf.split_at_mut(HANDSHAKE_RESP_AAD_SIZE);
        let s2c_aead = make_aead_key(&derived.s2c_key)?;
        let plaintext = s2c_aead
            .open_in_place(
                build_nonce(&derived.s2c_prefix, 0),
                Aad::from(aad_prefix),
                body_and_tag,
            )
            .map_err(|_| CryptoError::RingUnspecified)?;

        let body = HandshakeBody::decode(plaintext)?;
        body.validate()?;
        let session = SessionCrypto::from_client_keys(&derived)?;
        Ok((session, body, server_id_pk))
    }
}

/// Ephemeral/in-memory Ed25519 server identity and handshake responder for integration tests.
pub struct MockServerIdentity {
    keypair: Ed25519KeyPair,
}

impl MockServerIdentity {
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed)
            .map_err(|_| CryptoError::RingUnspecified)?;
        let keypair =
            Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| CryptoError::RingUnspecified)?;
        Ok(Self { keypair })
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(self.keypair.public_key().as_ref());
        pk
    }

    pub fn public_key_base64(&self) -> String {
        encode_pubkey_base64(&self.public_key_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sig = self.keypair.sign(msg);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }
}

/// Reference server-side handshake processor (exact parity with `server-linux`).
pub fn server_process_handshake(
    init_packet: &[u8],
    identity: &MockServerIdentity,
    active_drive_id: u16,
    body: &HandshakeBody,
) -> Result<(Vec<u8>, SessionCrypto), CryptoError> {
    server_process_handshake_with_keypair(init_packet, &identity.keypair, active_drive_id, body)
}

pub fn server_process_handshake_with_keypair(
    init_packet: &[u8],
    keypair: &Ed25519KeyPair,
    active_drive_id: u16,
    body: &HandshakeBody,
) -> Result<(Vec<u8>, SessionCrypto), CryptoError> {
    if init_packet.len() != HANDSHAKE_INIT_SIZE {
        return Err(CryptoError::InvalidHandshakePacket);
    }
    let hdr = Header::parse(init_packet)?;
    if hdr.msg_type != MsgType::HandshakeInit || hdr.pkt_counter != 0 {
        return Err(CryptoError::InvalidHandshakePacket);
    }

    let mut client_epk = [0u8; 32];
    let mut client_nonce = [0u8; 16];
    client_epk.copy_from_slice(&init_packet[HEADER_SIZE..HEADER_SIZE + 32]);
    client_nonce.copy_from_slice(&init_packet[HEADER_SIZE + 32..HEADER_SIZE + 48]);

    let rng = SystemRandom::new();
    let server_eph_priv =
        EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| CryptoError::RingUnspecified)?;
    let server_eph_pub = server_eph_priv
        .compute_public_key()
        .map_err(|_| CryptoError::RingUnspecified)?;
    let mut server_epk = [0u8; 32];
    server_epk.copy_from_slice(server_eph_pub.as_ref());

    let transcript = build_transcript(&client_epk, &server_epk, &client_nonce);
    let peer_pub = AgreementPubKey::new(&X25519, &client_epk);
    let derived = agree_ephemeral(server_eph_priv, &peer_pub, |shared_secret| {
        derive_session_keys(shared_secret, &client_nonce, &transcript)
    })
    .map_err(|_| CryptoError::LowOrderSharedSecret)??;

    let mut server_id_pk = [0u8; 32];
    server_id_pk.copy_from_slice(keypair.public_key().as_ref());
    let sig_raw = keypair.sign(&transcript);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(sig_raw.as_ref());

    let body_plain = body.encode()?;
    let resp_len = HANDSHAKE_RESP_AAD_SIZE + body_plain.len() + GCM_TAG_SIZE;
    let mut resp = vec![0u8; resp_len];

    let resp_hdr = Header::new(MsgType::HandshakeResp, 0, active_drive_id, 0, 0, 0);
    resp_hdr.write_to(&mut resp[0..HEADER_SIZE]);
    resp[HEADER_SIZE..HEADER_SIZE + 32].copy_from_slice(&server_epk);
    resp[HEADER_SIZE + 32..HEADER_SIZE + 64].copy_from_slice(&server_id_pk);
    resp[HEADER_SIZE + 64..HANDSHAKE_RESP_AAD_SIZE].copy_from_slice(&sig);

    let body_start = HANDSHAKE_RESP_AAD_SIZE;
    let body_end = body_start + body_plain.len();
    resp[body_start..body_end].copy_from_slice(&body_plain);

    let (aad_prefix, cipher_area) = resp[..body_end].split_at_mut(HANDSHAKE_RESP_AAD_SIZE);
    let s2c_aead = make_aead_key(&derived.s2c_key)?;
    let tag = s2c_aead
        .seal_in_place_separate_tag(
            build_nonce(&derived.s2c_prefix, 0),
            Aad::from(aad_prefix),
            cipher_area,
        )
        .map_err(|_| CryptoError::RingUnspecified)?;
    resp[body_end..resp_len].copy_from_slice(tag.as_ref());

    let session = SessionCrypto::from_server_keys(&derived)?;
    Ok((resp, session))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        DriveCatalogEntry, CAP_MULTI_DRIVE_CATALOG, CAP_O_DIRECT_ACTIVE, CHUNKS_PER_BLOCK,
        CHUNK0_SIZE, DRIVE_FLAG_O_DIRECT, MAX_UDP_PAYLOAD, MAX_WINDOW_BLOCKS, PROTOCOL_VERSION,
    };

    fn sample_handshake_body() -> HandshakeBody {
        HandshakeBody {
            protocol_version: PROTOCOL_VERSION,
            max_window_blocks: MAX_WINDOW_BLOCKS as u16,
            block_size: 4096,
            total_blocks: 262_144,
            chunks_per_block: CHUNKS_PER_BLOCK as u16,
            max_chunk_payload: CHUNK0_SIZE as u16,
            capabilities: CAP_O_DIRECT_ACTIVE | CAP_MULTI_DRIVE_CATALOG,
            active_drive_id: 0,
            drives: vec![DriveCatalogEntry {
                drive_id: 0,
                flags: DRIVE_FLAG_O_DIRECT,
                block_size: 4096,
                total_blocks: 262_144,
                label: "test-image".to_string(),
            }],
        }
    }

    #[test]
    fn handshake_and_aead_roundtrip_and_tamper_rejection() {
        let identity = MockServerIdentity::generate().unwrap();
        let pinned_pk = identity.public_key_bytes();

        let (pending, init_pkt) = ClientHandshakePending::start(0).unwrap();
        let (resp_pkt, mut server_sess) =
            server_process_handshake(&init_pkt, &identity, 0, &sample_handshake_body()).unwrap();

        let (mut client_sess, body, actual_pk) =
            pending.finish(&resp_pkt, Some(&pinned_pk)).unwrap();
        assert_eq!(actual_pk, pinned_pk);
        assert_eq!(body.total_blocks, 262_144);
        assert_eq!(client_sess.fingerprint_hex(), server_sess.fingerprint_hex());

        // Tampered Ed25519 signature must fail
        let (pending2, init_pkt2) = ClientHandshakePending::start(0).unwrap();
        let (mut bad_resp, _) =
            server_process_handshake(&init_pkt2, &identity, 0, &sample_handshake_body()).unwrap();
        bad_resp[HEADER_SIZE + 64] ^= 0xFF;
        assert!(matches!(
            pending2.finish(&bad_resp, Some(&pinned_pk)),
            Err(CryptoError::InvalidSignature)
        ));

        // Wrong pinned key must fail
        let (pending3, init_pkt3) = ClientHandshakePending::start(0).unwrap();
        let (resp3, _) =
            server_process_handshake(&init_pkt3, &identity, 0, &sample_handshake_body()).unwrap();
        let mut wrong_pk = pinned_pk;
        wrong_pk[0] ^= 0x01;
        assert!(matches!(
            pending3.finish(&resp3, Some(&wrong_pk)),
            Err(CryptoError::UntrustedIdentityKey { .. })
        ));

        // AEAD seal/open + AAD tamper + ciphertext tamper + tag tamper + replay check
        let mut wire = [0u8; MAX_UDP_PAYLOAD];
        let len = server_sess
            .seal_frame_into(MsgType::DataChunk, 0, 0, 1, 77, &[0xAB; 1368], &mut wire)
            .unwrap();

        // AAD tamper (flip LBA byte)
        let mut tampered_aad = wire;
        tampered_aad[12] ^= 0x01;
        assert_eq!(
            client_sess.open_frame_in_place(&mut tampered_aad[..len]),
            Err(OpenError::AuthFailed)
        );

        // Ciphertext tamper
        let mut tampered_ct = wire;
        tampered_ct[HEADER_SIZE + 10] ^= 0x80;
        assert_eq!(
            client_sess.open_frame_in_place(&mut tampered_ct[..len]),
            Err(OpenError::AuthFailed)
        );

        // Tag tamper
        let mut tampered_tag = wire;
        tampered_tag[len - 1] ^= 0x40;
        assert_eq!(
            client_sess.open_frame_in_place(&mut tampered_tag[..len]),
            Err(OpenError::AuthFailed)
        );

        // Original packet must still succeed (failed openings did not advance replay window!)
        let mut valid_copy = wire;
        let (hdr, pt) = client_sess.open_frame_in_place(&mut valid_copy[..len]).unwrap();
        assert_eq!(hdr.lba, 77);
        assert_eq!(pt, &[0xAB; 1368]);

        // Exact replay must be rejected
        let mut replay_copy = wire;
        assert_eq!(
            client_sess.open_frame_in_place(&mut replay_copy[..len]),
            Err(OpenError::Replay)
        );
    }

    #[test]
    fn anti_replay_window_edge_cases() {
        let mut w = AntiReplayWindow::new();
        assert!(!w.check(0));

        assert!(w.check(1));
        w.accept(1);
        assert!(!w.check(1));

        assert!(w.check(300));
        w.accept(300);
        assert!(!w.check(1));
        assert!(!w.check(44));
        assert!(w.check(45));
        w.accept(45);
        assert!(!w.check(45));
        assert!(w.check(299));
        w.accept(299);
        assert!(!w.check(299));
    }

    #[test]
    fn base64_pubkey_roundtrip() {
        let id = MockServerIdentity::generate().unwrap();
        let b64 = id.public_key_base64();
        let parsed = parse_pubkey_base64(&b64).unwrap();
        assert_eq!(parsed, id.public_key_bytes());
        assert!(parse_pubkey_base64("not-valid-base64!!!").is_err());
        assert!(parse_pubkey_base64("AAAA").is_err());
    }
}
