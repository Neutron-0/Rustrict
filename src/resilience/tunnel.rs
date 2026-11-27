use parking_lot::RwLock;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use zeroize::Zeroize;

/// Configuration for the resilient overlay tunnel.
#[derive(Debug, Clone)]
pub struct ResilientTunnelConfig {
    pub endpoint: SocketAddr,
    pub psk: [u8; 32],
    pub keepalive_secs: u64,
}

impl Drop for ResilientTunnelConfig {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TunnelError {
    InvalidLength,
    InvalidMagic,
    AuthenticationFailed,
    ReplayDetected,
}

const HANDSHAKE_MAGIC: &[u8; 8] = b"RSTUN_HS";
const HEARTBEAT_MAGIC: &[u8; 8] = b"RSTUN_HB";
const DATA_MAGIC: &[u8; 8] = b"RSTUN_DT";

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Zero-allocation streaming FIPS 180-4 SHA-256 hasher.
struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    #[inline]
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    #[inline]
    fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(hh);
    }

    #[inline]
    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes += data.len() as u64;
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                Self::compress_block(&mut self.state, &self.buffer);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            Self::compress_block(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    #[inline]
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes * 8;
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            Self::compress_block(&mut self.state, &self.buffer);
            self.buffer_len = 0;
        }
        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress_block(&mut self.state, &self.buffer);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        self.buffer.zeroize();
        out
    }
}

/// Zero-allocation FIPS 180-4 SHA-256 digest.
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Zero-allocation RFC 2104 HMAC-SHA256.
#[inline]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let result = outer.finalize();

    k_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_hash.zeroize();
    result
}

/// Sliding 64-packet anti-replay window for monotonic sequence numbers.
#[derive(Debug, Default)]
pub struct ReplayWindow {
    highest_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn accept(&mut self, seq: u64) -> Result<(), TunnelError> {
        if seq == 0 {
            return Err(TunnelError::ReplayDetected);
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest_seq = seq;
            Ok(())
        } else {
            let diff = self.highest_seq - seq;
            if diff >= 64 {
                return Err(TunnelError::ReplayDetected);
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return Err(TunnelError::ReplayDetected);
            }
            self.bitmap |= mask;
            Ok(())
        }
    }
}

/// Computes a cryptographic HMAC-SHA256 authentication tag over magic + 64-bit value.
#[inline]
fn compute_tag(magic: &[u8; 8], value: u64, psk: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 16];
    msg[..8].copy_from_slice(magic);
    msg[8..16].copy_from_slice(&value.to_be_bytes());
    hmac_sha256(psk, &msg)
}

/// Constant-time tag comparison to prevent timing side channels.
#[inline]
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (byte_a, byte_b) in a.iter().zip(b.iter()) {
        diff |= byte_a ^ byte_b;
    }
    diff == 0
}

/// Resilient tunnel connection state manager with cryptographic HMAC-SHA256 framing and dynamic roaming support.
pub struct ResilientTunnel {
    config: Arc<RwLock<ResilientTunnelConfig>>,
}

impl ResilientTunnel {
    pub fn new(config: ResilientTunnelConfig) -> Self {
        Self {
            config: Arc::new(RwLock::new(config)),
        }
    }

    /// Crafts an authenticated handshake frame containing the given nonce.
    pub fn craft_handshake(&self, nonce: u64) -> Vec<u8> {
        let psk = self.config.read().psk;
        let mut packet = Vec::with_capacity(48);
        packet.extend_from_slice(HANDSHAKE_MAGIC);
        packet.extend_from_slice(&nonce.to_be_bytes());
        let tag = compute_tag(HANDSHAKE_MAGIC, nonce, &psk);
        packet.extend_from_slice(&tag);
        packet
    }

    /// Verifies an incoming handshake packet against the PSK and extracts the nonce.
    pub fn verify_handshake(packet: &[u8], psk: &[u8; 32]) -> Result<u64, TunnelError> {
        if packet.len() < 48 {
            return Err(TunnelError::InvalidLength);
        }
        if &packet[..8] != HANDSHAKE_MAGIC {
            return Err(TunnelError::InvalidMagic);
        }
        let nonce_bytes: [u8; 8] = packet[8..16]
            .try_into()
            .map_err(|_| TunnelError::InvalidLength)?;
        let nonce = u64::from_be_bytes(nonce_bytes);

        let mut expected_tag = [0u8; 32];
        expected_tag.copy_from_slice(&packet[16..48]);

        let calculated_tag = compute_tag(HANDSHAKE_MAGIC, nonce, psk);
        if !constant_time_eq(&calculated_tag, &expected_tag) {
            return Err(TunnelError::AuthenticationFailed);
        }

        Ok(nonce)
    }

    /// Crafts an authenticated keepalive heartbeat frame with the given sequence number.
    pub fn craft_heartbeat(&self, seq: u64) -> Vec<u8> {
        let psk = self.config.read().psk;
        let mut packet = Vec::with_capacity(48);
        packet.extend_from_slice(HEARTBEAT_MAGIC);
        packet.extend_from_slice(&seq.to_be_bytes());
        let tag = compute_tag(HEARTBEAT_MAGIC, seq, &psk);
        packet.extend_from_slice(&tag);
        packet
    }

    /// Verifies an incoming heartbeat packet against the PSK and extracts the sequence number.
    pub fn verify_heartbeat(packet: &[u8], psk: &[u8; 32]) -> Result<u64, TunnelError> {
        if packet.len() < 48 {
            return Err(TunnelError::InvalidLength);
        }
        if &packet[..8] != HEARTBEAT_MAGIC {
            return Err(TunnelError::InvalidMagic);
        }
        let seq_bytes: [u8; 8] = packet[8..16]
            .try_into()
            .map_err(|_| TunnelError::InvalidLength)?;
        let seq = u64::from_be_bytes(seq_bytes);

        let mut expected_tag = [0u8; 32];
        expected_tag.copy_from_slice(&packet[16..48]);

        let calculated_tag = compute_tag(HEARTBEAT_MAGIC, seq, psk);
        if !constant_time_eq(&calculated_tag, &expected_tag) {
            return Err(TunnelError::AuthenticationFailed);
        }

        Ok(seq)
    }

    /// Transmits an authenticated handshake frame to the active remote endpoint over UDP.
    pub async fn send_handshake_udp(&self, socket: &UdpSocket, nonce: u64) -> io::Result<usize> {
        let endpoint = self.current_endpoint();
        let frame = self.craft_handshake(nonce);
        socket.send_to(&frame, endpoint).await
    }

    /// Transmits an authenticated heartbeat frame to the active remote endpoint over UDP.
    pub async fn send_heartbeat_udp(&self, socket: &UdpSocket, seq: u64) -> io::Result<usize> {
        let endpoint = self.current_endpoint();
        let frame = self.craft_heartbeat(seq);
        socket.send_to(&frame, endpoint).await
    }

    /// Updates the remote endpoint socket address upon roaming or interface migration.
    pub fn update_roaming_endpoint(&self, new_endpoint: SocketAddr) {
        self.config.write().endpoint = new_endpoint;
    }

    /// Returns the active remote endpoint.
    pub fn current_endpoint(&self) -> SocketAddr {
        self.config.read().endpoint
    }
}

/// Live background UDP keepalive daemon for `ResilientTunnel`.
pub struct TunnelDaemon {
    tunnel: Arc<ResilientTunnel>,
    running: Arc<std::sync::atomic::AtomicBool>,
    packets_sent: Arc<std::sync::atomic::AtomicU64>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TunnelDaemon {
    /// Binds a real UDP socket, transmits the initial authenticated handshake, and runs
    /// periodic authenticated keepalive heartbeats until `stop()` or drop.
    pub fn start(config: ResilientTunnelConfig) -> io::Result<Self> {
        let keepalive_secs = config.keepalive_secs.max(1);
        let endpoint = config.endpoint;
        let tunnel = Arc::new(ResilientTunnel::new(config));
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.set_nonblocking(false)?;

        // Send immediate authenticated handshake frame.
        let hs = tunnel.craft_handshake(1);
        socket.send_to(&hs, endpoint)?;

        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let packets_sent = Arc::new(std::sync::atomic::AtomicU64::new(1));

        let r_flag = Arc::clone(&running);
        let p_count = Arc::clone(&packets_sent);
        let t_ref = Arc::clone(&tunnel);

        let handle = std::thread::spawn(move || {
            let mut seq = 1u64;
            let sleep_step = std::time::Duration::from_millis(250);
            let ticks_per_hb = (keepalive_secs * 4).max(1);
            let mut tick = 0u64;
            while r_flag.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(sleep_step);
                tick += 1;
                if tick >= ticks_per_hb && r_flag.load(std::sync::atomic::Ordering::Relaxed) {
                    tick = 0;
                    let hb = t_ref.craft_heartbeat(seq);
                    if socket.send_to(&hb, t_ref.current_endpoint()).is_ok() {
                        p_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        seq = seq.wrapping_add(1);
                    }
                }
            }
        });

        Ok(Self {
            tunnel,
            running,
            packets_sent,
            handle: Some(handle),
        })
    }

    pub fn packets_sent(&self) -> u64 {
        self.packets_sent.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.tunnel.current_endpoint()
    }

    pub fn stop(&mut self) {
        self.running
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for TunnelDaemon {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Generates a deterministic 32-byte keystream block for CTR-mode payload encryption.
#[inline]
fn derive_keystream_block(psk: &[u8; 32], seq: u64, block_idx: u64) -> [u8; 32] {
    let mut msg = [0u8; 24];
    msg[..8].copy_from_slice(DATA_MAGIC);
    msg[8..16].copy_from_slice(&seq.to_be_bytes());
    msg[16..24].copy_from_slice(&block_idx.to_be_bytes());
    hmac_sha256(psk, &msg)
}

/// Computes an Encrypt-then-MAC HMAC-SHA256 tag over `DATA_MAGIC || seq || ciphertext`.
#[inline]
fn compute_data_tag(psk: &[u8; 32], seq: u64, ciphertext: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    k_block[..32].copy_from_slice(psk);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(DATA_MAGIC);
    inner.update(&seq.to_be_bytes());
    inner.update(ciphertext);
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let tag = outer.finalize();
    k_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_hash.zeroize();
    tag
}

/// Encrypts and authenticates an IP packet into an `RSTUN_DT` tunnel frame:
/// `[8B magic][8B seq][ciphertext...][32B HMAC-SHA256 tag]`.
pub fn encrypt_and_frame_ip_packet(seq: u64, plaintext: &[u8], psk: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + plaintext.len() + 32);
    out.extend_from_slice(DATA_MAGIC);
    out.extend_from_slice(&seq.to_be_bytes());

    for (block_idx, chunk) in plaintext.chunks(32).enumerate() {
        let ks = derive_keystream_block(psk, seq, block_idx as u64);
        for (b, k) in chunk.iter().zip(ks.iter()) {
            out.push(b ^ k);
        }
    }

    let tag = compute_data_tag(psk, seq, &out[16..]);
    out.extend_from_slice(&tag);
    out
}

/// Verifies HMAC-SHA256, checks replay protection, and decrypts an `RSTUN_DT` tunnel frame.
pub fn decrypt_and_verify_ip_packet(
    frame: &[u8],
    psk: &[u8; 32],
    window: &mut ReplayWindow,
) -> Result<(u64, Vec<u8>), TunnelError> {
    if frame.len() < 48 {
        return Err(TunnelError::InvalidLength);
    }
    if &frame[..8] != DATA_MAGIC {
        return Err(TunnelError::InvalidMagic);
    }
    let seq_bytes: [u8; 8] = frame[8..16]
        .try_into()
        .map_err(|_| TunnelError::InvalidLength)?;
    let seq = u64::from_be_bytes(seq_bytes);
    let ciphertext = &frame[16..frame.len() - 32];
    let mut expected_tag = [0u8; 32];
    expected_tag.copy_from_slice(&frame[frame.len() - 32..]);

    let calculated = compute_data_tag(psk, seq, ciphertext);
    if !constant_time_eq(&calculated, &expected_tag) {
        return Err(TunnelError::AuthenticationFailed);
    }
    window.accept(seq)?;

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for (block_idx, chunk) in ciphertext.chunks(32).enumerate() {
        let ks = derive_keystream_block(psk, seq, block_idx as u64);
        for (b, k) in chunk.iter().zip(ks.iter()) {
            plaintext.push(b ^ k);
        }
    }
    Ok((seq, plaintext))
}

/// Authenticated UDP Tunnel Relay peer server (`rustrict --tunnel-relay <PORT>`).
pub struct TunnelRelayServer;

impl TunnelRelayServer {
    pub fn run_blocking(port: u16, psk: [u8; 32]) -> io::Result<()> {
        let socket = std::net::UdpSocket::bind(("0.0.0.0", port))?;
        let mut buf = [0u8; 65535];
        let mut window = ReplayWindow::new();
        let responder = ResilientTunnel::new(ResilientTunnelConfig {
            endpoint: std::net::SocketAddr::from(([0, 0, 0, 0], port)),
            psk,
            keepalive_secs: 25,
        });

        loop {
            let (n, peer) = socket.recv_from(&mut buf)?;
            let pkt = &buf[..n];
            if pkt.len() >= 48 && &pkt[..8] == HANDSHAKE_MAGIC {
                if let Ok(nonce) = ResilientTunnel::verify_handshake(pkt, &psk) {
                    let ack = responder.craft_handshake(nonce);
                    let _ = socket.send_to(&ack, peer);
                }
            } else if pkt.len() >= 48 && &pkt[..8] == HEARTBEAT_MAGIC {
                if let Ok(seq) = ResilientTunnel::verify_heartbeat(pkt, &psk) {
                    let ack = responder.craft_heartbeat(seq);
                    let _ = socket.send_to(&ack, peer);
                }
            } else if pkt.len() >= 48 && &pkt[..8] == DATA_MAGIC {
                let _ = decrypt_and_verify_ip_packet(pkt, &psk, &mut window);
            }
        }
    }
}
