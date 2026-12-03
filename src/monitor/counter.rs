use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::types::{BitRate, ByteValue};

pub struct HostTrafficStats {
    pub bytes_sent: AtomicU64,
    pub bytes_recv: AtomicU64,
    pub total_bytes_sent: AtomicU64,
    pub total_bytes_recv: AtomicU64,
    /// Per-host sample clock so concurrent readers cannot reset each other's
    /// interval and report near-zero rates.
    last_sampled: parking_lot::Mutex<Instant>,
}

impl Default for HostTrafficStats {
    fn default() -> Self {
        Self {
            bytes_sent: AtomicU64::new(0),
            bytes_recv: AtomicU64::new(0),
            total_bytes_sent: AtomicU64::new(0),
            total_bytes_recv: AtomicU64::new(0),
            last_sampled: parking_lot::Mutex::new(Instant::now()),
        }
    }
}

pub struct BandwidthMeter {
    stats: Arc<RwLock<HashMap<Ipv4Addr, Arc<HostTrafficStats>>>>,
}

impl Default for BandwidthMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl BandwidthMeter {
    pub fn new() -> Self {
        Self {
            stats: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn register_host(&self, ip: Ipv4Addr) {
        self.stats
            .write()
            .entry(ip)
            .or_insert_with(|| Arc::new(HostTrafficStats::default()));
    }

    pub fn unregister_host(&self, ip: &Ipv4Addr) {
        self.stats.write().remove(ip);
    }

    pub fn record_packet(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, len: u64) {
        // Only account traffic involving an already-registered managed host.
        // Auto-inserting both endpoints made the map grow without bound on any
        // unmanaged traffic the observer happened to see.
        let map = self.stats.read();
        let src_stats = map.get(&src_ip);
        let dst_stats = map.get(&dst_ip);
        if src_stats.is_none() && dst_stats.is_none() {
            return;
        }
        if let Some(stats) = src_stats {
            stats.bytes_sent.fetch_add(len, Ordering::Relaxed);
            stats.total_bytes_sent.fetch_add(len, Ordering::Relaxed);
        }
        if let Some(stats) = dst_stats {
            stats.bytes_recv.fetch_add(len, Ordering::Relaxed);
            stats.total_bytes_recv.fetch_add(len, Ordering::Relaxed);
        }
    }

    pub fn sample_rates(&self) -> HashMap<Ipv4Addr, (BitRate, BitRate, ByteValue, ByteValue)> {
        let map = self.stats.read();
        let mut results = HashMap::new();

        for (&ip, stats) in map.iter() {
            let mut last = stats.last_sampled.lock();
            let now = Instant::now();
            let elapsed = (now - *last).as_secs_f64().max(0.001);
            *last = now;
            drop(last);

            let sent = stats.bytes_sent.swap(0, Ordering::Relaxed);
            let recv = stats.bytes_recv.swap(0, Ordering::Relaxed);
            let total_sent = stats.total_bytes_sent.load(Ordering::Relaxed);
            let total_recv = stats.total_bytes_recv.load(Ordering::Relaxed);

            let ul_bps = ((sent as f64 * 8.0) / elapsed) as u64;
            let dl_bps = ((recv as f64 * 8.0) / elapsed) as u64;

            results.insert(
                ip,
                (
                    BitRate(ul_bps),
                    BitRate(dl_bps),
                    ByteValue(total_sent),
                    ByteValue(total_recv),
                ),
            );
        }

        results
    }
}
