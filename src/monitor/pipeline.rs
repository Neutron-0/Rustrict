use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Packet snapshot handed off from the critical forwarding loop to the async inspection worker.
#[derive(Debug, Clone)]
pub struct InspectionPacket {
    pub timestamp_ms: u64,
    pub data: Vec<u8>,
}

/// Snapshot of bounded inspection queue health and drop statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionMetricsSnapshot {
    pub queue_capacity: usize,
    pub queue_depth: usize,
    pub enqueued: u64,
    pub processed: u64,
    pub dropped_queue_full: u64,
    pub malformed_packets: u64,
    pub panics_recovered: u64,
    pub worker_running: bool,
}

#[derive(Debug)]
pub struct InspectionMetrics {
    queue_capacity: usize,
    queue_depth: AtomicUsize,
    enqueued: AtomicU64,
    processed: AtomicU64,
    dropped_queue_full: AtomicU64,
    malformed_packets: AtomicU64,
    panics_recovered: AtomicU64,
    worker_running: AtomicBool,
}

impl InspectionMetrics {
    pub fn new(queue_capacity: usize) -> Self {
        Self {
            queue_capacity,
            queue_depth: AtomicUsize::new(0),
            enqueued: AtomicU64::new(0),
            processed: AtomicU64::new(0),
            dropped_queue_full: AtomicU64::new(0),
            malformed_packets: AtomicU64::new(0),
            panics_recovered: AtomicU64::new(0),
            worker_running: AtomicBool::new(false),
        }
    }

    pub fn record_malformed(&self) {
        self.malformed_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> InspectionMetricsSnapshot {
        InspectionMetricsSnapshot {
            queue_capacity: self.queue_capacity,
            queue_depth: self.queue_depth.load(Ordering::Relaxed),
            enqueued: self.enqueued.load(Ordering::Relaxed),
            processed: self.processed.load(Ordering::Relaxed),
            dropped_queue_full: self.dropped_queue_full.load(Ordering::Relaxed),
            malformed_packets: self.malformed_packets.load(Ordering::Relaxed),
            panics_recovered: self.panics_recovered.load(Ordering::Relaxed),
            worker_running: self.worker_running.load(Ordering::Relaxed),
        }
    }
}

/// Bounded, non-blocking packet inspection pipeline that decouples protocol dissection
/// from the latency-sensitive WinDivert packet forwarding loop.
pub struct InspectionPipeline {
    sender: Mutex<Option<SyncSender<InspectionPacket>>>,
    metrics: Arc<InspectionMetrics>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl InspectionPipeline {
    pub fn new<F>(capacity: usize, handler: F) -> Self
    where
        F: Fn(&InspectionPacket, &InspectionMetrics) + Send + Sync + 'static,
    {
        let cap = capacity.max(16);
        let (tx, rx) = mpsc::sync_channel::<InspectionPacket>(cap);
        let metrics = Arc::new(InspectionMetrics::new(cap));
        let worker_metrics = Arc::clone(&metrics);
        worker_metrics.worker_running.store(true, Ordering::SeqCst);

        let handle = thread::Builder::new()
            .name("rustrict-inspect-worker".to_string())
            .spawn(move || {
                while let Ok(pkt) = rx.recv() {
                    worker_metrics.queue_depth.fetch_sub(1, Ordering::Relaxed);
                    let res = catch_unwind(AssertUnwindSafe(|| {
                        handler(&pkt, &worker_metrics);
                    }));
                    if res.is_err() {
                        worker_metrics
                            .panics_recovered
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    worker_metrics.processed.fetch_add(1, Ordering::Relaxed);
                }
                worker_metrics.worker_running.store(false, Ordering::SeqCst);
            })
            .ok();

        Self {
            sender: Mutex::new(Some(tx)),
            metrics,
            worker: Mutex::new(handle),
        }
    }

    /// Non-blocking enqueue for the packet forwarding loop.
    /// Returns `true` if queued, `false` if saturated/shut down (packet forwarding continues).
    pub fn try_enqueue(&self, data: &[u8]) -> bool {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.try_enqueue_with_timestamp(data, timestamp_ms)
    }

    pub fn try_enqueue_with_timestamp(&self, data: &[u8], timestamp_ms: u64) -> bool {
        let guard = self.sender.lock();
        let Some(ref tx) = *guard else {
            return false;
        };

        let pkt = InspectionPacket {
            timestamp_ms,
            data: data.to_vec(),
        };

        match tx.try_send(pkt) {
            Ok(()) => {
                self.metrics.queue_depth.fetch_add(1, Ordering::Relaxed);
                self.metrics.enqueued.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Full(_)) => {
                self.metrics
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }

    pub fn metrics(&self) -> Arc<InspectionMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn snapshot_metrics(&self) -> InspectionMetricsSnapshot {
        self.metrics.snapshot()
    }

    pub fn shutdown(&self) {
        self.sender.lock().take();
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for InspectionPipeline {
    fn drop(&mut self) {
        self.shutdown();
    }
}
