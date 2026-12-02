//! Prometheus metrics. Every label value comes from a closed enum, so cardinality is bounded
//! by construction (no hostnames, users or peer addresses ever become labels).

use bridgex_proto::Protocol;
use prometheus::{
    Encoder, Histogram, HistogramOpts, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts,
    Registry, TextEncoder,
};

const PROTOCOLS: [Protocol; 2] = [Protocol::Http, Protocol::Tcp];

/// Outcome of one public connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicResult {
    /// Matched with a client data connection.
    Paired,
    /// No tunnel for the requested host.
    NotFound,
    /// Per-tunnel connection limit hit.
    Limited,
    /// Client never paired within the pending timeout.
    Timeout,
    /// Bad request, control queue full, or server shutting down.
    Rejected,
}

impl PublicResult {
    const ALL: [Self; 5] = [
        Self::Paired,
        Self::NotFound,
        Self::Limited,
        Self::Timeout,
        Self::Rejected,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Paired => "paired",
            Self::NotFound => "not_found",
            Self::Limited => "limited",
            Self::Timeout => "timeout",
            Self::Rejected => "rejected",
        }
    }
}

fn proto_label(p: Protocol) -> &'static str {
    match p {
        Protocol::Http => "http",
        Protocol::Tcp => "tcp",
    }
}

/// All server metrics. Cheap to clone handles live inside; share via `Arc`.
pub struct Metrics {
    registry: Registry,
    tunnels: IntGaugeVec,
    control_conns: IntCounter,
    public_conns: IntCounterVec,
    pending: IntGauge,
    bytes_in: IntCounter,
    bytes_out: IntCounter,
    pair_latency: Histogram,
    auth_failures: IntCounter,
}

impl Metrics {
    /// Build and register every metric, pre-creating all label combinations so they are
    /// exported (at zero) from the first scrape.
    ///
    /// # Panics
    /// Never in practice: names and labels are static and registered exactly once.
    #[must_use]
    pub fn new() -> Self {
        let registry = Registry::new();
        let tunnels = IntGaugeVec::new(
            Opts::new("bridgex_tunnels_active", "Open tunnels."),
            &["protocol"],
        )
        .expect("static metric");
        let control_conns = IntCounter::new(
            "bridgex_control_conns_total",
            "Control connections accepted.",
        )
        .expect("static metric");
        let public_conns = IntCounterVec::new(
            Opts::new(
                "bridgex_public_conns_total",
                "Public connections by result.",
            ),
            &["protocol", "result"],
        )
        .expect("static metric");
        let pending = IntGauge::new(
            "bridgex_pending_conns",
            "Public connections waiting for pairing.",
        )
        .expect("static metric");
        let bytes = IntCounterVec::new(
            Opts::new("bridgex_bytes_total", "Bytes relayed through tunnels."),
            &["direction"],
        )
        .expect("static metric");
        let pair_latency = Histogram::with_opts(
            HistogramOpts::new(
                "bridgex_pair_latency_seconds",
                "Time from public accept to client pairing.",
            )
            .buckets(vec![
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
            ]),
        )
        .expect("static metric");
        let auth_failures = IntCounter::new(
            "bridgex_auth_failures_total",
            "Rejected authentication attempts.",
        )
        .expect("static metric");

        registry
            .register(Box::new(tunnels.clone()))
            .and_then(|()| registry.register(Box::new(control_conns.clone())))
            .and_then(|()| registry.register(Box::new(public_conns.clone())))
            .and_then(|()| registry.register(Box::new(pending.clone())))
            .and_then(|()| registry.register(Box::new(bytes.clone())))
            .and_then(|()| registry.register(Box::new(pair_latency.clone())))
            .and_then(|()| registry.register(Box::new(auth_failures.clone())))
            .expect("metrics registered once");

        for p in PROTOCOLS {
            tunnels.with_label_values(&[proto_label(p)]);
            for r in PublicResult::ALL {
                public_conns.with_label_values(&[proto_label(p), r.label()]);
            }
        }
        Self {
            registry,
            tunnels,
            control_conns,
            public_conns,
            pending,
            bytes_in: bytes.with_label_values(&["in"]),
            bytes_out: bytes.with_label_values(&["out"]),
            pair_latency,
            auth_failures,
        }
    }

    pub fn control_conn(&self) {
        self.control_conns.inc();
    }

    pub fn auth_failure(&self) {
        self.auth_failures.inc();
    }

    pub fn public_conn(&self, protocol: Protocol, result: PublicResult) {
        self.public_conns
            .with_label_values(&[proto_label(protocol), result.label()])
            .inc();
    }

    pub fn observe_pair_latency(&self, seconds: f64) {
        self.pair_latency.observe(seconds);
    }

    /// Counter for bytes read from (`in`) the public peer.
    pub(crate) fn bytes_in(&self) -> IntCounter {
        self.bytes_in.clone()
    }

    /// Counter for bytes written to (`out`) the public peer.
    pub(crate) fn bytes_out(&self) -> IntCounter {
        self.bytes_out.clone()
    }

    /// Gauge that stays incremented while the returned guard lives.
    pub fn track_tunnel(&self, protocol: Protocol) -> GaugeGuard {
        GaugeGuard::new(self.tunnels.with_label_values(&[proto_label(protocol)]))
    }

    pub fn track_pending(&self) -> GaugeGuard {
        GaugeGuard::new(self.pending.clone())
    }

    /// Prometheus text exposition of every metric.
    pub fn render(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4096);
        // Encoding into a Vec cannot fail for well-formed registries.
        if let Err(e) = TextEncoder::new().encode(&self.registry.gather(), &mut out) {
            tracing::error!(error = %e, "metrics encoding failed");
            out.clear();
        }
        out
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Decrements its gauge on drop, so every exit path balances the count.
#[derive(Debug)]
pub struct GaugeGuard(IntGauge);

impl GaugeGuard {
    fn new(gauge: IntGauge) -> Self {
        gauge.inc();
        Self(gauge)
    }
}

impl Drop for GaugeGuard {
    fn drop(&mut self) {
        self.0.dec();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_series_present_and_guards_balance() {
        let m = Metrics::new();
        let g = m.track_tunnel(Protocol::Tcp);
        let text = String::from_utf8(m.render()).unwrap();
        for name in [
            "bridgex_tunnels_active{protocol=\"tcp\"} 1",
            "bridgex_control_conns_total 0",
            "bridgex_public_conns_total{protocol=\"http\",result=\"paired\"} 0",
            "bridgex_pending_conns 0",
            "bridgex_bytes_total{direction=\"in\"} 0",
            "bridgex_pair_latency_seconds_count 0",
            "bridgex_auth_failures_total 0",
        ] {
            assert!(text.contains(name), "missing {name}\n{text}");
        }
        drop(g);
        let text = String::from_utf8(m.render()).unwrap();
        assert!(text.contains("bridgex_tunnels_active{protocol=\"tcp\"} 0"));
    }
}
