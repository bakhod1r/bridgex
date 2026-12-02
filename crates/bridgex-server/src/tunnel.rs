//! A live tunnel and its pending-connection table.

use std::sync::Arc;

use bridgex_proto::{Protocol, ServerMsg};
use dashmap::{mapref::entry::Entry, DashMap};
use rand::{rngs::OsRng, RngCore};
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::auth::UserId;
use crate::pending::PendingConn;

pub struct Tunnel {
    pub id: String,
    pub user: UserId,
    pub hostname: String,
    pub protocol: Protocol,
    pub private_port: u16,
    /// Public listener port; `Some` only for TCP tunnels.
    pub public_port: Option<u16>,
    /// Feeds the single writer task that owns the control socket's write half.
    pub control_tx: mpsc::Sender<ServerMsg>,
    pub pending: DashMap<u64, PendingConn>,
    pub conn_limit: Arc<Semaphore>,
    /// Bounds data-port sockets that have not completed pairing yet.
    pub unpaired_limit: Arc<Semaphore>,
    /// Stops acceptors; child of the global shutdown token.
    pub cancel: CancellationToken,
    /// Kills spliced connections; cancelled only when the tunnel is gone.
    pub closed: CancellationToken,
}

impl Tunnel {
    pub(crate) fn close(&self) {
        self.cancel.cancel();
        self.closed.cancel();
    }

    /// Store a pending connection under a fresh random single-use id.
    pub fn add_pending(&self, conn: PendingConn) -> u64 {
        loop {
            let id = OsRng.next_u64();
            match self.pending.entry(id) {
                Entry::Vacant(v) => {
                    v.insert(conn);
                    return id;
                }
                Entry::Occupied(_) => {}
            }
        }
    }
}
