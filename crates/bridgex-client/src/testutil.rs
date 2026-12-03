//! Scriptable fake control server for unit tests of the session and reconnect logic.

use std::future::Future;
use std::net::SocketAddr;

use bridgex_proto::{write_frame, ClientMsg, FrameReader, Protocol, ServerMsg, PROTOCOL_VERSION};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::{ClientConfig, TunnelSpec};

pub(crate) type Rd = FrameReader<ReadHalf<TcpStream>>;
pub(crate) type Wr = WriteHalf<TcpStream>;

/// Listen on loopback and run `script` for the first accepted connection.
pub(crate) async fn fake_server<T, F, Fut>(script: F) -> (SocketAddr, JoinHandle<T>)
where
    T: Send + 'static,
    F: FnOnce(Rd, Wr) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (rd, wr) = tokio::io::split(sock);
        script(FrameReader::new(rd), wr).await
    });
    (addr, handle)
}

/// Like [`fake_server`] but runs `script(n, ..)` for every connection (n counts from 0).
pub(crate) async fn fake_server_loop<F, Fut>(script: F) -> SocketAddr
where
    F: Fn(usize, Rd, Wr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let script = std::sync::Arc::new(script);
    tokio::spawn(async move {
        let mut n = 0;
        while let Ok((sock, _)) = listener.accept().await {
            let (rd, wr) = tokio::io::split(sock);
            tokio::spawn(script(n, FrameReader::new(rd), wr));
            n += 1;
        }
    });
    addr
}

pub(crate) fn client_cfg(server: SocketAddr, protocol: Protocol, reconnect: bool) -> ClientConfig {
    ClientConfig {
        server: server.to_string(),
        token: "tok".into(),
        spec: TunnelSpec {
            protocol,
            subdomain: None,
            cname: None,
            local_host: "127.0.0.1".into(),
            local_port: 1,
        },
        reconnect,
        insecure_plaintext: true,
        ca_cert: None,
    }
}

pub(crate) fn welcome(version: u16, heartbeat_secs: u32) -> ServerMsg {
    ServerMsg::Welcome {
        version,
        server: "fake".into(),
        heartbeat_secs,
    }
}

pub(crate) fn opened(hostname: &str, protocol: Protocol, private_port: u16) -> ServerMsg {
    ServerMsg::TunnelOpened {
        tunnel_id: "tid".into(),
        hostname: hostname.into(),
        protocol,
        public_port: None,
        private_port,
        tls: false,
    }
}

/// Read Hello, answer Welcome, read OpenTunnel and return it.
pub(crate) async fn accept_hello(rd: &mut Rd, wr: &mut Wr, heartbeat_secs: u32) -> ClientMsg {
    let hello = rd.read::<ClientMsg>().await.unwrap();
    assert!(matches!(hello, ClientMsg::Hello { version, .. } if version == PROTOCOL_VERSION));
    write_frame(wr, &welcome(PROTOCOL_VERSION, heartbeat_secs))
        .await
        .unwrap();
    rd.read::<ClientMsg>().await.unwrap()
}
