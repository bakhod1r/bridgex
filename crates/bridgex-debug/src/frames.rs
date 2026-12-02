//! `frames`: speak just enough of the control protocol to print what a server sends.

use std::time::Duration;

use anyhow::{bail, Context};
use bridgex_proto::{
    write_frame, ClientMsg, FrameReader, ProtoError, Protocol, ServerMsg, PROTOCOL_VERSION,
};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Connect, send `Hello` (and `OpenTunnel` when a token is given), print each decoded
/// server frame as one JSON line, answer pings, and stop after `duration` or on close.
pub async fn run(
    addr: &str,
    token: Option<String>,
    subdomain: Option<String>,
    duration: Duration,
) -> anyhow::Result<()> {
    let stream = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .context("connect timed out")?
        .with_context(|| format!("connecting to {addr}"))?;
    let (rd, mut wr) = stream.into_split();
    let mut rd = FrameReader::new(rd);

    let hello = ClientMsg::Hello {
        version: PROTOCOL_VERSION,
        client: concat!("bridgex-debug/", env!("CARGO_PKG_VERSION")).to_owned(),
    };
    print_frame("->", &hello)?;
    write_frame(&mut wr, &hello).await?;

    if let Some(token) = token {
        let open = ClientMsg::OpenTunnel {
            protocol: Protocol::Http,
            subdomain,
            cname: None,
            token,
        };
        // The token is deliberately not echoed.
        eprintln!("-> {{\"type\":\"open_tunnel\",...}}");
        write_frame(&mut wr, &open).await?;
    } else if subdomain.is_some() {
        bail!("--subdomain needs --token");
    }

    let deadline = tokio::time::sleep(duration);
    tokio::pin!(deadline);
    loop {
        let msg = tokio::select! {
            () = &mut deadline => return Ok(()),
            res = rd.read::<ServerMsg>() => match res {
                Ok(m) => m,
                Err(ProtoError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    eprintln!("(server closed the connection)");
                    return Ok(());
                }
                Err(e) => return Err(e).context("reading frame"),
            },
        };
        print_frame("<-", &msg)?;
        if let ServerMsg::Ping { nonce } = msg {
            write_frame(&mut wr, &ClientMsg::Pong { nonce }).await?;
        }
    }
}

fn print_frame<T: serde::Serialize>(dir: &str, msg: &T) -> anyhow::Result<()> {
    eprintln!("{dir} {}", serde_json::to_string(msg)?);
    Ok(())
}
