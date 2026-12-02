//! Control-plane and pairing messages.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Wire protocol version sent in `Hello` / `Welcome`.
pub const PROTOCOL_VERSION: u16 = 1;

/// Kind of tunnel.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http,
    Tcp,
}

/// Client to server, control connection.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Hello {
        version: u16,
        client: String,
    },
    OpenTunnel {
        protocol: Protocol,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subdomain: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cname: Option<String>,
        token: String,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Close,
}

/// Server to client, control connection.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Welcome {
        version: u16,
        server: String,
        heartbeat_secs: u32,
    },
    TunnelOpened {
        tunnel_id: String,
        hostname: String,
        protocol: Protocol,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_port: Option<u16>,
        private_port: u16,
        /// The hostname is also served over HTTPS (absent from older servers).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        tls: bool,
    },
    ConnectionReceived {
        conn_id: u64,
        client_ip: IpAddr,
        client_port: u16,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
    Shutdown {
        reason: String,
        retry_after_secs: u32,
    },
}

/// First (only) frame on a data connection to the private port.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub conn_id: u64,
    pub tunnel_id: String,
}

/// Machine-readable error reason carried by [`ServerMsg::Error`].
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    VersionMismatch,
    Unauthorized,
    SubdomainInvalid,
    SubdomainTaken,
    TunnelLimit,
    ConnLimit,
    RateLimited,
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json<T: Serialize>(v: &T) -> String {
        serde_json::to_string(v).unwrap()
    }

    #[test]
    fn client_snapshots() {
        assert_eq!(
            json(&ClientMsg::Hello {
                version: 1,
                client: "bridgex-client/0.1.0".into()
            }),
            r#"{"type":"hello","version":1,"client":"bridgex-client/0.1.0"}"#
        );
        assert_eq!(
            json(&ClientMsg::OpenTunnel {
                protocol: Protocol::Http,
                subdomain: Some("foo".into()),
                cname: None,
                token: "t".into(),
            }),
            r#"{"type":"open_tunnel","protocol":"http","subdomain":"foo","token":"t"}"#
        );
        assert_eq!(
            json(&ClientMsg::Ping { nonce: 7 }),
            r#"{"type":"ping","nonce":7}"#
        );
        assert_eq!(
            json(&ClientMsg::Pong { nonce: 7 }),
            r#"{"type":"pong","nonce":7}"#
        );
        assert_eq!(json(&ClientMsg::Close), r#"{"type":"close"}"#);
    }

    #[test]
    fn server_snapshots() {
        assert_eq!(
            json(&ServerMsg::Welcome {
                version: 1,
                server: "s".into(),
                heartbeat_secs: 15
            }),
            r#"{"type":"welcome","version":1,"server":"s","heartbeat_secs":15}"#
        );
        assert_eq!(
            json(&ServerMsg::TunnelOpened {
                tunnel_id: "id".into(),
                hostname: "foo.example.com".into(),
                protocol: Protocol::Tcp,
                public_port: Some(30001),
                private_port: 20001,
                tls: false,
            }),
            concat!(
                r#"{"type":"tunnel_opened","tunnel_id":"id","hostname":"foo.example.com","#,
                r#""protocol":"tcp","public_port":30001,"private_port":20001}"#
            )
        );
        assert_eq!(
            json(&ServerMsg::ConnectionReceived {
                conn_id: u64::MAX,
                client_ip: "::1".parse().unwrap(),
                client_port: 5,
            }),
            r#"{"type":"connection_received","conn_id":18446744073709551615,"client_ip":"::1","client_port":5}"#
        );
        assert_eq!(
            json(&ServerMsg::Error {
                code: ErrorCode::SubdomainTaken,
                message: "m".into()
            }),
            r#"{"type":"error","code":"subdomain_taken","message":"m"}"#
        );
        assert_eq!(
            json(&ServerMsg::Shutdown {
                reason: "r".into(),
                retry_after_secs: 5
            }),
            r#"{"type":"shutdown","reason":"r","retry_after_secs":5}"#
        );
        assert_eq!(
            json(&Pair {
                conn_id: 1,
                tunnel_id: "t".into()
            }),
            r#"{"conn_id":1,"tunnel_id":"t"}"#
        );
    }

    #[test]
    fn tunnel_opened_tls_flag_is_optional_on_the_wire() {
        let old = r#"{"type":"tunnel_opened","tunnel_id":"i","hostname":"h","protocol":"http","private_port":1}"#;
        let ServerMsg::TunnelOpened { tls, .. } = serde_json::from_str(old).unwrap() else {
            panic!("wrong variant");
        };
        assert!(!tls);
        let on = ServerMsg::TunnelOpened {
            tunnel_id: "i".into(),
            hostname: "h".into(),
            protocol: Protocol::Http,
            public_port: None,
            private_port: 1,
            tls: true,
        };
        assert!(json(&on).ends_with(r#""private_port":1,"tls":true}"#));
    }

    #[test]
    fn error_code_names() {
        let all = [
            (ErrorCode::VersionMismatch, "version_mismatch"),
            (ErrorCode::Unauthorized, "unauthorized"),
            (ErrorCode::SubdomainInvalid, "subdomain_invalid"),
            (ErrorCode::SubdomainTaken, "subdomain_taken"),
            (ErrorCode::TunnelLimit, "tunnel_limit"),
            (ErrorCode::ConnLimit, "conn_limit"),
            (ErrorCode::RateLimited, "rate_limited"),
            (ErrorCode::Internal, "internal"),
        ];
        for (code, name) in all {
            assert_eq!(json(&code), format!("\"{name}\""));
        }
    }

    #[test]
    fn optional_fields_may_be_absent_and_unknown_fields_ignored() {
        let m: ClientMsg = serde_json::from_str(
            r#"{"type":"open_tunnel","protocol":"tcp","token":"t","future_field":true}"#,
        )
        .unwrap();
        assert_eq!(
            m,
            ClientMsg::OpenTunnel {
                protocol: Protocol::Tcp,
                subdomain: None,
                cname: None,
                token: "t".into()
            }
        );
    }

    #[test]
    fn unknown_type_rejected() {
        assert!(serde_json::from_str::<ClientMsg>(r#"{"type":"nope"}"#).is_err());
    }
}
