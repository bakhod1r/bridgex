//! Read-only dashboards: `/stats/overview`, `/tunnels/history`, `/system`, `/anomalies`,
//! `/roles` and `/rules`. All database work runs on the read pool; the heavier results are
//! cached for [`crate::console::CACHE_TTL`].

use std::sync::atomic::Ordering::Relaxed;

use super::*;
use crate::config::RegistrationMode;
use crate::store::stats::{self, Range, Thresholds};

impl AdminAuth {
    pub(super) fn thresholds(sh: &Shared) -> Thresholds {
        let a = &sh.cfg.admin;
        Thresholds {
            window_mins: i64::from(a.anomaly_window_mins),
            ratio_5xx: a.anomaly_5xx_ratio,
            min_requests: a.anomaly_min_requests,
            traffic_factor: a.anomaly_traffic_factor,
            auth_failures: i64::from(a.anomaly_auth_failures),
            new_tunnels: i64::from(a.anomaly_new_tunnels),
        }
    }

    /// Findings as of now, cached; shared with the live stream.
    pub(crate) async fn findings(&self, sh: &Shared) -> Result<std::sync::Arc<Value>, StoreError> {
        let Some(access) = sh.access.as_ref() else {
            return Err(StoreError::Invalid("needs [state]".into()));
        };
        let (t, now) = (Self::thresholds(sh), (self.clock)());
        sh.console
            .cached("anomalies".to_owned(), || async {
                let list = access
                    .store()
                    .read(move |c| stats::anomalies(c, &t, now))
                    .await?;
                Ok(json!(list
                    .iter()
                    .map(stats::Finding::to_json)
                    .collect::<Vec<_>>()))
            })
            .await
    }

    pub(super) async fn anomalies(&self, sh: &Shared, q: Option<&str>) -> Resp {
        if let Err(r) = query_map(q, &[]) {
            return r;
        }
        match self.findings(sh).await {
            Ok(items) => ok(&json!({
                "generated_at": (self.clock)(),
                "items": *items,
                "thresholds": {
                    "window_mins": sh.cfg.admin.anomaly_window_mins,
                    "error_ratio": sh.cfg.admin.anomaly_5xx_ratio,
                    "min_requests": sh.cfg.admin.anomaly_min_requests,
                    "traffic_factor": sh.cfg.admin.anomaly_traffic_factor,
                    "auth_failures_10m": sh.cfg.admin.anomaly_auth_failures,
                    "new_tunnels_10m": sh.cfg.admin.anomaly_new_tunnels,
                },
            })),
            Err(e) => store_err(e),
        }
    }

    pub(super) async fn stats_overview(&self, sh: &Shared, q: Option<&str>) -> Resp {
        let m = match query_map(q, &["range"]) {
            Ok(m) => m,
            Err(r) => return r,
        };
        let range = match m.get("range").map(String::as_str) {
            None => Range::Hours24,
            Some(s) => match Range::parse(s) {
                Some(r) => r,
                None => return invalid("range must be 1h, 24h, 7d or 30d"),
            },
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let now = (self.clock)();
        let with_paths = sh.cfg.request_log.enabled && sh.cfg.request_log.log_paths;
        // Cached per range and per aligned minute, so the answer is always for a whole
        // number of buckets.
        let key = format!("overview:{}", range.as_str());
        let res = sh
            .console
            .cached(key, || async {
                access
                    .store()
                    .read(move |c| stats::overview(c, range, now, with_paths))
                    .await
            })
            .await;
        match res {
            Ok(v) => {
                let mut v = (*v).clone();
                let live = sh.registry.list();
                v["live"] = json!({
                    "tunnels": live.len(),
                    "paused": live.iter().filter(|t| t.paused().is_some()).count(),
                    "users": live.iter().map(|t| t.user.as_str()).collect::<std::collections::HashSet<_>>().len(),
                });
                ok(&v)
            }
            Err(e) => store_err(e),
        }
    }

    pub(super) async fn tunnels_history(&self, sh: &Shared, q: Option<&str>) -> Resp {
        let m = match query_map(q, &["user", "host", "limit", "cursor"]) {
            Ok(m) => m,
            Err(r) => return r,
        };
        let user = m.get("user").cloned();
        if user.as_deref().is_some_and(|u| u.len() > 200) {
            return invalid("invalid user");
        }
        let host = m.get("host").map(|h| h.to_ascii_lowercase());
        if host.as_deref().is_some_and(|h| !host_like(h, 253)) {
            return invalid("invalid host");
        }
        let scope = format!(
            "history|{}|{}",
            user.as_deref().unwrap_or(""),
            host.as_deref().unwrap_or("")
        );
        let (limit, after) = match self.page(&m, &scope) {
            Ok(p) => p,
            Err(r) => return r,
        };
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(move |c| stats::tunnel_history(c, user.as_deref(), host.as_deref(), after, limit))
            .await;
        match res {
            Ok(rows) => ok(&self.paginate(&scope, limit, rows)),
            Err(e) => store_err(e),
        }
    }

    pub(super) async fn system(&self, sh: &Shared, q: Option<&str>) -> Resp {
        if let Err(r) = query_map(q, &[]) {
            return r;
        }
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let store = access.store().clone();
        let res = sh
            .console
            .cached("system".to_owned(), || async {
                let path = store.path().to_owned();
                let (audit, last_rollup, last_retention, users) = store
                    .read(|c| {
                        Ok((
                            stats::audit_status(c)?,
                            stats::meta_i64(c, "last_rollup_at")?,
                            stats::meta_i64(c, "last_retention_at")?,
                            c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0))?,
                        ))
                    })
                    .await?;
                let size = |p: &std::path::Path| std::fs::metadata(p).map_or(0, |m| m.len());
                let mut wal = path.clone().into_os_string();
                wal.push("-wal");
                Ok::<_, StoreError>(json!({
                    "db": { "size_bytes": size(&path), "wal_bytes": size(std::path::Path::new(&wal)), "users": users },
                    "last_rollup_at": last_rollup,
                    "last_retention_at": last_retention,
                    "audit": audit,
                }))
            })
            .await;
        let mut v = match res {
            Ok(v) => (*v).clone(),
            Err(e) => return store_err(e),
        };
        let r = &sh.cfg.retention;
        v["version"] = json!(env!("CARGO_PKG_VERSION"));
        v["uptime_secs"] = json!(sh.console.started.elapsed().as_secs());
        v["now"] = json!((self.clock)());
        v["retention"] = json!({
            "request_log_days": r.request_log_days,
            "request_log_max_rows": r.request_log_max_rows,
            "minute_rollup_days": r.minute_rollup_days,
            "hour_rollup_days": r.hour_rollup_days,
            "tunnel_history_days": r.tunnel_history_days,
        });
        v["events"] = match &sh.events {
            Some(e) => json!({
                "queue_depth": e.queue_depth(),
                "queue_capacity": e.queue_capacity(),
                "dropped_total": e.dropped(),
            }),
            None => Value::Null,
        };
        v["live"] = json!({
            "tunnels": sh.registry.active_tunnels(),
            "stream_clients": sh.console.sse_clients.load(Relaxed),
            "stream_clients_max": sh.cfg.admin.sse_max_clients,
        });
        ok(&v)
    }

    pub(super) async fn roles(&self, sh: &Shared) -> Resp {
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(|c| {
                let perms = db::role_perms(c)?;
                let mut st =
                    c.prepare("SELECT role, COUNT(*) FROM admin_identities GROUP BY role")?;
                let counts = st
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                    .collect::<Result<HashMap<_, _>, _>>()?;
                Ok((perms, counts))
            })
            .await;
        match res {
            Ok((perms, counts)) => {
                let roles: Vec<Value> = [Role::Admin, Role::Member, Role::Viewer]
                    .into_iter()
                    .map(|r| {
                        json!({
                            "role": r.as_str(),
                            "permissions": perms.list(r),
                            "editable": r != Role::Admin,
                            "identities": counts.get(r.as_str()).copied().unwrap_or(0),
                        })
                    })
                    .collect();
                ok(&json!({
                    "permissions": super::super::perm::Permission::ALL.map(super::super::perm::Permission::key),
                    "admin_only": ["pause"],
                    "roles": roles,
                }))
            }
            Err(e) => store_err(e),
        }
    }

    pub(super) async fn rules(&self, sh: &Shared) -> Resp {
        let Some(access) = sh.access.as_ref() else {
            return internal();
        };
        let res = access
            .store()
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT user_key, status, max_tunnels, max_conns_per_tunnel, requests_per_min, \
                     bytes_per_day, reserved_only FROM users \
                     WHERE max_tunnels IS NOT NULL OR max_conns_per_tunnel IS NOT NULL \
                        OR requests_per_min IS NOT NULL OR bytes_per_day IS NOT NULL OR reserved_only <> 0 \
                     ORDER BY user_key LIMIT ?1",
                )?;
                let quotas = st
                    .query_map([MAX_LISTED], |r| {
                        Ok(json!({
                            "user": r.get::<_, String>(0)?,
                            "status": r.get::<_, String>(1)?,
                            "max_tunnels": r.get::<_, Option<i64>>(2)?,
                            "max_conns_per_tunnel": r.get::<_, Option<i64>>(3)?,
                            "requests_per_min": r.get::<_, Option<i64>>(4)?,
                            "bytes_per_day": r.get::<_, Option<i64>>(5)?,
                            "reserved_only": r.get::<_, i64>(6)? != 0,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let mut st = c.prepare(
                    "SELECT id, name, enabled, metric, threshold, window_secs, min_volume, action, action_secs \
                     FROM abuse_rules ORDER BY id LIMIT ?1",
                )?;
                let abuse = st
                    .query_map([MAX_LISTED], |r| {
                        Ok(json!({
                            "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                            "enabled": r.get::<_, i64>(2)? != 0, "metric": r.get::<_, String>(3)?,
                            "threshold": r.get::<_, f64>(4)?, "window_secs": r.get::<_, i64>(5)?,
                            "min_volume": r.get::<_, i64>(6)?, "action": r.get::<_, String>(7)?,
                            "action_secs": r.get::<_, Option<i64>>(8)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((quotas, abuse))
            })
            .await;
        let (quotas, abuse) = match res {
            Ok(x) => x,
            Err(e) => return store_err(e),
        };
        let (l, reg) = (&sh.cfg.limits, &sh.cfg.registration);
        ok(&json!({
            "registration": {
                "mode": match reg.mode { RegistrationMode::AllowList => "allow_list", RegistrationMode::Approval => "approval" },
                "default_max_tunnels": reg.default_max_tunnels,
            },
            "limits": {
                "tunnels_per_user": l.tunnels_per_user,
                "conns_per_tunnel": l.conns_per_tunnel,
                "conns_per_ip_per_tunnel": l.conns_per_ip_per_tunnel,
                "max_public_conns": l.max_public_conns,
                "control_conns_per_min": l.control_conns_per_min,
                "idle_timeout_secs": l.idle_timeout_secs,
            },
            "user_quotas": quotas,
            "quota_notes": {
                "bytes_per_day": "per UTC day, bytes in both directions, charged when a public connection ends; 0 or unset is unlimited; over budget: 429 with Retry-After until midnight UTC",
            },
            "abuse_rules": abuse,
            "abuse_engine": "not_running",
        }))
    }
}
