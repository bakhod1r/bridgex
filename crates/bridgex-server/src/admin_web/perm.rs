//! Roles, permissions and the static route table (ADMIN_PLAN section 7a).
//!
//! Authorization is decided here, on the server, for every `/admin/api` request. A route that
//! is not in [`ROUTES`] is denied.

use std::collections::{BTreeMap, BTreeSet};

use hyper::Method;

/// One console capability. Keys match `console-mock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    ViewDashboard,
    ViewTunnels,
    ViewActivity,
    Pause,
    Kick,
    ManageUsers,
    ViewAudit,
    ManageSetup,
}

impl Permission {
    pub const ALL: [Permission; 8] = [
        Self::ViewDashboard,
        Self::ViewTunnels,
        Self::ViewActivity,
        Self::Pause,
        Self::Kick,
        Self::ManageUsers,
        Self::ViewAudit,
        Self::ManageSetup,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::ViewDashboard => "view_dashboard",
            Self::ViewTunnels => "view_tunnels",
            Self::ViewActivity => "view_activity",
            Self::Pause => "pause",
            Self::Kick => "kick",
            Self::ManageUsers => "manage_users",
            Self::ViewAudit => "view_audit",
            Self::ManageSetup => "manage_setup",
        }
    }

    pub fn from_key(k: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.key() == k)
    }
}

/// Console role stored in `admin_identities.role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    Admin,
    Member,
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Member => "member",
            Self::Viewer => "viewer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }
}

/// Role to permission map; persisted as JSON under `meta.role_perms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolePerms(BTreeMap<Role, BTreeSet<Permission>>);

impl Default for RolePerms {
    fn default() -> Self {
        use Permission::{ViewActivity, ViewDashboard, ViewTunnels};
        Self(BTreeMap::from([
            (
                Role::Member,
                BTreeSet::from([ViewDashboard, ViewTunnels, ViewActivity]),
            ),
            (Role::Viewer, BTreeSet::from([ViewDashboard, ViewTunnels])),
        ]))
    }
}

impl RolePerms {
    /// Parses the stored JSON (`{"member":["view_dashboard",..],"viewer":[..]}`). The admin
    /// row is ignored (always everything) and `pause` is stripped from every other role.
    /// Anything unparsable falls back to the defaults (fail closed to the least privilege
    /// the plan ships).
    pub fn from_json(s: &str) -> Self {
        let Ok(raw) = serde_json::from_str::<BTreeMap<String, Vec<String>>>(s) else {
            return Self::default();
        };
        let mut map = BTreeMap::new();
        for role in [Role::Member, Role::Viewer] {
            let perms = raw
                .get(role.as_str())
                .map(|v| {
                    v.iter()
                        .filter_map(|k| Permission::from_key(k))
                        .filter(|p| *p != Permission::Pause)
                        .collect()
                })
                .unwrap_or_default();
            map.insert(role, perms);
        }
        Self(map)
    }

    pub fn to_json(&self) -> String {
        let m: BTreeMap<&str, Vec<&str>> = self
            .0
            .iter()
            .map(|(r, ps)| (r.as_str(), ps.iter().map(|p| p.key()).collect()))
            .collect();
        serde_json::to_string(&m).unwrap_or_default()
    }

    pub fn has(&self, role: Role, p: Permission) -> bool {
        role == Role::Admin || self.0.get(&role).is_some_and(|s| s.contains(&p))
    }

    /// Replaces a role's permissions. The admin row is never stored and `pause` is dropped
    /// (admin only), mirroring [`Self::from_json`].
    pub fn set(&mut self, role: Role, perms: impl IntoIterator<Item = Permission>) {
        if role != Role::Admin {
            self.0.insert(
                role,
                perms
                    .into_iter()
                    .filter(|p| *p != Permission::Pause)
                    .collect(),
            );
        }
    }

    /// Permission keys for `role`, in stable order.
    pub fn list(&self, role: Role) -> Vec<&'static str> {
        Permission::ALL
            .into_iter()
            .filter(|p| self.has(role, *p))
            .map(Permission::key)
            .collect()
    }
}

/// What a route needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Any valid session (the handler may narrow further, e.g. SSE topics).
    Any,
    Perm(Permission),
}

use Permission::{
    Kick, ManageSetup, ManageUsers, Pause, ViewActivity, ViewAudit, ViewDashboard, ViewTunnels,
};

/// `(method, pattern, access)`; `*` matches exactly one non-empty segment. Paths are relative
/// to `/admin/api`.
pub const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/session", Access::Any),
    ("POST", "/logout", Access::Any),
    ("GET", "/stats/overview", Access::Perm(ViewDashboard)),
    ("GET", "/anomalies", Access::Perm(ViewDashboard)),
    ("GET", "/system", Access::Perm(ViewDashboard)),
    ("GET", "/stream", Access::Any),
    ("GET", "/tunnels", Access::Perm(ViewTunnels)),
    ("GET", "/tunnels/history", Access::Perm(ViewTunnels)),
    ("POST", "/tunnels/*/kick", Access::Perm(Kick)),
    ("POST", "/tunnels/*/pause", Access::Perm(Pause)),
    ("POST", "/tunnels/*/resume", Access::Perm(Pause)),
    ("GET", "/activity", Access::Perm(ViewActivity)),
    ("GET", "/users", Access::Perm(ManageUsers)),
    ("GET", "/users/*", Access::Perm(ManageUsers)),
    ("GET", "/roles", Access::Perm(ManageUsers)),
    ("POST", "/users", Access::Perm(ManageUsers)),
    ("PATCH", "/users/*", Access::Perm(ManageUsers)),
    ("POST", "/users/*/approve", Access::Perm(ManageUsers)),
    ("POST", "/users/*/reject", Access::Perm(ManageUsers)),
    ("POST", "/users/*/reconsider", Access::Perm(ManageUsers)),
    ("POST", "/users/*/block", Access::Perm(ManageUsers)),
    ("POST", "/users/*/unblock", Access::Perm(ManageUsers)),
    ("POST", "/users/*/disable", Access::Perm(ManageUsers)),
    ("POST", "/users/*/enable", Access::Perm(ManageUsers)),
    ("POST", "/users/*/reset-password", Access::Perm(ManageUsers)),
    ("POST", "/users/*/tokens", Access::Perm(ManageUsers)),
    ("DELETE", "/users/*/tokens/*", Access::Perm(ManageUsers)),
    ("PUT", "/roles/*", Access::Perm(ManageUsers)),
    ("GET", "/audit", Access::Perm(ViewAudit)),
    ("GET", "/audit/verify", Access::Perm(ViewAudit)),
    ("GET", "/reserved-names", Access::Perm(ManageSetup)),
    ("POST", "/reserved-names", Access::Perm(ManageSetup)),
    ("DELETE", "/reserved-names/*", Access::Perm(ManageSetup)),
    ("GET", "/ipblocks", Access::Perm(ManageSetup)),
    ("POST", "/ipblocks", Access::Perm(ManageSetup)),
    ("DELETE", "/ipblocks/*", Access::Perm(ManageSetup)),
    ("GET", "/rules", Access::Perm(ManageSetup)),
    ("POST", "/rules", Access::Perm(ManageSetup)),
    ("PATCH", "/rules/*", Access::Perm(ManageSetup)),
    ("PUT", "/rules/*", Access::Perm(ManageSetup)),
    ("DELETE", "/rules/*", Access::Perm(ManageSetup)),
];

fn matches(pattern: &str, path: &str) -> bool {
    let mut p = pattern.split('/');
    let mut q = path.split('/');
    loop {
        match (p.next(), q.next()) {
            (None, None) => return true,
            (Some("*"), Some(seg)) if !seg.is_empty() => {}
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

/// Access rule for `method path`, or `None` when the route is not listed (denied).
pub fn lookup(method: &Method, path: &str) -> Option<Access> {
    ROUTES
        .iter()
        .find(|(m, pat, _)| *m == method.as_str() && matches(pat, path))
        .map(|(_, _, a)| *a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_the_plan() {
        let rp = RolePerms::default();
        assert_eq!(rp.list(Role::Admin).len(), 8);
        assert_eq!(
            rp.list(Role::Member),
            ["view_dashboard", "view_tunnels", "view_activity"]
        );
        assert_eq!(rp.list(Role::Viewer), ["view_dashboard", "view_tunnels"]);
    }

    #[test]
    fn json_roundtrip_and_hardening() {
        let rp = RolePerms::default();
        assert_eq!(RolePerms::from_json(&rp.to_json()), rp);
        // Pause can never be granted to a non-admin; admin row is ignored; junk -> defaults.
        let j = r#"{"admin":[],"member":["pause","kick","bogus"],"viewer":[]}"#;
        let rp = RolePerms::from_json(j);
        assert_eq!(rp.list(Role::Member), ["kick"]);
        assert!(rp.list(Role::Viewer).is_empty());
        assert_eq!(rp.list(Role::Admin).len(), 8);
        assert_eq!(RolePerms::from_json("not json"), RolePerms::default());
    }

    #[test]
    fn set_strips_pause_and_ignores_admin() {
        let mut rp = RolePerms::default();
        rp.set(Role::Viewer, [Permission::Pause, Permission::Kick]);
        assert_eq!(rp.list(Role::Viewer), ["kick"]);
        rp.set(Role::Admin, []);
        assert_eq!(rp.list(Role::Admin).len(), 8);
    }

    #[test]
    fn route_table_matching() {
        let l = |m: &str, p: &str| lookup(&m.parse().unwrap(), p);
        assert_eq!(l("GET", "/session"), Some(Access::Any));
        assert_eq!(l("POST", "/tunnels/abc/kick"), Some(Access::Perm(Kick)));
        assert_eq!(l("POST", "/tunnels//kick"), None);
        assert_eq!(l("DELETE", "/tunnels/abc"), None);
        assert_eq!(l("POST", "/tunnels/abc/pause"), Some(Access::Perm(Pause)));
        assert_eq!(
            l("GET", "/tunnels/history"),
            Some(Access::Perm(ViewTunnels))
        );
        assert_eq!(l("POST", "/live/pause"), None);
        assert_eq!(l("GET", "/users/7/tokens"), None);
        assert_eq!(l("GET", "/audit/verify"), Some(Access::Perm(ViewAudit)));
        assert_eq!(l("POST", "/session"), None);
        assert_eq!(l("GET", "/nope"), None);
        assert_eq!(l("GET", "/users/7/tokens/x/y"), None);
    }
}
