//! Roles and permissions. Access is denied by default; this is the single mapping.

use crate::types::Role;

/// Something a route can require.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Permission {
    /// See variable names, metadata and plain values.
    VariablesRead,
    /// Set and delete variables; make a plain one secured.
    VariablesWrite,
    /// Read the audit log.
    AuditRead,
    /// See runners.
    RunnersRead,
    /// Change runners.
    RunnersWrite,
}

impl Permission {
    /// Every permission.
    pub const ALL: [Self; 5] = [
        Self::VariablesRead,
        Self::VariablesWrite,
        Self::AuditRead,
        Self::RunnersRead,
        Self::RunnersWrite,
    ];
}

/// Whether `role` holds `perm`. No role may read secured values, and none manages users.
#[must_use]
pub const fn allows(role: Role, perm: Permission) -> bool {
    match perm {
        Permission::VariablesRead => matches!(role, Role::Viewer | Role::Editor | Role::Admin),
        Permission::VariablesWrite => matches!(role, Role::Editor | Role::Admin),
        Permission::AuditRead | Permission::RunnersRead | Permission::RunnersWrite => {
            matches!(role, Role::Admin)
        }
    }
}
