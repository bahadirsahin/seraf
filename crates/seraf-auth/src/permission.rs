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
    /// See and change the webhook settings (ADR 0024). Admin only.
    Settings,
}

impl Permission {
    /// Every permission.
    pub const ALL: [Self; 6] = [
        Self::VariablesRead,
        Self::VariablesWrite,
        Self::AuditRead,
        Self::RunnersRead,
        Self::RunnersWrite,
        Self::Settings,
    ];
}

/// Whether `role` holds `perm`. No role may read secured values, and none manages users.
#[must_use]
pub const fn allows(role: Role, perm: Permission) -> bool {
    match perm {
        Permission::VariablesRead => matches!(role, Role::User | Role::Admin),
        Permission::VariablesWrite
        | Permission::AuditRead
        | Permission::RunnersRead
        | Permission::RunnersWrite
        | Permission::Settings => matches!(role, Role::Admin),
    }
}
