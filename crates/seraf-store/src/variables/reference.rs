//! The list resolution as it was before lists were built one row at a time, unchanged, as the
//! reference that the tests compare against. Test code only.

use std::collections::BTreeMap;

use super::*;

// The winner rule has its own copy, so that a change to it shows.
/// Walks the scopes of a context from the most specific (environment, repository, then
/// global if allowed). At each scope: a lifecycle row that withholds the name ends the walk
/// as masked; otherwise a definition at that scope wins; otherwise on to the next scope. A
/// withheld definition therefore hides the name at its own scope and every broader one, with
/// no fallback (ADR 0024).
fn walk(
    gate: Option<&Gate<'_>>,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    include_global: bool,
    name: &str,
    defined: impl Fn(Scope) -> bool,
) -> Walked {
    for scope in [Scope::Environment, Scope::Repository, Scope::Global] {
        match scope {
            Scope::Environment if env.is_none() => continue,
            Scope::Global if !include_global => continue,
            _ => {}
        }
        if let Some(g) = gate
            && let Some(why) = g
                .row_at(scope, repo, env, name)
                .and_then(|l| l.withheld(g.now))
        {
            return Walked::Masked(scope, why);
        }
        if defined(scope) {
            return Walked::Winner(scope);
        }
    }
    Walked::Missing
}

fn has_scope(metas: &[Meta], scope: Scope) -> bool {
    metas.iter().any(|m| m.scope == i64::from(scope_tag(scope)))
}

/// The candidates of a context grouped by name, in byte order of the names.
fn grouped_candidates(
    conn: &Connection,
    repo_id: Option<i64>,
    env_id: Option<i64>,
    include_global: bool,
) -> Result<BTreeMap<String, Vec<Meta>>, StoreError> {
    let mut stmt = conn.prepare_cached(&format!("{CANDIDATES} ORDER BY v.name, v.scope DESC"))?;
    let mut rows = stmt.query(params![repo_id, env_id, i64::from(include_global)])?;
    let mut groups: BTreeMap<String, Vec<Meta>> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        groups
            .entry(row.get(0)?)
            .or_default()
            .push(Meta::read(row)?);
    }
    Ok(groups)
}

/// [`Store::resolve_all`] with the global scope optional and an optional filter on names
/// (empty means all). The filter only narrows what is returned: it never changes which
/// definition wins.
///
/// With a `gate`, withheld names are left out as missing ones are, decided from metadata
/// before any value is read. The names in `only` that are withheld are added to `hits`; with
/// no filter, nothing specific was asked for and `hits` stays empty.
#[allow(clippy::too_many_arguments)] // as `resolve_in`
pub(crate) fn resolve_all_in(
    mk: &MasterKey,
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    include_secured: bool,
    only: &[VariableName],
    include_global: bool,
    gate: Option<&Gate<'_>>,
    hits: &mut Vec<Hit>,
) -> Result<Vec<Variable>, StoreError> {
    let (repo_id, env_id) = resolve_ids(conn, repo, env)?;
    let groups = grouped_candidates(conn, repo_id, env_id, include_global)?;
    // Every stored name must be valid, whether or not it is asked for.
    for raw_name in groups.keys() {
        parse_name(raw_name)?;
    }
    let wanted: Vec<String> = if only.is_empty() {
        groups.keys().cloned().collect()
    } else {
        let mut names: Vec<String> = only.iter().map(|n| n.as_str().to_owned()).collect();
        names.sort_unstable();
        names.dedup();
        names
    };
    let mut out = Vec::new();
    for raw_name in wanted {
        let name = parse_name(&raw_name)?;
        let metas = groups.get(&raw_name).map_or(&[][..], Vec::as_slice);
        let scope = match walk(gate, repo, env, include_global, &raw_name, |s| {
            has_scope(metas, s)
        }) {
            Walked::Missing => continue,
            Walked::Masked(scope, withheld) => {
                if !only.is_empty() {
                    hits.push(Hit {
                        name,
                        scope,
                        withheld,
                    });
                }
                continue;
            }
            Walked::Winner(scope) => scope,
        };
        let meta = metas
            .iter()
            .find(|m| m.scope == i64::from(scope_tag(scope)))
            .ok_or(StoreError::Integrity)?;
        if !include_secured && flag(meta.secured)? {
            continue; // hidden winner: no fallback
        }
        let stored = read_blob(conn, meta.id, meta.version)?.ok_or(StoreError::Integrity)?;
        let names = Names::for_lookup(scope_from_tag(meta.scope)?, repo, env);
        out.push(RawRow::from_meta(meta, meta.version, stored).decrypt(mk, &names, name)?);
    }
    Ok(out)
}

/// The names, scopes and versions of what [`resolve_all_in`] would find, secured ones
/// included, each with the expiry of the winning definition's lifecycle row (a served
/// variable may have one). No value is read or decrypted.
pub(crate) fn resolve_info_in(
    conn: &Connection,
    repo: &RepositorySlug,
    env: Option<&EnvironmentName>,
    include_global: bool,
    gate: Option<&Gate<'_>>,
) -> Result<Vec<(VariableInfo, Option<i64>)>, StoreError> {
    let (repo_id, env_id) = resolve_ids(conn, repo, env)?;
    let groups = grouped_candidates(conn, repo_id, env_id, include_global)?;
    let mut out = Vec::new();
    for (raw_name, metas) in &groups {
        let name = parse_name(raw_name)?;
        let scope = match walk(gate, repo, env, include_global, raw_name, |s| {
            has_scope(metas, s)
        }) {
            Walked::Winner(scope) => scope,
            Walked::Missing | Walked::Masked(..) => continue,
        };
        let meta = metas
            .iter()
            .find(|m| m.scope == i64::from(scope_tag(scope)))
            .ok_or(StoreError::Integrity)?;
        let expires_at = gate
            .and_then(|g| g.row_at(scope, repo, env, raw_name))
            .and_then(|l| l.expires_at);
        // Only for a served name, after the lifecycle decision: the new columns are never read
        // for a withheld or missing one (ADR 0026). The value itself is not opened.
        #[cfg(any(test, feature = "test-util"))]
        crate::probe::count_format_read();
        let shown = conn
            .query_row(
                "SELECT format, file_name, line_count, length(value_blob) \
                 FROM variable_versions WHERE variable_id = ?1 AND version = ?2",
                params![meta.id, meta.version],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .unwrap_or((None, None, None, None));
        let shown = Shown::from_columns(shown.0, shown.1, shown.2, shown.3, ShortBlob::Refuse)?;
        out.push((
            shown.info(
                name,
                flag(meta.secured)?,
                scope_from_tag(meta.scope)?,
                version_from(meta.version)?,
                meta.updated_at,
                meta.created_at,
            ),
            expires_at,
        ));
    }
    Ok(out)
}
