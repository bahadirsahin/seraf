//! The single keystore row: wrapped master key, KDF parameters, salt and check value.

use rusqlite::{Connection, params};

use crate::error::StoreError;
use crate::kdf::{CHECK_LEN, KDF_ARGON2ID_V19, KdfParams, SALT_LEN_RANGE};
use crate::recovery::RecoveryKeyId;

/// The keystore row, validated.
#[derive(Debug)]
pub(crate) struct KeystoreRecord {
    pub master_key_id: u32,
    pub wrapped_master_key: Vec<u8>,
    pub params: KdfParams,
    pub salt: Vec<u8>,
    pub kek_check: Vec<u8>,
}

pub(crate) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

impl KeystoreRecord {
    /// Loads and validates the row. `None` if there is no keystore.
    ///
    /// Anything malformed is [`StoreError::KeystoreCorrupt`].
    pub(crate) fn load(conn: &Connection) -> Result<Option<Self>, StoreError> {
        let mut stmt = conn.prepare_cached(
            "SELECT master_key_id, wrapped_master_key, kdf_algorithm, kdf_memory_kib, \
             kdf_iterations, kdf_parallelism, kdf_salt, kek_check FROM keystore WHERE id = 1",
        )?;
        let mut rows = stmt.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let corrupt = |_| StoreError::KeystoreCorrupt;
        let master_key_id = u32::try_from(row.get_ref(0)?.as_i64().map_err(corrupt)?)
            .map_err(|_| StoreError::KeystoreCorrupt)?;
        if master_key_id == 0 {
            return Err(StoreError::KeystoreCorrupt);
        }
        // Check the blob lengths before copying anything out.
        let wrapped = row.get_ref(1)?.as_blob().map_err(corrupt)?;
        if wrapped.len() != crate::crypto::WRAPPED_MASTER_KEY_LEN {
            return Err(StoreError::KeystoreCorrupt);
        }
        let params = KdfParams::from_stored(
            row.get_ref(2)?.as_i64().map_err(corrupt)?,
            row.get_ref(3)?.as_i64().map_err(corrupt)?,
            row.get_ref(4)?.as_i64().map_err(corrupt)?,
            row.get_ref(5)?.as_i64().map_err(corrupt)?,
        )?;
        let salt = row.get_ref(6)?.as_blob().map_err(corrupt)?;
        if !SALT_LEN_RANGE.contains(&salt.len()) {
            return Err(StoreError::KeystoreCorrupt);
        }
        let check = row.get_ref(7)?.as_blob().map_err(corrupt)?;
        if check.len() != CHECK_LEN {
            return Err(StoreError::KeystoreCorrupt);
        }
        Ok(Some(Self {
            master_key_id,
            wrapped_master_key: wrapped.to_vec(),
            params,
            salt: salt.to_vec(),
            kek_check: check.to_vec(),
        }))
    }

    /// When the passphrase wrap was last written (`updated_at`), Unix seconds.
    pub(crate) fn passphrase_set_at(conn: &Connection) -> Result<i64, StoreError> {
        conn.query_row("SELECT updated_at FROM keystore WHERE id = 1", [], |r| {
            r.get(0)
        })
        .map_err(|_| StoreError::KeystoreCorrupt)
    }

    /// Inserts the row. A row that already exists is [`StoreError::AlreadyInitialized`].
    pub(crate) fn insert(&self, conn: &Connection) -> Result<(), StoreError> {
        let t = now();
        let result = conn.execute(
            "INSERT INTO keystore (id, master_key_id, wrapped_master_key, kdf_algorithm, \
             kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt, kek_check, \
             created_at, updated_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                self.master_key_id,
                self.wrapped_master_key,
                KDF_ARGON2ID_V19,
                self.params.memory_kib(),
                self.params.iterations(),
                self.params.parallelism(),
                self.salt,
                self.kek_check,
                t,
            ],
        );
        match result {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::AlreadyInitialized)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Replaces the wrapped key, KDF parameters, salt and check value. Exactly one row must change.
    pub(crate) fn update(&self, conn: &Connection) -> Result<(), StoreError> {
        let changed = conn.execute(
            "UPDATE keystore SET master_key_id = ?1, wrapped_master_key = ?2, kdf_algorithm = ?3, \
             kdf_memory_kib = ?4, kdf_iterations = ?5, kdf_parallelism = ?6, kdf_salt = ?7, \
             kek_check = ?8, updated_at = ?9 WHERE id = 1",
            params![
                self.master_key_id,
                self.wrapped_master_key,
                KDF_ARGON2ID_V19,
                self.params.memory_kib(),
                self.params.iterations(),
                self.params.parallelism(),
                self.salt,
                self.kek_check,
                now(),
            ],
        )?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::KeystoreCorrupt)
        }
    }
}

/// The recovery row: the master key wrapped under the recovery KEK, validated.
#[derive(Debug)]
pub(crate) struct RecoveryRecord {
    pub master_key_id: u32,
    pub wrapped_master_key: Vec<u8>,
    pub check_value: Vec<u8>,
    pub created_at: i64,
}

impl RecoveryRecord {
    /// Loads and validates the row. `None` if there is no recovery key.
    ///
    /// Anything malformed is [`StoreError::KeystoreCorrupt`].
    pub(crate) fn load(conn: &Connection) -> Result<Option<Self>, StoreError> {
        let mut stmt = conn.prepare_cached(
            "SELECT master_key_id, wrapped_master_key, check_value, created_at \
             FROM recovery_key WHERE id = 1",
        )?;
        let mut rows = stmt.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let corrupt = |_| StoreError::KeystoreCorrupt;
        let master_key_id = u32::try_from(row.get_ref(0)?.as_i64().map_err(corrupt)?)
            .map_err(|_| StoreError::KeystoreCorrupt)?;
        if master_key_id == 0 {
            return Err(StoreError::KeystoreCorrupt);
        }
        let wrapped = row.get_ref(1)?.as_blob().map_err(corrupt)?;
        if wrapped.len() != crate::crypto::WRAPPED_MASTER_KEY_LEN {
            return Err(StoreError::KeystoreCorrupt);
        }
        let check = row.get_ref(2)?.as_blob().map_err(corrupt)?;
        if check.len() != CHECK_LEN {
            return Err(StoreError::KeystoreCorrupt);
        }
        let created_at = row.get_ref(3)?.as_i64().map_err(corrupt)?;
        Ok(Some(Self {
            master_key_id,
            wrapped_master_key: wrapped.to_vec(),
            check_value: check.to_vec(),
            created_at,
        }))
    }

    /// Inserts the row or replaces the existing one. Exactly one row must change.
    pub(crate) fn upsert(&self, conn: &Connection) -> Result<(), StoreError> {
        let changed = conn.execute(
            "INSERT INTO recovery_key (id, master_key_id, wrapped_master_key, check_value, \
             created_at) VALUES (1, ?1, ?2, ?3, ?4) ON CONFLICT (id) DO UPDATE SET \
             master_key_id = excluded.master_key_id, \
             wrapped_master_key = excluded.wrapped_master_key, \
             check_value = excluded.check_value, created_at = excluded.created_at",
            params![
                self.master_key_id,
                self.wrapped_master_key,
                self.check_value,
                self.created_at,
            ],
        )?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::KeystoreCorrupt)
        }
    }

    /// The key id: the first 4 bytes of the check value.
    pub(crate) fn key_id(&self) -> RecoveryKeyId {
        let mut id = [0_u8; 4];
        for (dst, src) in id.iter_mut().zip(&self.check_value) {
            *dst = *src;
        }
        RecoveryKeyId::from_bytes(id)
    }
}
