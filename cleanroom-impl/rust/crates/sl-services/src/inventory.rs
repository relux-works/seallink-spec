//! SPEC-07 §2.1 portable state separation and §2.2 step 1: the closed `MigrationExportBundle`,
//! the canonical `MigrationInventory` allowlist and its commitment `inventory_sha256`.

use crate::util::fail;
use sl_core::{codes, Value};
use sl_journal::RResult;

/// `schemas/invocation.schema.json#/$defs/MigrationExportBundle`.
pub const EXPORT_BUNDLE_SCHEMA: &str = "schemas/invocation.schema.json#/$defs/MigrationExportBundle";

/// Forbidden execution-credential media types (SPEC-07 §2.1 item 3).
pub const FORBIDDEN_MEDIA_TYPES: [&str; 5] = ["application/x-pem-file", "application/pkcs8", "application/x-pkcs12", "application/x-x509-key", "application/vnd.seallink.secret"];

/// Reserved secret path prefixes (SPEC-07 §2.1 item 3).
pub const RESERVED_PATH_PREFIXES: [&str; 4] = [".seallink/", "seallink-secrets/", "secrets/", "keys/"];

/// Secret key-file extensions (SPEC-07 §2.1 item 3).
pub const SECRET_EXTENSIONS: [&str; 9] = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env"];

fn invalid<T>(d: impl Into<String>) -> RResult<T> {
    fail(codes::SERVICE_MIGRATION_INVALID, d)
}

/// Validate `export_bundle` against the closed `MigrationExportBundle` schema (which embeds the
/// closed `MigrationInventory` and the `Statement` / `Assent` carriers): any violation —
/// unknown members such as a legacy self-asserted `source_write_token_fenced`, a non-object
/// inventory, a legacy `{files: [...]}` inventory, a `..` path segment — refuses
/// `SERVICE_MIGRATION_INVALID`.
pub fn check_export_bundle_schema(bundle: &Value) -> RResult<()> {
    if let Err(e) = sl_core::schemas().validate(EXPORT_BUNDLE_SCHEMA, bundle) {
        return invalid(format!("export_bundle violates the closed MigrationExportBundle schema: {e}"));
    }
    Ok(())
}

/// The media type essence: lowercase, without parameters (RFC 6838 media types are
/// case-insensitive; `; charset=...` parameters do not change the type).
fn media_essence(m: &str) -> String {
    m.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

/// The path with leading `/` and `./` removed, lowercased, for prefix / extension matching.
fn normalized_path(p: &str) -> String {
    let mut s = p.trim_start();
    loop {
        if let Some(r) = s.strip_prefix("./") {
            s = r;
        } else if let Some(r) = s.strip_prefix('/') {
            s = r;
        } else {
            break;
        }
    }
    s.to_ascii_lowercase()
}

/// Why an export item carries an execution credential (`None` = ordinary holder data).
// SPEC-GAP SERV-G7
pub fn forbidden_item_reason(item: &Value) -> Option<String> {
    let media = media_essence(item.str_of("media_type").unwrap_or_default());
    if FORBIDDEN_MEDIA_TYPES.contains(&media.as_str()) {
        return Some(format!("forbidden credential media type {media}"));
    }
    let path = normalized_path(item.str_of("path").unwrap_or_default());
    if let Some(p) = RESERVED_PATH_PREFIXES.iter().find(|p| path.starts_with(*p)) {
        return Some(format!("reserved secret path prefix {p}"));
    }
    if let Some(e) = SECRET_EXTENSIONS.iter().find(|e| path.ends_with(*e)) {
        return Some(format!("secret key-file extension {e}"));
    }
    None
}

/// The canonical `MigrationInventory` allowlist and its binding to the signed migration
/// manifest (`SERVICE_MIGRATION_INVALID`):
///
/// 1. no item carries a forbidden media type, reserved secret path prefix or secret key-file
///    extension (zero execution secrets, §2.1);
/// 2. `inventory.{migration_id, holder_name, service_type}` equal the migration's
///    `migration_id`, `holder.name` and `service_type`;
/// 3. `export_bundle.{source_journal_pos, source_journal_commitment}` equal the migration's
///    `journal_pos` / `journal_commitment`;
/// 4. `SHA256(canonical_JCS(inventory)) == migration.inventory_sha256`.
// SPEC-GAP SERV-G6
pub fn check_inventory(bundle: &Value, migration_payload: &Value) -> RResult<()> {
    let inv = bundle.get("inventory").cloned().unwrap_or(Value::Null);
    for (i, item) in inv.arr_of("items").iter().enumerate() {
        if let Some(why) = forbidden_item_reason(item) {
            return invalid(format!("inventory.items[{i}] ({:?}): {why}", item.str_of("path").unwrap_or_default()));
        }
    }
    let holder = migration_payload.get("holder").and_then(|h| h.str_of("name"));
    for (k, want) in [("migration_id", migration_payload.str_of("migration_id")), ("holder_name", holder), ("service_type", migration_payload.str_of("service_type"))] {
        if inv.str_of(k) != want {
            return invalid(format!("inventory.{k} {:?} != migration {want:?}", inv.str_of(k)));
        }
    }
    if bundle.u64_of("source_journal_pos") != migration_payload.u64_of("journal_pos") {
        return invalid("export_bundle.source_journal_pos != migration.journal_pos");
    }
    if bundle.str_of("source_journal_commitment") != migration_payload.str_of("journal_commitment") {
        return invalid("export_bundle.source_journal_commitment != migration.journal_commitment");
    }
    let sha = sl_core::to_hex(&sl_core::jcs_sha256(&inv));
    if Some(sha.as_str()) != migration_payload.str_of("inventory_sha256") {
        return invalid(format!("SHA256(JCS(inventory)) {sha} != migration.inventory_sha256"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(path: &str, media: &str) -> Value {
        sl_core::obj! { "path" => path, "media_type" => media, "sha256" => "00", "size_bytes" => "1" }
    }

    #[test]
    fn allowlist() {
        assert!(forbidden_item_reason(&item("notes/history-of-private-keys.md", "text/markdown")).is_none());
        assert!(forbidden_item_reason(&item("mail/2026/msg1.eml", "message/rfc822")).is_none());
        assert!(forbidden_item_reason(&item("docs/readme.txt", "application/x-pem-file")).is_some());
        assert!(forbidden_item_reason(&item("docs/readme.txt", "Application/PKCS8; x=1")).is_some());
        assert!(forbidden_item_reason(&item("secrets/x.txt", "text/plain")).is_some());
        assert!(forbidden_item_reason(&item("./keys/a", "text/plain")).is_some());
        assert!(forbidden_item_reason(&item("a/b/wallet.seed", "text/plain")).is_some());
        assert!(forbidden_item_reason(&item("app/.env", "text/plain")).is_some());
        assert!(forbidden_item_reason(&item("mykeys/notes.txt", "text/plain")).is_none());
    }
}
