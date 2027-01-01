//! Well-known resource slots and their schemas. The authoritative
//! consumer-facing prose lives in docs/resources.md; these are the same
//! rules as code.

use serde::{Deserialize, Serialize};

pub const SLOT_PROFILE: &str = "profile";
pub const SLOT_AVATAR: &str = "avatar";
/// User-defined profile fields: CBOR `Vec<FieldV1>`, in display order.
pub const SLOT_FIELDS: &str = "fields";
/// Optional Freenet ghostkey proof (see `ghostkey` module, feature `ghostkey`).
pub const SLOT_GHOSTKEY: &str = "ghostkey";
/// Prefix for anonymous Proof-of-Personhood attestation slots (`poh:<provider>`).
pub const SLOT_POH_PREFIX: &str = "poh:";
/// Anonymous GitHub Proof-of-Personhood slot (see `poh` module, feature `poh`).
pub const SLOT_POH_GITHUB: &str = "poh:github";
/// Anonymous Google Proof-of-Personhood slot (see `poh` module, feature `poh`).
pub const SLOT_POH_GOOGLE: &str = "poh:google";

/// Canonical `poh:<provider>` identity slot name.
pub fn poh_slot(provider: &str) -> String {
    format!("{SLOT_POH_PREFIX}{provider}")
}

pub const MAX_NAME_CHARS: usize = 64;
pub const MAX_BIO_CHARS: usize = 280;
pub const MAX_FIELDS: usize = 16;
pub const MAX_FIELD_NAME_CHARS: usize = 32;
pub const MAX_FIELD_VALUE_CHARS: usize = 280;
pub const MAX_AVATAR_BYTES: usize = 128 * 1024;
pub const MIN_AVATAR_DIM: u32 = 64;
pub const MAX_AVATAR_DIM: u32 = 512;

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct ProfileV1 {
    pub name: String,
    pub bio: String,
}

pub fn check_profile(p: &ProfileV1) -> Result<(), String> {
    if p.name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("name exceeds {MAX_NAME_CHARS} characters"));
    }
    if p.bio.chars().count() > MAX_BIO_CHARS {
        return Err(format!("bio exceeds {MAX_BIO_CHARS} characters"));
    }
    Ok(())
}

/// One user-defined profile field. Both halves are untrusted plain text.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct FieldV1 {
    pub name: String,
    pub value: String,
}

pub fn check_fields(fields: &[FieldV1]) -> Result<(), String> {
    if fields.len() > MAX_FIELDS {
        return Err(format!("more than {MAX_FIELDS} fields"));
    }
    for (i, f) in fields.iter().enumerate() {
        if f.name.trim().is_empty() {
            return Err("every field needs a name".into());
        }
        if f.name.chars().count() > MAX_FIELD_NAME_CHARS {
            return Err(format!("field name exceeds {MAX_FIELD_NAME_CHARS} characters"));
        }
        if f.value.chars().count() > MAX_FIELD_VALUE_CHARS {
            return Err(format!("field {:?} exceeds {MAX_FIELD_VALUE_CHARS} characters", f.name));
        }
        // Apps look fields up by name, so a name must mean one value.
        if fields[..i].iter().any(|g| g.name == f.name) {
            return Err(format!("two fields are named {:?}", f.name));
        }
    }
    Ok(())
}

/// Decode and check a `fields` slot.
pub fn parse_fields(bytes: &[u8]) -> Result<Vec<FieldV1>, String> {
    let fields: Vec<FieldV1> = crate::from_cbor(bytes)?;
    check_fields(&fields)?;
    Ok(fields)
}

/// Container sniff only — PNG or WebP magic and the byte cap. Pixel
/// dimensions are enforced at upload time by the UI (which re-encodes);
/// consumers should still treat dimensions as advisory.
pub fn check_avatar_bytes(b: &[u8]) -> Result<(), String> {
    if b.len() > MAX_AVATAR_BYTES {
        return Err(format!("avatar exceeds {MAX_AVATAR_BYTES} bytes"));
    }
    let png = b.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let webp = b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP";
    if !(png || webp) {
        return Err("avatar must be PNG or WebP".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_limits() {
        assert!(check_profile(&ProfileV1 {
            name: "graff".into(),
            bio: "hello".into()
        })
        .is_ok());
        assert!(check_profile(&ProfileV1 {
            name: "x".repeat(MAX_NAME_CHARS + 1),
            bio: String::new()
        })
        .is_err());
        assert!(check_profile(&ProfileV1 {
            name: String::new(),
            bio: "x".repeat(MAX_BIO_CHARS + 1)
        })
        .is_err());
    }

    #[test]
    fn fields_limits_and_round_trip() {
        let f = |name: &str, value: &str| FieldV1 { name: name.into(), value: value.into() };
        let ok = vec![f("website", "https://example.org"), f("pronouns", "")];
        assert_eq!(parse_fields(&crate::to_cbor(&ok).unwrap()).unwrap(), ok);

        let many: Vec<_> = (0..=MAX_FIELDS).map(|i| f(&i.to_string(), "x")).collect();
        assert!(check_fields(&many[1..]).is_ok());
        assert!(check_fields(&many).is_err(), "too many");
        assert!(check_fields(&[f(" ", "x")]).is_err(), "blank name");
        assert!(check_fields(&[f("a", "1"), f("a", "2")]).is_err(), "duplicate name");
        assert!(check_fields(&[f(&"n".repeat(MAX_FIELD_NAME_CHARS + 1), "x")]).is_err());
        assert!(check_fields(&[f("a", &"v".repeat(MAX_FIELD_VALUE_CHARS + 1))]).is_err());
        assert!(parse_fields(b"garbage").is_err());
    }

    #[test]
    fn avatar_magic() {
        let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0];
        assert!(check_avatar_bytes(&png).is_ok());
        let mut webp = b"RIFF\x00\x00\x00\x00WEBP".to_vec();
        webp.push(0);
        assert!(check_avatar_bytes(&webp).is_ok());
        assert!(check_avatar_bytes(b"GIF89a....").is_err());
        assert!(check_avatar_bytes(&vec![0x89; MAX_AVATAR_BYTES + 1]).is_err());
    }
}
