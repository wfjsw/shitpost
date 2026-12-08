//! Room version identifiers and their rule sets.
//!
//! The only home for the version-to-rules mapping: the auth glue, the PDU
//! builder, discovery, and room creation all agree here instead of each
//! carrying a copy that can drift. Versions 1-12 map to ruma's constants;
//! `org.matrix.msc4242` is version 12's rules plus the state-DAG event-format
//! switch (MSC4242), which every caller checks through [`is_state_dag`].
//!
//! A numeric base is kept for the handful of decisions the room version text
//! still drives (hashed event ids at 4+, create-derived room ids at 12+)
//! rather than matching on strings at each call site.

use ruma::room_version_rules::RoomVersionRules;

use crate::{ApiError, Result};

/// The MSC4242 state-DAG room version.
pub const MSC4242: &str = "org.matrix.msc4242";

/// Does `version` use the MSC4242 state DAG (no `auth_events`, a
/// `prev_state_events` list, and state derived from it)?
pub fn is_state_dag(version: &str) -> bool {
    version == MSC4242
}

/// The numeric room version `version` is based on.
///
/// MSC4242 is based on version 12. Unknown identifiers have no base.
pub fn numeric_version(version: &str) -> Option<u8> {
    if is_state_dag(version) {
        return Some(12);
    }
    version.parse::<u8>().ok()
}

/// Does a create event of this version omit its top-level `room_id`?
///
/// Only the state-DAG version does so strictly: its room id *is* the create
/// event id, so a `room_id` can only be a stale copy and is rejected. Version
/// 12 derives the same id but still tolerates the field when it agrees;
/// everything below requires it.
pub fn create_omits_room_id(version: &str) -> bool {
    is_state_dag(version)
}

/// The full rule set of `version` (event id format, auth tweaks, redaction,
/// state resolution).
///
/// An unrecognised version is a client-visible 400 rather than a silent
/// default: applying the wrong auth rules is worse than refusing.
pub fn rules(version: &str) -> Result<RoomVersionRules> {
    Ok(match version {
        "1" => RoomVersionRules::V1,
        "2" => RoomVersionRules::V2,
        "3" => RoomVersionRules::V3,
        "4" => RoomVersionRules::V4,
        "5" => RoomVersionRules::V5,
        "6" => RoomVersionRules::V6,
        "7" => RoomVersionRules::V7,
        "8" => RoomVersionRules::V8,
        "9" => RoomVersionRules::V9,
        "10" => RoomVersionRules::V10,
        "11" => RoomVersionRules::V11,
        "12" => RoomVersionRules::V12,
        MSC4242 => RoomVersionRules::V12,
        other => {
            return Err(ApiError::invalid_param(format!(
                "unknown room version {other:?}"
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msc4242_is_state_dag_and_v12_based() {
        assert!(is_state_dag(MSC4242));
        assert_eq!(numeric_version(MSC4242), Some(12));
        assert!(!is_state_dag("12"));
        assert_eq!(numeric_version("12"), Some(12));
        assert_eq!(numeric_version("nonsense"), None);
    }

    #[test]
    fn versions_one_to_twelve_keep_their_rules() {
        // `RoomVersionRules` has no `PartialEq`: compare the distinctive
        // fields instead.
        assert_eq!(
            rules("1").unwrap().event_id_format,
            ruma::room_version_rules::EventIdFormatVersion::V1
        );
        assert_eq!(
            rules("2").unwrap().event_id_format,
            rules("1").unwrap().event_id_format
        );
        assert_eq!(
            rules("3").unwrap().event_id_format,
            ruma::room_version_rules::EventIdFormatVersion::V2
        );
        assert_eq!(
            rules("4").unwrap().event_id_format,
            ruma::room_version_rules::EventIdFormatVersion::V3
        );
        assert_eq!(
            rules("5").unwrap().event_id_format,
            ruma::room_version_rules::EventIdFormatVersion::V3
        );
        assert!(!rules("4").unwrap().enforce_key_validity);
        assert!(rules("5").unwrap().enforce_key_validity);
        assert!(
            rules("11")
                .unwrap()
                .event_format
                .require_room_create_room_id
        );
        assert!(
            !rules("12")
                .unwrap()
                .event_format
                .require_room_create_room_id
        );
        assert!(
            !rules(MSC4242)
                .unwrap()
                .event_format
                .require_room_create_room_id
        );
        assert_eq!(
            rules(MSC4242).unwrap().state_res,
            rules("12").unwrap().state_res
        );
        assert!(rules("13").is_err());
    }

    /// Only version 1 predates state resolution v2 (ruma cannot express it:
    /// `v2_rules()` is `None`). Version 2 introduces the v2 algorithm, so it
    /// and everything above it resolve conflicts with ruma.
    #[test]
    fn v2_state_resolution_rules_start_at_version_two() {
        assert!(rules("1").unwrap().state_res.v2_rules().is_none());
        for version in ["2", "3", "4", "5", "6"] {
            assert!(
                rules(version).unwrap().state_res.v2_rules().is_some(),
                "version {version} uses state resolution v2"
            );
        }
        assert_eq!(
            rules("2").unwrap().state_res.v2_rules(),
            RoomVersionRules::V2.state_res.v2_rules()
        );
        assert_eq!(
            rules("6").unwrap().state_res.v2_rules(),
            RoomVersionRules::V6.state_res.v2_rules()
        );
    }
}
