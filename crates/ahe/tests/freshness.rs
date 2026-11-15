//! Freshness self-check: the reviewed upstream hook-key sheet must still
//! agree with the runtime capability matrix and the installation descriptors.
//!
//! These tests are the drift alarm. When a host renames or retires a hook key,
//! update `ahe::freshness::SHEETS` (and its `reviewed` date) in the same
//! change; the audit then keeps every engine layer pinned to the new spelling.

use ahe::caps;
use ahe::freshness::{self, KeyOwner};
use ahe::install;
use ahe::{HookEvent, Support};

/// The harnesses the project commits to keeping reviewed. dsh/commandcode are
/// deliberately absent: they expose no hook surface at all, so there is no
/// event key to age.
const TARGET_HARNESSES: &[&str] = &[
    "devin",
    "claude",
    "codex",
    "cursor",
    "kimi",
    "opencode",
    "antigravity",
];

fn sheet(harness: &str) -> &'static freshness::HarnessSheet {
    freshness::sheets()
        .iter()
        .find(|sheet| sheet.harness == harness)
        .unwrap_or_else(|| panic!("{harness} has no freshness sheet"))
}

#[test]
fn every_main_target_harness_is_covered() {
    for &harness in TARGET_HARNESSES {
        assert!(
            caps::capabilities(harness).is_some(),
            "{harness} is missing from the capability matrix"
        );
        assert!(
            !sheet(harness).events.is_empty(),
            "{harness} has an empty freshness sheet"
        );
    }
}

#[test]
fn every_sheet_records_where_and_when_it_was_reviewed() {
    let mut seen = std::collections::BTreeSet::new();
    for sheet in freshness::sheets() {
        assert!(seen.insert(sheet.harness), "{} twice", sheet.harness);
        assert!(
            !sheet.source.trim().is_empty(),
            "{} has no upstream source",
            sheet.harness
        );
        let reviewed = sheet.reviewed.as_bytes();
        assert_eq!(reviewed.len(), 10, "{}: {}", sheet.harness, sheet.reviewed);
        assert_eq!(reviewed[4], b'-', "{}: {}", sheet.harness, sheet.reviewed);
        assert_eq!(reviewed[7], b'-', "{}: {}", sheet.harness, sheet.reviewed);
        assert!(
            reviewed
                .iter()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit()),
            "{}: {}",
            sheet.harness,
            sheet.reviewed
        );
        assert!(
            !sheet.envelope.is_empty(),
            "{} declares no payload envelope",
            sheet.harness
        );
    }
}

#[test]
fn the_checked_in_sheet_matches_every_engine_layer() {
    // One assertion for the whole table: matrix events/names/payload fields,
    // installation keys, envelope integrity, and retired-key reuse.
    let drift = freshness::audit();
    assert!(
        drift.is_empty(),
        "upstream hook-key drift:\n{}",
        freshness::describe(&drift)
    );
}

#[test]
fn every_dsl_event_is_observed_on_a_target_harness() {
    // The superset axiom has a floor: the language may not invent lifecycle
    // events no host is reviewed as firing.
    for &event in HookEvent::ALL {
        assert!(
            freshness::sheets()
                .iter()
                .any(|sheet| sheet.events.iter().any(|decl| decl.event == event)),
            "DSL event {} is not observed upstream",
            event.dsl_name()
        );
    }
}

#[test]
fn every_harness_with_hook_support_has_a_reviewed_sheet() {
    for harness in caps::HARNESSES {
        let caps = caps::capabilities(harness).expect("registered harness");
        let claims = caps
            .events
            .iter()
            .any(|(_, support)| matches!(support, Support::Supported | Support::Partial));
        if claims {
            assert!(
                freshness::sheets()
                    .iter()
                    .any(|sheet| sheet.harness == *harness),
                "{harness} claims hook support with no freshness sheet"
            );
        }
    }
}

#[test]
fn generic_wire_names_are_the_reviewed_upstream_keys() {
    // emit's `hookSpecificOutput.hookEventName` must be the host's own key on
    // the generic dialect; the sheet, not emit's match arm, is the authority.
    for sheet in freshness::sheets() {
        if sheet.key_owner != KeyOwner::Emit {
            continue;
        }
        let caps = caps::capabilities(sheet.harness).expect("capabilities");
        assert_eq!(caps.family, "generic", "{}", sheet.harness);
        for decl in sheet.events {
            let support = caps
                .events
                .iter()
                .find(|(event, _)| *event == decl.event)
                .map(|(_, support)| *support);
            if matches!(support, Some(Support::Supported | Support::Partial)) {
                assert_eq!(
                    caps.event_name(decl.event),
                    decl.native,
                    "{} {}",
                    sheet.harness,
                    decl.event.dsl_name()
                );
            }
        }
    }
}

#[test]
fn installation_descriptors_only_use_reviewed_events() {
    // The install layer writes host config keys; each of those events must
    // exist in the sheet, and each mapped native key must be the reviewed one.
    for &harness in TARGET_HARNESSES {
        let sheet = sheet(harness);
        let install_harness = match harness {
            "devin" => &install::harnesses::DEVIN,
            "claude" => &install::harnesses::CLAUDE,
            "codex" => &install::harnesses::CODEX,
            "cursor" => &install::harnesses::CURSOR,
            "kimi" => &install::harnesses::KIMI_CODE,
            "opencode" => &install::harnesses::OPENCODE,
            "antigravity" => &install::harnesses::ANTIGRAVITY,
            _ => unreachable!(),
        };
        let declared: Vec<install::HookEvent> = match &install_harness.surface {
            install::HookSurface::None => Vec::new(),
            install::HookSurface::Claude { events, .. }
            | install::HookSurface::ClaudeBundle { events, .. } => events.to_vec(),
            install::HookSurface::NamedBundle { map, .. }
            | install::HookSurface::Flat { map, .. }
            | install::HookSurface::Extension { map, .. } => {
                map.iter().map(|(event, _)| *event).collect()
            }
        };
        for event in declared {
            let dsl = HookEvent::ALL
                .iter()
                .copied()
                .find(|dsl| dsl.dsl_name().replace('_', "-") == event.kebab_name())
                .unwrap_or_else(|| panic!("{harness}: install event has no DSL twin"));
            assert!(
                sheet.events.iter().any(|decl| decl.event == dsl),
                "{harness}: install writes {} with no upstream row",
                dsl.dsl_name()
            );
        }
    }
}
