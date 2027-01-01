//! Consumer proof for the OBS conversion API geectl links:
//! buildconfig text to distro settings, and `.changes` beside a
//! recipe to changelog text plus SOURCE_DATE_EPOCH.

use std::collections::BTreeMap;
use std::fs;

use buildcrab_backends::rpm::obs_conversion::{
    ObsBuildType, buildconfig_settings, changelog_from_changes,
};
use buildcrab_backends::rpm::parse_buildconfig;

#[test]
fn spec_buildconfig_converts_to_settings() {
    let config = parse_buildconfig(
        "Release: <CI_CNT>.<B_CNT>\nBuildFlags: changelogfulltimestamps:0\nOptflags: x86_64 -O2\nMacros:\n%vendor openSUSE\n",
    )
    .unwrap();
    let settings = buildconfig_settings(&config, "x86_64", ObsBuildType::Spec).unwrap();
    let map: BTreeMap<&str, Vec<String>> = settings.into_iter().collect();
    assert_eq!(map["release"], vec!["<CI_CNT>.<B_CNT>".to_string()]);
    assert_eq!(map["optflags"], vec!["x86_64 -O2".to_string()]);
    assert!(map["macros"].iter().any(|line| line.contains("vendor")));
}

#[test]
fn changes_beside_recipe_convert_with_epoch() {
    let dir = std::env::temp_dir().join(format!("obs-conversion-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("foo.spec"), "Name: foo\n").unwrap();
    fs::write(
        dir.join("foo.changes"),
        "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n",
    )
    .unwrap();
    let settings = BTreeMap::new();
    let outcome = changelog_from_changes(&dir, "foo.spec", &settings).unwrap();
    let stamp = outcome.stamp.expect("changelog stamp");
    assert!(stamp.text.contains("Update to 1.0"), "{}", stamp.text);
    assert!(stamp.epoch > 0);
    assert_eq!(stamp.changes_name, "foo.changes");
}
