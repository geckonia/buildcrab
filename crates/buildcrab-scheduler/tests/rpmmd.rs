use buildcrab_scheduler::{
    Artifact, PublishSet, RpmmdDependency, RpmmdDependencyFlags, RpmmdHeaderRange, RpmmdInput,
    RpmmdPackage, SchedulerError, write_rpmmd,
};
use sha2::{Digest, Sha256};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn artifact(file_name: &str, size_bytes: u64, sha256: &str) -> Artifact {
    Artifact {
        file_name: file_name.to_owned(),
        kind: "rpm".to_owned(),
        size_bytes,
        sha256: sha256.to_owned(),
    }
}

fn publish_set(artifacts: Vec<Artifact>) -> PublishSet {
    PublishSet {
        project: "home:example".to_owned(),
        repository: "standard".to_owned(),
        arch: "x86_64".to_owned(),
        artifacts,
    }
}

fn dependency(name: &str) -> RpmmdDependency {
    RpmmdDependency {
        name: name.to_owned(),
        flags: None,
        epoch: None,
        version: None,
        release: None,
        pre: false,
    }
}

fn package(file_name: &str, name: &str) -> RpmmdPackage {
    RpmmdPackage {
        file_name: file_name.to_owned(),
        name: name.to_owned(),
        arch: "x86_64".to_owned(),
        epoch: None,
        version: "1.2.3".to_owned(),
        release: "4.1".to_owned(),
        summary: "Example package".to_owned(),
        description: "Longer example description.".to_owned(),
        packager: None,
        url: None,
        file_time: 1_700_000_100,
        build_time: 1_700_000_000,
        installed_size_bytes: 4096,
        archive_size_bytes: 2048,
        license: "Apache-2.0".to_owned(),
        vendor: None,
        group: None,
        build_host: None,
        source_rpm: None,
        header_range: None,
        provides: Vec::new(),
        requires: Vec::new(),
        conflicts: Vec::new(),
        obsoletes: Vec::new(),
        recommends: Vec::new(),
        suggests: Vec::new(),
        supplements: Vec::new(),
        enhances: Vec::new(),
        order_with_requires: Vec::new(),
        files: Vec::new(),
    }
}

fn input(packages: Vec<RpmmdPackage>) -> RpmmdInput {
    RpmmdInput {
        revision: 1_700_000_200,
        timestamp: 1_700_000_200,
        packages,
    }
}

fn full_package() -> RpmmdPackage {
    let mut pkg = package("hello-1.2.3-4.1.x86_64.rpm", "hello");
    pkg.epoch = Some(2);
    pkg.packager = Some("Example Packager".to_owned());
    pkg.url = Some("https://example.invalid/hello".to_owned());
    pkg.vendor = Some("Example Vendor".to_owned());
    pkg.group = Some("System/Tools".to_owned());
    pkg.build_host = Some("builder.example.invalid".to_owned());
    pkg.source_rpm = Some("hello-1.2.3-4.1.src.rpm".to_owned());
    pkg.header_range = Some(RpmmdHeaderRange {
        start: 440,
        end: 4096,
    });
    pkg.provides = vec![
        RpmmdDependency {
            flags: Some(RpmmdDependencyFlags::Equal),
            epoch: Some(2),
            version: Some("1.2.3".to_owned()),
            release: Some("4.1".to_owned()),
            ..dependency("hello")
        },
        dependency("hello(x86-64)"),
    ];
    pkg.requires = vec![RpmmdDependency {
        flags: Some(RpmmdDependencyFlags::GreaterOrEqual),
        version: Some("2.34".to_owned()),
        pre: true,
        ..dependency("libc.so.6()(64bit)")
    }];
    pkg.conflicts = vec![dependency("hello-legacy")];
    pkg.obsoletes = vec![RpmmdDependency {
        flags: Some(RpmmdDependencyFlags::LessThan),
        version: Some("1.0".to_owned()),
        ..dependency("hello-old")
    }];
    pkg.recommends = vec![dependency("hello-lang")];
    pkg.suggests = vec![dependency("hello-doc")];
    pkg.supplements = vec![dependency("hello-host")];
    pkg.enhances = vec![dependency("hello-plugin-host")];
    pkg.order_with_requires = vec![dependency("hello-setup")];
    pkg.files = vec![
        "/usr/bin/hello".to_owned(),
        "/usr/share/doc/hello".to_owned(),
    ];
    pkg
}

#[test]
fn primary_and_repomd_render_the_publish_set() {
    let set = publish_set(vec![artifact("hello-1.2.3-4.1.x86_64.rpm", 12345, SHA_A)]);
    let metadata = write_rpmmd(&set, &input(vec![full_package()])).unwrap();

    let expected_primary = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <metadata xmlns=\"http://linux.duke.edu/metadata/common\" \
         xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"1\">\n\
         \x20 <package type=\"rpm\">\n\
         \x20   <name>hello</name>\n\
         \x20   <arch>x86_64</arch>\n\
         \x20   <version epoch=\"2\" ver=\"1.2.3\" rel=\"4.1\"/>\n\
         \x20   <checksum type=\"sha256\" pkgid=\"YES\">{SHA_A}</checksum>\n\
         \x20   <summary>Example package</summary>\n\
         \x20   <description>Longer example description.</description>\n\
         \x20   <packager>Example Packager</packager>\n\
         \x20   <url>https://example.invalid/hello</url>\n\
         \x20   <time file=\"1700000100\" build=\"1700000000\"/>\n\
         \x20   <size package=\"12345\" installed=\"4096\" archive=\"2048\"/>\n\
         \x20   <location href=\"hello-1.2.3-4.1.x86_64.rpm\"/>\n\
         \x20   <format>\n\
         \x20     <rpm:license>Apache-2.0</rpm:license>\n\
         \x20     <rpm:vendor>Example Vendor</rpm:vendor>\n\
         \x20     <rpm:group>System/Tools</rpm:group>\n\
         \x20     <rpm:buildhost>builder.example.invalid</rpm:buildhost>\n\
         \x20     <rpm:sourcerpm>hello-1.2.3-4.1.src.rpm</rpm:sourcerpm>\n\
         \x20     <rpm:header-range start=\"440\" end=\"4096\"/>\n\
         \x20     <rpm:provides>\n\
         \x20       <rpm:entry name=\"hello\" flags=\"EQ\" epoch=\"2\" ver=\"1.2.3\" rel=\"4.1\"/>\n\
         \x20       <rpm:entry name=\"hello(x86-64)\"/>\n\
         \x20     </rpm:provides>\n\
         \x20     <rpm:conflicts>\n\
         \x20       <rpm:entry name=\"hello-legacy\"/>\n\
         \x20     </rpm:conflicts>\n\
         \x20     <rpm:obsoletes>\n\
         \x20       <rpm:entry name=\"hello-old\" flags=\"LT\" ver=\"1.0\"/>\n\
         \x20     </rpm:obsoletes>\n\
         \x20     <rpm:requires>\n\
         \x20       <rpm:entry name=\"libc.so.6()(64bit)\" pre=\"1\" flags=\"GE\" ver=\"2.34\"/>\n\
         \x20     </rpm:requires>\n\
         \x20     <rpm:suggests>\n\
         \x20       <rpm:entry name=\"hello-doc\"/>\n\
         \x20     </rpm:suggests>\n\
         \x20     <rpm:enhances>\n\
         \x20       <rpm:entry name=\"hello-plugin-host\"/>\n\
         \x20     </rpm:enhances>\n\
         \x20     <rpm:recommends>\n\
         \x20       <rpm:entry name=\"hello-lang\"/>\n\
         \x20     </rpm:recommends>\n\
         \x20     <rpm:supplements>\n\
         \x20       <rpm:entry name=\"hello-host\"/>\n\
         \x20     </rpm:supplements>\n\
         \x20     <rpm:orderwithrequires>\n\
         \x20       <rpm:entry name=\"hello-setup\"/>\n\
         \x20     </rpm:orderwithrequires>\n\
         \x20     <file>/usr/bin/hello</file>\n\
         \x20     <file>/usr/share/doc/hello</file>\n\
         \x20   </format>\n\
         \x20 </package>\n\
         </metadata>\n"
    );
    assert_eq!(metadata.primary_xml, expected_primary);

    // The repomd checksum and size are the primary document's own,
    // recomputed here independently of the writer.
    let digest = Sha256::digest(metadata.primary_xml.as_bytes());
    let expected_sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(metadata.primary_sha256, expected_sha256);
    assert_eq!(
        metadata.primary_size_bytes,
        metadata.primary_xml.len() as u64
    );
    let repomd = roxmltree::Document::parse(&metadata.repomd_xml).unwrap();
    let root = repomd.root_element();
    assert_eq!(root.tag_name().name(), "repomd");
    let revision = root
        .children()
        .find(|n| n.has_tag_name("revision"))
        .unwrap();
    assert_eq!(revision.text(), Some("1700000200"));
    let data = root.children().find(|n| n.has_tag_name("data")).unwrap();
    assert_eq!(data.attribute("type"), Some("primary"));
    let child_text = |tag: &str| {
        data.children()
            .find(|n| n.has_tag_name(tag))
            .unwrap()
            .text()
            .unwrap()
            .to_owned()
    };
    assert_eq!(child_text("checksum"), expected_sha256);
    assert_eq!(child_text("open-checksum"), expected_sha256);
    assert_eq!(child_text("timestamp"), "1700000200");
    assert_eq!(child_text("size"), metadata.primary_size_bytes.to_string());
    assert_eq!(
        child_text("open-size"),
        metadata.primary_size_bytes.to_string()
    );
    let location = data
        .children()
        .find(|n| n.has_tag_name("location"))
        .unwrap();
    assert_eq!(location.attribute("href"), Some("repodata/primary.xml"));
}

#[test]
fn output_is_deterministic_under_input_reordering() {
    let mut first_pkg = package("a-1.2.3-4.1.x86_64.rpm", "a");
    first_pkg.provides = vec![dependency("z-provides"), dependency("a-provides")];
    first_pkg.files = vec!["/usr/share/a".to_owned(), "/usr/bin/a".to_owned()];
    let mut second_pkg = package("b-1.2.3-4.1.noarch.rpm", "b");
    second_pkg.arch = "noarch".to_owned();

    let set = publish_set(vec![
        artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A),
        artifact("b-1.2.3-4.1.noarch.rpm", 20, SHA_B),
    ]);
    let forward = write_rpmmd(&set, &input(vec![first_pkg.clone(), second_pkg.clone()])).unwrap();

    let mut reordered_pkg = first_pkg;
    reordered_pkg.provides.reverse();
    reordered_pkg.provides.push(dependency("a-provides"));
    reordered_pkg.files.reverse();
    reordered_pkg.files.push("/usr/bin/a".to_owned());
    let reordered_set = publish_set(vec![
        artifact("b-1.2.3-4.1.noarch.rpm", 20, SHA_B),
        artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A),
    ]);
    let reordered = write_rpmmd(&reordered_set, &input(vec![second_pkg, reordered_pkg])).unwrap();
    assert_eq!(forward, reordered);
    // Packages render sorted by file name; noarch rides in an
    // x86_64 target.
    assert!(
        forward.primary_xml.find("<name>a</name>").unwrap()
            < forward.primary_xml.find("<name>b</name>").unwrap()
    );
    assert!(forward.primary_xml.contains("packages=\"2\""));
}

#[test]
fn empty_publish_set_renders_empty_metadata() {
    let metadata = write_rpmmd(&publish_set(vec![]), &input(vec![])).unwrap();
    assert!(metadata.primary_xml.contains("packages=\"0\""));
    assert!(!metadata.primary_xml.contains("<package"));
    let primary = roxmltree::Document::parse(&metadata.primary_xml).unwrap();
    assert_eq!(primary.root_element().tag_name().name(), "metadata");
    let repomd = roxmltree::Document::parse(&metadata.repomd_xml).unwrap();
    assert_eq!(repomd.root_element().tag_name().name(), "repomd");
    assert_eq!(
        metadata.primary_size_bytes,
        metadata.primary_xml.len() as u64
    );
}

#[test]
fn text_and_attribute_values_are_xml_escaped() {
    let mut pkg = package("a&b-1.2.3-4.1.x86_64.rpm", "a&b");
    pkg.summary = "Tools <for> \"quoted\" & 'apostrophe' work".to_owned();
    pkg.description = "First line]]>\nSecond & <line>".to_owned();
    pkg.url = Some("https://example.invalid/?a=1&b=2".to_owned());
    pkg.files = vec!["/usr/share/a&b/<doc>".to_owned()];
    let set = publish_set(vec![artifact("a&b-1.2.3-4.1.x86_64.rpm", 10, SHA_A)]);
    let metadata = write_rpmmd(&set, &input(vec![pkg])).unwrap();

    assert!(metadata.primary_xml.contains("&lt;for&gt;"));
    assert!(metadata.primary_xml.contains("&amp;"));
    assert!(!metadata.primary_xml.contains("<for>"));
    // Parsing the output recovers the original values exactly.
    let primary = roxmltree::Document::parse(&metadata.primary_xml).unwrap();
    let text_of = |tag: &str| {
        primary
            .descendants()
            .find(|n| n.has_tag_name(tag))
            .unwrap()
            .text()
            .unwrap()
            .to_owned()
    };
    assert_eq!(text_of("name"), "a&b");
    assert_eq!(
        text_of("summary"),
        "Tools <for> \"quoted\" & 'apostrophe' work"
    );
    assert_eq!(text_of("description"), "First line]]>\nSecond & <line>");
    assert_eq!(text_of("url"), "https://example.invalid/?a=1&b=2");
    assert_eq!(text_of("file"), "/usr/share/a&b/<doc>");
    let location = primary
        .descendants()
        .find(|n| n.has_tag_name("location"))
        .unwrap();
    assert_eq!(location.attribute("href"), Some("a&b-1.2.3-4.1.x86_64.rpm"));
}

#[test]
fn header_inputs_must_match_the_publish_set() {
    let set = publish_set(vec![artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A)]);
    let good = package("a-1.2.3-4.1.x86_64.rpm", "a");
    assert!(write_rpmmd(&set, &input(vec![good.clone()])).is_ok());

    // Artifact without a header input.
    assert!(matches!(
        write_rpmmd(&set, &input(vec![])),
        Err(SchedulerError::RpmmdMismatch { .. })
    ));
    // Header input naming no artifact.
    let stray = package("stray-1.2.3-4.1.x86_64.rpm", "stray");
    assert!(matches!(
        write_rpmmd(&set, &input(vec![good.clone(), stray])),
        Err(SchedulerError::RpmmdMismatch { .. })
    ));
    // The same artifact described twice.
    assert!(matches!(
        write_rpmmd(&set, &input(vec![good.clone(), good.clone()])),
        Err(SchedulerError::DuplicateArtifact { .. })
    ));
    // Package arch outside the target and noarch.
    let mut wrong_arch = good.clone();
    wrong_arch.arch = "aarch64".to_owned();
    assert!(matches!(
        write_rpmmd(&set, &input(vec![wrong_arch])),
        Err(SchedulerError::RpmmdMismatch { .. })
    ));
    // Header range ending past the artifact (10 bytes), and the
    // exact-end boundary.
    let mut past_end = good.clone();
    past_end.header_range = Some(RpmmdHeaderRange { start: 4, end: 11 });
    assert!(matches!(
        write_rpmmd(&set, &input(vec![past_end])),
        Err(SchedulerError::RpmmdMismatch { .. })
    ));
    let mut exact_end = good.clone();
    exact_end.header_range = Some(RpmmdHeaderRange { start: 4, end: 10 });
    assert!(write_rpmmd(&set, &input(vec![exact_end])).is_ok());
    // Non-rpm artifact.
    let mut deb_set = publish_set(vec![artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A)]);
    deb_set.artifacts[0].kind = "deb".to_owned();
    assert!(matches!(
        write_rpmmd(&deb_set, &input(vec![good.clone()])),
        Err(SchedulerError::RpmmdMismatch { .. })
    ));
    // Two files carrying the same name/arch/version identity.
    let dup_set = publish_set(vec![
        artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A),
        artifact("a-copy.rpm", 10, SHA_B),
    ]);
    let mut copy = package("a-copy.rpm", "a");
    copy.epoch = Some(0);
    assert!(matches!(
        write_rpmmd(&dup_set, &input(vec![good, copy])),
        Err(SchedulerError::RpmmdMismatch { .. })
    ));
}

#[test]
fn malformed_header_inputs_are_refused() {
    let set = publish_set(vec![artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A)]);
    let good = package("a-1.2.3-4.1.x86_64.rpm", "a");

    let mut control = good.clone();
    control.summary = "bad\u{7}summary".to_owned();
    assert!(write_rpmmd(&set, &input(vec![control])).is_err());

    let mut dashed = good.clone();
    dashed.version = "1.2-3".to_owned();
    assert!(write_rpmmd(&set, &input(vec![dashed])).is_err());

    let mut flagless = good.clone();
    flagless.requires = vec![RpmmdDependency {
        flags: Some(RpmmdDependencyFlags::Equal),
        ..dependency("libc")
    }];
    assert!(write_rpmmd(&set, &input(vec![flagless])).is_err());

    let mut pre_provides = good.clone();
    pre_provides.provides = vec![RpmmdDependency {
        pre: true,
        ..dependency("a")
    }];
    assert!(write_rpmmd(&set, &input(vec![pre_provides])).is_err());

    let mut relative_file = good.clone();
    relative_file.files = vec!["usr/bin/a".to_owned()];
    assert!(write_rpmmd(&set, &input(vec![relative_file])).is_err());

    let mut version_without_flags = good.clone();
    version_without_flags.requires = vec![RpmmdDependency {
        version: Some("2.34".to_owned()),
        ..dependency("libc")
    }];
    assert!(write_rpmmd(&set, &input(vec![version_without_flags])).is_err());

    let mut pre_recommends = good.clone();
    pre_recommends.recommends = vec![RpmmdDependency {
        pre: true,
        ..dependency("a-lang")
    }];
    assert!(write_rpmmd(&set, &input(vec![pre_recommends])).is_err());

    // XML-illegal noncharacters in name-shaped fields, matching the
    // refusal text fields already had.
    let mut noncharacter_name = good.clone();
    noncharacter_name.name = "a\u{fffe}".to_owned();
    assert!(write_rpmmd(&set, &input(vec![noncharacter_name])).is_err());

    let mut noncharacter_version = good.clone();
    noncharacter_version.version = "1.2\u{ffff}".to_owned();
    assert!(write_rpmmd(&set, &input(vec![noncharacter_version])).is_err());

    let mut noncharacter_file = good.clone();
    noncharacter_file.file_name = "a\u{ffff}.rpm".to_owned();
    assert!(write_rpmmd(&set, &input(vec![noncharacter_file])).is_err());

    // The artifact side of the same judgement, through the publish
    // set validation the writer runs first.
    let noncharacter_set = publish_set(vec![artifact("a\u{fffe}.rpm", 10, SHA_A)]);
    let mut noncharacter_pkg = good.clone();
    noncharacter_pkg.file_name = "a\u{fffe}.rpm".to_owned();
    assert!(write_rpmmd(&noncharacter_set, &input(vec![noncharacter_pkg])).is_err());

    let mut inverted_range = good;
    inverted_range.header_range = Some(RpmmdHeaderRange {
        start: 4096,
        end: 440,
    });
    assert!(write_rpmmd(&set, &input(vec![inverted_range])).is_err());
}

#[test]
fn artifact_size_and_checksum_drive_the_metadata() {
    let pkg = package("a-1.2.3-4.1.x86_64.rpm", "a");
    let first = write_rpmmd(
        &publish_set(vec![artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A)]),
        &input(vec![pkg.clone()]),
    )
    .unwrap();
    let resized = write_rpmmd(
        &publish_set(vec![artifact("a-1.2.3-4.1.x86_64.rpm", 11, SHA_B)]),
        &input(vec![pkg]),
    )
    .unwrap();
    assert!(first.primary_xml.contains(&format!(
        "<checksum type=\"sha256\" pkgid=\"YES\">{SHA_A}</checksum>"
    )));
    assert!(first.primary_xml.contains("<size package=\"10\""));
    assert!(resized.primary_xml.contains(&format!(
        "<checksum type=\"sha256\" pkgid=\"YES\">{SHA_B}</checksum>"
    )));
    assert!(resized.primary_xml.contains("<size package=\"11\""));
    assert_ne!(first.primary_sha256, resized.primary_sha256);
    assert_ne!(first.repomd_xml, resized.repomd_xml);
}

#[test]
fn boolean_dependencies_render_and_parse_back() {
    let mut pkg = package("a-1.2.3-4.1.x86_64.rpm", "a");
    pkg.requires = vec![
        dependency("(foo or bar)"),
        dependency("(pkgA >= 3.2 or pkgB)"),
    ];
    pkg.conflicts = vec![dependency("(foo and bar)")];
    pkg.recommends = vec![dependency("(a-lang if langsupport)")];
    pkg.supplements = vec![dependency("(host and (lang-cz or lang-all))")];
    let set = publish_set(vec![artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A)]);
    let metadata = write_rpmmd(&set, &input(vec![pkg])).unwrap();

    assert!(
        metadata
            .primary_xml
            .contains("name=\"(pkgA &gt;= 3.2 or pkgB)\"")
    );
    // Parsing the output recovers each expression exactly.
    let primary = roxmltree::Document::parse(&metadata.primary_xml).unwrap();
    let entry_names = |section: &str| -> Vec<String> {
        primary
            .descendants()
            .find(|n| n.tag_name().name() == section)
            .unwrap()
            .children()
            .filter(|n| n.is_element())
            .map(|n| n.attribute("name").unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        entry_names("requires"),
        vec!["(foo or bar)", "(pkgA >= 3.2 or pkgB)"]
    );
    assert_eq!(entry_names("conflicts"), vec!["(foo and bar)"]);
    assert_eq!(entry_names("recommends"), vec!["(a-lang if langsupport)"]);
    assert_eq!(
        entry_names("supplements"),
        vec!["(host and (lang-cz or lang-all))"]
    );

    // Boolean expressions are refused where rpm does not allow
    // them, and a boolean entry carries no flags/version of its own.
    let good = package("a-1.2.3-4.1.x86_64.rpm", "a");
    let mut boolean_provides = good.clone();
    boolean_provides.provides = vec![dependency("(foo or bar)")];
    assert!(write_rpmmd(&set, &input(vec![boolean_provides])).is_err());

    let mut boolean_obsoletes = good.clone();
    boolean_obsoletes.obsoletes = vec![dependency("(foo or bar)")];
    assert!(write_rpmmd(&set, &input(vec![boolean_obsoletes])).is_err());

    let mut boolean_order = good.clone();
    boolean_order.order_with_requires = vec![dependency("(foo or bar)")];
    assert!(write_rpmmd(&set, &input(vec![boolean_order])).is_err());

    let mut versioned_boolean = good.clone();
    versioned_boolean.requires = vec![RpmmdDependency {
        flags: Some(RpmmdDependencyFlags::Equal),
        version: Some("1.0".to_owned()),
        ..dependency("(foo or bar)")
    }];
    assert!(write_rpmmd(&set, &input(vec![versioned_boolean])).is_err());

    // Attribute text judgement: tab, newline, and XML-illegal
    // noncharacters in a dependency name are refused even in a
    // boolean section.
    for bad_name in ["(foo\tor bar)", "(foo\nor bar)", "(foo\u{fffe} or bar)"] {
        let mut bad = good.clone();
        bad.requires = vec![dependency(bad_name)];
        assert!(
            write_rpmmd(&set, &input(vec![bad])).is_err(),
            "{bad_name:?}"
        );
    }
}

#[test]
fn dependency_epoch_zero_is_the_absent_epoch() {
    let mut pkg = package("a-1.2.3-4.1.x86_64.rpm", "a");
    let versioned = RpmmdDependency {
        flags: Some(RpmmdDependencyFlags::Equal),
        version: Some("1.0".to_owned()),
        ..dependency("foo")
    };
    let mut zero_epoch = versioned.clone();
    zero_epoch.epoch = Some(0);
    pkg.requires = vec![versioned, zero_epoch];
    let set = publish_set(vec![artifact("a-1.2.3-4.1.x86_64.rpm", 10, SHA_A)]);
    let metadata = write_rpmmd(&set, &input(vec![pkg])).unwrap();

    assert_eq!(metadata.primary_xml.matches("<rpm:entry").count(), 1);
    assert!(
        metadata
            .primary_xml
            .contains("<rpm:entry name=\"foo\" flags=\"EQ\" ver=\"1.0\"/>")
    );
}
