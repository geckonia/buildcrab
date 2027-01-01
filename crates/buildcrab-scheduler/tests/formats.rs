//! Golden and refusal tests for the repository format writers
//! beyond rpmmd: zypp, susetags, debrepo, archrepo, apkrepo,
//! and modulemd.

use buildcrab_scheduler::{
    ApkPackage, ApkrepoInput, ArchDependency, ArchOperator, ArchPackage, ArchrepoInput, Artifact,
    DebDependency, DebMultiArch, DebOperator, DebPackage, DebPackageRef, DebPriority, DebrepoInput,
    ModulemdArtifact, ModulemdComponent, ModulemdDefaultProfiles, ModulemdDefaults,
    ModulemdDependencySet, ModulemdInput, ModulemdModule, ModulemdProfile,
    ModulemdProfileTranslation, ModulemdServiceLevel, ModulemdStreamRef, ModulemdTranslation,
    ModulemdTranslations, PublishSet, SchedulerError, SusetagsDependency, SusetagsDiskUsage,
    SusetagsInput, SusetagsOperator, SusetagsPackage, SusetagsSource, ZyppDistro, ZyppInput,
    ZyppKey, write_apkrepo, write_archrepo, write_debrepo, write_modulemd, write_susetags,
    write_zypp,
};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sha(byte: char) -> String {
    byte.to_string().repeat(64)
}

fn artifact(file_name: &str, kind: &str, size_bytes: u64, sha_byte: char) -> Artifact {
    Artifact {
        file_name: file_name.to_owned(),
        kind: kind.to_owned(),
        size_bytes,
        sha256: sha(sha_byte),
    }
}

fn publish(arch: &str, artifacts: Vec<Artifact>) -> PublishSet {
    PublishSet {
        project: "home:example".to_owned(),
        repository: "standard".to_owned(),
        arch: arch.to_owned(),
        artifacts,
    }
}

fn rpm_set() -> PublishSet {
    publish(
        "x86_64",
        vec![artifact("hello-2.0-3.1.x86_64.rpm", "rpm", 12345, 'a')],
    )
}

fn susetags_package() -> SusetagsPackage {
    SusetagsPackage {
        file_name: "hello-2.0-3.1.x86_64.rpm".to_owned(),
        name: "hello".to_owned(),
        epoch: Some(1),
        version: "2.0".to_owned(),
        release: "3.1".to_owned(),
        arch: "x86_64".to_owned(),
        requires: vec![SusetagsDependency {
            name: "libc.so.6()(64bit)".to_owned(),
            operator: None,
            evr: None,
        }],
        pre_requires: Vec::new(),
        provides: vec![SusetagsDependency {
            name: "hello".to_owned(),
            operator: Some(SusetagsOperator::Equal),
            evr: Some("1:2.0-3.1".to_owned()),
        }],
        conflicts: Vec::new(),
        obsoletes: Vec::new(),
        recommends: Vec::new(),
        suggests: Vec::new(),
        freshens: Vec::new(),
        supplements: Vec::new(),
        enhances: Vec::new(),
        group: Some("System/Tools".to_owned()),
        license: "GPL-2.0-only".to_owned(),
        vendor: Some("Example".to_owned()),
        source: Some(SusetagsSource {
            name: "hello".to_owned(),
            epoch: None,
            version: "2.0".to_owned(),
            release: "3.1".to_owned(),
            arch: "src".to_owned(),
        }),
        build_time: 1767225600,
        installed_size_bytes: 54321,
        authors: vec!["Jane Packager <jane@example.org>".to_owned()],
        keywords: Vec::new(),
        disk_usage: vec![
            SusetagsDiskUsage {
                directory: "/".to_owned(),
                size_kib: 0,
                subtree_size_kib: 54,
                file_count: 0,
                subtree_file_count: 1,
            },
            SusetagsDiskUsage {
                directory: "usr/bin/".to_owned(),
                size_kib: 54,
                subtree_size_kib: 0,
                file_count: 1,
                subtree_file_count: 0,
            },
        ],
    }
}

#[test]
fn susetags_golden() {
    let metadata = write_susetags(
        &rpm_set(),
        &SusetagsInput {
            packages: vec![susetags_package()],
        },
    )
    .expect("susetags renders");
    let separator = format!("##{}", "-".repeat(40));
    assert_eq!(
        metadata.packages,
        format!(
            "=Ver: 2.0\n\n{separator}\n\
             =Pkg: hello 1:2.0 3.1 x86_64\n\
             =Cks: SHA256 {}\n\
             +Req:\nlibc.so.6()(64bit)\n-Req:\n\
             +Prv:\nhello = 1:2.0-3.1\n-Prv:\n\
             =Grp: System/Tools\n\
             =Lic: GPL-2.0-only\n\
             =Vnd: Example\n\
             =Src: hello 2.0 3.1 src\n\
             =Tim: 1767225600\n\
             =Loc: 1 hello-2.0-3.1.x86_64.rpm\n\
             =Siz: 12345 54321\n\
             +Aut:\nJane Packager <jane@example.org>\n-Aut:\n",
            sha('a')
        )
    );
    assert_eq!(
        metadata.packages_du,
        format!(
            "=Ver: 2.0\n\n{separator}\n\
             =Pkg: hello 1:2.0 3.1 x86_64\n\
             +Dir:\n/ 0 54 0 1\nusr/bin/ 54 0 1 0\n-Dir:\n"
        )
    );
    assert_eq!(
        metadata.packages_sha256,
        sha256_hex(metadata.packages.as_bytes())
    );
    assert_eq!(metadata.packages_size_bytes, metadata.packages.len() as u64);
}

#[test]
fn zypp_content_indexes_susetags_documents() {
    let metadata = write_zypp(
        &rpm_set(),
        &ZyppInput {
            product: Some("Example".to_owned()),
            version: Some("1.0".to_owned()),
            distro: Some(ZyppDistro {
                cpe: "cpe:/o:example:example:1.0".to_owned(),
                label: "Example 1.0".to_owned(),
            }),
            vendor: "Example".to_owned(),
            repo_id: Some("example-1.0".to_owned()),
            linguas: vec!["en".to_owned(), "cs".to_owned(), "en".to_owned()],
            keywords: Vec::new(),
            flags: Vec::new(),
            requires: Vec::new(),
            conflicts: Vec::new(),
            obsoletes: Vec::new(),
            enhances: Vec::new(),
            keys: vec![ZyppKey {
                file_name: "gpg-pubkey-0123abcd-4567ef89.asc".to_owned(),
                sha256: sha('b'),
            }],
            packages: vec![susetags_package()],
        },
    )
    .expect("zypp renders");
    assert_eq!(
        metadata.content,
        format!(
            "CONTENTSTYLE  11\n\
             DATADIR       suse\n\
             DESCRDIR      suse/setup/descr\n\
             DISTRO        cpe:/o:example:example:1.0,Example 1.0\n\
             LINGUAS       cs en\n\
             PRODUCT       Example\n\
             REPOID        example-1.0\n\
             VENDOR        Example\n\
             VERSION       1.0\n\
             META SHA256 {}  packages\n\
             META SHA256 {}  packages.DU\n\
             KEY SHA256  {}  gpg-pubkey-0123abcd-4567ef89.asc\n",
            metadata.packages_sha256,
            metadata.packages_du_sha256,
            sha('b')
        )
    );
    // The zypp documents are the susetags documents.
    let susetags = write_susetags(
        &rpm_set(),
        &SusetagsInput {
            packages: vec![susetags_package()],
        },
    )
    .expect("susetags renders");
    assert_eq!(metadata.packages, susetags.packages);
    assert_eq!(metadata.packages_du, susetags.packages_du);
}

#[test]
fn zypp_and_susetags_refuse_mismatches_and_bad_fields() {
    let set = rpm_set();
    // Missing package input.
    assert!(matches!(
        write_susetags(&set, &SusetagsInput { packages: vec![] }),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Package arch away from the publish target.
    let set_aarch64 = publish(
        "aarch64",
        vec![artifact("hello-2.0-3.1.x86_64.rpm", "rpm", 1, 'a')],
    );
    assert!(matches!(
        write_susetags(
            &set_aarch64,
            &SusetagsInput {
                packages: vec![susetags_package()]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Boolean dependency in provides.
    let mut package = susetags_package();
    package.provides = vec![SusetagsDependency {
        name: "(hello or world)".to_owned(),
        operator: None,
        evr: None,
    }];
    assert!(matches!(
        write_susetags(
            &set,
            &SusetagsInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Disk usage without the root row.
    let mut package = susetags_package();
    package.disk_usage.remove(0);
    assert!(matches!(
        write_susetags(
            &set,
            &SusetagsInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Zypp without product or distro identity.
    let input = ZyppInput {
        product: None,
        version: None,
        distro: None,
        vendor: "Example".to_owned(),
        repo_id: None,
        linguas: Vec::new(),
        keywords: Vec::new(),
        flags: Vec::new(),
        requires: Vec::new(),
        conflicts: Vec::new(),
        obsoletes: Vec::new(),
        enhances: Vec::new(),
        keys: Vec::new(),
        packages: vec![susetags_package()],
    };
    assert!(matches!(
        write_zypp(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Version without product.
    let mut input = input;
    input.distro = Some(ZyppDistro {
        cpe: "cpe:/o:example:example:1.0".to_owned(),
        label: "Example 1.0".to_owned(),
    });
    input.version = Some("1.0".to_owned());
    assert!(matches!(
        write_zypp(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Identity that disagrees with its file name: the file name is
    // the locator, so a second spelling of one identity is refused
    // before it can describe a different package than it locates.
    let set = publish(
        "x86_64",
        vec![
            artifact("hello-2.0-3.1.x86_64.rpm", "rpm", 1, 'a'),
            artifact("hello-copy.rpm", "rpm", 1, 'b'),
        ],
    );
    let mut copy = susetags_package();
    copy.file_name = "hello-copy.rpm".to_owned();
    assert!(matches!(
        write_susetags(
            &set,
            &SusetagsInput {
                packages: vec![susetags_package(), copy]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // The same file name named twice.
    assert!(matches!(
        write_susetags(
            &rpm_set(),
            &SusetagsInput {
                packages: vec![susetags_package(), susetags_package()]
            }
        ),
        Err(SchedulerError::DuplicateArtifact { .. })
    ));
    // Wrong kind.
    let set = publish(
        "x86_64",
        vec![artifact("hello-2.0-3.1.x86_64.rpm", "deb", 1, 'a')],
    );
    assert!(matches!(
        write_susetags(
            &set,
            &SusetagsInput {
                packages: vec![susetags_package()]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
}

fn deb_package() -> DebPackage {
    DebPackage {
        file_name: "hello_2.0-3_amd64.deb".to_owned(),
        name: "hello".to_owned(),
        source: None,
        source_version: None,
        version: "1:2.0-3".to_owned(),
        arch: "amd64".to_owned(),
        maintainer: "Jane Packager <jane@example.org>".to_owned(),
        installed_size_kib: 54,
        depends: vec![DebDependency {
            alternatives: vec![
                DebPackageRef {
                    name: "libc6".to_owned(),
                    arch: None,
                    operator: Some(DebOperator::GreaterOrEqual),
                    version: Some("2.38".to_owned()),
                    arch_restrictions: Vec::new(),
                },
                DebPackageRef {
                    name: "musl".to_owned(),
                    arch: None,
                    operator: None,
                    version: None,
                    arch_restrictions: Vec::new(),
                },
            ],
        }],
        pre_depends: Vec::new(),
        recommends: Vec::new(),
        suggests: Vec::new(),
        enhances: Vec::new(),
        breaks: Vec::new(),
        conflicts: Vec::new(),
        provides: Vec::new(),
        replaces: Vec::new(),
        section: Some("utils".to_owned()),
        priority: Some(DebPriority::Optional),
        multi_arch: Some(DebMultiArch::Foreign),
        essential: false,
        homepage: Some("https://example.org/hello".to_owned()),
        description: "Hello greeting\nLonger explanation.\n\nSecond paragraph.".to_owned(),
    }
}

fn debrepo_input() -> DebrepoInput {
    DebrepoInput {
        origin: "Example".to_owned(),
        label: "Example".to_owned(),
        suite: "stable".to_owned(),
        codename: "bookworm".to_owned(),
        version: Some("1.0".to_owned()),
        date: "Fri, 01 Jan 2027 00:00:00 UTC".to_owned(),
        valid_until: None,
        architectures: vec!["all".to_owned(), "amd64".to_owned()],
        component: "main".to_owned(),
        description: "Example archive".to_owned(),
        acquire_by_hash: true,
        packages: vec![deb_package()],
    }
}

fn deb_set() -> PublishSet {
    publish(
        "amd64",
        vec![artifact("hello_2.0-3_amd64.deb", "deb", 12345, 'c')],
    )
}

#[test]
fn debrepo_golden() {
    let metadata = write_debrepo(&deb_set(), &debrepo_input()).expect("debrepo renders");
    assert_eq!(
        metadata.packages,
        format!(
            "Package: hello\n\
             Version: 1:2.0-3\n\
             Architecture: amd64\n\
             Maintainer: Jane Packager <jane@example.org>\n\
             Installed-Size: 54\n\
             Depends: libc6 (>= 2.38) | musl\n\
             Section: utils\n\
             Priority: optional\n\
             Multi-Arch: foreign\n\
             Homepage: https://example.org/hello\n\
             Filename: hello_2.0-3_amd64.deb\n\
             Size: 12345\n\
             SHA256: {}\n\
             Description: Hello greeting\n Longer explanation.\n .\n Second paragraph.\n\
             \n",
            sha('c')
        )
    );
    let packages_sha = sha256_hex(metadata.packages.as_bytes());
    assert_eq!(metadata.packages_sha256, packages_sha);
    assert_eq!(
        metadata.release,
        format!(
            "Origin: Example\n\
             Label: Example\n\
             Suite: stable\n\
             Codename: bookworm\n\
             Version: 1.0\n\
             Date: Fri, 01 Jan 2027 00:00:00 UTC\n\
             Architectures: all amd64\n\
             Components: main\n\
             Description: Example archive\n\
             Acquire-By-Hash: yes\n\
             SHA256:\n {} {} main/binary-amd64/Packages\n",
            packages_sha,
            metadata.packages.len()
        )
    );
}

#[test]
fn debrepo_refuses_mismatches_and_bad_fields() {
    let set = deb_set();
    // Stray package input.
    let mut input = debrepo_input();
    let mut stray = deb_package();
    stray.file_name = "world_1.0-1_amd64.deb".to_owned();
    stray.name = "world".to_owned();
    stray.version = "1.0-1".to_owned();
    input.packages.push(stray);
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Architectures that do not name the target.
    let mut input = debrepo_input();
    input.architectures = vec!["arm64".to_owned()];
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Weekday that does not match the date (2027-01-01 is a Friday).
    let mut input = debrepo_input();
    input.date = "Sat, 01 Jan 2027 00:00:00 UTC".to_owned();
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Valid-Until before Date.
    let mut input = debrepo_input();
    input.valid_until = Some("Thu, 31 Dec 2026 00:00:00 UTC".to_owned());
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Versioned provides with a non-equal operator.
    let mut input = debrepo_input();
    input.packages[0].provides = vec![DebDependency {
        alternatives: vec![DebPackageRef {
            name: "hello-api".to_owned(),
            arch: None,
            operator: Some(DebOperator::GreaterOrEqual),
            version: Some("2".to_owned()),
            arch_restrictions: Vec::new(),
        }],
    }];
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Uppercase package name and padded synopsis.
    let mut input = debrepo_input();
    input.packages[0].name = "Hello".to_owned();
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    let mut input = debrepo_input();
    input.packages[0].description = " Hello greeting".to_owned();
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Architecture restrictions are source-template syntax;
    // a binary Packages relationship must not carry them, in
    // any dependency section.
    for section in ["depends", "provides"] {
        let mut input = debrepo_input();
        let dependency = DebDependency {
            alternatives: vec![DebPackageRef {
                name: "libc6".to_owned(),
                arch: None,
                operator: None,
                version: None,
                arch_restrictions: vec!["amd64".to_owned()],
            }],
        };
        if section == "depends" {
            input.packages[0].depends = vec![dependency];
        } else {
            input.packages[0].provides = vec![dependency];
        }
        assert!(
            matches!(
                write_debrepo(&deb_set(), &input),
                Err(SchedulerError::InvalidField { .. })
            ),
            "{section} arch restriction accepted"
        );
    }
    // The separate `:arch` qualifier is binary syntax and stays.
    let mut input = debrepo_input();
    input.packages[0].depends[0].alternatives[0].arch = Some("amd64".to_owned());
    let metadata = write_debrepo(&deb_set(), &input).expect("arch qualifier renders");
    assert!(
        metadata
            .packages
            .contains("Depends: libc6:amd64 (>= 2.38) | musl\n")
    );
    // Package architecture away from the publish target.
    let set_arm64 = publish(
        "arm64",
        vec![artifact("hello_2.0-3_amd64.deb", "deb", 1, 'c')],
    );
    let mut input = debrepo_input();
    input.architectures = vec!["arm64".to_owned()];
    assert!(matches!(
        write_debrepo(&set_arm64, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
}

fn arch_package() -> ArchPackage {
    ArchPackage {
        file_name: "hello-2.0-3-x86_64.pkg.tar.zst".to_owned(),
        name: "hello".to_owned(),
        base: None,
        version: "2.0-3".to_owned(),
        description: Some("Hello greeting".to_owned()),
        groups: vec!["tools".to_owned()],
        installed_size_bytes: 54321,
        pgp_signature: Some("aGVsbG8=".to_owned()),
        url: Some("https://example.org/hello".to_owned()),
        licenses: vec!["GPL-2.0-only".to_owned()],
        arch: "x86_64".to_owned(),
        build_date: 1767225600,
        packager: "Jane Packager <jane@example.org>".to_owned(),
        replaces: Vec::new(),
        conflicts: Vec::new(),
        provides: Vec::new(),
        depends: vec![ArchDependency {
            name: "glibc".to_owned(),
            operator: Some(ArchOperator::GreaterOrEqual),
            version: Some("2.38".to_owned()),
            description: None,
        }],
        optdepends: vec![ArchDependency {
            name: "hello-docs".to_owned(),
            operator: None,
            version: None,
            description: Some("documentation".to_owned()),
        }],
        makedepends: Vec::new(),
        checkdepends: Vec::new(),
        files: vec!["usr/".to_owned(), "usr/bin/hello".to_owned()],
    }
}

fn arch_set() -> PublishSet {
    publish(
        "x86_64",
        vec![artifact(
            "hello-2.0-3-x86_64.pkg.tar.zst",
            "pkg.tar.zst",
            12345,
            'd',
        )],
    )
}

#[test]
fn archrepo_golden() {
    let metadata = write_archrepo(
        &arch_set(),
        &ArchrepoInput {
            packages: vec![arch_package()],
        },
    )
    .expect("archrepo renders");
    assert_eq!(metadata.entries.len(), 1);
    let entry = &metadata.entries[0];
    assert_eq!(entry.directory, "hello-2.0-3");
    assert_eq!(
        entry.desc,
        format!(
            "%FILENAME%\nhello-2.0-3-x86_64.pkg.tar.zst\n\n\
             %NAME%\nhello\n\n\
             %BASE%\nhello\n\n\
             %VERSION%\n2.0-3\n\n\
             %DESC%\nHello greeting\n\n\
             %GROUPS%\ntools\n\n\
             %CSIZE%\n12345\n\n\
             %ISIZE%\n54321\n\n\
             %SHA256SUM%\n{}\n\n\
             %PGPSIG%\naGVsbG8=\n\n\
             %URL%\nhttps://example.org/hello\n\n\
             %LICENSE%\nGPL-2.0-only\n\n\
             %ARCH%\nx86_64\n\n\
             %BUILDDATE%\n1767225600\n\n\
             %PACKAGER%\nJane Packager <jane@example.org>\n\n\
             %DEPENDS%\nglibc>=2.38\n\n\
             %OPTDEPENDS%\nhello-docs: documentation\n\n",
            sha('d')
        )
    );
    assert_eq!(entry.files, "%FILES%\nusr/\nusr/bin/hello\n");
}

#[test]
fn archrepo_refuses_mismatches_and_bad_fields() {
    let set = arch_set();
    // Kind and suffix naming different compressions.
    let set_mismatch = publish(
        "x86_64",
        vec![artifact(
            "hello-2.0-3-x86_64.pkg.tar.zst",
            "pkg.tar.xz",
            1,
            'd',
        )],
    );
    assert!(matches!(
        write_archrepo(
            &set_mismatch,
            &ArchrepoInput {
                packages: vec![arch_package()]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Version without a pkgrel.
    let mut package = arch_package();
    package.version = "2.0".to_owned();
    assert!(matches!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Optdepend description in depends.
    let mut package = arch_package();
    package.depends[0].description = Some("why".to_owned());
    assert!(matches!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Malformed signature and absolute file path.
    let mut package = arch_package();
    package.pgp_signature = Some("not base64!".to_owned());
    assert!(matches!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    let mut package = arch_package();
    package.pgp_signature = Some("aGVsbG9=".to_owned());
    assert!(matches!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    let mut package = arch_package();
    package.files = vec!["/usr/bin/hello".to_owned()];
    assert!(matches!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // One trailing slash is the directory marker; a second
    // slash is an empty path component.
    let mut package = arch_package();
    package.files = vec!["foo/".to_owned()];
    assert!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        )
        .is_ok()
    );
    let mut package = arch_package();
    package.files = vec!["foo//".to_owned()];
    assert!(matches!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // One entry per package name in a sync database.
    let set = publish(
        "x86_64",
        vec![
            artifact("hello-2.0-3-x86_64.pkg.tar.zst", "pkg.tar.zst", 1, 'd'),
            artifact("hello-2.1-1-x86_64.pkg.tar.zst", "pkg.tar.zst", 1, 'e'),
        ],
    );
    let mut newer = arch_package();
    newer.file_name = "hello-2.1-1-x86_64.pkg.tar.zst".to_owned();
    newer.version = "2.1-1".to_owned();
    assert!(matches!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![arch_package(), newer]
            }
        ),
        Err(SchedulerError::DuplicatePackage { .. })
    ));
}

fn apk_package() -> ApkPackage {
    ApkPackage {
        file_name: "hello-2.0-r3.apk".to_owned(),
        // Q1 + base64 SHA-1 of the control segment; not the
        // artifact checksum.
        control_checksum: "Q1aGVsbG9jb250cm9saGFzaDEyMzQ=".to_owned(),
        name: "hello".to_owned(),
        version: "2.0-r3".to_owned(),
        arch: "x86_64".to_owned(),
        installed_size_bytes: 54321,
        description: "Hello greeting".to_owned(),
        url: Some("https://example.org/hello".to_owned()),
        license: Some("GPL-2.0-only".to_owned()),
        origin: Some("hello".to_owned()),
        maintainer: Some("Jane Packager <jane@example.org>".to_owned()),
        build_time: Some(1767225600),
        commit: Some("0123456789abcdef".to_owned()),
        depends: vec!["so:libc.musl-x86_64.so.1".to_owned()],
        provides: vec!["cmd:hello=2.0-r3".to_owned()],
        install_if: Vec::new(),
        provider_priority: None,
    }
}

fn apk_set() -> PublishSet {
    publish(
        "x86_64",
        vec![artifact("hello-2.0-r3.apk", "apk", 12345, 'e')],
    )
}

#[test]
fn apkrepo_golden() {
    let metadata = write_apkrepo(
        &apk_set(),
        &ApkrepoInput {
            packages: vec![apk_package()],
        },
    )
    .expect("apkrepo renders");
    assert_eq!(
        metadata.apkindex,
        "C:Q1aGVsbG9jb250cm9saGFzaDEyMzQ=\n\
         P:hello\n\
         V:2.0-r3\n\
         A:x86_64\n\
         S:12345\n\
         I:54321\n\
         T:Hello greeting\n\
         U:https://example.org/hello\n\
         L:GPL-2.0-only\n\
         o:hello\n\
         m:Jane Packager <jane@example.org>\n\
         t:1767225600\n\
         c:0123456789abcdef\n\
         D:so:libc.musl-x86_64.so.1\n\
         p:cmd:hello=2.0-r3\n\
         \n"
    );
    assert_eq!(
        metadata.apkindex_sha256,
        sha256_hex(metadata.apkindex.as_bytes())
    );
}

#[test]
fn apkrepo_refuses_mismatches_and_bad_fields() {
    let set = apk_set();
    // A whole-artifact SHA-256 is not a control checksum.
    let mut package = apk_package();
    package.control_checksum = sha('e');
    assert!(matches!(
        write_apkrepo(
            &set,
            &ApkrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Same encoded length with two padding characters decodes
    // to 19 bytes, not the 20-byte SHA-1.
    let mut package = apk_package();
    package.control_checksum = format!("Q1{}==", "a".repeat(26));
    assert_eq!(package.control_checksum.len(), 30);
    assert!(matches!(
        write_apkrepo(
            &set,
            &ApkrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Non-canonical pad bits: the final base64 character
    // carries two unused bits that must be zero.
    let mut package = apk_package();
    package.control_checksum = "Q1aGVsbG9jb250cm9saGFzaDEyMzR=".to_owned();
    assert!(matches!(
        write_apkrepo(
            &set,
            &ApkrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Version without the -r<release> suffix.
    let mut package = apk_package();
    package.version = "2.0".to_owned();
    assert!(matches!(
        write_apkrepo(
            &set,
            &ApkrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Missing package input and wrong kind.
    assert!(matches!(
        write_apkrepo(&set, &ApkrepoInput { packages: vec![] }),
        Err(SchedulerError::InvalidField { .. })
    ));
    let set = publish("x86_64", vec![artifact("hello-2.0-r3.apk", "rpm", 1, 'e')]);
    assert!(matches!(
        write_apkrepo(
            &set,
            &ApkrepoInput {
                packages: vec![apk_package()]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
}

fn modulemd_module() -> ModulemdModule {
    ModulemdModule {
        name: "hello".to_owned(),
        stream: "2".to_owned(),
        version: 20270101000000,
        context: "f2f71e9c".to_owned(),
        arch: "x86_64".to_owned(),
        summary: "Hello module".to_owned(),
        description: "Hello \"world\"\nSecond line".to_owned(),
        licenses_module: vec!["GPL-2.0-only".to_owned()],
        licenses_content: vec!["MIT".to_owned()],
        dependencies: vec![ModulemdDependencySet {
            build_requires: vec![ModulemdStreamRef {
                name: "platform".to_owned(),
                streams: vec!["el9".to_owned()],
            }],
            requires: vec![ModulemdStreamRef {
                name: "platform".to_owned(),
                streams: vec!["el9".to_owned()],
            }],
        }],
        references: None,
        profiles: vec![ModulemdProfile {
            name: "default".to_owned(),
            description: Some("Default profile".to_owned()),
            rpms: vec!["hello".to_owned()],
        }],
        api_rpms: vec!["hello".to_owned()],
        filter_rpms: Vec::new(),
        buildopts_macros: None,
        components: vec![ModulemdComponent {
            name: "hello".to_owned(),
            rationale: "The hello package".to_owned(),
            ref_: Some("main".to_owned()),
            buildorder: Some(1),
            arches: Vec::new(),
        }],
        artifacts: vec![ModulemdArtifact {
            file_name: "hello-2.0-3.1.x86_64.rpm".to_owned(),
            name: "hello".to_owned(),
            epoch: None,
            version: "2.0".to_owned(),
            release: "3.1".to_owned(),
            arch: "x86_64".to_owned(),
        }],
        servicelevels: vec![ModulemdServiceLevel {
            name: "stable_api".to_owned(),
            eol: "2030-01-01".to_owned(),
        }],
    }
}

fn modulemd_input() -> ModulemdInput {
    ModulemdInput {
        modules: vec![modulemd_module()],
        defaults: vec![ModulemdDefaults {
            module: "hello".to_owned(),
            stream: Some("2".to_owned()),
            profiles: vec![ModulemdDefaultProfiles {
                stream: "2".to_owned(),
                profiles: vec!["default".to_owned()],
            }],
        }],
        translations: vec![ModulemdTranslations {
            module: "hello".to_owned(),
            modified: 1767225600,
            translations: vec![ModulemdTranslation {
                language: "cs".to_owned(),
                summary: Some("Ahoj".to_owned()),
                description: None,
                profile_descriptions: vec![ModulemdProfileTranslation {
                    profile: "default".to_owned(),
                    description: "Výchozí profil".to_owned(),
                }],
            }],
        }],
    }
}

#[test]
fn modulemd_golden() {
    let metadata = write_modulemd(&rpm_set(), &modulemd_input()).expect("modulemd renders");
    assert_eq!(
        metadata.modules_yaml,
        "---\n\
         document: modulemd-defaults\n\
         version: 1\n\
         data:\n\
         \x20\x20module: \"hello\"\n\
         \x20\x20stream: \"2\"\n\
         \x20\x20profiles:\n\
         \x20\x20\x20\x20\"2\":\n\
         \x20\x20\x20\x20\x20\x20- \"default\"\n\
         ...\n\
         ---\n\
         document: modulemd\n\
         version: 2\n\
         data:\n\
         \x20\x20name: \"hello\"\n\
         \x20\x20stream: \"2\"\n\
         \x20\x20version: 20270101000000\n\
         \x20\x20context: \"f2f71e9c\"\n\
         \x20\x20arch: \"x86_64\"\n\
         \x20\x20summary: \"Hello module\"\n\
         \x20\x20description: \"Hello \\\"world\\\"\\nSecond line\"\n\
         \x20\x20license:\n\
         \x20\x20\x20\x20module:\n\
         \x20\x20\x20\x20\x20\x20- \"GPL-2.0-only\"\n\
         \x20\x20\x20\x20content:\n\
         \x20\x20\x20\x20\x20\x20- \"MIT\"\n\
         \x20\x20dependencies:\n\
         \x20\x20\x20\x20- buildrequires:\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\"platform\":\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20- \"el9\"\n\
         \x20\x20\x20\x20\x20\x20requires:\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\"platform\":\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20- \"el9\"\n\
         \x20\x20profiles:\n\
         \x20\x20\x20\x20\"default\":\n\
         \x20\x20\x20\x20\x20\x20description: \"Default profile\"\n\
         \x20\x20\x20\x20\x20\x20rpms:\n\
         \x20\x20\x20\x20\x20\x20\x20\x20- \"hello\"\n\
         \x20\x20api:\n\
         \x20\x20\x20\x20rpms:\n\
         \x20\x20\x20\x20\x20\x20- \"hello\"\n\
         \x20\x20components:\n\
         \x20\x20\x20\x20rpms:\n\
         \x20\x20\x20\x20\x20\x20\"hello\":\n\
         \x20\x20\x20\x20\x20\x20\x20\x20rationale: \"The hello package\"\n\
         \x20\x20\x20\x20\x20\x20\x20\x20ref: \"main\"\n\
         \x20\x20\x20\x20\x20\x20\x20\x20buildorder: 1\n\
         \x20\x20artifacts:\n\
         \x20\x20\x20\x20rpms:\n\
         \x20\x20\x20\x20\x20\x20- \"hello-0:2.0-3.1.x86_64\"\n\
         \x20\x20servicelevels:\n\
         \x20\x20\x20\x20\"stable_api\":\n\
         \x20\x20\x20\x20\x20\x20eol: \"2030-01-01\"\n\
         ...\n\
         ---\n\
         document: modulemd-translations\n\
         version: 1\n\
         data:\n\
         \x20\x20module: \"hello\"\n\
         \x20\x20modified: 1767225600\n\
         \x20\x20translations:\n\
         \x20\x20\x20\x20\"cs\":\n\
         \x20\x20\x20\x20\x20\x20summary: \"Ahoj\"\n\
         \x20\x20\x20\x20\x20\x20profiles:\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\"default\":\n\
         \x20\x20\x20\x20\x20\x20\x20\x20\x20\x20description: \"Výchozí profil\"\n\
         ...\n"
    );
    assert_eq!(
        metadata.modules_yaml_sha256,
        sha256_hex(metadata.modules_yaml.as_bytes())
    );
}

#[test]
fn modulemd_refuses_mismatches_and_bad_fields() {
    let set = rpm_set();
    // Artifact claimed by no module.
    let mut input = modulemd_input();
    input.modules.clear();
    input.defaults.clear();
    input.translations.clear();
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Defaults naming an unknown module.
    let mut input = modulemd_input();
    input.defaults[0].module = "world".to_owned();
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Duplicate module identity.
    let mut input = modulemd_input();
    input.modules.push(modulemd_module());
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Module arch away from the publish target.
    let mut input = modulemd_input();
    input.modules[0].arch = "aarch64".to_owned();
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Empty module license and impossible EOL date.
    let mut input = modulemd_input();
    input.modules[0].licenses_module.clear();
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::EmptyField { .. })
    ));
    let mut input = modulemd_input();
    input.modules[0].servicelevels[0].eol = "2030-02-30".to_owned();
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Artifact claimed twice across modules.
    let mut input = modulemd_input();
    let mut second = modulemd_module();
    second.stream = "3".to_owned();
    input.modules.push(second);
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::DuplicateArtifact { .. })
    ));
}

#[test]
fn empty_publish_sets_render_empty_metadata() {
    let empty = publish("x86_64", Vec::new());
    let susetags = write_susetags(&empty, &SusetagsInput { packages: vec![] })
        .expect("empty susetags renders");
    assert_eq!(susetags.packages, "=Ver: 2.0\n");
    assert_eq!(susetags.packages_du, "=Ver: 2.0\n");
    let arch = write_archrepo(&empty, &ArchrepoInput { packages: vec![] })
        .expect("empty archrepo renders");
    assert!(arch.entries.is_empty());
    let apk =
        write_apkrepo(&empty, &ApkrepoInput { packages: vec![] }).expect("empty apkrepo renders");
    assert_eq!(apk.apkindex, "");
    let modulemd = write_modulemd(
        &empty,
        &ModulemdInput {
            modules: Vec::new(),
            defaults: Vec::new(),
            translations: Vec::new(),
        },
    )
    .expect("empty modulemd renders");
    assert_eq!(modulemd.modules_yaml, "");
}

#[test]
fn input_order_never_changes_output() {
    // Two susetags packages in both orders.
    let set = publish(
        "x86_64",
        vec![
            artifact("hello-2.0-3.1.x86_64.rpm", "rpm", 1, 'a'),
            artifact("world-1.0-1.noarch.rpm", "rpm", 2, 'b'),
        ],
    );
    let mut world = susetags_package();
    world.file_name = "world-1.0-1.noarch.rpm".to_owned();
    world.name = "world".to_owned();
    world.epoch = None;
    world.version = "1.0".to_owned();
    world.release = "1".to_owned();
    world.arch = "noarch".to_owned();
    world.requires = vec![
        SusetagsDependency {
            name: "zlib".to_owned(),
            operator: None,
            evr: None,
        },
        SusetagsDependency {
            name: "aaa".to_owned(),
            operator: None,
            evr: None,
        },
        SusetagsDependency {
            name: "zlib".to_owned(),
            operator: None,
            evr: None,
        },
    ];
    world.provides = Vec::new();
    world.source = None;
    let forward = write_susetags(
        &set,
        &SusetagsInput {
            packages: vec![susetags_package(), world.clone()],
        },
    )
    .expect("forward renders");
    let reversed = write_susetags(
        &set,
        &SusetagsInput {
            packages: vec![world, susetags_package()],
        },
    )
    .expect("reversed renders");
    assert_eq!(forward, reversed);
    assert!(forward.packages.contains("+Req:\naaa\nzlib\n-Req:"));

    // Two apk records in both orders.
    let set = publish(
        "x86_64",
        vec![
            artifact("hello-2.0-r3.apk", "apk", 1, 'e'),
            artifact("world-1.0-r0.apk", "apk", 2, 'f'),
        ],
    );
    let mut world = apk_package();
    world.file_name = "world-1.0-r0.apk".to_owned();
    world.name = "world".to_owned();
    world.version = "1.0-r0".to_owned();
    let forward = write_apkrepo(
        &set,
        &ApkrepoInput {
            packages: vec![apk_package(), world.clone()],
        },
    )
    .expect("forward renders");
    let reversed = write_apkrepo(
        &set,
        &ApkrepoInput {
            packages: vec![world, apk_package()],
        },
    )
    .expect("reversed renders");
    assert_eq!(forward, reversed);
}

#[test]
fn identity_is_bound_to_the_artifact_file_name() {
    // apk: the record identity must spell the file it locates.
    let set = publish("x86_64", vec![artifact("world-9.9-r1.apk", "apk", 1, 'e')]);
    let mut package = apk_package();
    package.file_name = "world-9.9-r1.apk".to_owned();
    assert!(matches!(
        write_apkrepo(
            &set,
            &ApkrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // modulemd: the claimed NEVRA must spell the artifact file name,
    // epoch omitted from the file name as rpm spells it.
    let mut input = modulemd_input();
    input.modules[0].artifacts[0].epoch = Some(2);
    let metadata = write_modulemd(&rpm_set(), &input).expect("epoch renders in the NEVRA");
    assert!(metadata.modules_yaml.contains("hello-2:2.0-3.1.x86_64"));
    let set = publish(
        "x86_64",
        vec![artifact("world-9.9-1.x86_64.rpm", "rpm", 1, 'a')],
    );
    let mut input = modulemd_input();
    input.modules[0].artifacts[0].file_name = "world-9.9-1.x86_64.rpm".to_owned();
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // susetags, deb, and arch carry the same agreement: each format
    // spells its canonical file name from the identity (epoch omitted
    // where the format omits it), so a mismatched locator is refused
    // in every writer, not only apk and modulemd.
    let set = publish(
        "x86_64",
        vec![artifact("world-9.9-1.x86_64.rpm", "rpm", 1, 'a')],
    );
    let mut package = susetags_package();
    package.file_name = "world-9.9-1.x86_64.rpm".to_owned();
    assert!(matches!(
        write_susetags(
            &set,
            &SusetagsInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    let set = publish(
        "amd64",
        vec![artifact("world_9.9-1_amd64.deb", "deb", 1, 'c')],
    );
    let mut input = debrepo_input();
    input.packages[0].file_name = "world_9.9-1_amd64.deb".to_owned();
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    let set = publish(
        "x86_64",
        vec![artifact(
            "world-9.9-1-x86_64.pkg.tar.zst",
            "pkg.tar.zst",
            1,
            'd',
        )],
    );
    let mut package = arch_package();
    package.file_name = "world-9.9-1-x86_64.pkg.tar.zst".to_owned();
    assert!(matches!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // An Arch epoch rides in the version, never in the file name.
    let mut package = arch_package();
    package.version = "1:2.0-3".to_owned();
    let metadata = write_archrepo(
        &arch_set(),
        &ArchrepoInput {
            packages: vec![package],
        },
    )
    .expect("arch epoch renders");
    assert_eq!(metadata.entries[0].directory, "hello-1:2.0-3");
    assert!(metadata.entries[0].desc.contains("%VERSION%\n1:2.0-3\n"));
    // RPM identity components outside the file-name grammar are
    // refused even when the file name spells them faithfully.
    let set = publish(
        "x86_64",
        vec![artifact("hello-2.0!-3.1.x86_64.rpm", "rpm", 1, 'a')],
    );
    let mut package = susetags_package();
    package.file_name = "hello-2.0!-3.1.x86_64.rpm".to_owned();
    package.version = "2.0!".to_owned();
    assert!(matches!(
        write_susetags(
            &set,
            &SusetagsInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    let mut input = modulemd_input();
    input.modules[0].artifacts[0].name = "hello:world".to_owned();
    input.modules[0].artifacts[0].file_name = "hello:world-2.0-3.1.x86_64.rpm".to_owned();
    let set = publish(
        "x86_64",
        vec![artifact("hello:world-2.0-3.1.x86_64.rpm", "rpm", 1, 'a')],
    );
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
}

#[test]
fn debrepo_refuses_multibyte_and_dot_component_fields() {
    let set = deb_set();
    // 29 bytes of multibyte text: the date shape judgement must
    // refuse it, never slice inside a character.
    let mut input = debrepo_input();
    input.date = format!("{}x", "\u{e9}".repeat(14));
    assert_eq!(input.date.len(), 29);
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    let mut input = debrepo_input();
    input.valid_until = Some(format!("{}x", "\u{e9}".repeat(14)));
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Suite and codename name one path component under dists/:
    // empty dot components (including "." and "..") are refused.
    for suite in [".", "..", ".stable", "stable.", "sta..ble"] {
        let mut input = debrepo_input();
        input.suite = suite.to_owned();
        assert!(
            matches!(
                write_debrepo(&set, &input),
                Err(SchedulerError::InvalidField { .. })
            ),
            "suite {suite:?} refused"
        );
    }
    let mut input = debrepo_input();
    input.codename = "..".to_owned();
    assert!(matches!(
        write_debrepo(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // A dotted suite with no empty component still renders.
    let mut input = debrepo_input();
    input.suite = "12.0".to_owned();
    assert!(write_debrepo(&set, &input).is_ok());
}

#[test]
fn susetags_dependency_shape_and_evr_are_judged() {
    let set = rpm_set();
    let with_requires = |requires: Vec<SusetagsDependency>| {
        let mut package = susetags_package();
        package.requires = requires;
        write_susetags(
            &set,
            &SusetagsInput {
                packages: vec![package],
            },
        )
    };
    let dep =
        |name: &str, operator: Option<SusetagsOperator>, evr: Option<&str>| SusetagsDependency {
            name: name.to_owned(),
            operator,
            evr: evr.map(str::to_owned),
        };
    // A well-formed boolean expression renders verbatim, as
    // does a parenthesised single capability.
    let metadata = with_requires(vec![
        dep("(hello or world >= 1:2.0-1)", None, None),
        dep("(hello)", None, None),
        // A colon inside a bracketed capability name is part
        // of the name, not a zypp namespace spelling.
        dep("(perl(Net::FTP) or hello)", None, None),
    ])
    .expect("boolean dependency renders");
    assert!(metadata.packages.contains("(hello or world >= 1:2.0-1)"));
    assert!(metadata.packages.contains("(perl(Net::FTP) or hello)"));
    assert!(metadata.packages.contains("\n(hello)\n"));
    // A zypp-namespaced capability and a != bound are susetags
    // spellings the rpm grammar does not carry; both render.
    let mut package = susetags_package();
    package.provides = vec![dep(
        "pattern:base",
        Some(SusetagsOperator::Equal),
        Some("2.0"),
    )];
    package.conflicts = vec![dep(
        "world",
        Some(SusetagsOperator::NotEqual),
        Some("1:2.0-3.1"),
    )];
    let metadata = write_susetags(
        &set,
        &SusetagsInput {
            packages: vec![package],
        },
    )
    .expect("namespaced and != dependencies render");
    assert!(metadata.packages.contains("pattern:base = 2.0"));
    assert!(metadata.packages.contains("world != 1:2.0-3.1"));
    // Malformed boolean shapes, plain names, and EVRs are refused.
    for bad in [
        dep("(hello or", None, None),
        dep("hello or world", None, None),
        dep("hello world", None, None),
        dep("(hello or world) >= 1", None, None),
        dep("(hello  or  world)", None, None),
        dep(
            "(hello or world)",
            Some(SusetagsOperator::Equal),
            Some("2.0"),
        ),
        dep("or", None, None),
        dep("hello;world", None, None),
        dep("hello>=2.0", None, None),
        dep("hello", Some(SusetagsOperator::Equal), Some("2.0-3-4")),
        dep("hello", Some(SusetagsOperator::Equal), Some("foo:2.0")),
        dep("hello", Some(SusetagsOperator::Equal), Some("2.0!!")),
        dep("hello", Some(SusetagsOperator::NotEqual), Some("2.0-")),
        // A zypp namespace is a plain-name spelling, never a
        // leaf of an rpm boolean expression.
        dep("(pattern:base or hello)", None, None),
    ] {
        assert!(
            matches!(
                with_requires(vec![bad.clone()]),
                Err(SchedulerError::InvalidField { .. })
            ),
            "{bad:?} refused"
        );
    }
}

#[test]
fn zypp_keys_refuse_reserved_repository_files() {
    for file_name in ["content", "packages", "packages.DU"] {
        let input = ZyppInput {
            product: Some("Example".to_owned()),
            version: None,
            distro: None,
            vendor: "Example".to_owned(),
            repo_id: None,
            linguas: Vec::new(),
            keywords: Vec::new(),
            flags: Vec::new(),
            requires: Vec::new(),
            conflicts: Vec::new(),
            obsoletes: Vec::new(),
            enhances: Vec::new(),
            keys: vec![ZyppKey {
                file_name: file_name.to_owned(),
                sha256: sha('b'),
            }],
            packages: vec![susetags_package()],
        };
        assert!(
            matches!(
                write_zypp(&rpm_set(), &input),
                Err(SchedulerError::InvalidField { .. })
            ),
            "key {file_name:?} refused"
        );
    }
}

#[test]
fn modulemd_defaults_and_translations_cross_check() {
    let set = rpm_set();
    // Default stream the module does not carry.
    let mut input = modulemd_input();
    input.defaults[0].stream = Some("3".to_owned());
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Default profiles for a stream the module does not carry.
    let mut input = modulemd_input();
    input.defaults[0].profiles[0].stream = "3".to_owned();
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Default profile the stream does not define.
    let mut input = modulemd_input();
    input.defaults[0].profiles[0].profiles = vec!["extra".to_owned()];
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Translated profile the module does not define.
    let mut input = modulemd_input();
    input.translations[0].translations[0].profile_descriptions[0].profile = "extra".to_owned();
    assert!(matches!(
        write_modulemd(&set, &input),
        Err(SchedulerError::InvalidField { .. })
    ));
}

#[test]
fn section_marker_values_are_refused_in_susetags_and_archrepo() {
    // A value line that itself spells a structural marker
    // would close its section early and forge the fields
    // after it in signed repository metadata.
    for authors in [
        vec!["-Aut:".to_owned(), "=Pkg: fake 1 1 x86_64".to_owned()],
        vec!["=Pkg: fake 1 1 x86_64".to_owned()],
        vec!["+Kwd:".to_owned()],
    ] {
        let mut package = susetags_package();
        package.authors = authors;
        assert!(matches!(
            write_susetags(
                &rpm_set(),
                &SusetagsInput {
                    packages: vec![package]
                }
            ),
            Err(SchedulerError::InvalidField { .. })
        ));
    }
    let mut package = susetags_package();
    package.keywords = vec!["-Kwd:".to_owned(), "=Lic: forged".to_owned()];
    assert!(matches!(
        write_susetags(
            &rpm_set(),
            &SusetagsInput {
                packages: vec![package]
            }
        ),
        Err(SchedulerError::InvalidField { .. })
    ));
    // Marker text away from the start of the line is plain
    // free text and still renders.
    let mut package = susetags_package();
    package.authors = vec!["Jane =Pkg: fan".to_owned()];
    assert!(
        write_susetags(
            &rpm_set(),
            &SusetagsInput {
                packages: vec![package]
            }
        )
        .is_ok()
    );

    let set = arch_set();
    let mut refused: Vec<ArchPackage> = Vec::new();
    let mut package = arch_package();
    package.description = Some("%SHA256SUM%".to_owned());
    refused.push(package);
    let mut package = arch_package();
    package.licenses = vec!["%LICENSE%".to_owned()];
    refused.push(package);
    let mut package = arch_package();
    package.packager = "%PACKAGER%".to_owned();
    refused.push(package);
    let mut package = arch_package();
    package.url = Some("%URL%".to_owned());
    refused.push(package);
    let mut package = arch_package();
    package.depends = vec![ArchDependency {
        name: "%DEPENDS%".to_owned(),
        operator: None,
        version: None,
        description: None,
    }];
    refused.push(package);
    let mut package = arch_package();
    package.files = vec!["%FILES%".to_owned()];
    refused.push(package);
    for package in refused {
        assert!(matches!(
            write_archrepo(
                &set,
                &ArchrepoInput {
                    packages: vec![package]
                }
            ),
            Err(SchedulerError::InvalidField { .. })
        ));
    }
    // Percent text that is not a whole marker line renders.
    let mut package = arch_package();
    package.description = Some("100% greeting".to_owned());
    package.files = vec!["usr/share/%FILES%/hello".to_owned()];
    assert!(
        write_archrepo(
            &set,
            &ArchrepoInput {
                packages: vec![package]
            }
        )
        .is_ok()
    );
}
