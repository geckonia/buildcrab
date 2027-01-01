use std::collections::{BTreeMap, BTreeSet};

use buildcrab_scheduler::{
    BuildDependency, BuildInfo, CapabilityRef, Constraints, DependencyExpr, ExpansionHints,
    ExpansionInput, JobId, RecipePackage, RepositoryPackage, RichDependency, SchedulerError,
    Substitute, SubstituteReplacement, UnsatisfiableReason, VersionOp, WorkerSpec, dispatch,
    expand, solve,
};

fn recipe(id: &str, name: &str, evr: &str, requires: Vec<CapabilityRef>) -> RecipePackage {
    RecipePackage {
        id: JobId::new(id).unwrap(),
        name: name.to_owned(),
        evr: evr.to_owned(),
        arch: "x86_64".to_owned(),
        priority: 0,
        constraints: Constraints::default(),
        build_requires: requires,
        rich_build_requires: Vec::new(),
        requires: Vec::new(),
        provides: Vec::new(),
        conflicts: Vec::new(),
        rich_conflicts: Vec::new(),
    }
}

fn repo(name: &str, evr: &str) -> RepositoryPackage {
    RepositoryPackage {
        name: name.to_owned(),
        evr: evr.to_owned(),
        arch: "x86_64".to_owned(),
        requires: Vec::new(),
        provides: Vec::new(),
        conflicts: Vec::new(),
        rich_conflicts: Vec::new(),
    }
}

fn input(recipes: Vec<RecipePackage>, repository: Vec<RepositoryPackage>) -> ExpansionInput {
    ExpansionInput {
        arch: "x86_64".to_owned(),
        recipes,
        repository,
        hints: ExpansionHints::default(),
    }
}

fn req(name: &str) -> CapabilityRef {
    CapabilityRef::new(name)
}

fn bounded(name: &str, op: VersionOp, evr: &str) -> CapabilityRef {
    CapabilityRef::bounded(name, op, evr)
}

fn bdep_names(expansion: &buildcrab_scheduler::Expansion, job: &str) -> Vec<String> {
    expansion.buildinfo[&JobId::new(job).unwrap()]
        .build_dependencies
        .iter()
        .map(|dep| format!("{} {} {}", dep.name, dep.evr, dep.arch))
        .collect()
}

#[test]
fn recipe_dependency_becomes_a_job_edge_and_buildinfo() {
    let mut lib = recipe("lib.x86_64", "libfoo", "1.0-1", vec![]);
    lib.provides = vec![bounded("libfoo.so.1", VersionOp::Equal, "1.0-1")];
    let app = recipe(
        "app.x86_64",
        "app",
        "2.0-1",
        vec![
            req("libfoo.so.1"),
            bounded("gcc", VersionOp::GreaterEq, "12"),
        ],
    );
    let expansion = expand(&input(vec![app, lib], vec![repo("gcc", "13.2-1")])).unwrap();
    assert!(expansion.unsatisfiable.is_empty());
    let app_job = expansion
        .jobs
        .iter()
        .find(|job| job.id.as_str() == "app.x86_64")
        .unwrap();
    assert_eq!(
        app_job.depends_on,
        BTreeSet::from([JobId::new("lib.x86_64").unwrap()])
    );
    assert_eq!(
        bdep_names(&expansion, "app.x86_64"),
        vec!["gcc 13.2-1 x86_64", "libfoo 1.0-1 x86_64"]
    );
    let buildinfo = &expansion.buildinfo[&JobId::new("app.x86_64").unwrap()];
    assert_eq!(
        buildinfo.canonical_text().unwrap(),
        "app 2.0-1 x86_64\nbdep gcc 13.2-1 x86_64\nbdep libfoo 1.0-1 x86_64\n"
    );
    assert_eq!(
        buildinfo.build_dependencies[1].job,
        Some(JobId::new("lib.x86_64").unwrap())
    );
    assert_eq!(buildinfo.build_dependencies[0].job, None);
    // The expanded graph feeds solve directly: lib ready, app blocked.
    let schedule = solve(&expansion.jobs, &BTreeMap::new()).unwrap();
    assert_eq!(schedule.ready, vec![JobId::new("lib.x86_64").unwrap()]);
    assert!(
        schedule
            .blocked
            .contains_key(&JobId::new("app.x86_64").unwrap())
    );
}

#[test]
fn evr_bounds_compare_epoch_then_version_then_release() {
    // Epoch dominates: 9.9-9 does not satisfy >= 1:0.5, 1:1.0-1 does.
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![bounded("libfoo", VersionOp::GreaterEq, "1:0.5")],
    );
    let expansion = expand(&input(
        vec![app.clone()],
        vec![repo("libfoo", "9.9-9"), repo("libfoo", "1:1.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["libfoo 1:1.0-1 x86_64"]);

    // Release orders numerically when both sides name it.
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![bounded("libfoo", VersionOp::Less, "2.0-2")],
    );
    let expansion = expand(&input(
        vec![app],
        vec![repo("libfoo", "2.0-10"), repo("libfoo", "2.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["libfoo 2.0-1 x86_64"]);

    // An unnamed release in the bound overlaps a named release.
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![bounded("libfoo", VersionOp::Equal, "2.0")],
    );
    let expansion = expand(&input(vec![app], vec![repo("libfoo", "2.0-5")])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["libfoo 2.0-5 x86_64"]);

    // Highest EVR wins without a preference, epoch first.
    let app = recipe("app", "app", "1.0-1", vec![req("libfoo")]);
    let expansion = expand(&input(
        vec![app],
        vec![
            repo("libfoo", "2.0-10"),
            repo("libfoo", "1:0.5-1"),
            repo("libfoo", "2.0-2"),
        ],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["libfoo 1:0.5-1 x86_64"]);
}

#[test]
fn prefer_beats_higher_evr_and_substitute_rewrites_the_requirement() {
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![bounded("virtual-thing", VersionOp::Equal, "1.0")];
    let mut beta = repo("beta", "9.0-1");
    beta.provides = vec![bounded("virtual-thing", VersionOp::Equal, "9.0")];
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![
            req("virtual-thing"),
            bounded("gcc", VersionOp::GreaterEq, "12"),
        ],
    );
    let mut expansion_input = input(
        vec![app],
        vec![alpha, beta, repo("gcc", "14-1"), repo("gcc13", "13.2-1")],
    );
    expansion_input.hints.prefer = vec!["alpha".to_owned()];
    expansion_input.hints.substitutes = vec![Substitute {
        package: "gcc".to_owned(),
        replacements: vec![SubstituteReplacement::copying_version("gcc13")],
    }];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["alpha 1.0-1 x86_64", "gcc13 13.2-1 x86_64"]
    );
}

#[test]
fn conflicts_skip_candidates_and_backtrack() {
    // beta is preferred for virtual-thing but conflicts with the
    // also-required gamma, so expansion backtracks to alpha
    // instead of failing or selecting the conflicting pair.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![req("virtual-thing")];
    let mut beta = repo("beta", "2.0-1");
    beta.provides = vec![req("virtual-thing")];
    beta.conflicts = vec![req("gamma")];
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![req("gamma"), req("virtual-thing")],
    );
    let mut expansion_input = input(vec![app], vec![alpha, beta, repo("gamma", "1.0-1")]);
    expansion_input.hints.prefer = vec!["beta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["alpha 1.0-1 x86_64", "gamma 1.0-1 x86_64"]
    );

    // A buildconfig Conflict group likewise excludes the pair.
    let app = recipe("app", "app", "1.0-1", vec![req("gcc13"), req("gcc14")]);
    let mut expansion_input = input(
        vec![app],
        vec![repo("gcc13", "13-1"), repo("gcc14", "14-1")],
    );
    expansion_input.hints.conflict_groups = vec![vec!["gcc13".to_owned(), "gcc14".to_owned()]];
    let expansion = expand(&expansion_input).unwrap();
    assert!(expansion.jobs.is_empty());
    let unsatisfiable = &expansion.unsatisfiable[&JobId::new("app").unwrap()];
    assert!(matches!(
        unsatisfiable.iter().next().unwrap().reason,
        UnsatisfiableReason::ConflictingProviders { .. }
    ));
}

#[test]
fn unsatisfiable_requirements_are_named_and_dependents_stay_unresolvable() {
    let broken = recipe(
        "broken",
        "broken",
        "1.0-1",
        vec![
            req("missing-thing"),
            bounded("libfoo", VersionOp::GreaterEq, "99"),
            req("compiler"),
        ],
    );
    let dependent = recipe("dependent", "dependent", "1.0-1", vec![req("broken")]);
    let free = recipe("free", "free", "1.0-1", vec![]);
    let mut expansion_input = input(vec![broken, dependent, free], vec![repo("libfoo", "1.0-1")]);
    expansion_input.hints.substitutes = vec![Substitute {
        package: "compiler".to_owned(),
        replacements: vec![SubstituteReplacement::new("gcc99")],
    }];
    let expansion = expand(&expansion_input).unwrap();
    let named: Vec<(&str, Option<&str>, &UnsatisfiableReason)> = expansion.unsatisfiable
        [&JobId::new("broken").unwrap()]
        .iter()
        .map(|entry| {
            (
                entry.requirement.as_str(),
                entry.substituted_from.as_deref(),
                &entry.reason,
            )
        })
        .collect();
    assert_eq!(
        named,
        vec![
            ("gcc99", Some("compiler"), &UnsatisfiableReason::NoProvider),
            (
                "libfoo >= 99",
                None,
                &UnsatisfiableReason::NoProviderSatisfiesBound
            ),
            ("missing-thing", None, &UnsatisfiableReason::NoProvider),
        ]
    );
    // The broken recipe is not a job and has no buildinfo; its
    // dependent keeps the edge, so solve marks it unresolvable,
    // while the free job is ready.
    assert!(!expansion.jobs.iter().any(|job| job.id.as_str() == "broken"));
    assert!(
        !expansion
            .buildinfo
            .contains_key(&JobId::new("broken").unwrap())
    );
    let schedule = solve(&expansion.jobs, &BTreeMap::new()).unwrap();
    assert_eq!(schedule.ready, vec![JobId::new("free").unwrap()]);
    assert_eq!(
        schedule.unresolvable[&JobId::new("dependent").unwrap()],
        BTreeSet::from([JobId::new("broken").unwrap()])
    );
}

#[test]
fn expansion_is_deterministic_under_input_reordering() {
    let lib = recipe("lib", "libfoo", "1.0-1", vec![req("gcc")]);
    let app = recipe(
        "app",
        "app",
        "2.0-1",
        vec![req("libfoo"), req("make"), req("gcc")],
    );
    let repository = vec![
        repo("gcc", "13-1"),
        repo("gcc", "12-1"),
        repo("make", "4.4-1"),
    ];
    let first = expand(&input(vec![app.clone(), lib.clone()], repository.clone())).unwrap();
    let mut reordered_repository = repository;
    reordered_repository.reverse();
    let mut reordered_app = app;
    reordered_app.build_requires.reverse();
    let second = expand(&input(vec![lib, reordered_app], reordered_repository)).unwrap();
    assert_eq!(first, second);
    assert_eq!(
        first.buildinfo[&JobId::new("app").unwrap()]
            .canonical_text()
            .unwrap(),
        second.buildinfo[&JobId::new("app").unwrap()]
            .canonical_text()
            .unwrap()
    );
}

#[test]
fn malformed_inputs_are_refused() {
    // Boolean expressions spelled as plain names, malformed EVRs, range provides,
    // mismatched bounds, and substitute cycles fail closed.
    let rich = recipe("app", "app", "1.0-1", vec![req("(alpha")]);
    assert!(expand(&input(vec![rich], vec![])).is_err());
    let bad_evr = recipe("app", "app", "1.0-%{dist}", vec![]);
    assert!(expand(&input(vec![bad_evr], vec![])).is_err());
    let mut range_provide = repo("libfoo", "1.0-1");
    range_provide.provides = vec![bounded("libfoo.so.1", VersionOp::GreaterEq, "1.0")];
    let app = recipe("app", "app", "1.0-1", vec![req("libfoo.so.1")]);
    assert!(expand(&input(vec![app], vec![range_provide])).is_err());
    let mismatched = recipe(
        "app",
        "app",
        "1.0-1",
        vec![CapabilityRef {
            name: "gcc".to_owned(),
            op: Some(VersionOp::GreaterEq),
            evr: None,
        }],
    );
    assert!(expand(&input(vec![mismatched], vec![])).is_err());

    let app = recipe("app", "app", "1.0-1", vec![req("gcc")]);
    let mut cyclic = input(vec![app.clone()], vec![repo("gcc13", "13-1")]);
    cyclic.hints.substitutes = vec![
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc13")],
        },
        Substitute {
            package: "gcc13".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc")],
        },
    ];
    assert!(expand(&cyclic).is_err());

    // Duplicate jobs and repository packages name the
    // duplicated value. A duplicate substitute is layered
    // prjconf, last winning, not a refusal.
    let duplicate_job = input(vec![app.clone(), app.clone()], vec![]);
    assert!(matches!(
        expand(&duplicate_job),
        Err(SchedulerError::DuplicateJob { .. })
    ));
    let duplicate_package = input(
        vec![app.clone()],
        vec![repo("gcc", "13-1"), repo("gcc", "13-1")],
    );
    assert!(matches!(
        expand(&duplicate_package),
        Err(SchedulerError::DuplicatePackage { .. })
    ));
}

#[test]
fn arch_eligibility_and_unversioned_provides_are_exact() {
    // A foreign-arch provider is never chosen; noarch is.
    let mut foreign = repo("libfoo", "9.0-1");
    foreign.arch = "aarch64".to_owned();
    let mut noarch = repo("libfoo", "1.0-1");
    noarch.arch = "noarch".to_owned();
    let app = recipe("app", "app", "1.0-1", vec![req("libfoo")]);
    let expansion = expand(&input(vec![app], vec![foreign, noarch])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["libfoo 1.0-1 noarch"]);

    // An unversioned provide does not satisfy a versioned bound.
    let mut bare = repo("alpha", "1.0-1");
    bare.provides = vec![req("virtual-thing")];
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![bounded("virtual-thing", VersionOp::GreaterEq, "1.0")],
    );
    let expansion = expand(&input(vec![app], vec![bare])).unwrap();
    let unsatisfiable = &expansion.unsatisfiable[&JobId::new("app").unwrap()];
    assert_eq!(
        unsatisfiable.iter().next().unwrap().reason,
        UnsatisfiableReason::NoProviderSatisfiesBound
    );
}

#[test]
fn bootstrap_and_noarch_recipes_draw_from_the_build_arch() {
    // The recipe output is not in the selected set: gcc may
    // build-require the repository gcc.
    let gcc = recipe(
        "gcc",
        "gcc",
        "14-1",
        vec![bounded("gcc", VersionOp::GreaterEq, "12")],
    );
    let expansion = expand(&input(vec![gcc], vec![repo("gcc", "13-1")])).unwrap();
    assert_eq!(bdep_names(&expansion, "gcc"), vec!["gcc 13-1 x86_64"]);
    assert!(expansion.jobs[0].depends_on.is_empty());

    // A noarch recipe builds with arch tools.
    let mut docs = recipe("docs", "docs", "1.0-1", vec![req("gcc")]);
    docs.arch = "noarch".to_owned();
    let expansion = expand(&input(vec![docs], vec![repo("gcc", "13-1")])).unwrap();
    assert_eq!(expansion.jobs[0].arch, "x86_64");
    assert_eq!(
        expansion.buildinfo[&JobId::new("docs").unwrap()].arch,
        "noarch"
    );
    assert_eq!(bdep_names(&expansion, "docs"), vec!["gcc 13-1 x86_64"]);
}

#[test]
fn recipe_conflicts_backtrack_like_repository_conflicts() {
    // beta is preferred for virtual-thing but the recipe output
    // conflicts with the also-required gamma, so expansion
    // backtracks to the alpha recipe instead of selecting the
    // conflicting pair or dropping the recipe conflict.
    let mut alpha = recipe("alpha", "alpha", "1.0-1", vec![]);
    alpha.provides = vec![req("virtual-thing")];
    let mut beta = recipe("beta", "beta", "2.0-1", vec![]);
    beta.provides = vec![req("virtual-thing")];
    beta.conflicts = vec![req("gamma")];
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![req("gamma"), req("virtual-thing")],
    );
    let mut expansion_input = input(vec![app, alpha, beta], vec![repo("gamma", "1.0-1")]);
    expansion_input.hints.prefer = vec!["beta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["alpha 1.0-1 x86_64", "gamma 1.0-1 x86_64"]
    );
    let app_job = expansion
        .jobs
        .iter()
        .find(|job| job.id.as_str() == "app")
        .unwrap();
    assert_eq!(
        app_job.depends_on,
        BTreeSet::from([JobId::new("alpha").unwrap()])
    );

    // A malformed recipe conflict bound is refused whole.
    let mut malformed = recipe("bad", "bad", "1.0-1", vec![]);
    malformed.conflicts = vec![CapabilityRef {
        name: "gamma".to_owned(),
        op: Some(VersionOp::Less),
        evr: None,
    }];
    assert!(expand(&input(vec![malformed], vec![])).is_err());
}

#[test]
fn substitute_diamond_expands_each_name_once() {
    // s0 -> a1,b1; a1 -> a2,b2; b1 -> a2,b2; ... A walk that
    // re-expands shared subtrees per path visits 2^depth
    // leaves; the marked walk visits each name once and the
    // only leaves are the two at the bottom.
    let depth = 24;
    let mut substitutes = vec![Substitute {
        package: "s0".to_owned(),
        replacements: vec![
            SubstituteReplacement::new("a1"),
            SubstituteReplacement::new("b1"),
        ],
    }];
    for level in 1..depth {
        for side in ["a", "b"] {
            substitutes.push(Substitute {
                package: format!("{side}{level}"),
                replacements: vec![
                    SubstituteReplacement::new(&format!("a{}", level + 1)),
                    SubstituteReplacement::new(&format!("b{}", level + 1)),
                ],
            });
        }
    }
    let app = recipe("app", "app", "1.0-1", vec![req("s0")]);
    let mut expansion_input = input(
        vec![app],
        vec![
            repo(&format!("a{depth}"), "1.0-1"),
            repo(&format!("b{depth}"), "1.0-1"),
        ],
    );
    expansion_input.hints.substitutes = substitutes;
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec![
            format!("a{depth} 1.0-1 x86_64"),
            format!("b{depth} 1.0-1 x86_64")
        ]
    );
}

#[test]
fn duplicate_package_identity_is_refused_by_evr_not_spelling() {
    // Two recipes producing one name/EVR/arch under different
    // job ids refuse instead of binding to the first job id.
    let app = recipe("app", "app", "1.0-1", vec![req("foo")]);
    let first = recipe("a1", "foo", "1.0-1", vec![]);
    let second = recipe("a2", "foo", "0:1.0-1", vec![]);
    assert!(matches!(
        expand(&input(vec![app.clone(), first, second], vec![])),
        Err(SchedulerError::DuplicatePackage { .. })
    ));
    // Repository spellings of one EVR duplicate the same way.
    assert!(matches!(
        expand(&input(
            vec![app.clone()],
            vec![repo("foo", "1.0-1"), repo("foo", "0:1.0-1")],
        )),
        Err(SchedulerError::DuplicatePackage { .. })
    ));
    // A recipe beside a repository package of the same
    // identity is the bootstrap shape and expands.
    let foo = recipe("foo", "foo", "1.0-1", vec![req("foo")]);
    let expansion = expand(&input(vec![foo], vec![repo("foo", "0:1.0-1")])).unwrap();
    assert_eq!(bdep_names(&expansion, "foo"), vec!["foo 0:1.0-1 x86_64"]);
}

#[test]
fn no_provider_failure_does_not_mask_a_conflict_failure() {
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![req("missing"), req("gcc13"), req("gcc14")],
    );
    let mut expansion_input = input(
        vec![app],
        vec![repo("gcc13", "13-1"), repo("gcc14", "14-1")],
    );
    expansion_input.hints.conflict_groups = vec![vec!["gcc13".to_owned(), "gcc14".to_owned()]];
    let expansion = expand(&expansion_input).unwrap();
    let unsatisfiable = &expansion.unsatisfiable[&JobId::new("app").unwrap()];
    let named: Vec<(&str, &UnsatisfiableReason)> = unsatisfiable
        .iter()
        .map(|entry| (entry.requirement.as_str(), &entry.reason))
        .collect();
    assert_eq!(
        named,
        vec![
            (
                "gcc14",
                &UnsatisfiableReason::ConflictingProviders {
                    conflicts_with: BTreeSet::from(["gcc13".to_owned()]),
                },
            ),
            ("missing", &UnsatisfiableReason::NoProvider),
        ]
    );
}

#[test]
fn buildinfo_refuses_duplicate_build_dependencies() {
    let dep = |name: &str, evr: &str, job: Option<&str>| BuildDependency {
        name: name.to_owned(),
        evr: evr.to_owned(),
        arch: "x86_64".to_owned(),
        job: job.map(|id| JobId::new(id).unwrap()),
    };
    let buildinfo = |deps: Vec<BuildDependency>| BuildInfo {
        job: JobId::new("app").unwrap(),
        package: "app".to_owned(),
        evr: "1.0-1".to_owned(),
        arch: "x86_64".to_owned(),
        build_dependencies: deps,
    };
    // Same name and arch at two EVRs, and the exact duplicate.
    assert!(matches!(
        buildinfo(vec![dep("foo", "1-1", None), dep("foo", "2-1", None)]).canonical_text(),
        Err(SchedulerError::DuplicatePackage { .. })
    ));
    assert!(matches!(
        buildinfo(vec![dep("foo", "1-1", None), dep("foo", "1-1", None)]).canonical_text(),
        Err(SchedulerError::DuplicatePackage { .. })
    ));
    // One job builds one package.
    assert!(matches!(
        buildinfo(vec![
            dep("foo", "1-1", Some("lib")),
            dep("bar", "1-1", Some("lib")),
        ])
        .canonical_text(),
        Err(SchedulerError::DuplicateJob { .. })
    ));
}

#[test]
fn exclusive_provides_are_selectable_and_conflict_other_providers() {
    // The exclusive-provide idiom: alpha provides
    // virtual-thing and conflicts it, so alpha is the sole
    // provider that may be selected, not uninstallable. The
    // preferred alpha wins over beta, which also provides it.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![req("smtp_daemon")];
    alpha.conflicts = vec![req("smtp_daemon")];
    let mut beta = repo("beta", "1.0-1");
    beta.provides = vec![req("smtp_daemon")];
    beta.conflicts = vec![req("smtp_daemon")];
    let app = recipe("app", "app", "1.0-1", vec![req("smtp_daemon")]);
    let mut expansion_input = input(vec![app.clone()], vec![alpha.clone(), beta.clone()]);
    expansion_input.hints.prefer = vec!["alpha".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // Alone, the exclusive provider is selectable.
    let expansion = expand(&input(vec![app], vec![alpha.clone()])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // Two exclusive providers cannot be selected together:
    // each conflicts the other provider of smtp_daemon.
    let app = recipe("app", "app", "1.0-1", vec![req("alpha"), req("beta")]);
    let expansion = expand(&input(vec![app], vec![alpha, beta])).unwrap();
    assert!(expansion.jobs.is_empty());
    assert_eq!(
        unsat_entries(&expansion, "app"),
        vec![(
            "beta".to_owned(),
            Vec::new(),
            UnsatisfiableReason::ConflictingProviders {
                conflicts_with: BTreeSet::from(["alpha".to_owned()]),
            },
        )]
    );

    // The idiomatic versioned form stays selectable:
    // Conflicts: gamma < 2 in gamma 2 matches no own provide.
    let mut gamma = repo("gamma", "2.0-1");
    gamma.conflicts = vec![bounded("gamma", VersionOp::Less, "2")];
    let app = recipe("app", "app", "1.0-1", vec![req("gamma")]);
    let expansion = expand(&input(vec![app], vec![gamma])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["gamma 2.0-1 x86_64"]);

    // A versioned exclusive conflict is judged against other
    // providers by its bound: alpha provides smtp_daemon = 1
    // and conflicts smtp_daemon < 2, so it stands alone and
    // beside a = 2 provider, but not beside a = 1 provider.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![bounded("smtp_daemon", VersionOp::Equal, "1")];
    alpha.conflicts = vec![bounded("smtp_daemon", VersionOp::Less, "2")];
    let mut beta = repo("beta", "1.0-1");
    beta.provides = vec![bounded("smtp_daemon", VersionOp::Equal, "2")];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha"), req("beta")]);
    let expansion = expand(&input(vec![app], vec![alpha.clone(), beta])).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["alpha 1.0-1 x86_64", "beta 1.0-1 x86_64"]
    );
    let mut beta = repo("beta", "1.0-1");
    beta.provides = vec![bounded("smtp_daemon", VersionOp::Equal, "1")];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha"), req("beta")]);
    let expansion = expand(&input(vec![app], vec![alpha, beta])).unwrap();
    assert!(expansion.jobs.is_empty());
}

#[test]
fn inconsistent_hints_and_noarch_round_are_refused() {
    let app = recipe("app", "app", "1.0-1", vec![]);
    // A substitute cycle no recipe reaches.
    let mut unused_cycle = input(vec![app.clone()], vec![]);
    unused_cycle.hints.substitutes = vec![
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc13")],
        },
        Substitute {
            package: "gcc13".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc")],
        },
    ];
    assert!(expand(&unused_cycle).is_err());
    // Duplicated names inside one hint list.
    let mut duplicate_prefer = input(vec![app.clone()], vec![]);
    duplicate_prefer.hints.prefer = vec!["gcc13".to_owned(), "gcc13".to_owned()];
    assert!(expand(&duplicate_prefer).is_err());
    let mut duplicate_group = input(vec![app.clone()], vec![]);
    duplicate_group.hints.conflict_groups = vec![vec!["gcc13".to_owned(), "gcc13".to_owned()]];
    assert!(expand(&duplicate_group).is_err());
    let mut duplicate_replacement = input(vec![app.clone()], vec![]);
    duplicate_replacement.hints.substitutes = vec![Substitute {
        package: "gcc".to_owned(),
        replacements: vec![
            SubstituteReplacement::new("gcc13"),
            SubstituteReplacement::new("gcc13"),
        ],
    }];
    assert!(expand(&duplicate_replacement).is_err());
    // A noarch round has no build arch to draw from.
    let mut noarch_round = input(vec![app], vec![]);
    noarch_round.arch = "noarch".to_owned();
    assert!(expand(&noarch_round).is_err());
}

fn unsat_entries(
    expansion: &buildcrab_scheduler::Expansion,
    job: &str,
) -> Vec<(String, Vec<String>, UnsatisfiableReason)> {
    expansion.unsatisfiable[&JobId::new(job).unwrap()]
        .iter()
        .map(|entry| {
            (
                entry.requirement.clone(),
                entry.via.clone(),
                entry.reason.clone(),
            )
        })
        .collect()
}

#[test]
fn rich_or_backtracks_and_already_satisfied_adds_nothing() {
    // beta is preferred for the or, but conflicts with the
    // also-required gamma, so expansion backtracks to alpha.
    let mut beta = repo("beta", "2.0-1");
    beta.conflicts = vec![req("gamma")];
    let mut app = recipe("app", "app", "1.0-1", vec![req("gamma")]);
    app.rich_build_requires = vec![req("alpha").expr().or(req("beta").expr())];
    let mut expansion_input = input(
        vec![app],
        vec![repo("alpha", "1.0-1"), beta, repo("gamma", "1.0-1")],
    );
    expansion_input.hints.prefer = vec!["beta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["alpha 1.0-1 x86_64", "gamma 1.0-1 x86_64"]
    );

    // A requirement the selected set already satisfies adds no
    // second provider, even when another provider ranks higher
    // for that capability alone.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![bounded("gamma", VersionOp::Equal, "1.0")];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha"), req("gamma")]);
    let expansion = expand(&input(vec![app], vec![alpha, repo("gamma", "9.0-1")])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // An or with no satisfiable branch names the whole
    // expression, not one branch as if it were required.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("missing-a").expr().or(req("missing-b").expr())];
    let expansion = expand(&input(vec![app], vec![])).unwrap();
    assert_eq!(
        unsat_entries(&expansion, "app"),
        vec![(
            "(missing-a or missing-b)".to_owned(),
            Vec::new(),
            UnsatisfiableReason::NoProvider,
        )]
    );
}

#[test]
fn rich_with_and_without_need_one_provider() {
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![req("cap-a")];
    let mut beta = repo("beta", "1.0-1");
    beta.provides = vec![req("cap-a"), req("cap-b")];
    let mut gamma = repo("gamma", "1.0-1");
    gamma.provides = vec![req("cap-b")];

    // Only beta provides both capabilities in one package.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("cap-a").expr().with(req("cap-b").expr())];
    let expansion = expand(&input(
        vec![app],
        vec![alpha.clone(), beta.clone(), gamma.clone()],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["beta 1.0-1 x86_64"]);

    // Only alpha provides cap-a without cap-b.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("cap-a").expr().without(req("cap-b").expr())];
    let expansion = expand(&input(vec![app], vec![alpha, beta, gamma.clone()])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // Each capability has a provider, but no single package
    // provides both: that is its own reason, not no-provider.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![req("cap-a")];
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("cap-a").expr().with(req("cap-b").expr())];
    let expansion = expand(&input(vec![app], vec![alpha, gamma])).unwrap();
    assert_eq!(
        unsat_entries(&expansion, "app"),
        vec![(
            "(cap-a with cap-b)".to_owned(),
            Vec::new(),
            UnsatisfiableReason::NoSingleProvider,
        )]
    );
}

#[test]
fn rich_not_if_unless_and_else_follow_the_selected_set() {
    // (plugin if host) alone installs neither; beside host it
    // installs plugin.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("plugin").expr().if_condition(req("host").expr())];
    let expansion = expand(&input(
        vec![app.clone()],
        vec![repo("host", "1.0-1"), repo("plugin", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), Vec::<String>::new());
    let mut app_with_host = app;
    app_with_host.build_requires = vec![req("host")];
    let expansion = expand(&input(
        vec![app_with_host],
        vec![repo("host", "1.0-1"), repo("plugin", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["host 1.0-1 x86_64", "plugin 1.0-1 x86_64"]
    );

    // Host required but plugin has no provider: the whole
    // conditional is unsatisfiable, host alone is not blamed
    // as a plain missing requirement.
    let mut app = recipe("app", "app", "1.0-1", vec![req("host")]);
    app.rich_build_requires = vec![req("plugin").expr().if_condition(req("host").expr())];
    let expansion = expand(&input(vec![app], vec![repo("host", "1.0-1")])).unwrap();
    assert!(
        unsat_entries(&expansion, "app")
            .iter()
            .any(
                |(requirement, via, reason)| requirement == "(plugin if host)"
                    && via.is_empty()
                    && *reason == UnsatisfiableReason::NoProvider
            ),
        "{:?}",
        unsat_entries(&expansion, "app")
    );

    // if/else picks the else branch when the condition is not
    // otherwise selected, the then branch when it is, and
    // backtracks to the then branch when else cannot install.
    let repository = vec![
        repo("backend-maria", "1.0-1"),
        repo("maria", "1.0-1"),
        repo("sqlite", "1.0-1"),
    ];
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![
        req("backend-maria")
            .expr()
            .if_else(req("maria").expr(), req("sqlite").expr()),
    ];
    let expansion = expand(&input(vec![app.clone()], repository.clone())).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["sqlite 1.0-1 x86_64"]);
    let mut app_maria = app.clone();
    app_maria.build_requires = vec![req("maria")];
    let expansion = expand(&input(vec![app_maria], repository.clone())).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["backend-maria 1.0-1 x86_64", "maria 1.0-1 x86_64"]
    );
    let expansion = expand(&input(
        vec![app],
        vec![repo("backend-maria", "1.0-1"), repo("maria", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["backend-maria 1.0-1 x86_64", "maria 1.0-1 x86_64"]
    );

    // unless without else is satisfied by the condition or
    // its operand: alone it installs the operand, and beside
    // a required condition it installs nothing further.
    // unless/else switches when the condition is required.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("alpha").expr().unless(req("beta").expr())];
    let expansion = expand(&input(
        vec![app.clone()],
        vec![repo("alpha", "1.0-1"), repo("beta", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);
    app.build_requires = vec![req("beta")];
    let expansion = expand(&input(
        vec![app],
        vec![repo("alpha", "1.0-1"), repo("beta", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["beta 1.0-1 x86_64"]);

    let mut app = recipe("app", "app", "1.0-1", vec![req("beta")]);
    app.rich_build_requires = vec![
        req("alpha")
            .expr()
            .unless_else(req("beta").expr(), req("gamma").expr()),
    ];
    let expansion = expand(&input(
        vec![app],
        vec![
            repo("alpha", "1.0-1"),
            repo("beta", "1.0-1"),
            repo("gamma", "1.0-1"),
        ],
    ))
    .unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["beta 1.0-1 x86_64", "gamma 1.0-1 x86_64"]
    );

    // not forbids its operand in the selected set.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("alpha").expr().and(req("beta").expr().negated())];
    let expansion = expand(&input(
        vec![app.clone()],
        vec![repo("alpha", "1.0-1"), repo("beta", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);
    app.build_requires = vec![req("beta")];
    let expansion = expand(&input(
        vec![app],
        vec![repo("alpha", "1.0-1"), repo("beta", "1.0-1")],
    ))
    .unwrap();
    assert!(expansion.jobs.is_empty());
    assert!(
        unsat_entries(&expansion, "app")
            .iter()
            .any(|(_, _, reason)| matches!(
                reason,
                UnsatisfiableReason::ConflictingProviders { .. }
            )),
        "{:?}",
        unsat_entries(&expansion, "app")
    );
}

#[test]
fn transitive_closure_covers_repository_recipes_and_cycles() {
    // alpha -> beta -> gamma, and beta also requires alpha:
    // the cycle closes over the already-selected alpha.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("beta").expr()];
    let mut beta = repo("beta", "1.0-1");
    beta.requires = vec![req("gamma").expr(), req("alpha").expr()];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    let expansion = expand(&input(vec![app], vec![alpha, beta, repo("gamma", "1.0-1")])).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec![
            "alpha 1.0-1 x86_64",
            "beta 1.0-1 x86_64",
            "gamma 1.0-1 x86_64"
        ]
    );

    // A selected recipe's runtime requires join the closure
    // and the job edge; they are not build dependencies of
    // the recipe's own job.
    let mut lib = recipe("lib", "libfoo", "1.0-1", vec![]);
    lib.requires = vec![req("runtime-dep").expr()];
    let app = recipe("app", "app", "1.0-1", vec![req("libfoo")]);
    let expansion = expand(&input(vec![app, lib], vec![repo("runtime-dep", "3.0-1")])).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["libfoo 1.0-1 x86_64", "runtime-dep 3.0-1 x86_64"]
    );
    assert_eq!(bdep_names(&expansion, "lib"), Vec::<String>::new());
    let app_job = expansion
        .jobs
        .iter()
        .find(|job| job.id.as_str() == "app")
        .unwrap();
    assert_eq!(
        app_job.depends_on,
        BTreeSet::from([JobId::new("lib").unwrap()])
    );

    // The recipe being expanded never satisfies its own
    // closure, even through a selected recipe's requires.
    let mut lib = recipe("lib", "libfoo", "1.0-1", vec![]);
    lib.requires = vec![req("app").expr()];
    let app = recipe("app", "app", "1.0-1", vec![req("libfoo")]);
    let expansion = expand(&input(vec![app, lib], vec![])).unwrap();
    assert_eq!(
        unsat_entries(&expansion, "app"),
        vec![(
            "app".to_owned(),
            vec!["libfoo 1.0-1 x86_64".to_owned()],
            UnsatisfiableReason::NoProvider,
        )]
    );
    assert!(expansion.jobs.iter().any(|job| job.id.as_str() == "lib"));
}

#[test]
fn transitive_choices_backtrack_and_report_the_chain() {
    // alpha is preferred for virtual-thing but its closure
    // cannot install, so expansion backtracks to beta and
    // beta's closure instead of failing.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![req("virtual-thing")];
    alpha.requires = vec![req("missing-thing").expr()];
    let mut beta = repo("beta", "1.0-1");
    beta.provides = vec![req("virtual-thing")];
    beta.requires = vec![req("gamma").expr()];
    let app = recipe("app", "app", "1.0-1", vec![req("virtual-thing")]);
    let mut expansion_input = input(vec![app], vec![alpha, beta, repo("gamma", "1.0-1")]);
    expansion_input.hints.prefer = vec!["alpha".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["beta 1.0-1 x86_64", "gamma 1.0-1 x86_64"]
    );

    // With no alternative provider, the missing requirement
    // names the selected chain that required it.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("beta").expr()];
    let mut beta = repo("beta", "2.0-1");
    beta.requires = vec![req("missing-thing").expr()];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    let expansion = expand(&input(vec![app], vec![alpha, beta])).unwrap();
    assert_eq!(
        unsat_entries(&expansion, "app"),
        vec![(
            "missing-thing".to_owned(),
            vec![
                "alpha 1.0-1 x86_64".to_owned(),
                "beta 2.0-1 x86_64".to_owned()
            ],
            UnsatisfiableReason::NoProvider,
        )]
    );

    // Rich transitive requirements take substitutes and
    // preferences like top-level requirements.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("beta").expr().or(req("gamma").expr())];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    let mut expansion_input = input(
        vec![app],
        vec![
            alpha,
            repo("beta", "1.0-1"),
            repo("delta", "1.0-1"),
            repo("gamma", "1.0-1"),
        ],
    );
    expansion_input.hints.substitutes = vec![Substitute {
        package: "gamma".to_owned(),
        replacements: vec![SubstituteReplacement::new("delta")],
    }];
    expansion_input.hints.prefer = vec!["delta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["alpha 1.0-1 x86_64", "delta 1.0-1 x86_64"]
    );
}

#[test]
fn rich_conflicts_must_be_false_over_the_selected_set() {
    let mut alpha = repo("alpha", "1.0-1");
    alpha.rich_conflicts = vec![req("beta").expr().and(req("gamma").expr())];
    let repository = vec![alpha, repo("beta", "1.0-1"), repo("gamma", "1.0-1")];

    // beta alone does not make the conflict true.
    let app = recipe("app", "app", "1.0-1", vec![req("alpha"), req("beta")]);
    let expansion = expand(&input(vec![app], repository.clone())).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["alpha 1.0-1 x86_64", "beta 1.0-1 x86_64"]
    );

    // beta and gamma together do.
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![req("alpha"), req("beta"), req("gamma")],
    );
    let expansion = expand(&input(vec![app], repository)).unwrap();
    assert!(expansion.jobs.is_empty());
    assert!(
        unsat_entries(&expansion, "app")
            .iter()
            .any(|(_, _, reason)| matches!(
                reason,
                UnsatisfiableReason::ConflictingProviders { .. }
            )),
        "{:?}",
        unsat_entries(&expansion, "app")
    );
}

#[test]
fn invalid_rich_expressions_are_refused() {
    // A one-operand and, an operator word as a leaf name, a
    // mismatched leaf bound, and nesting past the bound all
    // fail closed instead of being judged loosely.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![
        serde_json::from_value(serde_json::json!({
            "and": [{ "capability": { "name": "alpha" } }]
        }))
        .unwrap(),
    ];
    assert!(expand(&input(vec![app], vec![repo("alpha", "1.0-1")])).is_err());

    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("and").expr().or(req("beta").expr())];
    assert!(expand(&input(vec![app], vec![repo("beta", "1.0-1")])).is_err());

    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![
        CapabilityRef {
            name: "alpha".to_owned(),
            op: Some(VersionOp::GreaterEq),
            evr: None,
        }
        .expr()
        .or(req("beta").expr()),
    ];
    assert!(expand(&input(vec![app], vec![repo("beta", "1.0-1")])).is_err());

    let mut deep = req("alpha").expr();
    for _ in 0..40 {
        deep = deep.negated();
    }
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![deep];
    assert!(expand(&input(vec![app], vec![repo("alpha", "1.0-1")])).is_err());

    // A malformed transitive requirement is refused whole,
    // even when its package is never selected.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("with").expr().or(req("beta").expr())];
    let app = recipe("app", "app", "1.0-1", vec![]);
    assert!(expand(&input(vec![app], vec![alpha])).is_err());
}

#[test]
fn rich_and_transitive_expansion_is_deterministic_and_serializes() {
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("gamma").expr(), req("beta").expr()];
    let mut app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    app.rich_build_requires = vec![req("delta").expr().and(req("epsilon").expr())];
    let repository = vec![
        alpha.clone(),
        repo("beta", "1.0-1"),
        repo("gamma", "1.0-1"),
        repo("delta", "1.0-1"),
        repo("epsilon", "1.0-1"),
    ];
    let expansion_input = input(vec![app.clone()], repository.clone());
    let first = expand(&expansion_input).unwrap();

    let mut reordered_alpha = alpha;
    reordered_alpha.requires.reverse();
    let mut reordered_app = app;
    reordered_app.rich_build_requires = vec![req("epsilon").expr().and(req("delta").expr())];
    let mut reordered_repository = repository;
    reordered_repository[0] = reordered_alpha;
    reordered_repository.reverse();
    let second = expand(&input(vec![reordered_app], reordered_repository)).unwrap();
    assert_eq!(first, second);
    assert_eq!(
        bdep_names(&first, "app"),
        vec![
            "alpha 1.0-1 x86_64",
            "beta 1.0-1 x86_64",
            "delta 1.0-1 x86_64",
            "epsilon 1.0-1 x86_64",
            "gamma 1.0-1 x86_64",
        ]
    );

    // The typed input round-trips through serde unchanged,
    // rich expressions and transitive requires included.
    let encoded = serde_json::to_string(&expansion_input).unwrap();
    let decoded: ExpansionInput = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, expansion_input);
    assert_eq!(expand(&decoded).unwrap(), first);
}

#[test]
fn rich_conflict_can_require_a_package_to_be_present() {
    // Conflicts: (not beta) holds only when beta is selected,
    // so selecting alpha pulls beta into the selected set.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.rich_conflicts = vec![req("beta").expr().negated()];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    let expansion = expand(&input(vec![app], vec![alpha, repo("beta", "1.0-1")])).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec!["alpha 1.0-1 x86_64", "beta 1.0-1 x86_64"]
    );
}

#[test]
fn rich_leaves_carry_bounds_substitutes_and_closure_edges() {
    // Versioned rich leaves judge their bounds, and a
    // substitute inside a rich branch rewrites to every
    // replacement required together.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![
        bounded("libfoo", VersionOp::GreaterEq, "2")
            .expr()
            .or(bounded("libfoo", VersionOp::Less, "1").expr()),
        req("gcc").expr().or(req("clang").expr()),
    ];
    let mut expansion_input = input(
        vec![app],
        vec![
            repo("libfoo", "0.9-1"),
            repo("gcc13", "13-1"),
            repo("gcc14", "14-1"),
            repo("clang", "17-1"),
        ],
    );
    expansion_input.hints.substitutes = vec![Substitute {
        package: "gcc".to_owned(),
        replacements: vec![
            SubstituteReplacement::new("gcc13"),
            SubstituteReplacement::new("gcc14"),
        ],
    }];
    expansion_input.hints.prefer = vec!["gcc13".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(
        bdep_names(&expansion, "app"),
        vec![
            "gcc13 13-1 x86_64",
            "gcc14 14-1 x86_64",
            "libfoo 0.9-1 x86_64"
        ]
    );

    // A recipe reached only through transitive closure is
    // still a job dependency, and conflict groups judge the
    // whole selected set, closure included.
    let lib = recipe("lib", "libfoo", "1.0-1", vec![]);
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("libfoo").expr(), req("gcc13").expr()];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha"), req("gcc14")]);
    let mut expansion_input = input(
        vec![app, lib],
        vec![alpha, repo("gcc13", "13-1"), repo("gcc14", "14-1")],
    );
    expansion_input.hints.conflict_groups = vec![vec!["gcc13".to_owned(), "gcc14".to_owned()]];
    let expansion = expand(&expansion_input).unwrap();
    assert!(expansion.jobs.iter().all(|job| job.id.as_str() != "app"));
    assert!(
        unsat_entries(&expansion, "app")
            .iter()
            .any(|(_, _, reason)| matches!(
                reason,
                UnsatisfiableReason::ConflictingProviders { .. }
            )),
        "{:?}",
        unsat_entries(&expansion, "app")
    );

    let lib = recipe("lib", "libfoo", "1.0-1", vec![]);
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("libfoo").expr()];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    let expansion = expand(&input(vec![app, lib], vec![alpha])).unwrap();
    let app_job = expansion
        .jobs
        .iter()
        .find(|job| job.id.as_str() == "app")
        .unwrap();
    assert_eq!(
        app_job.depends_on,
        BTreeSet::from([JobId::new("lib").unwrap()])
    );

    // A transitive rich requirement with no satisfiable
    // branch names the expression and the chain to it.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("missing-a").expr().or(req("missing-b").expr())];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    let expansion = expand(&input(vec![app], vec![alpha])).unwrap();
    assert!(
        unsat_entries(&expansion, "app")
            .iter()
            .any(
                |(requirement, via, reason)| requirement == "(missing-a or missing-b)"
                    && via == &vec!["alpha 1.0-1 x86_64".to_owned()]
                    && *reason == UnsatisfiableReason::NoProvider
            ),
        "{:?}",
        unsat_entries(&expansion, "app")
    );
}

#[test]
fn input_without_rich_fields_still_decodes() {
    // Serialized input from before rich expressions and
    // transitive requires carries none of the new fields.
    let decoded: ExpansionInput = serde_json::from_value(serde_json::json!({
        "arch": "x86_64",
        "recipes": [{
            "id": "app",
            "name": "app",
            "evr": "1.0-1",
            "arch": "x86_64",
            "build_requires": [{ "name": "gcc" }]
        }],
        "repository": [{ "name": "gcc", "evr": "13-1", "arch": "x86_64" }]
    }))
    .unwrap();
    let expansion = expand(&decoded).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["gcc 13-1 x86_64"]);

    // An unknown field inside a rich expression is refused
    // at decode, not ignored.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    let decoded: Result<_, _> = serde_json::from_value(serde_json::json!({
        "without": {
            "left": { "capability": { "name": "alpha" } },
            "right": { "capability": { "name": "beta" } },
            "extra": true
        }
    }));
    if let Ok(expr) = decoded {
        app.rich_build_requires = vec![expr];
        assert!(expand(&input(vec![app], vec![repo("alpha", "1.0-1")])).is_err());
    }
}

#[test]
fn unless_without_else_is_condition_or_then() {
    // The operand has no provider, so the condition branch
    // satisfies the requirement instead of naming the operand
    // missing.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("alpha").expr().unless(req("beta").expr())];
    let expansion = expand(&input(vec![app.clone()], vec![repo("beta", "1.0-1")])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["beta 1.0-1 x86_64"]);

    // Neither branch has a provider: both are named.
    let expansion = expand(&input(vec![app], vec![])).unwrap();
    assert_eq!(
        unsat_entries(&expansion, "app"),
        vec![
            (
                "alpha".to_owned(),
                Vec::new(),
                UnsatisfiableReason::NoProvider,
            ),
            (
                "beta".to_owned(),
                Vec::new(),
                UnsatisfiableReason::NoProvider,
            ),
        ]
    );

    // A condition that already holds over every selected set
    // satisfies the requirement with no operand provider and
    // no selection.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("alpha").expr().unless(req("missing").expr().negated())];
    let expansion = expand(&input(vec![app], vec![])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), Vec::<String>::new());

    // Negating the expression needs both branches absent, so
    // it selects neither.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("alpha").expr().unless(req("beta").expr()).negated()];
    let expansion = expand(&input(
        vec![app],
        vec![repo("alpha", "1.0-1"), repo("beta", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), Vec::<String>::new());

    // As a rich conflict it is true when the condition alone
    // is present, even with the operand absent.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.rich_conflicts = vec![req("beta").expr().unless(req("gamma").expr())];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    let expansion = expand(&input(
        vec![app],
        vec![alpha.clone(), repo("beta", "1.0-1"), repo("gamma", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);
    let app = recipe("app", "app", "1.0-1", vec![req("alpha"), req("gamma")]);
    let expansion = expand(&input(
        vec![app],
        vec![alpha, repo("beta", "1.0-1"), repo("gamma", "1.0-1")],
    ))
    .unwrap();
    assert!(expansion.jobs.is_empty());
    assert!(
        unsat_entries(&expansion, "app")
            .iter()
            .any(|(_, _, reason)| matches!(
                reason,
                UnsatisfiableReason::ConflictingProviders { .. }
            )),
        "{:?}",
        unsat_entries(&expansion, "app")
    );
}

#[test]
fn impossible_and_and_with_operands_are_all_named() {
    // Every impossible operand of an and is named, not only
    // the first.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("missing-a").expr().and(req("missing-b").expr())];
    let expansion = expand(&input(vec![app], vec![])).unwrap();
    assert_eq!(
        unsat_entries(&expansion, "app"),
        vec![
            (
                "missing-a".to_owned(),
                Vec::new(),
                UnsatisfiableReason::NoProvider,
            ),
            (
                "missing-b".to_owned(),
                Vec::new(),
                UnsatisfiableReason::NoProvider,
            ),
        ]
    );

    // The same for a with whose operands each have no
    // provider at all: the operands are named, not the whole
    // expression as a single-provider failure.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("missing-a").expr().with(req("missing-b").expr())];
    let expansion = expand(&input(vec![app], vec![])).unwrap();
    assert_eq!(
        unsat_entries(&expansion, "app"),
        vec![
            (
                "missing-a".to_owned(),
                Vec::new(),
                UnsatisfiableReason::NoProvider,
            ),
            (
                "missing-b".to_owned(),
                Vec::new(),
                UnsatisfiableReason::NoProvider,
            ),
        ]
    );
}

#[test]
fn substituted_transitive_dedup_is_input_order_independent() {
    // alpha requires foo, substituted to baz, and baz itself;
    // baz has no provider. Whichever order alpha lists them,
    // the same single entry names baz as substituted from
    // foo.
    let build = |requires: Vec<buildcrab_scheduler::DependencyExpr>| {
        let mut alpha = repo("alpha", "1.0-1");
        alpha.requires = requires;
        let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
        let mut expansion_input = input(vec![app], vec![alpha]);
        expansion_input.hints.substitutes = vec![Substitute {
            package: "foo".to_owned(),
            replacements: vec![SubstituteReplacement::new("baz")],
        }];
        expand(&expansion_input).unwrap()
    };
    let first = build(vec![req("foo").expr(), req("baz").expr()]);
    let second = build(vec![req("baz").expr(), req("foo").expr()]);
    assert_eq!(first, second);
    let entries: Vec<(&str, Option<&str>, Vec<String>)> = first.unsatisfiable
        [&JobId::new("app").unwrap()]
        .iter()
        .map(|entry| {
            (
                entry.requirement.as_str(),
                entry.substituted_from.as_deref(),
                entry.via.clone(),
            )
        })
        .collect();
    assert_eq!(
        entries,
        vec![("baz", Some("foo"), vec!["alpha 1.0-1 x86_64".to_owned()],)]
    );
}

#[test]
fn rich_conflict_failure_names_the_owner_chain() {
    // The via chain is the selected chain through which the
    // conflict owner was reached, the owner last, not the
    // owner alone. The conflict is non-monotone, so it is
    // discharged as an obligation rather than pruning an
    // addition: (not gamma) cannot be made false with no
    // gamma provider, and delta is already selected.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("beta").expr()];
    let mut beta = repo("beta", "1.0-1");
    beta.rich_conflicts = vec![req("gamma").expr().negated().and(req("delta").expr())];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha"), req("delta")]);
    let expansion = expand(&input(vec![app], vec![alpha, beta, repo("delta", "1.0-1")])).unwrap();
    assert!(expansion.jobs.is_empty());
    assert!(
        unsat_entries(&expansion, "app")
            .iter()
            .any(|(requirement, via, reason)| {
                requirement == "(not ((not gamma) and delta))"
                    && via
                        == &vec![
                            "alpha 1.0-1 x86_64".to_owned(),
                            "beta 1.0-1 x86_64".to_owned(),
                        ]
                    && matches!(reason, UnsatisfiableReason::ConflictingProviders { .. })
            }),
        "{:?}",
        unsat_entries(&expansion, "app")
    );
}

#[test]
fn empty_substitute_removes_the_requirement() {
    // Stock `Substitute: gcc` with no replacement removes the
    // requirement: satisfied, selecting nothing, plain and
    // rich alike, even with no gcc provider at all.
    let mut app = recipe("app", "app", "1.0-1", vec![req("gcc"), req("make")]);
    app.rich_build_requires = vec![req("gcc").expr().or(req("clang").expr())];
    let mut expansion_input = input(vec![app], vec![repo("make", "4.4-1")]);
    expansion_input.hints.substitutes = vec![Substitute {
        package: "gcc".to_owned(),
        replacements: vec![],
    }];
    let expansion = expand(&expansion_input).unwrap();
    assert!(expansion.unsatisfiable.is_empty());
    assert_eq!(bdep_names(&expansion, "app"), vec!["make 4.4-1 x86_64"]);
}

#[test]
fn duplicate_substitute_last_wins() {
    // Layered prjconf: a later Substitute for one package
    // replaces the earlier one whole.
    let app = recipe("app", "app", "1.0-1", vec![req("gcc")]);
    let mut expansion_input = input(
        vec![app],
        vec![repo("gcc13", "13-1"), repo("gcc14", "14-1")],
    );
    expansion_input.hints.substitutes = vec![
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc13")],
        },
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc14")],
        },
    ];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["gcc14 14-1 x86_64"]);
}

#[test]
fn leading_dash_names_are_refused() {
    // `-foo` is prjconf depreffered spelling, not a package
    // name here: plain, rich, and hint positions refuse it.
    let app = recipe("app", "app", "1.0-1", vec![req("-foo")]);
    assert!(expand(&input(vec![app], vec![])).is_err());
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("-foo").expr().or(req("bar").expr())];
    assert!(expand(&input(vec![app], vec![])).is_err());
    let app = recipe("app", "app", "1.0-1", vec![]);
    let mut expansion_input = input(vec![app], vec![]);
    expansion_input.hints.prefer = vec!["-foo".to_owned()];
    assert!(expand(&expansion_input).is_err());
}

#[test]
fn dependency_expr_parse_converts_canonical_boolean_text() {
    // Plain and versioned leaves, every comparison.
    assert_eq!(DependencyExpr::parse("foo").unwrap(), req("foo").expr());
    for (text, op) in [
        ("foo < 1", VersionOp::Less),
        ("foo <= 1", VersionOp::LessEq),
        ("foo = 1", VersionOp::Equal),
        ("foo >= 1:2.0-1", VersionOp::GreaterEq),
        ("foo > 1", VersionOp::Greater),
    ] {
        let evr = if op == VersionOp::GreaterEq {
            "1:2.0-1"
        } else {
            "1"
        };
        assert_eq!(
            DependencyExpr::parse(text).unwrap(),
            bounded("foo", op, evr).expr(),
            "{text}"
        );
    }
    // A parenthesised group unwraps to its operand.
    assert_eq!(DependencyExpr::parse("(foo)").unwrap(), req("foo").expr());
    assert_eq!(
        DependencyExpr::parse("((a or b))").unwrap(),
        req("a").expr().or(req("b").expr())
    );
    // Every operator, nested, versioned leaves inside.
    assert_eq!(
        DependencyExpr::parse("((a and b) or (c with d))").unwrap(),
        req("a")
            .expr()
            .and(req("b").expr())
            .or(req("c").expr().with(req("d").expr()))
    );
    assert_eq!(
        DependencyExpr::parse("(foo >= 2 or bar < 1)").unwrap(),
        bounded("foo", VersionOp::GreaterEq, "2")
            .expr()
            .or(bounded("bar", VersionOp::Less, "1").expr())
    );
    assert_eq!(
        DependencyExpr::parse("(a without b)").unwrap(),
        req("a").expr().without(req("b").expr())
    );
    assert_eq!(
        DependencyExpr::parse("(a if b)").unwrap(),
        req("a").expr().if_condition(req("b").expr())
    );
    assert_eq!(
        DependencyExpr::parse("(a if b else c)").unwrap(),
        req("a").expr().if_else(req("b").expr(), req("c").expr())
    );
    assert_eq!(
        DependencyExpr::parse("(a unless b)").unwrap(),
        req("a").expr().unless(req("b").expr())
    );
    assert_eq!(
        DependencyExpr::parse("(a unless b else c)").unwrap(),
        req("a")
            .expr()
            .unless_else(req("b").expr(), req("c").expr())
    );
    assert_eq!(
        DependencyExpr::parse("(((a or b) and c) if (d unless e))").unwrap(),
        req("a")
            .expr()
            .or(req("b").expr())
            .and(req("c").expr())
            .if_condition(req("d").expr().unless(req("e").expr()))
    );

    // The conversion itself: group unwrap, and a hand-built
    // source the typed expression refuses is refused whole.
    let rich = RichDependency::parse("(a or b)").unwrap();
    assert_eq!(
        DependencyExpr::try_from(RichDependency::Group(Box::new(rich))).unwrap(),
        req("a").expr().or(req("b").expr())
    );
    let one = RichDependency::parse("a").unwrap();
    assert!(DependencyExpr::try_from(RichDependency::And(vec![one])).is_err());
    let dash = RichDependency::parse("-foo").unwrap();
    assert!(DependencyExpr::try_from(dash).is_err());

    // The old `=>`/`=<` bounds are recorded grammar now,
    // normalised to `>=`/`<=` by spec-model.
    assert_eq!(
        DependencyExpr::parse("foo => 1").unwrap(),
        DependencyExpr::parse("foo >= 1").unwrap()
    );
    assert_eq!(
        DependencyExpr::parse("(foo =< 1 or bar)").unwrap(),
        DependencyExpr::parse("(foo <= 1 or bar)").unwrap()
    );

    assert_eq!(
        DependencyExpr::parse("foo | bar").unwrap(),
        DependencyExpr::parse("(foo or bar)").unwrap()
    );

    // Other unjudged shapes are refused whole, never
    // filtered into a judged shape: `!foo` removal, a
    // `-foo` leaf, `not`, macro-bearing and namespace
    // leaves, an unparenthesised or mixed-operator boolean.
    for text in [
        "!foo",
        "%{foo}",
        "(%{foo} or bar)",
        "(modalias(pci:v1) or bar)",
        "-foo",
        "(-foo or bar)",
        "(not foo)",
        "a or b",
        "(a and b or c)",
        "",
    ] {
        assert!(DependencyExpr::parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn substitute_bare_strips_and_copying_carries_the_bound() {
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![bounded("gcc", VersionOp::GreaterEq, "13")],
    );
    // Bare replacement strips the bound: gcc12 satisfies
    // gcc >= 13 once rewritten bare.
    let mut expansion_input = input(vec![app.clone()], vec![repo("gcc12", "12-1")]);
    expansion_input.hints.substitutes = vec![Substitute {
        package: "gcc".to_owned(),
        replacements: vec![SubstituteReplacement::new("gcc12")],
    }];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["gcc12 12-1 x86_64"]);

    // Copying replacement carries it: gcc12 >= 13 has no
    // bound-satisfying provider, named as substituted.
    let mut expansion_input = input(vec![app.clone()], vec![repo("gcc12", "12-1")]);
    expansion_input.hints.substitutes = vec![Substitute {
        package: "gcc".to_owned(),
        replacements: vec![SubstituteReplacement::copying_version("gcc12")],
    }];
    let expansion = expand(&expansion_input).unwrap();
    assert!(expansion.jobs.is_empty());
    let entries: Vec<(&str, Option<&str>, &UnsatisfiableReason)> = expansion.unsatisfiable
        [&JobId::new("app").unwrap()]
        .iter()
        .map(|entry| {
            (
                entry.requirement.as_str(),
                entry.substituted_from.as_deref(),
                &entry.reason,
            )
        })
        .collect();
    assert_eq!(
        entries,
        vec![(
            "gcc12 >= 13",
            Some("gcc"),
            &UnsatisfiableReason::NoProviderSatisfiesBound
        )]
    );

    // The bound survives a chain only through copying steps:
    // copy then bare strips, bare then copy has nothing to
    // copy. Either way the leaf is unbound and selects.
    for (first, second) in [
        (
            SubstituteReplacement::copying_version("mid"),
            SubstituteReplacement::new("leaf"),
        ),
        (
            SubstituteReplacement::new("mid"),
            SubstituteReplacement::copying_version("leaf"),
        ),
    ] {
        let mut expansion_input = input(vec![app.clone()], vec![repo("leaf", "1-1")]);
        expansion_input.hints.substitutes = vec![
            Substitute {
                package: "gcc".to_owned(),
                replacements: vec![first],
            },
            Substitute {
                package: "mid".to_owned(),
                replacements: vec![second],
            },
        ];
        let expansion = expand(&expansion_input).unwrap();
        assert_eq!(bdep_names(&expansion, "app"), vec!["leaf 1-1 x86_64"]);
    }

    // One leaf reached through a copying path and a bare
    // path is required bound and unbound together: the
    // bound leaf still judges.
    let app = recipe(
        "app",
        "app",
        "1.0-1",
        vec![bounded("a", VersionOp::GreaterEq, "5")],
    );
    let substitutes = vec![
        Substitute {
            package: "a".to_owned(),
            replacements: vec![
                SubstituteReplacement::copying_version("b"),
                SubstituteReplacement::new("c"),
            ],
        },
        Substitute {
            package: "b".to_owned(),
            replacements: vec![SubstituteReplacement::copying_version("d")],
        },
        Substitute {
            package: "c".to_owned(),
            replacements: vec![SubstituteReplacement::copying_version("d")],
        },
    ];
    let mut expansion_input = input(vec![app.clone()], vec![repo("d", "3-1")]);
    expansion_input.hints.substitutes = substitutes.clone();
    let expansion = expand(&expansion_input).unwrap();
    assert!(expansion.jobs.is_empty());
    let mut expansion_input = input(vec![app], vec![repo("d", "3-1"), repo("d", "6-1")]);
    expansion_input.hints.substitutes = substitutes;
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["d 6-1 x86_64"]);

    // Rich leaves rewrite the same: bare selects the
    // stripped branch, copying falls back to the other.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![DependencyExpr::parse("(gcc >= 13 or clang)").unwrap()];
    for (replacement, selected) in [
        (SubstituteReplacement::new("gcc12"), "gcc12 12-1 x86_64"),
        (
            SubstituteReplacement::copying_version("gcc12"),
            "clang 17-1 x86_64",
        ),
    ] {
        let mut expansion_input = input(
            vec![app.clone()],
            vec![repo("gcc12", "12-1"), repo("clang", "17-1")],
        );
        expansion_input.hints.substitutes = vec![Substitute {
            package: "gcc".to_owned(),
            replacements: vec![replacement],
        }];
        let expansion = expand(&expansion_input).unwrap();
        assert_eq!(bdep_names(&expansion, "app"), vec![selected]);
    }
}

#[test]
fn substitute_replacement_serde_keeps_the_legacy_string_meaning() {
    // A stored bare string is the bound-carrying replacement
    // that form always meant; the typed object defaults to
    // bare, bound stripped.
    let hints: ExpansionHints = serde_json::from_value(serde_json::json!({
        "substitutes": [{ "package": "gcc", "replacements": ["gcc13"] }]
    }))
    .unwrap();
    assert_eq!(
        hints.substitutes[0].replacements,
        vec![SubstituteReplacement::copying_version("gcc13")]
    );
    assert!(hints.depreffered.is_empty());
    let hints: ExpansionHints = serde_json::from_value(serde_json::json!({
        "substitutes": [{
            "package": "gcc",
            "replacements": [{ "name": "gcc13" }, { "name": "gcc14", "copy_version": true }]
        }],
        "depreffered": ["beta"]
    }))
    .unwrap();
    assert_eq!(
        hints.substitutes[0].replacements,
        vec![
            SubstituteReplacement::new("gcc13"),
            SubstituteReplacement::copying_version("gcc14")
        ]
    );
    assert_eq!(hints.depreffered, vec!["beta".to_owned()]);

    // Encoding is the typed object, `copy_version` present
    // only when it carries, and an empty depreffered list
    // stays out of the stored form.
    assert_eq!(
        serde_json::to_value(SubstituteReplacement::new("gcc13")).unwrap(),
        serde_json::json!({ "name": "gcc13" })
    );
    assert_eq!(
        serde_json::to_value(SubstituteReplacement::copying_version("gcc13")).unwrap(),
        serde_json::json!({ "name": "gcc13", "copy_version": true })
    );
    let encoded = serde_json::to_value(ExpansionHints::default()).unwrap();
    assert!(encoded.get("depreffered").is_none(), "{encoded}");
    // An unknown field in a typed replacement is refused.
    let decoded: Result<SubstituteReplacement, _> =
        serde_json::from_value(serde_json::json!({ "name": "gcc13", "extra": true }));
    assert!(decoded.is_err());
}

#[test]
fn depreffered_ranks_below_neutral_and_prefer_wins() {
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![bounded("virtual-thing", VersionOp::Equal, "1.0")];
    let mut beta = repo("beta", "9.0-1");
    beta.provides = vec![bounded("virtual-thing", VersionOp::Equal, "9.0")];
    let app = recipe("app", "app", "1.0-1", vec![req("virtual-thing")]);

    // Without hints the higher provide EVR wins; depreffered
    // beta ranks below neutral alpha despite it.
    let expansion = expand(&input(vec![app.clone()], vec![alpha.clone(), beta.clone()])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["beta 9.0-1 x86_64"]);
    let mut expansion_input = input(vec![app.clone()], vec![alpha.clone(), beta.clone()]);
    expansion_input.hints.depreffered = vec!["beta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // A depreffered provider still selects when nothing
    // else satisfies: de-preference is ranking, not refusal.
    let mut expansion_input = input(vec![app.clone()], vec![beta.clone()]);
    expansion_input.hints.depreffered = vec!["beta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["beta 9.0-1 x86_64"]);

    // A name both preferred and depreffered ranks as
    // preferred, beating neutral and EVR alike.
    let mut expansion_input = input(vec![app.clone()], vec![alpha.clone(), beta.clone()]);
    expansion_input.hints.prefer = vec!["alpha".to_owned()];
    expansion_input.hints.depreffered = vec!["alpha".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // Among depreffered providers the depreffered order
    // ranks, earlier first, over EVR.
    let mut expansion_input = input(vec![app], vec![alpha, beta]);
    expansion_input.hints.depreffered = vec!["alpha".to_owned(), "beta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // An `or` branch only a depreffered package satisfies
    // is tried after a neutral branch, written order aside.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![DependencyExpr::parse("(beta or alpha)").unwrap()];
    let expansion = expand(&input(
        vec![app.clone()],
        vec![repo("alpha", "1.0-1"), repo("beta", "1.0-1")],
    ))
    .unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["beta 1.0-1 x86_64"]);
    let mut expansion_input = input(
        vec![app],
        vec![repo("alpha", "1.0-1"), repo("beta", "1.0-1")],
    );
    expansion_input.hints.depreffered = vec!["beta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // `with` candidates rank the same: the depreffered
    // single provider loses to the neutral one.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![req("virtual-thing"), req("other-thing")];
    let mut beta = repo("beta", "9.0-1");
    beta.provides = vec![req("virtual-thing"), req("other-thing")];
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires =
        vec![DependencyExpr::parse("(virtual-thing with other-thing)").unwrap()];
    let mut expansion_input = input(vec![app], vec![alpha, beta]);
    expansion_input.hints.depreffered = vec!["beta".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // Duplicated and dash-spelled depreffered names refuse.
    let app = recipe("app", "app", "1.0-1", vec![]);
    let mut duplicate = input(vec![app.clone()], vec![]);
    duplicate.hints.depreffered = vec!["beta".to_owned(), "beta".to_owned()];
    assert!(expand(&duplicate).is_err());
    let mut dashed = input(vec![app], vec![]);
    dashed.hints.depreffered = vec!["-beta".to_owned()];
    assert!(expand(&dashed).is_err());
}

#[test]
fn empty_substitute_removal_is_satisfied_everywhere() {
    // Transitive: alpha requires the removed gcc, so alpha
    // alone selects.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.requires = vec![req("gcc").expr()];
    let app = recipe("app", "app", "1.0-1", vec![req("alpha")]);
    let mut expansion_input = input(vec![app], vec![alpha]);
    expansion_input.hints.substitutes = vec![Substitute {
        package: "gcc".to_owned(),
        replacements: vec![],
    }];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["alpha 1.0-1 x86_64"]);

    // Negated: a removed requirement is satisfied, so
    // `not` over it cannot hold and names the removal.
    let mut app = recipe("app", "app", "1.0-1", vec![]);
    app.rich_build_requires = vec![req("gcc").expr().negated()];
    let mut expansion_input = input(vec![app], vec![repo("gcc", "13-1")]);
    expansion_input.hints.substitutes = vec![Substitute {
        package: "gcc".to_owned(),
        replacements: vec![],
    }];
    let expansion = expand(&expansion_input).unwrap();
    assert!(expansion.jobs.is_empty());
    let entries: Vec<(&str, Option<&str>)> = expansion.unsatisfiable[&JobId::new("app").unwrap()]
        .iter()
        .map(|entry| {
            (
                entry.requirement.as_str(),
                entry.substituted_from.as_deref(),
            )
        })
        .collect();
    assert_eq!(entries, vec![("()", Some("gcc"))]);
}

#[test]
fn duplicate_substitute_last_wins_whole() {
    // A cycle only a shadowed entry closes is not in the
    // effective graph: gcc -> gcc14 stands, gcc13 -> gcc
    // rewrites nothing a recipe reaches.
    let app = recipe("app", "app", "1.0-1", vec![req("gcc")]);
    let mut expansion_input = input(vec![app.clone()], vec![repo("gcc14", "14-1")]);
    expansion_input.hints.substitutes = vec![
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc13")],
        },
        Substitute {
            package: "gcc13".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc")],
        },
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc14")],
        },
    ];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["gcc14 14-1 x86_64"]);

    // The last entry can also remove the requirement.
    let mut expansion_input = input(vec![app], vec![repo("gcc13", "13-1")]);
    expansion_input.hints.substitutes = vec![
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec![SubstituteReplacement::new("gcc13")],
        },
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec![],
        },
    ];
    let expansion = expand(&expansion_input).unwrap();
    assert!(expansion.unsatisfiable.is_empty());
    assert_eq!(bdep_names(&expansion, "app"), Vec::<String>::new());
}

#[test]
fn noarch_recipe_job_dispatches_to_build_arch_worker() {
    let mut docs = recipe("docs.noarch", "docs", "1.0-1", vec![req("gcc")]);
    docs.arch = "noarch".to_owned();
    let expansion = expand(&input(vec![docs], vec![repo("gcc", "13.2-1")])).unwrap();
    assert_eq!(expansion.jobs[0].arch, "x86_64");
    assert_eq!(
        expansion.buildinfo[&JobId::new("docs.noarch").unwrap()].arch,
        "noarch"
    );
    let worker = WorkerSpec {
        id: "w1".to_owned(),
        arch: "x86_64".to_owned(),
        capabilities: BTreeSet::new(),
        memory_mib: 1024,
        disk_mib: 1024,
        busy: false,
    };
    let plan = dispatch(&expansion.jobs, &[worker]).unwrap();
    assert_eq!(plan.assignments.len(), 1);
    assert!(plan.unassigned.is_empty());
}
