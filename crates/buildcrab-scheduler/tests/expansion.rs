use std::collections::{BTreeMap, BTreeSet};

use buildcrab_scheduler::{
    BuildDependency, BuildInfo, CapabilityRef, Constraints, ExpansionHints, ExpansionInput, JobId,
    RecipePackage, RepositoryPackage, SchedulerError, Substitute, UnsatisfiableReason, VersionOp,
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
        provides: Vec::new(),
        conflicts: Vec::new(),
    }
}

fn repo(name: &str, evr: &str) -> RepositoryPackage {
    RepositoryPackage {
        name: name.to_owned(),
        evr: evr.to_owned(),
        arch: "x86_64".to_owned(),
        provides: Vec::new(),
        conflicts: Vec::new(),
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
        replacements: vec!["gcc13".to_owned()],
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
        replacements: vec!["gcc99".to_owned()],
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
fn unmodelled_and_malformed_inputs_are_refused() {
    // Rich dependency names, malformed EVRs, range provides,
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
            replacements: vec!["gcc13".to_owned()],
        },
        Substitute {
            package: "gcc13".to_owned(),
            replacements: vec!["gcc".to_owned()],
        },
    ];
    assert!(expand(&cyclic).is_err());

    // Duplicate jobs, repository packages, and substitutes name
    // the duplicated value.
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
    let mut duplicate_substitute = input(vec![app], vec![]);
    duplicate_substitute.hints.substitutes = vec![
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec!["gcc13".to_owned()],
        },
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec!["gcc14".to_owned()],
        },
    ];
    assert!(matches!(
        expand(&duplicate_substitute),
        Err(SchedulerError::DuplicateSubstitute { .. })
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
    assert_eq!(expansion.jobs[0].arch, "noarch");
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
        replacements: vec!["a1".to_owned(), "b1".to_owned()],
    }];
    for level in 1..depth {
        for side in ["a", "b"] {
            substitutes.push(Substitute {
                package: format!("{side}{level}"),
                replacements: vec![format!("a{}", level + 1), format!("b{}", level + 1)],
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
fn self_conflicting_providers_are_never_selected() {
    // alpha provides virtual-thing and conflicts it
    // unversioned: uninstallable, so the preferred alpha is
    // skipped for beta.
    let mut alpha = repo("alpha", "1.0-1");
    alpha.provides = vec![req("virtual-thing")];
    alpha.conflicts = vec![req("virtual-thing")];
    let mut beta = repo("beta", "1.0-1");
    beta.provides = vec![req("virtual-thing")];
    let app = recipe("app", "app", "1.0-1", vec![req("virtual-thing")]);
    let mut expansion_input = input(vec![app.clone()], vec![alpha.clone(), beta]);
    expansion_input.hints.prefer = vec!["alpha".to_owned()];
    let expansion = expand(&expansion_input).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["beta 1.0-1 x86_64"]);

    // Alone, the self-conflicting provider names itself.
    let expansion = expand(&input(vec![app], vec![alpha])).unwrap();
    let unsatisfiable = &expansion.unsatisfiable[&JobId::new("app").unwrap()];
    assert_eq!(
        unsatisfiable.iter().next().unwrap().reason,
        UnsatisfiableReason::ConflictingProviders {
            conflicts_with: BTreeSet::from(["alpha".to_owned()]),
        }
    );

    // The idiomatic versioned form stays selectable:
    // Conflicts: gamma < 2 in gamma 2 matches no own provide.
    let mut gamma = repo("gamma", "2.0-1");
    gamma.conflicts = vec![bounded("gamma", VersionOp::Less, "2")];
    let app = recipe("app", "app", "1.0-1", vec![req("gamma")]);
    let expansion = expand(&input(vec![app], vec![gamma])).unwrap();
    assert_eq!(bdep_names(&expansion, "app"), vec!["gamma 2.0-1 x86_64"]);
}

#[test]
fn inconsistent_hints_and_noarch_round_are_refused() {
    let app = recipe("app", "app", "1.0-1", vec![]);
    // A substitute cycle no recipe reaches.
    let mut unused_cycle = input(vec![app.clone()], vec![]);
    unused_cycle.hints.substitutes = vec![
        Substitute {
            package: "gcc".to_owned(),
            replacements: vec!["gcc13".to_owned()],
        },
        Substitute {
            package: "gcc13".to_owned(),
            replacements: vec!["gcc".to_owned()],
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
        replacements: vec!["gcc13".to_owned(), "gcc13".to_owned()],
    }];
    assert!(expand(&duplicate_replacement).is_err());
    // A noarch round has no build arch to draw from.
    let mut noarch_round = input(vec![app], vec![]);
    noarch_round.arch = "noarch".to_owned();
    assert!(expand(&noarch_round).is_err());
}
