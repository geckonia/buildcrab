//! Dual-run corpus diff: rpm-spec AST walk vs document walk.
//! Usage: spec-dual-run <dir>...  (reads *.spec recursively one level)
use buildcrab_backends::rpm::spec::{parse_spec, parse_spec_document};
fn main() {
    let mut diffs = 0;
    let mut total = 0;
    let mut same = 0;
    let mut both_err = 0;
    for dir in std::env::args().skip(1) {
        let mut paths: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "spec"))
            .collect();
        paths.sort();
        for path in paths {
            total += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            let a = parse_spec(&text);
            let b = parse_spec_document(&text);
            match (&a, &b) {
                (Ok(x), Ok(y))
                    if {
                        let mut y2 = y.clone();
                        y2.warnings = x.warnings.clone();
                        *x == y2
                    } =>
                {
                    same += 1
                }
                (Err(a), Err(b)) if std::mem::discriminant(a) == std::mem::discriminant(b) => {
                    both_err += 1
                }
                _ => {
                    diffs += 1;
                    println!("DIFF {}", path.display());
                    match (&a, &b) {
                        (Ok(x), Ok(y)) => {
                            if x.name != y.name {
                                println!("  name {:?} vs {:?}", x.name, y.name);
                            }
                            if x.version != y.version {
                                println!("  version {:?} vs {:?}", x.version, y.version);
                            }
                            if x.release != y.release {
                                println!("  release {:?} vs {:?}", x.release, y.release);
                            }
                            if x.build_requires != y.build_requires {
                                println!(
                                    "  build_requires {} vs {}",
                                    x.build_requires.len(),
                                    y.build_requires.len()
                                );
                            }
                            if x.build_conflicts != y.build_conflicts {
                                println!(
                                    "  build_conflicts {} vs {}",
                                    x.build_conflicts.len(),
                                    y.build_conflicts.len()
                                );
                            }
                            if x.inputs != y.inputs {
                                println!("  inputs {} vs {}", x.inputs.len(), y.inputs.len());
                            }
                            if x.packages != y.packages {
                                println!(
                                    "  packages {:?} vs {:?}",
                                    x.packages.iter().map(|p| &p.name).collect::<Vec<_>>(),
                                    y.packages.iter().map(|p| &p.name).collect::<Vec<_>>()
                                );
                            }
                            if x.warnings != y.warnings {
                                println!("  warnings {} vs {}", x.warnings.len(), y.warnings.len());
                            }
                            if x.defined_macros != y.defined_macros {
                                println!(
                                    "  defined_macros {:?} vs {:?}",
                                    x.defined_macros, y.defined_macros
                                );
                            }
                        }
                        (Ok(_), Err(e)) => println!("  ast ok, document err: {e:?}"),
                        (Err(e), Ok(_)) => println!("  ast err: {e:?}, document ok"),
                        (Err(a), Err(b)) => println!("  ast err: {a:?}, document err: {b:?}"),
                    }
                }
            }
        }
    }
    println!(
        "total {total} same {same} both_err {both_err} diff {}",
        total - same - both_err
    );
    if diffs > 0 {
        std::process::exit(1);
    }
}
