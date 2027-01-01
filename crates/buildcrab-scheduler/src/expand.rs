//! Dependency expansion: typed recipe and buildconfig inputs to
//! the job graph plus per-job buildinfo.
//!
//! The caller parses recipe text and buildconfig text into the
//! typed inputs here; expansion itself parses neither. One
//! dependency text converts through [`DependencyExpr::parse`],
//! or a parsed `opensuse_spec_model::capability::RichDependency`
//! through `TryFrom`, both judging the canonical boolean text
//! the shared grammar records, the old `=>` and `=<` bounds
//! normalised to `>=` and `<=` by that grammar. Spellings
//! expansion does not judge -- `!foo`
//! removal, a `-foo` leaf -- are refused whole, never
//! token-filtered into a judged shape here. Capability names, EVR spellings,
//! and EVR ordering are `opensuse-spec-model`'s: a name or
//! bound that grammar refuses is refused here, never widened.
//! Non-RPM version orderings are refused by the EVR grammar
//! instead of guessed.
//!
//! Requirements are plain capabilities or typed rich (boolean)
//! dependency expressions over capabilities: `and`, `or`, `not`,
//! `with`, `without`, `if`/`else`, and `unless`/`else`, judged
//! as truth values over the selected set. `and` and `or` need
//! every or one operand true; `not` needs its operand false;
//! `with` needs one selected package satisfying every operand
//! on its own; `without` needs one selected package satisfying
//! its left operand and not its right; `then if condition` is
//! true when the condition is false or `then` is true, and with
//! `else` the else operand must be true when the condition is
//! false; `then unless condition` is true when the condition
//! is true or `then` is true, so `then` is required only when
//! the condition is absent, and with `else` the else operand
//! must be true when the condition is true instead. Nesting is
//! evaluated as written. Provides are plain capabilities,
//! never rich expressions. Rich conflicts must be false over
//! the selected set.
//!
//! Selecting a package pulls its own requirements into the
//! selected set, transitively, whether it is a repository
//! package or a recipe in the input set: a recipe's `requires`
//! are the install requirements of its output, distinct from
//! the `build_requires` of its own job, which never enter its
//! own selected set. Cycles in the closure close over packages
//! already selected. The selected set is the job's build
//! dependencies in buildinfo, and selected recipes are job
//! dependencies. A requirement the selected set already
//! satisfies adds no further package.
//!
//! Choice is deterministic and backtracking: plain
//! requirements are considered in rendered order before rich
//! requirements in rendered order, at the top level and in
//! transitive closure alike, so unconditional selections are
//! in the set when a conditional is judged. `or` operands
//! are tried with an already-true operand first, then a
//! branch a `Prefer` package can satisfy, then a neutral
//! branch, then a branch only a depreffered package can
//! satisfy, written order inside each class. Candidates
//! are in ranked order (buildconfig
//! `Prefer`, then neither preferred nor depreffered, then
//! depreffered -- the stock `Prefer: -foo` spelling, typed
//! here as its own list -- then a recipe in the input set
//! over a repository package, then highest satisfying
//! provide EVR, then highest package EVR, then name, exact
//! arch over `noarch`, then identity; `with` and `without`
//! candidates rank the same without a provide EVR). A name
//! both preferred and depreffered ranks as preferred. A
//! conditional whose condition is not already true tries the
//! branch that does not require the condition first. The
//! first complete selected set with no conflict wins. Input
//! order never changes the output; `Prefer` order,
//! depreffered order, and `or` operand order are the orders
//! that carry meaning. `Substitute` rewrites requirement
//! leaves, rich and transitive included, never provides or
//! conflicts: a bare replacement strips the original bound,
//! a copying replacement carries it, no replacements remove
//! the requirement, and a repeated substitute for one
//! package replaces the earlier one whole, as layered
//! prjconf does. A package name is judged by the capability
//! grammar, with one scheduler rule beside it: a leading
//! `-` is refused, because `-foo` is the prjconf depreffered
//! spelling, not a package name here. Spec-model exposes no
//! public package-name predicate, so any other
//! capability-shaped name that is not a package name
//! (`/usr/bin/foo`, `pkgconfig(foo)`) is the caller's to
//! refuse, never a charset hand-rolled here.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use opensuse_spec_model::capability::{Capability, CapabilityOp, RichDependency};
use opensuse_spec_model::version::{Evr, compare_dependency_evr};
use serde::{Deserialize, Serialize};

use crate::graph::{Constraints, JobId, JobSpec};
use crate::{SchedulerError, validate_name};

/// Comparison a versioned capability carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionOp {
    /// `<`
    Less,
    /// `<=`
    LessEq,
    /// `=`
    Equal,
    /// `>=`
    GreaterEq,
    /// `>`
    Greater,
}

impl VersionOp {
    fn matches(self, ordering: Ordering) -> bool {
        match self {
            VersionOp::Less => ordering == Ordering::Less,
            VersionOp::LessEq => ordering != Ordering::Greater,
            VersionOp::Equal => ordering == Ordering::Equal,
            VersionOp::GreaterEq => ordering != Ordering::Less,
            VersionOp::Greater => ordering == Ordering::Greater,
        }
    }
}

impl std::fmt::Display for VersionOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            VersionOp::Less => "<",
            VersionOp::LessEq => "<=",
            VersionOp::Equal => "=",
            VersionOp::GreaterEq => ">=",
            VersionOp::Greater => ">",
        })
    }
}

/// One capability reference: a name, optionally bounded by a
/// comparison and an EVR. Used for build requirements, provides,
/// and conflicts alike; the role decides which bounds are
/// modelled. A provide bound is `=` or absent, because a provide
/// names the EVR it satisfies at, not a range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRef {
    /// Capability name, as recorded.
    pub name: String,
    /// Comparison, present exactly when `evr` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<VersionOp>,
    /// EVR bound, present exactly when `op` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evr: Option<String>,
}

impl CapabilityRef {
    /// An unversioned capability reference.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            op: None,
            evr: None,
        }
    }

    /// A versioned capability reference.
    pub fn bounded(name: &str, op: VersionOp, evr: &str) -> Self {
        Self {
            name: name.to_owned(),
            op: Some(op),
            evr: Some(evr.to_owned()),
        }
    }

    fn validate(&self, field: &'static str) -> Result<(), SchedulerError> {
        if self.op.is_some() != self.evr.is_some() {
            return Err(SchedulerError::InvalidField {
                field,
                reason: "must carry a comparison and an EVR together or neither",
            });
        }
        // A leading `-` is the prjconf depreffered spelling
        // (`Prefer: -foo`), not a package or capability name
        // here; the typed depreffered list carries that
        // meaning, so the literal name is refused in every
        // position instead of selecting nothing.
        if self.name.starts_with('-') {
            return Err(SchedulerError::InvalidField {
                field,
                reason: "must not start with -, the depreffered spelling",
            });
        }
        // The shared capability grammar judges the name charset
        // and the EVR spelling; a boolean expression spelled as
        // a name or a malformed bound parses as nothing and is
        // refused.
        match Capability::parse(&self.to_string()) {
            Some(parsed)
                if parsed.name == self.name && parsed.evr.as_deref() == self.evr.as_deref() =>
            {
                Ok(())
            }
            _ => Err(SchedulerError::InvalidField {
                field,
                reason: "is not a plain capability with a valid EVR bound",
            }),
        }
    }

    /// This capability as a rich dependency expression leaf.
    pub fn expr(self) -> DependencyExpr {
        DependencyExpr::Capability(self)
    }

    fn validate_provide(&self) -> Result<(), SchedulerError> {
        self.validate("provides")?;
        if matches!(self.op, Some(op) if op != VersionOp::Equal) {
            return Err(SchedulerError::InvalidField {
                field: "provides",
                reason: "must be unversioned or bounded with =",
            });
        }
        Ok(())
    }
}

impl std::fmt::Display for CapabilityRef {
    /// `name`, or `name op evr`. A hand-built mismatched bound
    /// renders both parts as written, text validation refuses,
    /// never the bare name with the bound dropped.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.op, &self.evr) {
            (Some(op), Some(evr)) => write!(f, "{} {op} {evr}", self.name),
            (Some(op), None) => write!(f, "{} {op}", self.name),
            (None, Some(evr)) => write!(f, "{} {evr}", self.name),
            (None, None) => f.write_str(&self.name),
        }
    }
}

/// One rich (boolean) dependency expression over capability
/// leaves, judged as a truth value over a selected set; see
/// the module documentation for each operator's meaning.
/// `and`, `or`, and `with` name at least two operands. A leaf
/// name that is a boolean operator word or starts with `-`
/// is refused, as is nesting past the expansion bound.
/// [`DependencyExpr::parse`] and `TryFrom<RichDependency>`
/// convert the canonical boolean text the shared grammar
/// records; a parsed `Not` is refused there, so a `Not`
/// expression is hand-built only.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DependencyExpr {
    /// One capability leaf.
    Capability(CapabilityRef),
    /// Every operand true.
    And(Vec<DependencyExpr>),
    /// One operand true, tried in written order.
    Or(Vec<DependencyExpr>),
    /// The operand false.
    Not(Box<DependencyExpr>),
    /// One selected package satisfying every operand alone.
    With(Vec<DependencyExpr>),
    /// One selected package satisfying `left` alone and not
    /// `right` alone.
    Without {
        /// Operand the package must satisfy.
        left: Box<DependencyExpr>,
        /// Operand the package must not satisfy.
        right: Box<DependencyExpr>,
    },
    /// `then` when `condition` holds, `otherwise` when it
    /// does not and an else operand is present.
    If {
        /// Operand required when the condition holds.
        then: Box<DependencyExpr>,
        /// Condition judged over the selected set.
        condition: Box<DependencyExpr>,
        /// Operand required when the condition does not hold.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        otherwise: Option<Box<DependencyExpr>>,
    },
    /// `then` required when the condition is absent, the
    /// condition itself satisfying the expression when it is
    /// present; with an else operand, `otherwise` required
    /// when the condition is present instead.
    Unless {
        /// Operand required when the condition is absent.
        then: Box<DependencyExpr>,
        /// Condition judged over the selected set.
        condition: Box<DependencyExpr>,
        /// Operand required when the condition is present.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        otherwise: Option<Box<DependencyExpr>>,
    },
}

/// Nesting depth one rich dependency expression may reach
/// before expansion refuses it instead of recursing without
/// bound.
const MAX_DEPENDENCY_EXPR_DEPTH: usize = 32;

/// Nodes one rich dependency expression may carry before
/// expansion refuses it.
const MAX_DEPENDENCY_EXPR_NODES: usize = 1024;

impl DependencyExpr {
    /// One capability leaf.
    pub fn capability(capability: CapabilityRef) -> Self {
        DependencyExpr::Capability(capability)
    }

    /// Parse one dependency text, plain or rich, through the
    /// shared spec-model grammar: `foo >= 1`, `(a or b)`,
    /// `((a with b) if c else d)`. Text that grammar does
    /// not record is refused whole, never filtered into a
    /// judged shape: `!foo` removal, an
    /// unparenthesised boolean, a mixed-operator level, and
    /// a `-foo` leaf all refuse. The old `=>` and `=<`
    /// bounds are recorded grammar, normalised by
    /// spec-model to `>=` and `<=`.
    pub fn parse(text: &str) -> Result<Self, SchedulerError> {
        let rich = RichDependency::parse(text).ok_or(SchedulerError::InvalidField {
            field: "dependency",
            reason: "is not a plain or rich dependency in the recorded grammar",
        })?;
        Self::try_from(rich)
    }

    /// Every operand true; nested `and` operands flatten.
    pub fn and(self, other: DependencyExpr) -> Self {
        match (self, other) {
            (DependencyExpr::And(mut operands), DependencyExpr::And(rest)) => {
                operands.extend(rest);
                DependencyExpr::And(operands)
            }
            (DependencyExpr::And(mut operands), other) => {
                operands.push(other);
                DependencyExpr::And(operands)
            }
            (this, DependencyExpr::And(mut operands)) => {
                operands.insert(0, this);
                DependencyExpr::And(operands)
            }
            (this, other) => DependencyExpr::And(vec![this, other]),
        }
    }

    /// One operand true, tried in written order; nested `or`
    /// operands flatten.
    pub fn or(self, other: DependencyExpr) -> Self {
        match (self, other) {
            (DependencyExpr::Or(mut operands), DependencyExpr::Or(rest)) => {
                operands.extend(rest);
                DependencyExpr::Or(operands)
            }
            (DependencyExpr::Or(mut operands), other) => {
                operands.push(other);
                DependencyExpr::Or(operands)
            }
            (this, DependencyExpr::Or(mut operands)) => {
                operands.insert(0, this);
                DependencyExpr::Or(operands)
            }
            (this, other) => DependencyExpr::Or(vec![this, other]),
        }
    }

    /// The operand false.
    pub fn negated(self) -> Self {
        DependencyExpr::Not(Box::new(self))
    }

    /// One selected package satisfying every operand alone;
    /// nested `with` operands flatten.
    pub fn with(self, other: DependencyExpr) -> Self {
        match (self, other) {
            (DependencyExpr::With(mut operands), DependencyExpr::With(rest)) => {
                operands.extend(rest);
                DependencyExpr::With(operands)
            }
            (DependencyExpr::With(mut operands), other) => {
                operands.push(other);
                DependencyExpr::With(operands)
            }
            (this, DependencyExpr::With(mut operands)) => {
                operands.insert(0, this);
                DependencyExpr::With(operands)
            }
            (this, other) => DependencyExpr::With(vec![this, other]),
        }
    }

    /// One selected package satisfying this operand alone and
    /// not `other` alone.
    pub fn without(self, other: DependencyExpr) -> Self {
        DependencyExpr::Without {
            left: Box::new(self),
            right: Box::new(other),
        }
    }

    /// This operand required when `condition` holds over the
    /// selected set.
    pub fn if_condition(self, condition: DependencyExpr) -> Self {
        DependencyExpr::If {
            then: Box::new(self),
            condition: Box::new(condition),
            otherwise: None,
        }
    }

    /// This operand required when `condition` holds, and
    /// `otherwise` required when it does not.
    pub fn if_else(self, condition: DependencyExpr, otherwise: DependencyExpr) -> Self {
        DependencyExpr::If {
            then: Box::new(self),
            condition: Box::new(condition),
            otherwise: Some(Box::new(otherwise)),
        }
    }

    /// This operand required when `condition` is absent from
    /// the selected set; a present condition satisfies the
    /// expression without this operand.
    pub fn unless(self, condition: DependencyExpr) -> Self {
        DependencyExpr::Unless {
            then: Box::new(self),
            condition: Box::new(condition),
            otherwise: None,
        }
    }

    /// This operand required when `condition` is absent, and
    /// `otherwise` required when `condition` is present.
    pub fn unless_else(self, condition: DependencyExpr, otherwise: DependencyExpr) -> Self {
        DependencyExpr::Unless {
            then: Box::new(self),
            condition: Box::new(condition),
            otherwise: Some(Box::new(otherwise)),
        }
    }

    fn validate(&self, field: &'static str) -> Result<(), SchedulerError> {
        let mut nodes = 0usize;
        let mut pending: Vec<(&DependencyExpr, usize)> = vec![(self, 0)];
        while let Some((expr, depth)) = pending.pop() {
            nodes += 1;
            if nodes > MAX_DEPENDENCY_EXPR_NODES {
                return Err(SchedulerError::InvalidField {
                    field,
                    reason: "carries more nodes than expansion judges",
                });
            }
            if depth > MAX_DEPENDENCY_EXPR_DEPTH {
                return Err(SchedulerError::InvalidField {
                    field,
                    reason: "nests deeper than expansion judges",
                });
            }
            match expr {
                DependencyExpr::Capability(capability) => {
                    if matches!(
                        capability.name.as_str(),
                        "and" | "or" | "not" | "with" | "without" | "if" | "else" | "unless"
                    ) {
                        return Err(SchedulerError::InvalidField {
                            field,
                            reason: "names a boolean operator as a capability",
                        });
                    }
                    capability.validate(field)?;
                }
                DependencyExpr::And(operands)
                | DependencyExpr::Or(operands)
                | DependencyExpr::With(operands) => {
                    if operands.len() < 2 {
                        return Err(SchedulerError::InvalidField {
                            field,
                            reason: "must name at least two operands",
                        });
                    }
                    pending.extend(operands.iter().map(|operand| (operand, depth + 1)));
                }
                DependencyExpr::Not(operand) => pending.push((operand, depth + 1)),
                DependencyExpr::Without { left, right } => {
                    pending.push((left, depth + 1));
                    pending.push((right, depth + 1));
                }
                DependencyExpr::If {
                    then,
                    condition,
                    otherwise,
                }
                | DependencyExpr::Unless {
                    then,
                    condition,
                    otherwise,
                } => {
                    pending.push((then, depth + 1));
                    pending.push((condition, depth + 1));
                    if let Some(otherwise) = otherwise {
                        pending.push((otherwise, depth + 1));
                    }
                }
            }
        }
        Ok(())
    }
}

impl TryFrom<RichDependency> for DependencyExpr {
    type Error = SchedulerError;

    /// Convert one parsed rich dependency: a parenthesised
    /// group unwraps to its operand, operators map one to
    /// one, and a versioned leaf keeps its bound. A parsed
    /// `Not` is refused, so no `Not` is produced. The
    /// converted expression is judged whole: a hand-built
    /// source carrying a `-foo` leaf, an operator word as a
    /// name, a mismatched bound, a chain under two operands,
    /// or nesting past the expansion bound is refused, the
    /// same refusal expansion would give the typed value.
    fn try_from(rich: RichDependency) -> Result<Self, SchedulerError> {
        fn convert(
            rich: RichDependency,
            depth: usize,
            nodes: &mut usize,
        ) -> Result<DependencyExpr, SchedulerError> {
            *nodes += 1;
            if *nodes > MAX_DEPENDENCY_EXPR_NODES {
                return Err(SchedulerError::InvalidField {
                    field: "dependency",
                    reason: "carries more nodes than expansion judges",
                });
            }
            if depth > MAX_DEPENDENCY_EXPR_DEPTH {
                return Err(SchedulerError::InvalidField {
                    field: "dependency",
                    reason: "nests deeper than expansion judges",
                });
            }
            fn convert_all(
                sides: Vec<RichDependency>,
                depth: usize,
                nodes: &mut usize,
            ) -> Result<Vec<DependencyExpr>, SchedulerError> {
                sides
                    .into_iter()
                    .map(|side| convert(side, depth, nodes))
                    .collect()
            }
            match rich {
                RichDependency::Capability(capability) => {
                    let op = capability
                        .op
                        .map(|op| match op {
                            CapabilityOp::Less => Ok(VersionOp::Less),
                            CapabilityOp::LessEq => Ok(VersionOp::LessEq),
                            CapabilityOp::Equal => Ok(VersionOp::Equal),
                            CapabilityOp::GreaterEq => Ok(VersionOp::GreaterEq),
                            CapabilityOp::Greater => Ok(VersionOp::Greater),
                            _ => Err(SchedulerError::InvalidField {
                                field: "dependency",
                                reason: "carries a comparison expansion does not judge",
                            }),
                        })
                        .transpose()?;
                    Ok(DependencyExpr::Capability(CapabilityRef {
                        name: capability.name,
                        op,
                        evr: capability.evr,
                    }))
                }
                RichDependency::Group(inner) => convert(*inner, depth + 1, nodes),
                RichDependency::And(sides) => {
                    Ok(DependencyExpr::And(convert_all(sides, depth + 1, nodes)?))
                }
                RichDependency::Or(sides) => {
                    Ok(DependencyExpr::Or(convert_all(sides, depth + 1, nodes)?))
                }
                RichDependency::With(sides) => {
                    Ok(DependencyExpr::With(convert_all(sides, depth + 1, nodes)?))
                }
                RichDependency::Without(left, right) => Ok(DependencyExpr::Without {
                    left: Box::new(convert(*left, depth + 1, nodes)?),
                    right: Box::new(convert(*right, depth + 1, nodes)?),
                }),
                RichDependency::If {
                    required,
                    trigger,
                    else_required,
                } => Ok(DependencyExpr::If {
                    then: Box::new(convert(*required, depth + 1, nodes)?),
                    condition: Box::new(convert(*trigger, depth + 1, nodes)?),
                    otherwise: else_required
                        .map(|fallback| convert(*fallback, depth + 1, nodes).map(Box::new))
                        .transpose()?,
                }),
                RichDependency::Unless {
                    required,
                    trigger,
                    else_required,
                } => Ok(DependencyExpr::Unless {
                    then: Box::new(convert(*required, depth + 1, nodes)?),
                    condition: Box::new(convert(*trigger, depth + 1, nodes)?),
                    otherwise: else_required
                        .map(|fallback| convert(*fallback, depth + 1, nodes).map(Box::new))
                        .transpose()?,
                }),
                // Macro-bearing, negated, depreferred,
                // namespace, locale, split-provides, and
                // other-provider leaves are recorded grammar
                // expansion does not judge: refused whole,
                // never read as a plain capability.
                _ => Err(SchedulerError::InvalidField {
                    field: "dependency",
                    reason: "is not a plain or rich dependency expansion judges",
                }),
            }
        }
        let mut nodes = 0usize;
        let expr = convert(rich, 0, &mut nodes)?;
        expr.validate("dependency")?;
        Ok(expr)
    }
}

impl std::fmt::Display for DependencyExpr {
    /// Parenthesised boolean form: `(a and b)`, `(a or b)`,
    /// `(not a)`, `(a with b)`, `(a without b)`,
    /// `(a if b else c)`, `(a unless b else c)`. A leaf
    /// renders as its capability.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn joined(
            f: &mut std::fmt::Formatter<'_>,
            operands: &[DependencyExpr],
            operator: &str,
        ) -> std::fmt::Result {
            f.write_str("(")?;
            for (index, operand) in operands.iter().enumerate() {
                if index > 0 {
                    write!(f, " {operator} ")?;
                }
                write!(f, "{operand}")?;
            }
            f.write_str(")")
        }
        match self {
            DependencyExpr::Capability(capability) => write!(f, "{capability}"),
            DependencyExpr::And(operands) => joined(f, operands, "and"),
            DependencyExpr::Or(operands) => joined(f, operands, "or"),
            DependencyExpr::Not(operand) => write!(f, "(not {operand})"),
            DependencyExpr::With(operands) => joined(f, operands, "with"),
            DependencyExpr::Without { left, right } => {
                write!(f, "({left} without {right})")
            }
            DependencyExpr::If {
                then,
                condition,
                otherwise,
            } => match otherwise {
                Some(otherwise) => write!(f, "({then} if {condition} else {otherwise})"),
                None => write!(f, "({then} if {condition})"),
            },
            DependencyExpr::Unless {
                then,
                condition,
                otherwise,
            } => match otherwise {
                Some(otherwise) => {
                    write!(f, "({then} unless {condition} else {otherwise})")
                }
                None => write!(f, "({then} unless {condition})"),
            },
        }
    }
}

/// One recipe to build, as typed expansion input. The implicit
/// provide `name = evr` always holds beside `provides`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipePackage {
    /// Job id this recipe expands to.
    pub id: JobId,
    /// Package name the recipe produces.
    pub name: String,
    /// Package EVR the recipe produces.
    pub evr: String,
    /// Architecture name; the input arch or `noarch`.
    pub arch: String,
    /// Higher dispatches first; ties break by job id.
    #[serde(default)]
    pub priority: i32,
    /// Worker requirements, carried onto the job.
    #[serde(default)]
    pub constraints: Constraints,
    /// Build requirements to expand.
    #[serde(default)]
    pub build_requires: Vec<CapabilityRef>,
    /// Rich build requirements to expand, beside the plain
    /// ones; both lists must hold over the selected set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rich_build_requires: Vec<DependencyExpr>,
    /// Install requirements of the recipe output. Selecting
    /// this recipe for another job pulls these into that job's
    /// selected set transitively; they are not build
    /// dependencies of this recipe's own job.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<DependencyExpr>,
    /// Provides beside the implicit `name = evr`.
    #[serde(default)]
    pub provides: Vec<CapabilityRef>,
    /// Capabilities this package must not be selected beside
    /// when another job build-requires it. The recipe output is
    /// not in its own selected set, so these never block the
    /// recipe's own build dependencies.
    #[serde(default)]
    pub conflicts: Vec<CapabilityRef>,
    /// Rich conflicts that must be false over a selected set
    /// carrying this package.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rich_conflicts: Vec<DependencyExpr>,
}

/// One already-built package a requirement can be satisfied from.
/// The implicit provide `name = evr` always holds beside
/// `provides`. Selecting it pulls its own `requires` into the
/// selected set transitively.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryPackage {
    /// Package name.
    pub name: String,
    /// Package EVR.
    pub evr: String,
    /// Architecture name; the input arch or `noarch` to be
    /// eligible, anything else is never chosen.
    pub arch: String,
    /// Install requirements pulled into the selected set
    /// transitively when this package is selected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<DependencyExpr>,
    /// Provides beside the implicit `name = evr`.
    #[serde(default)]
    pub provides: Vec<CapabilityRef>,
    /// Capabilities this package must not be selected beside.
    #[serde(default)]
    pub conflicts: Vec<CapabilityRef>,
    /// Rich conflicts that must be false over a selected set
    /// carrying this package.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rich_conflicts: Vec<DependencyExpr>,
}

/// Buildconfig `Substitute: package replacement…`: a
/// requirement leaf on `package` is rewritten to requirements
/// on every replacement, in plain, rich, and transitive
/// requirements alike. A bare replacement strips the
/// original bound and a copying one carries it, as stock
/// spells them (`replacement` beside `replacement=`); no
/// replacements remove the requirement, satisfied selecting
/// nothing. Rewriting repeats on replacements, the bound
/// surviving only through copying steps; a cycle in the
/// effective substitutes is refused. A repeated substitute
/// for one package replaces the earlier one whole, as
/// layered prjconf does. Provides and conflicts are never
/// rewritten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Substitute {
    /// Capability name replaced.
    pub package: String,
    /// Capabilities required instead, all of them; empty
    /// removes the requirement.
    pub replacements: Vec<SubstituteReplacement>,
}

/// One `Substitute` replacement: a capability name, and
/// whether the replaced requirement's bound copies onto it.
/// Serialized as an object; a bare string still reads, as
/// the bound-carrying replacement that form always meant,
/// so stored hints keep their meaning.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubstituteReplacement {
    /// Capability name required instead.
    pub name: String,
    /// Carry the replaced requirement's comparison and EVR
    /// bound onto this replacement; absent strips the bound.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub copy_version: bool,
}

impl SubstituteReplacement {
    /// A bare replacement: the original bound is stripped,
    /// so any EVR of the replacement satisfies.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            copy_version: false,
        }
    }

    /// A copying replacement, stock's trailing `=`: the
    /// original bound carries onto the replacement.
    pub fn copying_version(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            copy_version: true,
        }
    }
}

impl From<&str> for SubstituteReplacement {
    /// A bare replacement, bound stripped.
    fn from(name: &str) -> Self {
        Self::new(name)
    }
}

impl From<String> for SubstituteReplacement {
    /// A bare replacement, bound stripped.
    fn from(name: String) -> Self {
        Self {
            name,
            copy_version: false,
        }
    }
}

impl<'de> Deserialize<'de> for SubstituteReplacement {
    /// A bare string is the stored form from before the
    /// bound rule was typed and reads as bound-carrying; an
    /// object names `name` and optionally `copy_version`,
    /// unknown or duplicated fields refused like every
    /// other typed input.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ReplacementVisitor;

        impl<'de> serde::de::Visitor<'de> for ReplacementVisitor {
            type Value = SubstituteReplacement;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a replacement name or an object with name and copy_version")
            }

            fn visit_str<E>(self, name: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SubstituteReplacement::copying_version(name))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut name: Option<String> = None;
                let mut copy_version: Option<bool> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => {
                            if name.is_some() {
                                return Err(serde::de::Error::duplicate_field("name"));
                            }
                            name = Some(map.next_value()?);
                        }
                        "copy_version" => {
                            if copy_version.is_some() {
                                return Err(serde::de::Error::duplicate_field("copy_version"));
                            }
                            copy_version = Some(map.next_value()?);
                        }
                        other => {
                            return Err(serde::de::Error::unknown_field(
                                other,
                                &["name", "copy_version"],
                            ));
                        }
                    }
                }
                Ok(SubstituteReplacement {
                    name: name.ok_or_else(|| serde::de::Error::missing_field("name"))?,
                    copy_version: copy_version.unwrap_or(false),
                })
            }
        }

        deserializer.deserialize_any(ReplacementVisitor)
    }
}

/// Buildconfig solver hints expansion consumes. Hints are
/// judged whole, used or not: a substitute cycle in the
/// effective substitutes, a duplicated `Prefer` or
/// depreffered name, or a duplicated name inside one
/// replacement list or `Conflict` group is refused; every
/// substitute entry's names are judged, shadowed or not,
/// while a repeated substitute key itself is layered
/// prjconf, last winning. The remaining buildconfig
/// directives are root-preparation and macro policy for the
/// caller, not expansion input.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionHints {
    /// Requirement rewrites; a repeated package name keeps
    /// the last entry whole.
    #[serde(default)]
    pub substitutes: Vec<Substitute>,
    /// Package names preferred as providers, earlier first.
    /// Preference beats EVR; it never overrides a bound or a
    /// conflict.
    #[serde(default)]
    pub prefer: Vec<String>,
    /// Package names depreffered as providers, earlier
    /// first among themselves: stock's `Prefer: -foo`
    /// spelling, typed without the dash. A depreffered
    /// provider ranks below every neither-preferred-nor-
    /// depreffered one; a name also in `prefer` ranks as
    /// preferred. Depreference never overrides a bound or a
    /// conflict, and a depreffered provider still selects
    /// when nothing else satisfies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depreffered: Vec<String>,
    /// Buildconfig `Conflict:` groups: at most one package name
    /// of a group in one job's selected set. The recipe output
    /// is not in the selected set, so a bootstrap recipe may
    /// build-require its own name.
    #[serde(default)]
    pub conflict_groups: Vec<Vec<String>>,
}

/// Everything one expansion round consumes: one target arch, the
/// recipes to build for it, the repository they may draw build
/// dependencies from, and the buildconfig hints. Multi-arch
/// expansion is one round per arch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionInput {
    /// Target build architecture name; `noarch` is refused,
    /// because a `noarch` recipe draws build-arch dependencies
    /// and a round with no build arch has nothing to draw from.
    pub arch: String,
    /// Recipes to expand into jobs.
    pub recipes: Vec<RecipePackage>,
    /// Already-built packages requirements may draw from.
    #[serde(default)]
    pub repository: Vec<RepositoryPackage>,
    /// Buildconfig solver hints.
    #[serde(default)]
    pub hints: ExpansionHints,
}

/// One selected build dependency in a job's buildinfo.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildDependency {
    /// Selected package name.
    pub name: String,
    /// Selected package EVR.
    pub evr: String,
    /// Selected package architecture.
    pub arch: String,
    /// The job that builds it, when it is a recipe in the input
    /// set; `None` for a repository package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<JobId>,
}

/// Per-job buildinfo: the package built and the exact selected
/// set expansion chose for it, transitive closure included,
/// sorted by name, EVR, arch. Format writers (OBS buildinfo
/// XML and friends) consume this model outside the crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildInfo {
    /// Job this buildinfo belongs to.
    pub job: JobId,
    /// Package name built.
    pub package: String,
    /// Package EVR built.
    pub evr: String,
    /// Architecture built for.
    pub arch: String,
    /// Selected build dependencies, sorted.
    pub build_dependencies: Vec<BuildDependency>,
}

impl BuildInfo {
    fn validate(&self) -> Result<(), SchedulerError> {
        validate_package("package", &self.package, &self.evr)?;
        validate_name("arch", &self.arch)?;
        // One install set carries one EVR of a name per arch,
        // and one job builds one package: a hand-built or
        // deserialised buildinfo naming either twice is refused
        // the way a publish set refuses duplicate artifacts.
        let mut names = BTreeSet::new();
        let mut jobs = BTreeSet::new();
        for dep in &self.build_dependencies {
            validate_package("name", &dep.name, &dep.evr)?;
            validate_name("arch", &dep.arch)?;
            if !names.insert((&dep.name, &dep.arch)) {
                return Err(SchedulerError::DuplicatePackage {
                    name: dep.name.clone(),
                    evr: dep.evr.clone(),
                    arch: dep.arch.clone(),
                });
            }
            if let Some(job) = &dep.job
                && !jobs.insert(job)
            {
                return Err(SchedulerError::DuplicateJob { job: job.clone() });
            }
        }
        Ok(())
    }

    /// Deterministic text form: a `package evr arch` line, then
    /// one `bdep name evr arch` line per build dependency sorted
    /// by name, EVR, arch. Input order never changes the output,
    /// so the text is safe to hash or diff.
    pub fn canonical_text(&self) -> Result<String, SchedulerError> {
        self.validate()?;
        let mut deps: Vec<&BuildDependency> = self.build_dependencies.iter().collect();
        deps.sort();
        let mut text = format!("{} {} {}\n", self.package, self.evr, self.arch);
        for dep in deps {
            text.push_str(&format!("bdep {} {} {}\n", dep.name, dep.evr, dep.arch));
        }
        Ok(text)
    }
}

/// Why one requirement has no usable provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsatisfiableReason {
    /// No eligible provider or provider combination satisfies
    /// the requirement.
    NoProvider,
    /// Packages provide the name, none at an EVR the bound
    /// accepts. An unversioned provide never satisfies a
    /// versioned requirement.
    NoProviderSatisfiesBound,
    /// Each operand has providers, but no single eligible
    /// package satisfies a `with` or `without` expression.
    NoSingleProvider,
    /// Providers satisfy the bound, but every complete
    /// assignment conflicts; names the packages the deepest
    /// dead end conflicted with.
    ConflictingProviders {
        /// Package names in conflict at the dead end.
        conflicts_with: BTreeSet<String>,
    },
}

/// One requirement expansion could not satisfy, named as
/// rendered after substitution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsatisfiableRequirement {
    /// The requirement as rendered: `name`, `name op evr`, or
    /// a parenthesised rich expression.
    pub requirement: String,
    /// The original requirement name a substitute rewrote, when
    /// substitution produced this requirement from one name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub substituted_from: Option<String>,
    /// Selected packages through which the requirement was
    /// reached, each `name evr arch`, the package that
    /// required it last. Empty for a recipe's own requirement;
    /// for a rich conflict, the chain through which the
    /// package carrying the conflict was reached, that
    /// package last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
    /// Why no provider is usable.
    pub reason: UnsatisfiableReason,
}

/// The expansion result. Every recipe appears exactly once:
/// either as a job with buildinfo, or in `unsatisfiable` naming
/// every requirement with no provider or no bound-satisfying
/// provider, plus the dead-end requirements when the remaining
/// requirements conflict in every assignment, transitive
/// requirements naming the selected chain that required them.
/// An
/// unsatisfiable recipe is not a job, so it cannot dispatch; a job depending on it keeps the
/// dependency edge, so `solve` classifies it `unresolvable`
/// rather than ready without its build dependency.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expansion {
    /// Expanded jobs, sorted by job id, dependencies naming the
    /// selected recipe providers.
    pub jobs: Vec<JobSpec>,
    /// Buildinfo per expanded job.
    pub buildinfo: BTreeMap<JobId, BuildInfo>,
    /// Recipes that did not expand, naming why.
    pub unsatisfiable: BTreeMap<JobId, BTreeSet<UnsatisfiableRequirement>>,
}

/// Search nodes one job's backtracking may visit before
/// expansion refuses instead of searching without bound.
const MAX_SEARCH_NODES: usize = 100_000;

/// A provider a requirement can select: a recipe in the input
/// set or a repository package, with its provides normalised
/// to include the implicit `name = evr`, its install
/// requirements converted for transitive closure, and its
/// rich conflicts converted for judgement over a selected set.
#[derive(Debug, Clone)]
struct Provider {
    name: String,
    evr: String,
    arch: String,
    job: Option<JobId>,
    provides: Vec<CapabilityRef>,
    conflicts: Vec<CapabilityRef>,
    requires: Vec<Rc<Node>>,
    rich_conflicts: Vec<Rc<Node>>,
}

impl Provider {
    fn identity(&self) -> String {
        match &self.job {
            Some(job) => format!("job:{job}"),
            None => format!("repo:{} {} {}", self.name, self.evr, self.arch),
        }
    }

    /// `name evr arch`, as named in an unsatisfiable chain.
    fn label(&self) -> String {
        format!("{} {} {}", self.name, self.evr, self.arch)
    }
}

/// One ranked candidate for one requirement, naming its
/// provider by index into the round's provider list so search
/// never clones a provider.
#[derive(Debug, Clone)]
struct Candidate {
    provider: usize,
    /// EVR of the satisfying provide; `None` for an unversioned
    /// provide.
    provide_evr: Option<String>,
}

fn validate_package(
    name_field: &'static str,
    name: &str,
    evr: &str,
) -> Result<Evr, SchedulerError> {
    CapabilityRef::new(name).validate(name_field)?;
    Evr::parse(evr).ok_or(SchedulerError::InvalidField {
        field: "evr",
        reason: "is not an EVR spelling",
    })
}

fn validate_provides_conflicts(
    provides: &[CapabilityRef],
    conflicts: &[CapabilityRef],
) -> Result<(), SchedulerError> {
    for provide in provides {
        provide.validate_provide()?;
    }
    for conflict in conflicts {
        conflict.validate("conflicts")?;
    }
    Ok(())
}

fn normalised_provides(name: &str, evr: &str, provides: &[CapabilityRef]) -> Vec<CapabilityRef> {
    let mut all: Vec<CapabilityRef> = provides.to_vec();
    let implicit = CapabilityRef::bounded(name, VersionOp::Equal, evr);
    if !all.contains(&implicit) {
        all.push(implicit);
    }
    all.sort();
    all.dedup();
    all
}

fn validate_input(input: &ExpansionInput) -> Result<(), SchedulerError> {
    validate_name("arch", &input.arch)?;
    if input.arch == "noarch" {
        return Err(SchedulerError::InvalidField {
            field: "arch",
            reason: "must be a build architecture, not noarch",
        });
    }
    // Duplicate identity is judged on the parsed EVR, so an
    // epoch spelled out (`0:1.0-1`) duplicates the same EVR
    // without it (`1.0-1`) instead of winning by spelling. A
    // recipe and a repository package may share an identity:
    // that is the bootstrap shape, ranked recipe first.
    let mut job_ids = BTreeSet::new();
    let mut recipe_packages = BTreeSet::new();
    for recipe in &input.recipes {
        if !job_ids.insert(&recipe.id) {
            return Err(SchedulerError::DuplicateJob {
                job: recipe.id.clone(),
            });
        }
        let evr = validate_package("name", &recipe.name, &recipe.evr)?;
        validate_name("arch", &recipe.arch)?;
        if recipe.arch != input.arch && recipe.arch != "noarch" {
            return Err(SchedulerError::InvalidField {
                field: "arch",
                reason: "is neither the input arch nor noarch",
            });
        }
        if !recipe_packages.insert((&recipe.name, evr, &recipe.arch)) {
            return Err(SchedulerError::DuplicatePackage {
                name: recipe.name.clone(),
                evr: recipe.evr.clone(),
                arch: recipe.arch.clone(),
            });
        }
        for requirement in &recipe.build_requires {
            requirement.validate("build_requires")?;
        }
        for expr in &recipe.rich_build_requires {
            expr.validate("rich_build_requires")?;
        }
        for expr in &recipe.requires {
            expr.validate("requires")?;
        }
        for expr in &recipe.rich_conflicts {
            expr.validate("rich_conflicts")?;
        }
        validate_provides_conflicts(&recipe.provides, &recipe.conflicts)?;
        for capability in &recipe.constraints.capabilities {
            validate_name("capabilities", capability)?;
        }
    }
    let mut repository = BTreeSet::new();
    for package in &input.repository {
        let evr = validate_package("name", &package.name, &package.evr)?;
        validate_name("arch", &package.arch)?;
        if !repository.insert((&package.name, evr, &package.arch)) {
            return Err(SchedulerError::DuplicatePackage {
                name: package.name.clone(),
                evr: package.evr.clone(),
                arch: package.arch.clone(),
            });
        }
        for expr in &package.requires {
            expr.validate("requires")?;
        }
        for expr in &package.rich_conflicts {
            expr.validate("rich_conflicts")?;
        }
        validate_provides_conflicts(&package.provides, &package.conflicts)?;
    }
    // Every substitute entry's names are judged, shadowed
    // or not; a repeated key is layered prjconf, the last
    // entry replacing the earlier whole, and empty
    // replacements remove the requirement.
    for substitute in &input.hints.substitutes {
        CapabilityRef::new(&substitute.package).validate("package")?;
        let mut replacements = BTreeSet::new();
        for replacement in &substitute.replacements {
            CapabilityRef::new(&replacement.name).validate("replacements")?;
            if !replacements.insert(&replacement.name) {
                return Err(SchedulerError::InvalidField {
                    field: "replacements",
                    reason: "names a package twice",
                });
            }
        }
    }
    // The effective substitute graph is judged whole: a
    // cycle no recipe reaches is still inconsistent input.
    // A cycle only a shadowed entry closes is not in the
    // effective graph and does not refuse.
    validate_substitute_acyclic(&effective_substitutes(&input.hints))?;
    for (field, names) in [
        ("prefer", &input.hints.prefer),
        ("depreffered", &input.hints.depreffered),
    ] {
        let mut seen = BTreeSet::new();
        for name in names {
            CapabilityRef::new(name).validate(field)?;
            if !seen.insert(name) {
                return Err(SchedulerError::InvalidField {
                    field,
                    reason: "names a package twice",
                });
            }
        }
    }
    for group in &input.hints.conflict_groups {
        if group.len() < 2 {
            return Err(SchedulerError::InvalidField {
                field: "conflict_groups",
                reason: "must name at least two packages",
            });
        }
        let mut names = BTreeSet::new();
        for name in group {
            CapabilityRef::new(name).validate("conflict_groups")?;
            if !names.insert(name) {
                return Err(SchedulerError::InvalidField {
                    field: "conflict_groups",
                    reason: "names a package twice",
                });
            }
        }
    }
    Ok(())
}

/// The substitutes expansion judges: one entry per package
/// name, a repeated key keeping the last entry whole, as
/// layered prjconf replaces an earlier `Substitute:` line.
fn effective_substitutes(hints: &ExpansionHints) -> BTreeMap<&str, &Substitute> {
    let mut effective = BTreeMap::new();
    for substitute in &hints.substitutes {
        effective.insert(substitute.package.as_str(), substitute);
    }
    effective
}

/// Refuse a substitute cycle anywhere in the graph, reached by
/// a recipe or not. One marked walk over every root, sharing
/// the done set, so the check costs the graph size once.
fn validate_substitute_acyclic(
    substitutes: &BTreeMap<&str, &Substitute>,
) -> Result<(), SchedulerError> {
    let mut visiting: BTreeSet<&str> = BTreeSet::new();
    let mut done: BTreeSet<&str> = BTreeSet::new();
    for root in substitutes.keys() {
        if done.contains(root) {
            continue;
        }
        let mut pending: Vec<(&str, bool)> = vec![(root, false)];
        while let Some((name, finishing)) = pending.pop() {
            if finishing {
                visiting.remove(name);
                done.insert(name);
                continue;
            }
            if done.contains(name) {
                continue;
            }
            if visiting.contains(name) {
                return Err(SchedulerError::InvalidField {
                    field: "substitutes",
                    reason: "rewrites a package back to itself",
                });
            }
            match substitutes.get(name) {
                None => {
                    done.insert(name);
                }
                Some(substitute) => {
                    visiting.insert(name);
                    pending.push((name, true));
                    for replacement in &substitute.replacements {
                        pending.push((replacement.name.as_str(), false));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Leaves one substitute root rewrites to: names with no
/// substitute of their own, each with whether the original
/// bound survives onto it. The bound survives a step only
/// when that replacement copies the version, so one leaf
/// reached through a copying path and a bare path is two
/// leaves, bound and unbound, both required. A substitute
/// with no replacements contributes no leaf: the
/// requirement is removed. The walk marks each
/// `(name, bound-survives)` state visiting or done, so a
/// shared subtree under a diamond of substitutes is walked
/// once per state, never once per path to it, and a state
/// reached again while visiting is a cycle, refused.
fn substitute_leaves(
    root: &str,
    substitutes: &BTreeMap<&str, &Substitute>,
) -> Result<BTreeSet<(String, bool)>, SchedulerError> {
    let mut leaves = BTreeSet::new();
    let mut visiting: BTreeSet<(&str, bool)> = BTreeSet::new();
    let mut done: BTreeSet<(&str, bool)> = BTreeSet::new();
    // `(name, bound-survives, finishing)`: a finishing entry
    // closes the visit its opening entry started, after
    // every replacement.
    let mut pending: Vec<(&str, bool, bool)> = vec![(root, true, false)];
    while let Some((name, bound, finishing)) = pending.pop() {
        if finishing {
            visiting.remove(&(name, bound));
            done.insert((name, bound));
            continue;
        }
        if done.contains(&(name, bound)) {
            continue;
        }
        if visiting.contains(&(name, bound)) {
            return Err(SchedulerError::InvalidField {
                field: "substitutes",
                reason: "rewrites a package back to itself",
            });
        }
        match substitutes.get(name) {
            None => {
                leaves.insert((name.to_owned(), bound));
                done.insert((name, bound));
            }
            Some(substitute) => {
                visiting.insert((name, bound));
                pending.push((name, bound, true));
                for replacement in &substitute.replacements {
                    pending.push((
                        replacement.name.as_str(),
                        bound && replacement.copy_version,
                        false,
                    ));
                }
            }
        }
    }
    Ok(leaves)
}

/// Rewrite one recipe's plain requirements through the
/// substitutes. Every replacement leaf is required, the
/// original bound on it exactly when every step to it
/// copied the version; a requirement substituted to no
/// leaves is removed and yields nothing. Leaf sets are
/// cached per substitute root across the round, so recipes
/// requiring the same substituted name share one walk.
fn substituted_requirements(
    recipe: &RecipePackage,
    substitutes: &BTreeMap<&str, &Substitute>,
    leaf_cache: &mut BTreeMap<String, BTreeSet<(String, bool)>>,
) -> Result<Vec<(CapabilityRef, Option<String>)>, SchedulerError> {
    let mut expanded = Vec::new();
    for original in &recipe.build_requires {
        if !substitutes.contains_key(original.name.as_str()) {
            expanded.push((original.clone(), None));
            continue;
        }
        if !leaf_cache.contains_key(&original.name) {
            let leaves = substitute_leaves(&original.name, substitutes)?;
            leaf_cache.insert(original.name.clone(), leaves);
        }
        for (leaf, bound) in &leaf_cache[&original.name] {
            expanded.push((
                CapabilityRef {
                    name: leaf.clone(),
                    op: (*bound).then_some(original.op).flatten(),
                    evr: (*bound).then(|| original.evr.clone()).flatten(),
                },
                Some(original.name.clone()),
            ));
        }
    }
    expanded.sort_by(|a, b| a.0.to_string().cmp(&b.0.to_string()).then(a.1.cmp(&b.1)));
    expanded.dedup();
    Ok(expanded)
}

/// Whether a provide satisfies a requirement bound. The EVR
/// reading is dependency overlap: an unnamed release on either
/// side overlaps instead of comparing as empty, an unnamed epoch
/// reads as 0. An unversioned provide satisfies only an
/// unversioned requirement.
fn provide_satisfies(provide: &CapabilityRef, requirement: &CapabilityRef) -> bool {
    match (&provide.evr, requirement.op, &requirement.evr) {
        (_, None, None) => true,
        (Some(provide_evr), Some(op), Some(bound)) => {
            compare_dependency_evr(provide_evr, bound).is_some_and(|ord| op.matches(ord))
        }
        _ => false,
    }
}

/// Whether a conflict capability matches a provide. A versioned
/// conflict against an unversioned provide matches: the provide
/// names no EVR that could clear the bound, so the pair is
/// refused rather than assumed compatible.
fn conflict_matches(conflict: &CapabilityRef, provide: &CapabilityRef) -> bool {
    if conflict.name != provide.name {
        return false;
    }
    match (&provide.evr, conflict.op, &conflict.evr) {
        (_, None, None) => true,
        (None, Some(_), Some(_)) => true,
        (Some(provide_evr), Some(op), Some(bound)) => {
            compare_dependency_evr(provide_evr, bound).is_some_and(|ord| op.matches(ord))
        }
        _ => false,
    }
}

/// Where one package name ranks under the hints: preferred
/// first in `Prefer` order, then neither preferred nor
/// depreffered, then depreffered in depreffered order. A
/// name in both lists ranks as preferred.
fn preference_key(
    name: &str,
    prefer_rank: &BTreeMap<&str, usize>,
    depreffered_rank: &BTreeMap<&str, usize>,
) -> (u8, usize) {
    if let Some(rank) = prefer_rank.get(name) {
        (0, *rank)
    } else if let Some(rank) = depreffered_rank.get(name) {
        (2, *rank)
    } else {
        (1, 0)
    }
}

fn candidates_for(
    requirement: &CapabilityRef,
    recipe: &RecipePackage,
    input_arch: &str,
    providers: &[Provider],
    providers_by_name: &BTreeMap<&str, Vec<usize>>,
    prefer_rank: &BTreeMap<&str, usize>,
    depreffered_rank: &BTreeMap<&str, usize>,
) -> (Vec<Candidate>, bool) {
    let mut candidates = Vec::new();
    let mut name_provided = false;
    // Only providers of this capability name are visited: the
    // index is built once per round, so lookup costs what the
    // name's provider set costs, not what the repository costs.
    let Some(indices) = providers_by_name.get(requirement.name.as_str()) else {
        return (candidates, name_provided);
    };
    for &index in indices {
        let provider = &providers[index];
        if provider.job.as_ref() == Some(&recipe.id) {
            continue;
        }
        // Eligibility is against the build arch, not the recipe
        // output arch: a noarch recipe builds with arch tools.
        if provider.arch != input_arch && provider.arch != "noarch" {
            continue;
        }
        let mut best: Option<Option<String>> = None;
        for provide in &provider.provides {
            if provide.name != requirement.name {
                continue;
            }
            name_provided = true;
            if !provide_satisfies(provide, requirement) {
                continue;
            }
            let better = match (&best, &provide.evr) {
                (None, _) => true,
                (Some(None), Some(_)) => true,
                (Some(Some(current)), Some(new)) => {
                    Evr::parse(new).cmp(&Evr::parse(current)) == Ordering::Greater
                }
                _ => false,
            };
            if better {
                best = Some(provide.evr.clone());
            }
        }
        if let Some(provide_evr) = best {
            candidates.push(Candidate {
                provider: index,
                provide_evr,
            });
        }
    }
    candidates.sort_by(|a, b| {
        let provider = |c: &Candidate| &providers[c.provider];
        let rank = |c: &Candidate| {
            preference_key(provider(c).name.as_str(), prefer_rank, depreffered_rank)
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| provider(b).job.is_some().cmp(&provider(a).job.is_some()))
            .then_with(|| {
                let evr = |c: &Candidate| c.provide_evr.as_deref().and_then(Evr::parse);
                evr(b).cmp(&evr(a))
            })
            .then_with(|| Evr::parse(&provider(b).evr).cmp(&Evr::parse(&provider(a).evr)))
            .then_with(|| provider(a).name.cmp(&provider(b).name))
            .then_with(|| (provider(a).arch == "noarch").cmp(&(provider(b).arch == "noarch")))
            .then_with(|| provider(a).identity().cmp(&provider(b).identity()))
    });
    (candidates, name_provided)
}

/// Package names a candidate conflicts with in the
/// already-selected set. Empty means compatible. The same
/// provider selected twice is compatible with itself; two
/// providers of one package name are not, because one install
/// set carries one EVR of a name. Conflicts are judged
/// against other selected providers only, never the
/// candidate's own provides: providing and conflicting one
/// capability (`Provides: smtp_daemon` with
/// `Conflicts: smtp_daemon`) is the exclusive-provide idiom,
/// selectable alone and conflicting every other provider of
/// the capability, and the versioned form
/// (`Conflicts: foo < 2` in `foo 2`) likewise only refuses
/// other providers its bound matches. The recipe output is
/// not in the set, so it never conflicts with a build
/// dependency of its own job.
fn conflicts_with(
    candidate: &Provider,
    selected: &[&Provider],
    conflict_groups: &[Vec<String>],
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for provider in selected {
        if provider.identity() == candidate.identity() {
            continue;
        }
        if provider.name == candidate.name
            || candidate
                .conflicts
                .iter()
                .any(|c| provider.provides.iter().any(|p| conflict_matches(c, p)))
            || provider
                .conflicts
                .iter()
                .any(|c| candidate.provides.iter().any(|p| conflict_matches(c, p)))
        {
            names.insert(provider.name.clone());
        }
    }
    let present: BTreeSet<&str> = selected.iter().map(|p| p.name.as_str()).collect();
    for group in conflict_groups {
        if group.iter().any(|name| name == &candidate.name) {
            for name in group {
                if name != &candidate.name && present.contains(name.as_str()) {
                    names.insert(name.clone());
                }
            }
        }
    }
    names
}

/// One rich dependency expression after substitution, shared
/// between the obligations and provider requirements that
/// carry it. `and` and `with` operands are sorted by rendered
/// form at conversion, so operand order in those operators
/// never changes the output; `or` operand order is kept,
/// because it is the order branches are tried.
#[derive(Debug)]
struct Node {
    kind: NodeKind,
    /// Original requirement names substitution rewrote into
    /// this expression's leaves.
    substituted_from: BTreeSet<String>,
}

#[derive(Debug)]
enum NodeKind {
    Leaf(CapabilityRef),
    /// Every operand true. Empty only for a requirement a
    /// substitute removed: satisfied, selecting nothing,
    /// rendered `()`.
    And(Vec<Rc<Node>>),
    Or(Vec<Rc<Node>>),
    Not(Rc<Node>),
    With(Vec<Rc<Node>>),
    Without(Rc<Node>, Rc<Node>),
    If {
        then: Rc<Node>,
        condition: Rc<Node>,
        otherwise: Option<Rc<Node>>,
    },
    Unless {
        then: Rc<Node>,
        condition: Rc<Node>,
        otherwise: Option<Rc<Node>>,
    },
}

impl Node {
    fn composite(kind: NodeKind, children: &[&Rc<Node>]) -> Rc<Node> {
        let substituted_from = children
            .iter()
            .flat_map(|child| child.substituted_from.iter().cloned())
            .collect();
        Rc::new(Node {
            kind,
            substituted_from,
        })
    }

    fn render(&self) -> String {
        fn joined(operands: &[Rc<Node>], operator: &str) -> String {
            let rendered: Vec<String> = operands.iter().map(|operand| operand.render()).collect();
            format!("({})", rendered.join(&format!(" {operator} ")))
        }
        match &self.kind {
            NodeKind::Leaf(capability) => capability.to_string(),
            NodeKind::And(operands) => joined(operands, "and"),
            NodeKind::Or(operands) => joined(operands, "or"),
            NodeKind::Not(operand) => format!("(not {})", operand.render()),
            NodeKind::With(operands) => joined(operands, "with"),
            NodeKind::Without(left, right) => {
                format!("({} without {})", left.render(), right.render())
            }
            NodeKind::If {
                then,
                condition,
                otherwise,
            } => match otherwise {
                Some(otherwise) => format!(
                    "({} if {} else {})",
                    then.render(),
                    condition.render(),
                    otherwise.render()
                ),
                None => format!("({} if {})", then.render(), condition.render()),
            },
            NodeKind::Unless {
                then,
                condition,
                otherwise,
            } => match otherwise {
                Some(otherwise) => format!(
                    "({} unless {} else {})",
                    then.render(),
                    condition.render(),
                    otherwise.render()
                ),
                None => format!("({} unless {})", then.render(), condition.render()),
            },
        }
    }

    /// The one original name substitution rewrote into this
    /// expression, when exactly one name was rewritten.
    fn substituted_from(&self) -> Option<String> {
        if self.substituted_from.len() == 1 {
            self.substituted_from.iter().next().cloned()
        } else {
            None
        }
    }

    fn leaf_capabilities(&self, leaves: &mut Vec<CapabilityRef>) {
        match &self.kind {
            NodeKind::Leaf(capability) => leaves.push(capability.clone()),
            NodeKind::And(operands) | NodeKind::Or(operands) | NodeKind::With(operands) => {
                for operand in operands {
                    operand.leaf_capabilities(leaves);
                }
            }
            NodeKind::Not(operand) => operand.leaf_capabilities(leaves),
            NodeKind::Without(left, right) => {
                left.leaf_capabilities(leaves);
                right.leaf_capabilities(leaves);
            }
            NodeKind::If {
                then,
                condition,
                otherwise,
            }
            | NodeKind::Unless {
                then,
                condition,
                otherwise,
            } => {
                then.leaf_capabilities(leaves);
                condition.leaf_capabilities(leaves);
                if let Some(otherwise) = otherwise {
                    otherwise.leaf_capabilities(leaves);
                }
            }
        }
    }

    /// Capability names one package must provide for this
    /// expression to hold against that package alone, through
    /// `and`, `with`, and the left of `without`. Used to
    /// bound the provider pool a `with` or `without` search
    /// visits by the rarest required name, not the repository.
    fn required_leaf_names(&self, names: &mut Vec<String>) {
        match &self.kind {
            NodeKind::Leaf(capability) => names.push(capability.name.clone()),
            NodeKind::And(operands) | NodeKind::With(operands) => {
                for operand in operands {
                    operand.required_leaf_names(names);
                }
            }
            NodeKind::Without(left, _) => left.required_leaf_names(names),
            NodeKind::Or(_) | NodeKind::Not(_) | NodeKind::If { .. } | NodeKind::Unless { .. } => {}
        }
    }
}

/// Convert one typed expression for judgement, rewriting
/// requirement leaves through the substitutes when
/// `substitutes` is present. Rich conflicts convert without
/// substitutes: substitution rewrites requirements, never
/// conflicts. A substituted leaf becomes every replacement
/// leaf required together, the original bound on a leaf
/// exactly when every step to it copied the version. A
/// leaf substituted to no replacements is removed: an
/// empty `and`, satisfied selecting nothing, the one empty
/// conjunction conversion produces -- a typed `And` under
/// two operands is refused at validation, so the shape is
/// unambiguous.
fn node_from_expr(
    expr: &DependencyExpr,
    substitutes: Option<&BTreeMap<&str, &Substitute>>,
    leaf_cache: &mut BTreeMap<String, BTreeSet<(String, bool)>>,
) -> Result<Rc<Node>, SchedulerError> {
    match expr {
        DependencyExpr::Capability(capability) => {
            let Some(substitutes) =
                substitutes.filter(|map| map.contains_key(capability.name.as_str()))
            else {
                return Ok(Rc::new(Node {
                    kind: NodeKind::Leaf(capability.clone()),
                    substituted_from: BTreeSet::new(),
                }));
            };
            if !leaf_cache.contains_key(&capability.name) {
                let leaves = substitute_leaves(&capability.name, substitutes)?;
                leaf_cache.insert(capability.name.clone(), leaves);
            }
            let leaves: Vec<Rc<Node>> = leaf_cache[&capability.name]
                .iter()
                .map(|(leaf, bound)| {
                    Rc::new(Node {
                        kind: NodeKind::Leaf(CapabilityRef {
                            name: leaf.clone(),
                            op: (*bound).then_some(capability.op).flatten(),
                            evr: (*bound).then(|| capability.evr.clone()).flatten(),
                        }),
                        substituted_from: BTreeSet::from([capability.name.clone()]),
                    })
                })
                .collect();
            if leaves.len() == 1 {
                Ok(leaves.into_iter().next().expect("one leaf"))
            } else {
                // No leaves is the removed requirement: an
                // empty `and` carrying where it came from.
                let children: Vec<&Rc<Node>> = leaves.iter().collect();
                let mut node = Node::composite(NodeKind::And(leaves.clone()), &children);
                if leaves.is_empty() {
                    Rc::get_mut(&mut node)
                        .expect("fresh node")
                        .substituted_from
                        .insert(capability.name.clone());
                }
                Ok(node)
            }
        }
        DependencyExpr::And(operands) => {
            let mut converted = convert_operands(operands, substitutes, leaf_cache)?;
            converted.sort_by(|a, b| {
                a.render()
                    .cmp(&b.render())
                    .then_with(|| a.substituted_from.cmp(&b.substituted_from))
            });
            let children: Vec<&Rc<Node>> = converted.iter().collect();
            Ok(Node::composite(NodeKind::And(converted.clone()), &children))
        }
        DependencyExpr::Or(operands) => {
            let converted = convert_operands(operands, substitutes, leaf_cache)?;
            let children: Vec<&Rc<Node>> = converted.iter().collect();
            Ok(Node::composite(NodeKind::Or(converted.clone()), &children))
        }
        DependencyExpr::Not(operand) => {
            let converted = node_from_expr(operand, substitutes, leaf_cache)?;
            Ok(Node::composite(
                NodeKind::Not(converted.clone()),
                &[&converted],
            ))
        }
        DependencyExpr::With(operands) => {
            let mut converted = convert_operands(operands, substitutes, leaf_cache)?;
            converted.sort_by(|a, b| {
                a.render()
                    .cmp(&b.render())
                    .then_with(|| a.substituted_from.cmp(&b.substituted_from))
            });
            let children: Vec<&Rc<Node>> = converted.iter().collect();
            Ok(Node::composite(
                NodeKind::With(converted.clone()),
                &children,
            ))
        }
        DependencyExpr::Without { left, right } => {
            let left = node_from_expr(left, substitutes, leaf_cache)?;
            let right = node_from_expr(right, substitutes, leaf_cache)?;
            Ok(Node::composite(
                NodeKind::Without(left.clone(), right.clone()),
                &[&left, &right],
            ))
        }
        DependencyExpr::If {
            then,
            condition,
            otherwise,
        } => {
            let then = node_from_expr(then, substitutes, leaf_cache)?;
            let condition = node_from_expr(condition, substitutes, leaf_cache)?;
            let otherwise = otherwise
                .as_ref()
                .map(|expr| node_from_expr(expr, substitutes, leaf_cache))
                .transpose()?;
            let mut children = vec![&then, &condition];
            if let Some(otherwise) = &otherwise {
                children.push(otherwise);
            }
            Ok(Node::composite(
                NodeKind::If {
                    then: then.clone(),
                    condition: condition.clone(),
                    otherwise: otherwise.clone(),
                },
                &children,
            ))
        }
        DependencyExpr::Unless {
            then,
            condition,
            otherwise,
        } => {
            let then = node_from_expr(then, substitutes, leaf_cache)?;
            let condition = node_from_expr(condition, substitutes, leaf_cache)?;
            let otherwise = otherwise
                .as_ref()
                .map(|expr| node_from_expr(expr, substitutes, leaf_cache))
                .transpose()?;
            let mut children = vec![&then, &condition];
            if let Some(otherwise) = &otherwise {
                children.push(otherwise);
            }
            Ok(Node::composite(
                NodeKind::Unless {
                    then: then.clone(),
                    condition: condition.clone(),
                    otherwise: otherwise.clone(),
                },
                &children,
            ))
        }
    }
}

fn convert_operands(
    operands: &[DependencyExpr],
    substitutes: Option<&BTreeMap<&str, &Substitute>>,
    leaf_cache: &mut BTreeMap<String, BTreeSet<(String, bool)>>,
) -> Result<Vec<Rc<Node>>, SchedulerError> {
    operands
        .iter()
        .map(|operand| node_from_expr(operand, substitutes, leaf_cache))
        .collect()
}

/// Convert one package's requirement or rich-conflict list,
/// plain leaves before rich expressions, each in rendered
/// order with duplicates removed, so list order never
/// changes the output. The sort carries `substituted_from`
/// past the rendered form, substituted before plain, so the
/// duplicate dedup retains is the same whichever order the
/// list named them in.
fn nodes_from_exprs(
    exprs: &[DependencyExpr],
    substitutes: Option<&BTreeMap<&str, &Substitute>>,
    leaf_cache: &mut BTreeMap<String, BTreeSet<(String, bool)>>,
) -> Result<Vec<Rc<Node>>, SchedulerError> {
    let mut nodes = convert_operands(exprs, substitutes, leaf_cache)?;
    nodes.sort_by(|a, b| {
        (!matches!(a.kind, NodeKind::Leaf(_)))
            .cmp(&!matches!(b.kind, NodeKind::Leaf(_)))
            .then_with(|| a.render().cmp(&b.render()))
            .then_with(|| {
                a.substituted_from
                    .is_empty()
                    .cmp(&b.substituted_from.is_empty())
            })
            .then_with(|| a.substituted_from.cmp(&b.substituted_from))
    });
    nodes.dedup_by(|a, b| a.render() == b.render());
    Ok(nodes)
}

/// Whether a provider satisfies a capability leaf through one
/// of its provides.
fn provider_satisfies(provider: &Provider, capability: &CapabilityRef) -> bool {
    provider
        .provides
        .iter()
        .any(|provide| provide.name == capability.name && provide_satisfies(provide, capability))
}

/// Truth value of one expression over a selected set. A leaf
/// is true when a selected package provides it; `with` and
/// `without` judge their operands against one selected
/// package alone.
fn eval_node(node: &Node, selected: &[&Provider]) -> bool {
    match &node.kind {
        NodeKind::Leaf(capability) => selected
            .iter()
            .any(|provider| provider_satisfies(provider, capability)),
        NodeKind::And(operands) => operands.iter().all(|operand| eval_node(operand, selected)),
        NodeKind::Or(operands) => operands.iter().any(|operand| eval_node(operand, selected)),
        NodeKind::Not(operand) => !eval_node(operand, selected),
        NodeKind::With(operands) => selected.iter().any(|provider| {
            operands
                .iter()
                .all(|operand| eval_node(operand, std::slice::from_ref(provider)))
        }),
        NodeKind::Without(left, right) => selected.iter().any(|provider| {
            eval_node(left, std::slice::from_ref(provider))
                && !eval_node(right, std::slice::from_ref(provider))
        }),
        NodeKind::If {
            then,
            condition,
            otherwise,
        } => match otherwise {
            Some(otherwise) => {
                if eval_node(condition, selected) {
                    eval_node(then, selected)
                } else {
                    eval_node(otherwise, selected)
                }
            }
            None => !eval_node(condition, selected) || eval_node(then, selected),
        },
        NodeKind::Unless {
            then,
            condition,
            otherwise,
        } => match otherwise {
            Some(otherwise) => {
                if eval_node(condition, selected) {
                    eval_node(otherwise, selected)
                } else {
                    eval_node(then, selected)
                }
            }
            None => eval_node(condition, selected) || eval_node(then, selected),
        },
    }
}

/// Whether adding packages to a selected set can never turn
/// this expression from true to false. A rich conflict that
/// is monotone and already true prunes the addition that made
/// it true; any other rich conflict is judged on the final
/// selected set.
fn monotone_increasing(node: &Node) -> bool {
    match &node.kind {
        NodeKind::Leaf(_) | NodeKind::With(_) | NodeKind::Without(..) => true,
        NodeKind::And(operands) | NodeKind::Or(operands) => {
            operands.iter().all(|operand| monotone_increasing(operand))
        }
        NodeKind::Not(operand) => monotone_decreasing(operand),
        NodeKind::If {
            then,
            condition,
            otherwise: None,
        } => monotone_increasing(then) && monotone_decreasing(condition),
        // `then unless condition` without else is the
        // disjunction of its branches.
        NodeKind::Unless {
            then,
            condition,
            otherwise: None,
        } => monotone_increasing(then) && monotone_increasing(condition),
        NodeKind::If { .. } | NodeKind::Unless { .. } => false,
    }
}

/// Whether adding packages to a selected set can never turn
/// this expression from false to true.
fn monotone_decreasing(node: &Node) -> bool {
    match &node.kind {
        NodeKind::Leaf(_) | NodeKind::With(_) | NodeKind::Without(..) => false,
        NodeKind::And(operands) | NodeKind::Or(operands) => {
            operands.iter().all(|operand| monotone_decreasing(operand))
        }
        NodeKind::Not(operand) => monotone_increasing(operand),
        NodeKind::If {
            then,
            condition,
            otherwise: None,
        } => monotone_decreasing(then) && monotone_increasing(condition),
        NodeKind::Unless {
            then,
            condition,
            otherwise: None,
        } => monotone_decreasing(then) && monotone_decreasing(condition),
        NodeKind::If { .. } | NodeKind::Unless { .. } => false,
    }
}

/// Where one obligation came from: a recipe requirement, or
/// the install requirements of a selected package reached
/// through an earlier obligation. The chain decides whether
/// a failure belongs to a choice that can still change it.
#[derive(Debug)]
struct Origin {
    id: u64,
    parent: Option<Rc<Origin>>,
    /// Selected packages through which the obligation was
    /// reached, the requiring package last.
    via: Vec<String>,
}

impl Origin {
    fn is_descendant_or_self(&self, ancestor: &Origin) -> bool {
        let mut current = Some(self);
        while let Some(origin) = current {
            if origin.id == ancestor.id {
                return true;
            }
            current = origin.parent.as_deref();
        }
        false
    }
}

/// One obligation: an expression that must end true, or must
/// end false when `want_true` is false.
#[derive(Clone)]
struct Task {
    node: Rc<Node>,
    want_true: bool,
    origin: Rc<Origin>,
}

fn make_task(node: &Rc<Node>, want_true: bool, origin: &Rc<Origin>) -> Task {
    Task {
        node: node.clone(),
        want_true,
        origin: origin.clone(),
    }
}

/// A standing prohibition from a negated obligation: no
/// selected package may satisfy it. Leaf, `with`, and
/// `without` prohibitions are judged per package, so an
/// addition that would violate one is refused at once.
enum Forbid {
    Leaf(CapabilityRef),
    With(Vec<Rc<Node>>),
    Without(Rc<Node>, Rc<Node>),
}

impl Forbid {
    fn violated_by(&self, provider: &Provider) -> bool {
        match self {
            Forbid::Leaf(capability) => provider_satisfies(provider, capability),
            Forbid::With(operands) => operands
                .iter()
                .all(|operand| eval_node(operand, std::slice::from_ref(&provider))),
            Forbid::Without(left, right) => {
                eval_node(left, std::slice::from_ref(&provider))
                    && !eval_node(right, std::slice::from_ref(&provider))
            }
        }
    }

    fn render(&self) -> String {
        match self {
            Forbid::Leaf(capability) => capability.to_string(),
            Forbid::With(operands) => {
                let rendered: Vec<String> =
                    operands.iter().map(|operand| operand.render()).collect();
                format!("({})", rendered.join(" with "))
            }
            Forbid::Without(left, right) => {
                format!("({} without {})", left.render(), right.render())
            }
        }
    }
}

/// One reversible search-state change. Backtracking undoes
/// changes in reverse order to a choice frame's mark instead
/// of cloning the state per choice, so a long obligation
/// list costs its own size, not its square.
enum Undo {
    FrontPopped(Task),
    FrontPushed,
    BackPopped(Task),
    BackAppended,
    SelectedAdded(usize),
    ForbidAdded,
}

/// Search state for one job: the selected set, standing
/// prohibitions, and obligations still to discharge.
/// Sub-obligations of the obligation in hand run next from
/// the front stack; top-level and transitive obligations run
/// in the order reached from the back queue, so a package
/// selected for a later top-level requirement can satisfy an
/// earlier package's transitive requirement without a further
/// addition.
struct SearchState {
    selected_order: Vec<usize>,
    selected_origins: Vec<Rc<Origin>>,
    selected: BTreeSet<usize>,
    forbids: Vec<Forbid>,
    front: Vec<Task>,
    back: VecDeque<Task>,
    trail: Vec<Undo>,
    completed: usize,
    next_origin: u64,
    nodes: usize,
}

impl SearchState {
    fn new(obligations: Vec<Rc<Node>>) -> SearchState {
        let mut back = VecDeque::new();
        for (index, node) in obligations.into_iter().enumerate() {
            back.push_back(Task {
                node,
                want_true: true,
                origin: Rc::new(Origin {
                    id: index as u64,
                    parent: None,
                    via: Vec::new(),
                }),
            });
        }
        let next_origin = back.len() as u64;
        SearchState {
            selected_order: Vec::new(),
            selected_origins: Vec::new(),
            selected: BTreeSet::new(),
            forbids: Vec::new(),
            front: Vec::new(),
            back,
            trail: Vec::new(),
            completed: 0,
            next_origin,
            nodes: 0,
        }
    }

    fn selected_providers<'a>(&self, providers: &'a [Provider]) -> Vec<&'a Provider> {
        self.selected_order
            .iter()
            .map(|&index| &providers[index])
            .collect()
    }

    fn progress(&self) -> (usize, usize) {
        (self.selected_order.len(), self.completed)
    }

    fn pop_task(&mut self) -> Option<Task> {
        if let Some(task) = self.front.pop() {
            self.trail.push(Undo::FrontPopped(task.clone()));
            Some(task)
        } else if let Some(task) = self.back.pop_front() {
            self.trail.push(Undo::BackPopped(task.clone()));
            Some(task)
        } else {
            None
        }
    }

    /// Queue sub-obligations to run next, in the order given.
    fn push_front_tasks(&mut self, tasks: Vec<Task>) {
        for task in tasks.into_iter().rev() {
            self.front.push(task);
            self.trail.push(Undo::FrontPushed);
        }
    }

    fn append_back(&mut self, task: Task) {
        self.back.push_back(task);
        self.trail.push(Undo::BackAppended);
    }

    fn add_selected(&mut self, index: usize, origin: Rc<Origin>) {
        self.selected.insert(index);
        self.selected_order.push(index);
        self.selected_origins.push(origin);
        self.trail.push(Undo::SelectedAdded(index));
    }

    fn add_forbid(&mut self, forbid: Forbid) {
        self.forbids.push(forbid);
        self.trail.push(Undo::ForbidAdded);
    }

    /// Undo every change past the mark. Origin ids are not
    /// rewound: a failure recorded in an abandoned branch
    /// keeps its identity, and a later branch must not reuse
    /// it for a different obligation.
    fn restore(&mut self, trail_mark: usize, completed: usize) {
        while self.trail.len() > trail_mark {
            match self.trail.pop().expect("trail past mark") {
                Undo::FrontPopped(task) => self.front.push(task),
                Undo::FrontPushed => {
                    self.front.pop();
                }
                Undo::BackPopped(task) => self.back.push_front(task),
                Undo::BackAppended => {
                    self.back.pop_back();
                }
                Undo::SelectedAdded(index) => {
                    self.selected.remove(&index);
                    self.selected_order.pop();
                    self.selected_origins.pop();
                }
                Undo::ForbidAdded => {
                    self.forbids.pop();
                }
            }
        }
        self.completed = completed;
    }
}

/// One way a choice can go: discharge these sub-obligations,
/// or add this provider to the selected set.
enum Alternative {
    Tasks(Vec<Task>),
    AddProvider(usize),
}

/// A failed branch: the unsatisfiable entries it produced,
/// the obligation they belong to, and how far the search had
/// progressed when it failed.
struct Failure {
    entries: Vec<UnsatisfiableRequirement>,
    origin: Rc<Origin>,
    progress: (usize, usize),
}

/// One choice point with its untried alternatives and the
/// state mark to restore before trying each.
struct Frame {
    alternatives: VecDeque<Alternative>,
    trail_mark: usize,
    completed: usize,
    node: Rc<Node>,
    want_true: bool,
    origin: Rc<Origin>,
    /// Provider choices report the deepest branch failure
    /// unchanged when a transitive requirement failed;
    /// expression choices name the whole expression beside
    /// its branch failures.
    provider_choice: bool,
    branch_failures: Vec<Failure>,
}

enum Step {
    Continue,
    Failed(Failure),
}

fn failure_entry(
    node: &Node,
    want_true: bool,
    via: Vec<String>,
    reason: UnsatisfiableReason,
) -> UnsatisfiableRequirement {
    UnsatisfiableRequirement {
        requirement: if want_true {
            node.render()
        } else {
            format!("(not {})", node.render())
        },
        substituted_from: node.substituted_from(),
        via,
        reason,
    }
}

/// The failure one exhausted choice reports. A provider
/// choice whose candidates all conflicted names the
/// requirement with every conflicting package; a provider
/// choice whose transitive closure failed reports that
/// failure unchanged, chain included. An expression choice
/// whose branches all failed inside it names the whole
/// expression beside the branch failures; a failure from a
/// later obligation is reported unchanged.
fn frame_failure(frame: Frame) -> Failure {
    let progress = frame
        .branch_failures
        .iter()
        .map(|failure| failure.progress)
        .max()
        .unwrap_or((0, 0));
    fn deepest(frame: &Frame) -> &Failure {
        frame
            .branch_failures
            .iter()
            .max_by_key(|failure| failure.progress)
            .expect("a failed branch")
    }
    if frame.provider_choice {
        let rendered = if frame.want_true {
            frame.node.render()
        } else {
            format!("(not {})", frame.node.render())
        };
        let all_conflicts = frame.branch_failures.iter().all(|failure| {
            failure.entries.len() == 1
                && failure.entries[0].requirement == rendered
                && matches!(
                    failure.entries[0].reason,
                    UnsatisfiableReason::ConflictingProviders { .. }
                )
        });
        if all_conflicts {
            let conflicts_with = frame
                .branch_failures
                .iter()
                .flat_map(|failure| match &failure.entries[0].reason {
                    UnsatisfiableReason::ConflictingProviders { conflicts_with } => {
                        conflicts_with.iter().cloned().collect::<Vec<_>>()
                    }
                    _ => Vec::new(),
                })
                .collect();
            return Failure {
                entries: vec![failure_entry(
                    &frame.node,
                    frame.want_true,
                    frame.origin.via.clone(),
                    UnsatisfiableReason::ConflictingProviders { conflicts_with },
                )],
                origin: frame.origin.clone(),
                progress,
            };
        }
        let failure = deepest(&frame);
        return Failure {
            entries: failure.entries.clone(),
            origin: failure.origin.clone(),
            progress: failure.progress,
        };
    }
    if frame
        .branch_failures
        .iter()
        .all(|failure| failure.origin.is_descendant_or_self(&frame.origin))
    {
        let reasons: Vec<&UnsatisfiableReason> = frame
            .branch_failures
            .iter()
            .flat_map(|failure| failure.entries.iter().map(|entry| &entry.reason))
            .collect();
        let reason = if reasons
            .iter()
            .any(|reason| matches!(reason, UnsatisfiableReason::ConflictingProviders { .. }))
        {
            UnsatisfiableReason::ConflictingProviders {
                conflicts_with: reasons
                    .iter()
                    .flat_map(|reason| match reason {
                        UnsatisfiableReason::ConflictingProviders { conflicts_with } => {
                            conflicts_with.iter().cloned().collect::<Vec<_>>()
                        }
                        _ => Vec::new(),
                    })
                    .collect(),
            }
        } else if !reasons.is_empty()
            && reasons
                .iter()
                .all(|reason| **reason == UnsatisfiableReason::NoProviderSatisfiesBound)
        {
            UnsatisfiableReason::NoProviderSatisfiesBound
        } else if !reasons.is_empty()
            && reasons
                .iter()
                .all(|reason| **reason == UnsatisfiableReason::NoSingleProvider)
        {
            UnsatisfiableReason::NoSingleProvider
        } else {
            UnsatisfiableReason::NoProvider
        };
        let mut entries = vec![failure_entry(
            &frame.node,
            frame.want_true,
            frame.origin.via.clone(),
            reason,
        )];
        for failure in &frame.branch_failures {
            for entry in &failure.entries {
                if !entries.contains(entry) {
                    entries.push(entry.clone());
                }
            }
        }
        return Failure {
            entries,
            origin: frame.origin.clone(),
            progress,
        };
    }
    let failure = deepest(&frame);
    Failure {
        entries: failure.entries.clone(),
        origin: failure.origin.clone(),
        progress: failure.progress,
    }
}

/// Provider choice for one job, over the round's providers.
struct Solver<'a> {
    recipe: &'a RecipePackage,
    input_arch: &'a str,
    providers: &'a [Provider],
    providers_by_name: &'a BTreeMap<&'a str, Vec<usize>>,
    prefer_rank: &'a BTreeMap<&'a str, usize>,
    depreffered_rank: &'a BTreeMap<&'a str, usize>,
    conflict_groups: &'a [Vec<String>],
    candidate_cache: BTreeMap<String, (Vec<Candidate>, bool)>,
    /// Singleton candidates by rendered expression, beside
    /// the leaf cache: a `with`/`without` node whose operands
    /// name no required leaf would otherwise rescan and
    /// re-sort the whole provider pool on every evaluation,
    /// and the search-node bound counts obligations, not
    /// pool work per obligation.
    singleton_cache: BTreeMap<String, Vec<usize>>,
}

impl<'a> Solver<'a> {
    fn leaf_candidates(&mut self, capability: &CapabilityRef) -> (Vec<Candidate>, bool) {
        let key = capability.to_string();
        if let Some(cached) = self.candidate_cache.get(&key) {
            return cached.clone();
        }
        let result = candidates_for(
            capability,
            self.recipe,
            self.input_arch,
            self.providers,
            self.providers_by_name,
            self.prefer_rank,
            self.depreffered_rank,
        );
        self.candidate_cache.insert(key, result.clone());
        result
    }

    fn eligible(&self, provider: &Provider) -> bool {
        provider.job.as_ref() != Some(&self.recipe.id)
            && (provider.arch == self.input_arch || provider.arch == "noarch")
    }

    /// Ranked providers satisfying a `with` or `without`
    /// expression alone: `Prefer`, neither, depreffered,
    /// recipe over repository, highest package EVR, name,
    /// exact arch over `noarch`, then identity.
    fn singleton_candidates(&mut self, node: &Node) -> Vec<usize> {
        // Rendered form is the expression identity the
        // search already dedupes branches by; the candidate
        // set depends only on the expression and the round's
        // fixed provider pool, so it caches beside the leaf
        // candidates.
        let key = node.render();
        if let Some(cached) = self.singleton_cache.get(&key) {
            return cached.clone();
        }
        let mut required_names = Vec::new();
        node.required_leaf_names(&mut required_names);
        let pool: Vec<usize> = if required_names.is_empty() {
            (0..self.providers.len()).collect()
        } else {
            let mut rarest: Option<&Vec<usize>> = None;
            for name in &required_names {
                match self.providers_by_name.get(name.as_str()) {
                    None => {
                        self.singleton_cache.insert(key, Vec::new());
                        return Vec::new();
                    }
                    Some(indices) => {
                        if rarest.is_none_or(|current| indices.len() < current.len()) {
                            rarest = Some(indices);
                        }
                    }
                }
            }
            rarest.cloned().unwrap_or_default()
        };
        let mut indices: Vec<usize> = pool
            .into_iter()
            .filter(|&index| {
                let provider = &self.providers[index];
                self.eligible(provider) && eval_node(node, std::slice::from_ref(&provider))
            })
            .collect();
        indices.sort_by(|&a, &b| {
            let provider = |index: usize| &self.providers[index];
            let rank = |index: usize| {
                preference_key(
                    provider(index).name.as_str(),
                    self.prefer_rank,
                    self.depreffered_rank,
                )
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| provider(b).job.is_some().cmp(&provider(a).job.is_some()))
                .then_with(|| Evr::parse(&provider(b).evr).cmp(&Evr::parse(&provider(a).evr)))
                .then_with(|| provider(a).name.cmp(&provider(b).name))
                .then_with(|| (provider(a).arch == "noarch").cmp(&(provider(b).arch == "noarch")))
                .then_with(|| provider(a).identity().cmp(&provider(b).identity()))
        });
        self.singleton_cache.insert(key, indices.clone());
        indices
    }

    /// Whether this expression can be true over some selected
    /// set, ignoring conflicts and other obligations. A false
    /// answer is exact: no selected set satisfies it, so the
    /// obligation is named without searching it. A true
    /// answer leaves the judgement to the search.
    fn possible_true(&mut self, node: &Node) -> bool {
        match &node.kind {
            NodeKind::Leaf(capability) => !self.leaf_candidates(capability).0.is_empty(),
            NodeKind::And(operands) => operands.iter().all(|operand| self.possible_true(operand)),
            NodeKind::Or(operands) => operands.iter().any(|operand| self.possible_true(operand)),
            NodeKind::Not(operand) => self.possible_false(operand),
            NodeKind::With(_) | NodeKind::Without(..) => {
                !self.singleton_candidates(node).is_empty()
            }
            NodeKind::If {
                then,
                condition,
                otherwise,
            } => match otherwise {
                Some(otherwise) => {
                    (self.possible_true(condition) && self.possible_true(then))
                        || (self.possible_false(condition) && self.possible_true(otherwise))
                }
                None => self.possible_true(then) || self.possible_false(condition),
            },
            NodeKind::Unless {
                then,
                condition,
                otherwise,
            } => match otherwise {
                Some(otherwise) => {
                    (self.possible_true(then) && self.possible_false(condition))
                        || (self.possible_true(condition) && self.possible_true(otherwise))
                }
                None => self.possible_true(condition) || self.possible_true(then),
            },
        }
    }

    /// Whether this expression can be false over some
    /// selected set, ignoring conflicts and other obligations.
    fn possible_false(&mut self, node: &Node) -> bool {
        match &node.kind {
            NodeKind::Leaf(_) | NodeKind::With(_) | NodeKind::Without(..) => true,
            NodeKind::And(operands) => operands.iter().any(|operand| self.possible_false(operand)),
            NodeKind::Or(operands) => operands.iter().all(|operand| self.possible_false(operand)),
            NodeKind::Not(operand) => self.possible_true(operand),
            NodeKind::If {
                then,
                condition,
                otherwise,
            } => match otherwise {
                Some(otherwise) => {
                    (self.possible_true(condition) && self.possible_false(then))
                        || (self.possible_false(condition) && self.possible_false(otherwise))
                }
                None => self.possible_true(condition) && self.possible_false(then),
            },
            NodeKind::Unless {
                then,
                condition,
                otherwise,
            } => match otherwise {
                Some(otherwise) => {
                    (self.possible_false(then) || self.possible_true(condition))
                        && (self.possible_false(condition) || self.possible_false(otherwise))
                }
                None => self.possible_false(condition) && self.possible_false(then),
            },
        }
    }

    /// Why this expression cannot be true over any selected
    /// set, naming the smallest expressions that carry the
    /// impossibility: every impossible operand of an `and` or
    /// a `with`, and both branches of an `unless` without
    /// else. Empty when it can be true.
    fn witness_true(&mut self, node: &Rc<Node>) -> Vec<(Rc<Node>, UnsatisfiableReason)> {
        if self.possible_true(node) {
            return Vec::new();
        }
        match &node.kind {
            NodeKind::Leaf(capability) => {
                let (_, name_provided) = self.leaf_candidates(capability);
                vec![(
                    node.clone(),
                    if name_provided {
                        UnsatisfiableReason::NoProviderSatisfiesBound
                    } else {
                        UnsatisfiableReason::NoProvider
                    },
                )]
            }
            NodeKind::And(operands) => operands
                .iter()
                .flat_map(|operand| self.witness_true(operand))
                .collect(),
            NodeKind::Or(operands) => {
                let all_bound = operands.iter().all(|operand| {
                    let witnesses = self.witness_true(operand);
                    !witnesses.is_empty()
                        && witnesses.iter().all(|(_, reason)| {
                            *reason == UnsatisfiableReason::NoProviderSatisfiesBound
                        })
                });
                vec![(
                    node.clone(),
                    if all_bound {
                        UnsatisfiableReason::NoProviderSatisfiesBound
                    } else {
                        UnsatisfiableReason::NoProvider
                    },
                )]
            }
            NodeKind::Not(operand) => {
                let witnesses = self.witness_false(operand);
                if witnesses.is_empty() {
                    vec![(node.clone(), UnsatisfiableReason::NoProvider)]
                } else {
                    witnesses
                }
            }
            NodeKind::With(operands) => {
                let witnesses: Vec<(Rc<Node>, UnsatisfiableReason)> = operands
                    .iter()
                    .flat_map(|operand| self.witness_true(operand))
                    .collect();
                if witnesses.is_empty() {
                    vec![(node.clone(), UnsatisfiableReason::NoSingleProvider)]
                } else {
                    witnesses
                }
            }
            NodeKind::Without(left, _) => {
                let witnesses = self.witness_true(left);
                if witnesses.is_empty() {
                    vec![(node.clone(), UnsatisfiableReason::NoSingleProvider)]
                } else {
                    witnesses
                }
            }
            NodeKind::Unless {
                then,
                condition,
                otherwise: None,
            } => {
                // The disjunction is impossible only when both
                // branches are, so both are named.
                let mut witnesses = self.witness_true(then);
                witnesses.extend(self.witness_true(condition));
                if witnesses.is_empty() {
                    vec![(node.clone(), UnsatisfiableReason::NoProvider)]
                } else {
                    witnesses
                }
            }
            NodeKind::Unless { then, .. } => {
                let witnesses = self.witness_true(then);
                if witnesses.is_empty() {
                    vec![(node.clone(), UnsatisfiableReason::NoProvider)]
                } else {
                    witnesses
                }
            }
            NodeKind::If { .. } => vec![(node.clone(), UnsatisfiableReason::NoProvider)],
        }
    }

    /// Why this expression cannot be false over any selected
    /// set, when it is impossible at all. Empty when it can
    /// be false.
    fn witness_false(&mut self, node: &Rc<Node>) -> Vec<(Rc<Node>, UnsatisfiableReason)> {
        if self.possible_false(node) {
            return Vec::new();
        }
        match &node.kind {
            NodeKind::Leaf(_) | NodeKind::With(_) | NodeKind::Without(..) => Vec::new(),
            NodeKind::And(_) => vec![(node.clone(), UnsatisfiableReason::NoProvider)],
            NodeKind::Or(operands) => operands
                .iter()
                .find_map(|operand| {
                    let witnesses = self.witness_false(operand);
                    if witnesses.is_empty() {
                        None
                    } else {
                        Some(witnesses)
                    }
                })
                .unwrap_or_default(),
            NodeKind::Not(operand) => self.witness_true(operand),
            NodeKind::If {
                then,
                condition,
                otherwise: None,
            } => {
                let witnesses = self.witness_true(condition);
                if !witnesses.is_empty() {
                    return witnesses;
                }
                let witnesses = self.witness_false(then);
                if witnesses.is_empty() {
                    vec![(node.clone(), UnsatisfiableReason::NoProvider)]
                } else {
                    witnesses
                }
            }
            NodeKind::Unless {
                then,
                condition,
                otherwise: None,
            } => {
                // False needs both branches false, so every
                // branch that cannot be false is named.
                let mut witnesses = self.witness_false(then);
                witnesses.extend(self.witness_false(condition));
                if witnesses.is_empty() {
                    vec![(node.clone(), UnsatisfiableReason::NoProvider)]
                } else {
                    witnesses
                }
            }
            NodeKind::If { .. } | NodeKind::Unless { .. } => {
                vec![(node.clone(), UnsatisfiableReason::NoProvider)]
            }
        }
    }

    /// Best preference key among packages that could be
    /// added to satisfy this expression, for ordering `or`
    /// branches: a branch a preferred package satisfies is
    /// tried before a branch only a neutral package
    /// satisfies, and that before a branch only a
    /// depreffered package satisfies. `None` is a branch no
    /// package can satisfy, tried last.
    fn branch_rank(&mut self, node: &Node) -> Option<(u8, usize)> {
        match &node.kind {
            NodeKind::Leaf(capability) => self
                .leaf_candidates(capability)
                .0
                .iter()
                .map(|candidate| {
                    preference_key(
                        self.providers[candidate.provider].name.as_str(),
                        self.prefer_rank,
                        self.depreffered_rank,
                    )
                })
                .min(),
            NodeKind::With(_) | NodeKind::Without(..) => self
                .singleton_candidates(node)
                .iter()
                .map(|&index| {
                    preference_key(
                        self.providers[index].name.as_str(),
                        self.prefer_rank,
                        self.depreffered_rank,
                    )
                })
                .min(),
            NodeKind::And(operands) | NodeKind::Or(operands) => operands
                .iter()
                .filter_map(|operand| self.branch_rank(operand))
                .min(),
            NodeKind::Not(_) => None,
            NodeKind::If {
                then, otherwise, ..
            } => {
                let then_rank = self.branch_rank(then);
                let else_rank = otherwise
                    .as_ref()
                    .and_then(|otherwise| self.branch_rank(otherwise));
                then_rank.into_iter().chain(else_rank).min()
            }
            NodeKind::Unless {
                then,
                condition,
                otherwise,
            } => {
                let then_rank = self.branch_rank(then);
                // Without else the condition branch can satisfy
                // the expression by selecting its provider, so
                // its rank counts beside the then branch.
                let other_rank = match otherwise {
                    Some(otherwise) => self.branch_rank(otherwise),
                    None => self.branch_rank(condition),
                };
                then_rank.into_iter().chain(other_rank).min()
            }
        }
    }

    fn failed(&self, task: &Task, state: &SearchState, reason: UnsatisfiableReason) -> Step {
        Step::Failed(Failure {
            entries: vec![failure_entry(
                &task.node,
                task.want_true,
                task.origin.via.clone(),
                reason,
            )],
            origin: task.origin.clone(),
            progress: state.progress(),
        })
    }

    /// Add one provider to the selected set and queue its
    /// install requirements for transitive closure. Refused
    /// additions name the selected packages they conflict
    /// with: plain conflicts, conflict groups, one package
    /// name twice, a standing prohibition the provider would
    /// violate, and a monotone rich conflict the addition
    /// would make true.
    fn add_provider(
        &self,
        index: usize,
        origin: &Rc<Origin>,
        state: &mut SearchState,
    ) -> Result<(), BTreeSet<String>> {
        let candidate = &self.providers[index];
        let selected = state.selected_providers(self.providers);
        let mut conflicts = conflicts_with(candidate, &selected, self.conflict_groups);
        for forbid in &state.forbids {
            if forbid.violated_by(candidate) {
                conflicts.insert(candidate.name.clone());
            }
        }
        let mut with_candidate: Vec<&Provider> = selected.clone();
        with_candidate.push(candidate);
        for &owner_index in state.selected_order.iter().chain(std::iter::once(&index)) {
            let owner = &self.providers[owner_index];
            for node in &owner.rich_conflicts {
                if monotone_increasing(node) && eval_node(node, &with_candidate) {
                    if owner_index != index {
                        conflicts.insert(owner.name.clone());
                    }
                    let mut leaves = Vec::new();
                    node.leaf_capabilities(&mut leaves);
                    for &selected_index in &state.selected_order {
                        let provider = &self.providers[selected_index];
                        if leaves.iter().any(|leaf| provider_satisfies(provider, leaf)) {
                            conflicts.insert(provider.name.clone());
                        }
                    }
                    if conflicts.is_empty() {
                        conflicts.insert(candidate.name.clone());
                    }
                }
            }
        }
        if !conflicts.is_empty() {
            return Err(conflicts);
        }
        state.add_selected(index, origin.clone());
        for requirement in &candidate.requires {
            let requirement_origin = Rc::new(Origin {
                id: state.next_origin,
                parent: Some(origin.clone()),
                via: origin
                    .via
                    .iter()
                    .cloned()
                    .chain(std::iter::once(candidate.label()))
                    .collect(),
            });
            state.next_origin += 1;
            state.append_back(make_task(requirement, true, &requirement_origin));
        }
        // Rich conflicts are obligations to make false, not
        // only a final check: a conflict such as `(not beta)`
        // can only hold when beta is selected, and discharging
        // it is what selects beta. Monotone conflicts already
        // pruned the addition that made them true above.
        for conflict in &candidate.rich_conflicts {
            let conflict_origin = Rc::new(Origin {
                id: state.next_origin,
                parent: Some(origin.clone()),
                via: origin
                    .via
                    .iter()
                    .cloned()
                    .chain(std::iter::once(candidate.label()))
                    .collect(),
            });
            state.next_origin += 1;
            state.append_back(make_task(conflict, false, &conflict_origin));
        }
        Ok(())
    }

    fn apply_alternative(
        &self,
        alternative: Alternative,
        frame: &Frame,
        state: &mut SearchState,
    ) -> Result<(), Failure> {
        match alternative {
            Alternative::Tasks(tasks) => {
                state.push_front_tasks(tasks);
                Ok(())
            }
            Alternative::AddProvider(index) => self
                .add_provider(index, &frame.origin, state)
                .map_err(|conflicts_with| Failure {
                    entries: vec![failure_entry(
                        &frame.node,
                        frame.want_true,
                        frame.origin.via.clone(),
                        UnsatisfiableReason::ConflictingProviders { conflicts_with },
                    )],
                    origin: frame.origin.clone(),
                    progress: state.progress(),
                }),
        }
    }

    /// Open one choice: try its alternatives in order until
    /// one applies, keeping the rest for backtracking. A
    /// choice whose alternatives all refuse at once fails
    /// with the choice's failure.
    fn start_choice(
        &self,
        mut frame: Frame,
        state: &mut SearchState,
        frames: &mut Vec<Frame>,
    ) -> Result<Step, SchedulerError> {
        while let Some(alternative) = frame.alternatives.pop_front() {
            state.restore(frame.trail_mark, frame.completed);
            state.nodes += 1;
            if state.nodes > MAX_SEARCH_NODES {
                return Err(SchedulerError::ExpansionSearchExhausted {
                    job: self.recipe.id.clone(),
                });
            }
            match self.apply_alternative(alternative, &frame, state) {
                Ok(()) => {
                    frames.push(frame);
                    return Ok(Step::Continue);
                }
                Err(failure) => frame.branch_failures.push(failure),
            }
        }
        Ok(Step::Failed(frame_failure(frame)))
    }

    fn choice(
        &self,
        task: &Task,
        alternatives: Vec<Alternative>,
        provider_choice: bool,
        state: &mut SearchState,
        frames: &mut Vec<Frame>,
    ) -> Result<Step, SchedulerError> {
        self.start_choice(
            Frame {
                alternatives: alternatives.into(),
                trail_mark: state.trail.len(),
                completed: state.completed,
                node: task.node.clone(),
                want_true: task.want_true,
                origin: task.origin.clone(),
                provider_choice,
                branch_failures: Vec::new(),
            },
            state,
            frames,
        )
    }

    /// Whether this expression is true over the selected set
    /// and stays true however the set grows, so a branch
    /// needing it false can be pruned.
    fn stable_true(node: &Node, selected: &[&Provider]) -> bool {
        monotone_increasing(node) && eval_node(node, selected)
    }

    /// Whether this expression is false over the selected set
    /// and stays false however the set grows, so a branch
    /// needing it true can be pruned.
    fn stable_false(node: &Node, selected: &[&Provider]) -> bool {
        monotone_decreasing(node) && !eval_node(node, selected)
    }

    /// Discharge one obligation, queueing sub-obligations,
    /// opening a choice, adding a prohibition, or failing
    /// the branch. An obligation the selected set already
    /// satisfies in a way later additions cannot undo, or
    /// that a commitment below makes stable, adds nothing.
    fn discharge(
        &mut self,
        task: Task,
        state: &mut SearchState,
        frames: &mut Vec<Frame>,
    ) -> Result<Step, SchedulerError> {
        let selected = state.selected_providers(self.providers);
        match (&task.node.kind, task.want_true) {
            (NodeKind::Leaf(capability), true) => {
                if selected
                    .iter()
                    .any(|provider| provider_satisfies(provider, capability))
                {
                    return Ok(Step::Continue);
                }
                let (candidates, name_provided) = self.leaf_candidates(capability);
                if candidates.is_empty() {
                    return Ok(self.failed(
                        &task,
                        state,
                        if name_provided {
                            UnsatisfiableReason::NoProviderSatisfiesBound
                        } else {
                            UnsatisfiableReason::NoProvider
                        },
                    ));
                }
                let alternatives = candidates
                    .iter()
                    .map(|candidate| Alternative::AddProvider(candidate.provider))
                    .collect();
                self.choice(&task, alternatives, true, state, frames)
            }
            (NodeKind::With(_), true) | (NodeKind::Without(..), true) => {
                if eval_node(&task.node, &selected) {
                    return Ok(Step::Continue);
                }
                let candidates = self.singleton_candidates(&task.node);
                if candidates.is_empty() {
                    return Ok(self.failed(&task, state, UnsatisfiableReason::NoSingleProvider));
                }
                let alternatives = candidates
                    .into_iter()
                    .map(Alternative::AddProvider)
                    .collect();
                self.choice(&task, alternatives, true, state, frames)
            }
            (NodeKind::And(operands), true) => {
                let tasks = operands
                    .iter()
                    .map(|operand| make_task(operand, true, &task.origin))
                    .collect();
                state.push_front_tasks(tasks);
                Ok(Step::Continue)
            }
            (NodeKind::Or(operands), true) => {
                let mut ranked: Vec<_> = operands
                    .iter()
                    .enumerate()
                    .map(|(index, operand)| {
                        (
                            !eval_node(operand, &selected),
                            self.branch_rank(operand),
                            index,
                            operand,
                        )
                    })
                    .collect();
                ranked.sort_by(|a, b| {
                    a.0.cmp(&b.0)
                        .then_with(|| match (a.1, b.1) {
                            (Some(x), Some(y)) => x.cmp(&y),
                            (Some(_), None) => Ordering::Less,
                            (None, Some(_)) => Ordering::Greater,
                            (None, None) => Ordering::Equal,
                        })
                        .then_with(|| a.2.cmp(&b.2))
                });
                let mut ordered: Vec<&Rc<Node>> = Vec::new();
                let mut seen = BTreeSet::new();
                for (_, _, _, operand) in ranked {
                    if seen.insert(operand.render()) {
                        ordered.push(operand);
                    }
                }
                if let Some(stable) = ordered
                    .iter()
                    .position(|operand| Self::stable_true(operand, &selected))
                {
                    ordered.truncate(stable + 1);
                    ordered.drain(..stable);
                }
                let alternatives = ordered
                    .into_iter()
                    .map(|operand| Alternative::Tasks(vec![make_task(operand, true, &task.origin)]))
                    .collect();
                self.choice(&task, alternatives, false, state, frames)
            }
            (NodeKind::Not(operand), true) => {
                state.push_front_tasks(vec![make_task(operand, false, &task.origin)]);
                Ok(Step::Continue)
            }
            (
                NodeKind::If {
                    then,
                    condition,
                    otherwise: None,
                },
                true,
            ) => {
                let alternatives = if Self::stable_true(condition, &selected) {
                    vec![Alternative::Tasks(vec![make_task(
                        then,
                        true,
                        &task.origin,
                    )])]
                } else if Self::stable_false(condition, &selected) {
                    vec![Alternative::Tasks(vec![make_task(
                        condition,
                        false,
                        &task.origin,
                    )])]
                } else if eval_node(condition, &selected) {
                    vec![
                        Alternative::Tasks(vec![make_task(then, true, &task.origin)]),
                        Alternative::Tasks(vec![make_task(condition, false, &task.origin)]),
                    ]
                } else {
                    vec![
                        Alternative::Tasks(vec![make_task(condition, false, &task.origin)]),
                        Alternative::Tasks(vec![make_task(then, true, &task.origin)]),
                    ]
                };
                self.choice(&task, alternatives, false, state, frames)
            }
            (
                NodeKind::If {
                    then,
                    condition,
                    otherwise: Some(otherwise),
                },
                true,
            ) => {
                let then_branch = Alternative::Tasks(vec![
                    make_task(condition, true, &task.origin),
                    make_task(then, true, &task.origin),
                ]);
                let else_branch = Alternative::Tasks(vec![
                    make_task(condition, false, &task.origin),
                    make_task(otherwise, true, &task.origin),
                ]);
                let alternatives = if Self::stable_true(condition, &selected) {
                    vec![then_branch]
                } else if Self::stable_false(condition, &selected) {
                    vec![else_branch]
                } else if eval_node(condition, &selected) {
                    vec![then_branch, else_branch]
                } else {
                    vec![else_branch, then_branch]
                };
                self.choice(&task, alternatives, false, state, frames)
            }
            (
                NodeKind::Unless {
                    then,
                    condition,
                    otherwise: None,
                },
                true,
            ) => {
                // The disjunction of condition and then, as a
                // choice mirroring `if` without else: the
                // branch matching the condition as it stands
                // first, so a present condition satisfies the
                // expression and an absent one installs `then`
                // before pulling the condition in.
                let alternatives = if Self::stable_true(condition, &selected) {
                    vec![Alternative::Tasks(vec![make_task(
                        condition,
                        true,
                        &task.origin,
                    )])]
                } else if Self::stable_false(condition, &selected) {
                    vec![Alternative::Tasks(vec![make_task(
                        then,
                        true,
                        &task.origin,
                    )])]
                } else if eval_node(condition, &selected) {
                    vec![
                        Alternative::Tasks(vec![make_task(condition, true, &task.origin)]),
                        Alternative::Tasks(vec![make_task(then, true, &task.origin)]),
                    ]
                } else {
                    vec![
                        Alternative::Tasks(vec![make_task(then, true, &task.origin)]),
                        Alternative::Tasks(vec![make_task(condition, true, &task.origin)]),
                    ]
                };
                self.choice(&task, alternatives, false, state, frames)
            }
            (
                NodeKind::Unless {
                    then,
                    condition,
                    otherwise: Some(otherwise),
                },
                true,
            ) => {
                let then_branch = Alternative::Tasks(vec![
                    make_task(condition, false, &task.origin),
                    make_task(then, true, &task.origin),
                ]);
                let else_branch = Alternative::Tasks(vec![
                    make_task(condition, true, &task.origin),
                    make_task(otherwise, true, &task.origin),
                ]);
                let alternatives = if Self::stable_true(condition, &selected) {
                    vec![else_branch]
                } else if Self::stable_false(condition, &selected) {
                    vec![then_branch]
                } else if eval_node(condition, &selected) {
                    vec![else_branch, then_branch]
                } else {
                    vec![then_branch, else_branch]
                };
                self.choice(&task, alternatives, false, state, frames)
            }
            (NodeKind::Leaf(capability), false) => {
                let violators: BTreeSet<String> = selected
                    .iter()
                    .filter(|provider| provider_satisfies(provider, capability))
                    .map(|provider| provider.name.clone())
                    .collect();
                if !violators.is_empty() {
                    return Ok(self.failed(
                        &task,
                        state,
                        UnsatisfiableReason::ConflictingProviders {
                            conflicts_with: violators,
                        },
                    ));
                }
                let forbid = Forbid::Leaf(capability.clone());
                if !state
                    .forbids
                    .iter()
                    .any(|existing| existing.render() == forbid.render())
                {
                    state.add_forbid(forbid);
                }
                Ok(Step::Continue)
            }
            (NodeKind::With(operands), false) => {
                let violators: BTreeSet<String> = selected
                    .iter()
                    .filter(|provider| {
                        operands
                            .iter()
                            .all(|operand| eval_node(operand, std::slice::from_ref(provider)))
                    })
                    .map(|provider| provider.name.clone())
                    .collect();
                if !violators.is_empty() {
                    return Ok(self.failed(
                        &task,
                        state,
                        UnsatisfiableReason::ConflictingProviders {
                            conflicts_with: violators,
                        },
                    ));
                }
                let forbid = Forbid::With(operands.clone());
                if !state
                    .forbids
                    .iter()
                    .any(|existing| existing.render() == forbid.render())
                {
                    state.add_forbid(forbid);
                }
                Ok(Step::Continue)
            }
            (NodeKind::Without(left, right), false) => {
                let violators: BTreeSet<String> = selected
                    .iter()
                    .filter(|provider| {
                        eval_node(left, std::slice::from_ref(provider))
                            && !eval_node(right, std::slice::from_ref(provider))
                    })
                    .map(|provider| provider.name.clone())
                    .collect();
                if !violators.is_empty() {
                    return Ok(self.failed(
                        &task,
                        state,
                        UnsatisfiableReason::ConflictingProviders {
                            conflicts_with: violators,
                        },
                    ));
                }
                let forbid = Forbid::Without(left.clone(), right.clone());
                if !state
                    .forbids
                    .iter()
                    .any(|existing| existing.render() == forbid.render())
                {
                    state.add_forbid(forbid);
                }
                Ok(Step::Continue)
            }
            (NodeKind::And(operands), false) => {
                let mut ordered: Vec<&Rc<Node>> = Vec::new();
                let mut seen = BTreeSet::new();
                for operand in operands
                    .iter()
                    .filter(|operand| !eval_node(operand, &selected))
                    .chain(
                        operands
                            .iter()
                            .filter(|operand| eval_node(operand, &selected)),
                    )
                {
                    if seen.insert(operand.render()) {
                        ordered.push(operand);
                    }
                }
                if let Some(stable) = ordered
                    .iter()
                    .position(|operand| Self::stable_false(operand, &selected))
                {
                    ordered.truncate(stable + 1);
                    ordered.drain(..stable);
                }
                let alternatives = ordered
                    .into_iter()
                    .map(|operand| {
                        Alternative::Tasks(vec![make_task(operand, false, &task.origin)])
                    })
                    .collect();
                self.choice(&task, alternatives, false, state, frames)
            }
            (NodeKind::Or(operands), false) => {
                let tasks = operands
                    .iter()
                    .map(|operand| make_task(operand, false, &task.origin))
                    .collect();
                state.push_front_tasks(tasks);
                Ok(Step::Continue)
            }
            (NodeKind::Not(operand), false) => {
                state.push_front_tasks(vec![make_task(operand, true, &task.origin)]);
                Ok(Step::Continue)
            }
            (
                NodeKind::If {
                    then,
                    condition,
                    otherwise: None,
                },
                false,
            ) => {
                state.push_front_tasks(vec![
                    make_task(then, false, &task.origin),
                    make_task(condition, true, &task.origin),
                ]);
                Ok(Step::Continue)
            }
            (
                NodeKind::If {
                    then,
                    condition,
                    otherwise: Some(otherwise),
                },
                false,
            ) => {
                let then_branch = Alternative::Tasks(vec![
                    make_task(condition, true, &task.origin),
                    make_task(then, false, &task.origin),
                ]);
                let else_branch = Alternative::Tasks(vec![
                    make_task(condition, false, &task.origin),
                    make_task(otherwise, false, &task.origin),
                ]);
                let alternatives = if Self::stable_true(condition, &selected) {
                    vec![then_branch]
                } else if Self::stable_false(condition, &selected) {
                    vec![else_branch]
                } else if eval_node(condition, &selected) {
                    vec![then_branch, else_branch]
                } else {
                    vec![else_branch, then_branch]
                };
                self.choice(&task, alternatives, false, state, frames)
            }
            (
                NodeKind::Unless {
                    then,
                    condition,
                    otherwise: None,
                },
                false,
            ) => {
                // Not (condition or then) is both branches
                // false together, not a choice between them.
                state.push_front_tasks(vec![
                    make_task(then, false, &task.origin),
                    make_task(condition, false, &task.origin),
                ]);
                Ok(Step::Continue)
            }
            (
                NodeKind::Unless {
                    then,
                    condition,
                    otherwise: Some(otherwise),
                },
                false,
            ) => {
                // Not ((then and not condition) or
                // (condition and otherwise)) is
                // (not then or condition) and
                // (not condition or not otherwise).
                let negated =
                    |node: &Rc<Node>| Node::composite(NodeKind::Not(node.clone()), &[node]);
                let first = Node::composite(
                    NodeKind::Or(vec![negated(then), condition.clone()]),
                    &[then, condition],
                );
                let second = Node::composite(
                    NodeKind::Or(vec![negated(condition), negated(otherwise)]),
                    &[condition, otherwise],
                );
                state.push_front_tasks(vec![
                    make_task(&first, true, &task.origin),
                    make_task(&second, true, &task.origin),
                ]);
                Ok(Step::Continue)
            }
        }
    }

    /// Rich conflicts over the final selected set. Monotone
    /// rich conflicts already pruned the addition that made
    /// them true; the rest are judged here, where absence is
    /// final.
    fn final_check(&self, state: &SearchState) -> Result<(), Failure> {
        let selected = state.selected_providers(self.providers);
        for (position, &owner_index) in state.selected_order.iter().enumerate() {
            let owner = &self.providers[owner_index];
            for node in &owner.rich_conflicts {
                if eval_node(node, &selected) {
                    let mut leaves = Vec::new();
                    node.leaf_capabilities(&mut leaves);
                    let mut conflicts_with: BTreeSet<String> = state
                        .selected_order
                        .iter()
                        .filter(|&&index| index != owner_index)
                        .map(|&index| &self.providers[index])
                        .filter(|provider| {
                            leaves.iter().any(|leaf| provider_satisfies(provider, leaf))
                        })
                        .map(|provider| provider.name.clone())
                        .collect();
                    if conflicts_with.is_empty() {
                        conflicts_with.insert(owner.name.clone());
                    }
                    return Err(Failure {
                        entries: vec![UnsatisfiableRequirement {
                            requirement: node.render(),
                            substituted_from: node.substituted_from(),
                            via: state.selected_origins[position]
                                .via
                                .iter()
                                .cloned()
                                .chain(std::iter::once(owner.label()))
                                .collect(),
                            reason: UnsatisfiableReason::ConflictingProviders { conflicts_with },
                        }],
                        origin: state.selected_origins[position].clone(),
                        progress: state.progress(),
                    });
                }
            }
        }
        Ok(())
    }

    /// First complete conflict-free selected set in ranked
    /// choice order, by iterative backtracking so obligation
    /// count never bounds the stack. On failure, the
    /// unsatisfiable entries the exhausted choices produced.
    fn search(
        &mut self,
        obligations: Vec<Rc<Node>>,
    ) -> Result<Result<BTreeSet<usize>, Vec<UnsatisfiableRequirement>>, SchedulerError> {
        let mut state = SearchState::new(obligations);
        let mut frames: Vec<Frame> = Vec::new();
        'search: loop {
            let mut failure = loop {
                let Some(task) = state.pop_task() else {
                    match self.final_check(&state) {
                        Ok(()) => return Ok(Ok(state.selected.clone())),
                        Err(failure) => break failure,
                    }
                };
                state.completed += 1;
                state.nodes += 1;
                if state.nodes > MAX_SEARCH_NODES {
                    return Err(SchedulerError::ExpansionSearchExhausted {
                        job: self.recipe.id.clone(),
                    });
                }
                match self.discharge(task, &mut state, &mut frames)? {
                    Step::Continue => continue,
                    Step::Failed(failure) => break failure,
                }
            };
            loop {
                let Some(mut frame) = frames.pop() else {
                    return Ok(Err(failure.entries));
                };
                frame.branch_failures.push(failure);
                let mut resumed = false;
                while let Some(alternative) = frame.alternatives.pop_front() {
                    state.restore(frame.trail_mark, frame.completed);
                    state.nodes += 1;
                    if state.nodes > MAX_SEARCH_NODES {
                        return Err(SchedulerError::ExpansionSearchExhausted {
                            job: self.recipe.id.clone(),
                        });
                    }
                    match self.apply_alternative(alternative, &frame, &mut state) {
                        Ok(()) => {
                            resumed = true;
                            break;
                        }
                        Err(branch_failure) => frame.branch_failures.push(branch_failure),
                    }
                }
                if resumed {
                    frames.push(frame);
                    continue 'search;
                }
                failure = frame_failure(frame);
            }
        }
    }
}

/// Expand typed recipe and buildconfig inputs into the job graph
/// plus per-job buildinfo. A recipe whose requirements cannot
/// all be satisfied is named in `unsatisfiable`: every
/// requirement with no provider or no bound-satisfying provider,
/// plus the dead-end requirements when the remaining
/// requirements conflict in every assignment, transitive
/// requirements naming the selected chain that required them.
/// The rest of the graph still expands. Malformed or
/// inconsistent input is refused whole.
pub fn expand(input: &ExpansionInput) -> Result<Expansion, SchedulerError> {
    validate_input(input)?;
    let substitutes = effective_substitutes(&input.hints);
    let prefer_rank: BTreeMap<&str, usize> = input
        .hints
        .prefer
        .iter()
        .enumerate()
        .map(|(rank, name)| (name.as_str(), rank))
        .collect();
    let depreffered_rank: BTreeMap<&str, usize> = input
        .hints
        .depreffered
        .iter()
        .enumerate()
        .map(|(rank, name)| (name.as_str(), rank))
        .collect();
    let mut leaf_cache: BTreeMap<String, BTreeSet<(String, bool)>> = BTreeMap::new();
    let mut providers: Vec<Provider> = Vec::new();
    for recipe in &input.recipes {
        providers.push(Provider {
            name: recipe.name.clone(),
            evr: recipe.evr.clone(),
            arch: recipe.arch.clone(),
            job: Some(recipe.id.clone()),
            provides: normalised_provides(&recipe.name, &recipe.evr, &recipe.provides),
            conflicts: recipe.conflicts.clone(),
            requires: nodes_from_exprs(&recipe.requires, Some(&substitutes), &mut leaf_cache)?,
            rich_conflicts: nodes_from_exprs(&recipe.rich_conflicts, None, &mut leaf_cache)?,
        });
    }
    for package in &input.repository {
        providers.push(Provider {
            name: package.name.clone(),
            evr: package.evr.clone(),
            arch: package.arch.clone(),
            job: None,
            provides: normalised_provides(&package.name, &package.evr, &package.provides),
            conflicts: package.conflicts.clone(),
            requires: nodes_from_exprs(&package.requires, Some(&substitutes), &mut leaf_cache)?,
            rich_conflicts: nodes_from_exprs(&package.rich_conflicts, None, &mut leaf_cache)?,
        });
    }
    let mut providers_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, provider) in providers.iter().enumerate() {
        for provide in &provider.provides {
            let indices = providers_by_name.entry(provide.name.as_str()).or_default();
            if indices.last() != Some(&index) {
                indices.push(index);
            }
        }
    }

    let mut recipes: Vec<&RecipePackage> = input.recipes.iter().collect();
    recipes.sort_by(|a, b| a.id.cmp(&b.id));
    let mut expansion = Expansion::default();
    for recipe in recipes {
        let rewritten = substituted_requirements(recipe, &substitutes, &mut leaf_cache)?;
        let mut obligations: Vec<Rc<Node>> = rewritten
            .into_iter()
            .map(|(requirement, substituted_from)| {
                Rc::new(Node {
                    kind: NodeKind::Leaf(requirement),
                    substituted_from: substituted_from.into_iter().collect(),
                })
            })
            .collect();
        obligations.sort_by(|a, b| {
            a.render()
                .cmp(&b.render())
                .then_with(|| {
                    a.substituted_from
                        .is_empty()
                        .cmp(&b.substituted_from.is_empty())
                })
                .then_with(|| a.substituted_from.cmp(&b.substituted_from))
        });
        let mut rich_obligations = Vec::new();
        for expr in &recipe.rich_build_requires {
            rich_obligations.push(node_from_expr(expr, Some(&substitutes), &mut leaf_cache)?);
        }
        rich_obligations.sort_by(|a, b| {
            a.render()
                .cmp(&b.render())
                .then_with(|| {
                    a.substituted_from
                        .is_empty()
                        .cmp(&b.substituted_from.is_empty())
                })
                .then_with(|| a.substituted_from.cmp(&b.substituted_from))
        });
        obligations.extend(rich_obligations);
        let mut seen = BTreeSet::new();
        obligations.retain(|node| seen.insert(node.render()));

        let mut solver = Solver {
            recipe,
            input_arch: &input.arch,
            providers: &providers,
            providers_by_name: &providers_by_name,
            prefer_rank: &prefer_rank,
            depreffered_rank: &depreffered_rank,
            conflict_groups: &input.hints.conflict_groups,
            candidate_cache: BTreeMap::new(),
            singleton_cache: BTreeMap::new(),
        };
        // Requirements no selected set can satisfy are named
        // without searching them, so they never mask a
        // conflict failure in the remaining requirements.
        let mut unsatisfiable = BTreeSet::new();
        let mut included = Vec::new();
        for obligation in obligations {
            let witnesses = solver.witness_true(&obligation);
            if witnesses.is_empty() {
                included.push(obligation);
            } else {
                for (witness, reason) in witnesses {
                    unsatisfiable.insert(failure_entry(&witness, true, Vec::new(), reason));
                }
            }
        }
        match solver.search(included)? {
            Ok(selected) if unsatisfiable.is_empty() => {
                let mut build_dependencies: Vec<BuildDependency> = selected
                    .iter()
                    .map(|&index| {
                        let provider = &providers[index];
                        BuildDependency {
                            name: provider.name.clone(),
                            evr: provider.evr.clone(),
                            arch: provider.arch.clone(),
                            job: provider.job.clone(),
                        }
                    })
                    .collect();
                build_dependencies.sort();
                build_dependencies.dedup();
                let depends_on: BTreeSet<JobId> = selected
                    .iter()
                    .filter_map(|&index| providers[index].job.clone())
                    .collect();
                expansion.jobs.push(JobSpec {
                    id: recipe.id.clone(),
                    // Job arch is the build arch a worker must
                    // declare; a noarch recipe still builds with
                    // build-arch tools and dependencies. Output
                    // arch stays on the buildinfo below.
                    arch: input.arch.clone(),
                    priority: recipe.priority,
                    depends_on,
                    constraints: recipe.constraints.clone(),
                });
                expansion.buildinfo.insert(
                    recipe.id.clone(),
                    BuildInfo {
                        job: recipe.id.clone(),
                        package: recipe.name.clone(),
                        evr: recipe.evr.clone(),
                        arch: recipe.arch.clone(),
                        build_dependencies,
                    },
                );
            }
            Ok(_) => {
                expansion
                    .unsatisfiable
                    .insert(recipe.id.clone(), unsatisfiable);
            }
            Err(entries) => {
                unsatisfiable.extend(entries);
                expansion
                    .unsatisfiable
                    .insert(recipe.id.clone(), unsatisfiable);
            }
        }
    }
    Ok(expansion)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singleton_candidates_cache_by_rendered_expression() {
        let recipe = RecipePackage {
            id: JobId::new("app").unwrap(),
            name: "app".to_owned(),
            evr: "1.0-1".to_owned(),
            arch: "x86_64".to_owned(),
            priority: 0,
            constraints: Constraints::default(),
            build_requires: Vec::new(),
            rich_build_requires: Vec::new(),
            requires: Vec::new(),
            provides: Vec::new(),
            conflicts: Vec::new(),
            rich_conflicts: Vec::new(),
        };
        let provider = |name: &str| Provider {
            name: name.to_owned(),
            evr: "1.0-1".to_owned(),
            arch: "x86_64".to_owned(),
            job: None,
            provides: Vec::new(),
            conflicts: Vec::new(),
            requires: Vec::new(),
            rich_conflicts: Vec::new(),
        };
        let providers = vec![provider("alpha"), provider("beta")];
        let providers_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let prefer_rank: BTreeMap<&str, usize> = BTreeMap::new();
        let depreffered_rank: BTreeMap<&str, usize> = BTreeMap::new();
        let mut solver = Solver {
            recipe: &recipe,
            input_arch: "x86_64",
            providers: &providers,
            providers_by_name: &providers_by_name,
            prefer_rank: &prefer_rank,
            depreffered_rank: &depreffered_rank,
            conflict_groups: &[],
            candidate_cache: BTreeMap::new(),
            singleton_cache: BTreeMap::new(),
        };
        // A `with` over a `not` names no required leaf, so
        // the pool is every provider; both satisfy it alone.
        let leaf = |name: &str| {
            Rc::new(Node {
                kind: NodeKind::Leaf(CapabilityRef::new(name)),
                substituted_from: BTreeSet::new(),
            })
        };
        let node = Node::composite(
            NodeKind::With(vec![Rc::new(Node {
                kind: NodeKind::Not(leaf("gamma")),
                substituted_from: BTreeSet::new(),
            })]),
            &[],
        );
        assert_eq!(solver.singleton_candidates(&node), vec![0, 1]);
        assert_eq!(
            solver.singleton_cache.get(&node.render()),
            Some(&vec![0, 1]),
            "the pool scan is cached under the rendered expression"
        );
        // A second, separately built expression with the
        // same rendering reuses the cached scan: seed a
        // sentinel no recomputation could produce, so
        // returning it proves the cache lookup, not a
        // rescan landing on the same pool.
        solver
            .singleton_cache
            .insert(node.render(), vec![usize::MAX]);
        let twin = Node::composite(
            NodeKind::With(vec![Rc::new(Node {
                kind: NodeKind::Not(leaf("gamma")),
                substituted_from: BTreeSet::new(),
            })]),
            &[],
        );
        assert_eq!(solver.singleton_candidates(&twin), vec![usize::MAX]);
        assert_eq!(solver.singleton_cache.len(), 1);
    }
}
