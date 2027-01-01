//! Typed declaration surface beyond inputs, dependencies,
//! and outputs: auxiliary-package media and repository
//! layering.
//!
//! A product build can carry source and debug packages
//! beside the main medium. Stock splits that decision
//! across two parsers: the scheduler decides whether the
//! caller supplies the auxiliary packages at all (the
//! medium number it declares, absent when dropped), and
//! the product builder decides where they land (the main
//! medium, a split medium of their own, or nowhere). A
//! [`MediumDeclaration`] carries both halves as one
//! disposition so neither can silently drop: a recipe
//! whose builder would link packages the scheduler never
//! supplies has no disposition and refuses in the backend
//! instead of declaring one.
//!
//! Repository layering is the other scheduler-only
//! declaration: layered repositories offer the build the
//! newest binary version per repository layer, while
//! unordered repositories disable the layering and offer
//! every binary version of every repository. Stock
//! carries it as a pseudo-dependency; here it is a typed
//! field, never a dependency name a caller could mistake
//! for a package.

/// Which auxiliary packages a medium declaration is
/// about. Declaration order is medium order: source
/// before debug, as stock creates the split trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuxiliaryPackages {
    /// Source packages of the declared binaries.
    Source,
    /// Debug packages (debuginfo and debugsource) of the
    /// declared binaries.
    Debug,
}

impl AuxiliaryPackages {
    pub fn name(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Debug => "debug",
        }
    }
}

/// What happens to one class of auxiliary packages: the
/// caller-supply decision and the builder placement as a
/// single value, so an undeclared or contradictory pair
/// cannot be represented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediumDisposition {
    /// The caller does not supply the packages and the
    /// builder links none: stock `drop` stated where the
    /// scheduler reads it.
    Dropped,
    /// The caller supplies the packages and the builder
    /// links none. This is the stock shape when no
    /// disposition is stated (the scheduler declares the
    /// medium, the builder creates no tree for it) and
    /// when a flavor drops what the global value did not:
    /// the supply stands, the placement is nowhere. It is
    /// declared, not silently optimised into
    /// [`Self::Dropped`], so the declaration matches the
    /// scheduler's supply decision exactly.
    SuppliedUnlinked,
    /// The caller supplies the packages and the builder
    /// links them into the main medium: stock `include`.
    Included,
    /// The caller supplies the packages and the builder
    /// links them into a split medium of their own:
    /// stock `split`.
    Split,
}

impl MediumDisposition {
    /// Whether the caller must supply the auxiliary
    /// packages in the build closure.
    pub fn caller_supplies(self) -> bool {
        self != Self::Dropped
    }

    /// Whether the builder links the auxiliary packages
    /// into a medium.
    pub fn links(self) -> bool {
        matches!(self, Self::Included | Self::Split)
    }

    /// Whether the linked packages land in a medium of
    /// their own instead of the main medium.
    pub fn separate_medium(self) -> bool {
        self == Self::Split
    }
}

/// One auxiliary-package medium declaration: the package
/// class and its disposition. A backend with no
/// auxiliary-medium surface declares none; a backend
/// that has one declares every class it judges, so an
/// absent entry never reads as an unstated disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediumDeclaration {
    pub packages: AuxiliaryPackages,
    pub disposition: MediumDisposition,
}

/// How the repositories feeding a build layer: the
/// scheduler's declaration, carried typed instead of as
/// stock's pseudo-dependency.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RepositoryLayering {
    /// Repositories layer in path order; the build is
    /// offered the newest binary version per layer. The
    /// stock default, and the only shape a backend with
    /// no layering surface declares.
    #[default]
    Layered,
    /// Layering is disabled: the build is offered every
    /// binary version of every repository.
    Unordered,
}

/// Validate a declaration's media: each package class at
/// most once, in medium order (source before debug), so
/// two entries can never disagree about one class and
/// the order a caller reads is the order stock creates
/// the split trees.
pub fn validate_media(media: &[MediumDeclaration]) -> Result<(), String> {
    for pair in media.windows(2) {
        if pair[0].packages >= pair[1].packages {
            return Err(format!(
                "declaration media repeat or misorder {} after {}",
                pair[1].packages.name(),
                pair[0].packages.name()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispositions_carry_supply_and_placement() {
        assert_eq!(AuxiliaryPackages::Source.name(), "source");
        assert_eq!(AuxiliaryPackages::Debug.name(), "debug");
        assert!(!MediumDisposition::Dropped.caller_supplies());
        assert!(!MediumDisposition::Dropped.links());
        assert!(MediumDisposition::SuppliedUnlinked.caller_supplies());
        assert!(!MediumDisposition::SuppliedUnlinked.links());
        assert!(MediumDisposition::Included.caller_supplies());
        assert!(MediumDisposition::Included.links());
        assert!(!MediumDisposition::Included.separate_medium());
        assert!(MediumDisposition::Split.caller_supplies());
        assert!(MediumDisposition::Split.links());
        assert!(MediumDisposition::Split.separate_medium());
        assert_eq!(RepositoryLayering::default(), RepositoryLayering::Layered);
    }

    #[test]
    fn media_validate_unique_in_medium_order() {
        let medium = |packages| MediumDeclaration {
            packages,
            disposition: MediumDisposition::Split,
        };
        assert!(validate_media(&[]).is_ok());
        assert!(validate_media(&[medium(AuxiliaryPackages::Debug)]).is_ok());
        assert!(
            validate_media(&[
                medium(AuxiliaryPackages::Source),
                medium(AuxiliaryPackages::Debug),
            ])
            .is_ok()
        );
        assert!(
            validate_media(&[
                medium(AuxiliaryPackages::Source),
                medium(AuxiliaryPackages::Source),
            ])
            .is_err()
        );
        assert!(
            validate_media(&[
                medium(AuxiliaryPackages::Debug),
                medium(AuxiliaryPackages::Source),
            ])
            .is_err()
        );
    }
}
