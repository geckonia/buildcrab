//! Productcompose backend: product composition delegated
//! to `product-composer` in the prepared root over the
//! caller-resolved rpm closure.
//!
//! Narrow core: `name`, `version`, `architectures`,
//! `packagesets`, `content`, `unpack`, `flavors` selected
//! by the request variant, `milestone`, and `iso`
//! including `iso.base` (baseiso), with stock set
//! resolution: a set name defaults to `main`, sets filter
//! by flavor and architecture, and `add`/`sub`/`intersect`
//! resolve recursively over the declared sets. A flavor
//! overrides architectures, name, content, unpack, and
//! iso fields; a declared-but-inapplicable set resolves
//! empty, as stock does. The declared output name
//! follows the flavor name override product-composer
//! stamps on the product directory, where the stock
//! scheduler parser keeps the top-level name. A dotted
//! flavor refuses: the scheduler parser selects it in
//! full while product-composer truncates `--flavor` at
//! the dot, so the declared and built flavors would
//! differ. Effective architectures must be scheduler
//! arch names; another entry can never be scheduled
//! and product-composer would build a tree for it.
//! The product identity keys `edition`, `update`,
//! `product_directory_name`, and
//! `version_from_package` model as composer-delegated:
//! the scheduler parser ignores them, so the declared
//! set does not change, and product-composer applies
//! them with selected-flavor values overriding the
//! global ones only when truthy, as product-composer
//! applies them: an empty or null flavor value
//! inherits the global one. An empty global value
//! refuses instead of falling back to the composer's
//! default. `version_from_package` must already
//! resolve under the first architecture or noarch,
//! where product-composer looks it up in the pool for
//! the first architecture; a package resolved only
//! under a qualified `architecture=` override to
//! another arch does not satisfy that lookup. The
//! scheduler parser does not declare it, so a package
//! outside that set refuses instead of silently
//! widening the closure. The tree keys `repodata`
//! and `installcheck` model the same way: the
//! scheduler parser ignores them, product-composer
//! applies them to the tree it creates, and a
//! selected-flavor value overrides the global one
//! only when truthy, so an empty flavor installcheck
//! list and a null flavor repodata inherit the
//! global values. Every stated value is judged,
//! in an unselected flavor too: a repodata outside
//! `all`/`split` and an installcheck entry other
//! than `ignore_errors` refuse by name, as
//! product-composer validates the whole document
//! before merging the selected flavor and its
//! schema dies on them. The top-level
//! `bcntsynctag` is the scheduler's OBS
//! build-counter sync tag, carried as declared
//! metadata neither parser builds from; a bare
//! tag reads as unset, while an empty tag and a
//! flavor tag refuse, as neither parser applies
//! them. The build options model as
//! composer-delegated the same way: the scheduler
//! parser ignores them except the top-level
//! `OBS_unordered_product_repos` switch, which
//! declares unordered repository layering on the
//! declaration, typed instead of as stock's
//! pseudo-dependency; a flavor-only statement of
//! the switch and a flavor remove of the global
//! switch refuse by name, as the scheduler parser
//! silently drops both.
//! A selected flavor appends its `build_options`
//! to the global list and removes
//! `remove_build_options` from it sequentially, as
//! product-composer merges them; removing an
//! option that is not set, a top-level remove
//! both parsers ignore, a bare global or
//! selected-flavor list product-composer crashes
//! on, and an option outside the composer schema
//! in the global value or any flavor refuse by
//! name. The top-level `scc` product metadata and
//! a packageset `supportstatus` model the same
//! way: the scheduler parser ignores both,
//! product-composer validates the whole document
//! against its schema, carries scc for the product
//! registration, and stamps the support status on
//! the set's packages. An scc outside that schema
//! in the global value or any flavor, a
//! selected-flavor scc product-composer never
//! merges, and a supportstatus outside its
//! l3/l2/acc/unsupported vocabulary (with the
//! optional `=` override prefix) refuse by name.
//! A constrained package spec (`foo >= 1.0`)
//! declares its name with the constraint, as the
//! scheduler parser declares the spec and
//! product-composer selects by it; a constrained
//! `sub`/`intersect` entry the scheduler parser
//! resolves by name alone while product-composer
//! resolves by version refuses by name,
//! where a bare entry and a byte-identical
//! constrained entry resolve the same in both. A
//! stated `product_compose_schema` outside
//! 0.1/0.2 refuses by name, as product-composer's
//! schema dies on it; the schema-0.0 top-level
//! `packages`/`unpack_packages` shape refuses the
//! same way instead of declaring a set the
//! composer never builds. A missing schema or
//! vendor refuses the same way, as the schema
//! requires both, and an empty vendor refuses
//! instead of stamping an empty product vendor.
//! The support-status override file and the
//! updateinfo keys model as composer-delegated:
//! the scheduler parser ignores them,
//! product-composer reads the override file beside
//! the recipe (a selected-flavor value replaces
//! the global one unless it is the default marker,
//! so a flavor null disables a global file) and
//! stamps the updateinfo from and id prefix on
//! the tree, with truthy-only flavor overrides. A
//! non-string value in the global value or any
//! flavor refuses by name, as the schema dies on
//! it; an override path escaping the recipe
//! directory, a null or regex-shaped id prefix
//! its stamping crashes on, and an empty
//! updateinfo from refuse by name. A stated
//! top-level `block_updates_under_embargo`
//! refuses by name: product-composer never reads
//! that key, only the build-options entry blocks
//! embargoed updates, so the stated intent would
//! silently drop. The source and debug medium
//! dispositions declare typed on the declaration,
//! source before debug: the scheduler parser
//! supplies the auxiliary packages unless the
//! global value is drop, product-composer merges a
//! truthy flavor value over it and links include
//! into the main medium, split into a medium of
//! its own, and drop or an unstated value nowhere,
//! so an unstated disposition and a flavor drop
//! over a supplying global value declare
//! supplied-unlinked and a flavor include/split
//! over a global drop refuses by name, as it would
//! link packages the scheduler never supplies. A
//! disposition outside drop/include/split in the
//! global value or any flavor refuses by name, as
//! the composer schema dies on it. Every other
//! top-level or flavor key refuses by name. The `__all__` set refuses when applicable: it names the whole
//! repository, which only the scheduler enumerates.
//! Qualified set references (`set architecture=x
//! flavor=y`, in the stock qualifier order) resolve
//! under the overridden architecture and flavor, as
//! the scheduler parser and product-composer both
//! resolve them; an empty or dotted qualified flavor,
//! a non-scheduler qualified architecture, and a
//! malformed qualifier refuse instead of silently
//! resolving a different set than the one built. Set
//! cycles refuse instead of truncating.
//!
//! A declared `source_date_epoch` arms the reproducible
//! profile: the canonical build environment travels on
//! the closure install steps and the product-composer
//! step (both under the canonical umask), the output
//! pin step, and the milestone writer step, and
//! the writer-owned milestone stamps pin mode 0644 and
//! the epoch mtime, removing any pre-existing stamp
//! first so no ambient mode or symlink target survives
//! the write. Between the composer and the milestone
//! writer the writer-owned output shape pins: every
//! output file, directory, and symlink mtime stamps
//! at the epoch (a tree file hardlinked to the package
//! pool keeps the pool mtime instead of mutating the
//! shared inode), top-level iso/report/checksum files
//! pin mode 0644 and the product directory 0755, and
//! a special file anywhere in the output or a
//! top-level symlink or hardlinked regular file
//! refuses instead of publishing an unmodelled shape. The tree file contents, iso, and
//! report bytes stay product-composer's own: a
//! composer-internal timestamp or ordering inside
//! them (repodata, iso volume and file timestamps,
//! report stamps) the environment and umask do not
//! reach is a gap; the perturbed-rerun gate detects it
//! only when the chosen perturbations trigger it in the
//! compared outputs.
//! An epoch-less plan is the stock shape exactly; no
//! epoch is invented.

use std::collections::BTreeMap;

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, recipe_inside_sources,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::declaration::{
    AuxiliaryPackages, MediumDeclaration, MediumDisposition, RepositoryLayering,
};
use buildcrab_core::install::Step;
use buildcrab_core::runner::{RunAs, StepText};
use serde::Deserialize;

use super::{
    BuildflagContext, BuildflagPolicy, IMAGE_DEPENDENCY_FLAGS, IMAGE_EPOCH_REQUEST_FIELDS,
    other_artifact_spec, package_identity, read_recipe, rpm_install_plan, staged_recipe_dir,
    validate_bare_name, validate_buildflags, validate_distro_settings, validate_image_init,
    validate_image_plan, workdir,
};

/// The productcompose build options judged whole from
/// the `buildflags` distro setting, in config order:
/// stock passes each as `--build-option=<option>`.
fn productcompose_build_options(request: &BuildRequest) -> Result<Vec<String>, BackendError> {
    validate_distro_settings(request, &["buildflags"])?;
    let values: &[String] = request
        .distro()
        .settings()
        .get("buildflags")
        .map_or(&[], Vec::as_slice);
    validate_buildflags(
        values,
        BuildflagPolicy::productcompose(),
        BuildflagContext {
            package: package_identity(request.metadata().package(), request.metadata().disturl()),
            ..Default::default()
        },
    )?;
    Ok(values
        .iter()
        .filter_map(|flag| {
            flag.strip_prefix("productcompose-buildoption:")
                .map(str::to_owned)
        })
        .collect())
}

/// The productcompose backend.
#[derive(Debug, Default)]
pub struct ProductComposeBackend;

impl ProductComposeBackend {
    pub fn new() -> Self {
        Self
    }
}

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

/// Stock recipes write empty lists as a bare key with a
/// null value (`packages:`); that reads as empty.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// A stated key's raw value, null included: absent
/// and null merge differently in product-composer
/// for the override file and the id prefix, so the
/// two shapes stay distinct instead of collapsing
/// into one `None`.
fn present_value<'de, D>(deserializer: D) -> Result<Option<yaml_serde::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(yaml_serde::Value::deserialize(deserializer)?))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductCompose {
    #[serde(default)]
    product_compose_schema: Option<yaml_serde::Value>,
    #[serde(default)]
    vendor: Option<String>,
    name: String,
    #[serde(default)]
    version: Option<yaml_serde::Value>,
    #[serde(default, rename = "product-type")]
    product_type: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    architectures: Vec<String>,
    #[serde(default)]
    content: Option<Vec<String>>,
    #[serde(default)]
    unpack: Option<Vec<String>>,
    #[serde(default)]
    milestone: Option<String>,
    #[serde(default)]
    edition: Option<String>,
    #[serde(default)]
    update: Option<String>,
    #[serde(default)]
    product_directory_name: Option<String>,
    #[serde(default)]
    version_from_package: Option<String>,
    #[serde(default)]
    bcntsynctag: Option<String>,
    #[serde(default)]
    repodata: Option<String>,
    // Judged against the composer disposition
    // vocabulary in the pre-scan, in every flavor too.
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    debug: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    installcheck: Vec<String>,
    #[serde(default)]
    build_options: Option<Vec<String>>,
    #[serde(default)]
    remove_build_options: Option<Vec<String>>,
    // Judged against product-composer's schema in
    // the pre-scan; the value itself is carried
    // product metadata neither parser builds from.
    #[serde(default)]
    scc: Option<yaml_serde::Value>,
    // Judged against product-composer's schema and
    // merge rules in the pre-scan and
    // `parse_productcompose`; the values themselves
    // are composer-delegated.
    #[serde(default, deserialize_with = "present_value")]
    supportstatus_override_from: Option<yaml_serde::Value>,
    #[serde(default, deserialize_with = "present_value")]
    set_updateinfo_from: Option<yaml_serde::Value>,
    #[serde(default, deserialize_with = "present_value")]
    set_updateinfo_id_prefix: Option<yaml_serde::Value>,
    #[serde(default, deserialize_with = "present_value")]
    block_updates_under_embargo: Option<yaml_serde::Value>,
    #[serde(default)]
    iso: Option<Iso>,
    // Flavors stay unparsed until selection: an
    // unselected flavor builds in its own job, so its
    // keys and shapes do not refuse this one, except
    // schema-invalid repodata/installcheck, scc, and
    // build-option values, which the pre-scan judges
    // in every flavor
    // because product-composer validates the whole
    // document before merging the selected flavor.
    #[serde(default, deserialize_with = "null_as_default")]
    flavors: BTreeMap<String, yaml_serde::Value>,
    #[serde(default, deserialize_with = "null_as_default")]
    packagesets: Vec<PackageSet>,
}

/// One flavor's overrides over the global fields. Unknown
/// keys are judged by the pre-scan for the selected
/// flavor only: an unselected flavor builds in its own
/// job, so its unmodelled keys do not refuse this one.
#[derive(Debug, Default, Deserialize)]
struct Flavor {
    #[serde(default)]
    architectures: Option<Vec<String>>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<yaml_serde::Value>,
    #[serde(default, rename = "product-type")]
    product_type: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    content: Option<Vec<String>>,
    #[serde(default)]
    unpack: Option<Vec<String>>,
    #[serde(default)]
    iso: Option<Iso>,
    #[serde(default)]
    edition: Option<String>,
    #[serde(default)]
    update: Option<String>,
    #[serde(default)]
    product_directory_name: Option<String>,
    #[serde(default)]
    version_from_package: Option<String>,
    #[serde(default)]
    repodata: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    debug: Option<String>,
    #[serde(default)]
    installcheck: Option<Vec<String>>,
    #[serde(default)]
    build_options: Option<Vec<String>>,
    #[serde(default)]
    remove_build_options: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present_value")]
    supportstatus_override_from: Option<yaml_serde::Value>,
    #[serde(default, deserialize_with = "present_value")]
    set_updateinfo_from: Option<yaml_serde::Value>,
    #[serde(default, deserialize_with = "present_value")]
    set_updateinfo_id_prefix: Option<yaml_serde::Value>,
    #[serde(default, deserialize_with = "present_value")]
    block_updates_under_embargo: Option<yaml_serde::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Iso {
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    volume_id: Option<String>,
    #[serde(default)]
    tree: Option<String>,
    #[serde(default)]
    base: Option<String>,
    #[serde(default)]
    joliet: Option<bool>,
    #[serde(default)]
    checksums: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageSet {
    #[serde(default)]
    name: Option<String>,
    // Judged against the composer vocabulary in
    // the pre-scan, in every set.
    #[serde(default)]
    supportstatus: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    flavors: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    architectures: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    packages: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    add: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    sub: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    intersect: Vec<String>,
}

impl PackageSet {
    fn name(&self) -> &str {
        self.name.as_deref().unwrap_or("main")
    }

    fn applies(&self, arch: &str, flavor: Option<&str>) -> bool {
        (self.flavors.is_empty()
            || flavor.is_some_and(|flavor| self.flavors.iter().any(|seen| seen == flavor)))
            && (self.architectures.is_empty() || self.architectures.iter().any(|seen| seen == arch))
    }
}

struct ProductRecipe {
    name: String,
    packages: Vec<(String, Option<String>)>,
    flavor: Option<String>,
    milestone: Option<String>,
    baseiso: Option<String>,
    media: Vec<MediumDeclaration>,
    repository_layering: RepositoryLayering,
}

/// Refuse an unmodelled key by its own name instead of
/// as an unknown-field parse error.
fn check_keys(
    mapping: &yaml_serde::Mapping,
    allowed: &[&str],
    what: &str,
) -> Result<(), BackendError> {
    for (key, _) in mapping {
        let Some(key) = key.as_str() else {
            return Err(BackendError::InvalidRecipe(format!(
                "productcompose {what} key is not a string"
            )));
        };
        if !allowed.contains(&key) {
            return Err(unsupported(format!(
                "productcompose {what}{key} is not modelled; refusing"
            )));
        }
    }
    Ok(())
}

/// Keys whose null selected-flavor value
/// product-composer merges instead of refusing:
/// most inherit the global value, while a null
/// support-status override disables a global file.
const NULL_FLAVOR_VALUE_KEYS: &[&str] = &[
    "edition",
    "update",
    "product_directory_name",
    "version_from_package",
    "repodata",
    "source",
    "debug",
    "installcheck",
    "supportstatus_override_from",
    "set_updateinfo_from",
    "set_updateinfo_id_prefix",
    "block_updates_under_embargo",
];

const ISO_KEYS: &[&str] = &[
    "publisher",
    "volume_id",
    "tree",
    "base",
    "joliet",
    "checksums",
];

/// Judge one flavor's tree-key values against
/// product-composer's schema: it validates the whole
/// document before merging the selected flavor, so a
/// schema-invalid repodata or installcheck in an
/// unselected flavor dies for the selected job too,
/// unlike schema-valid unmodelled keys there. A null
/// value is the no-op/inherit shape and passes.
fn check_flavor_tree_keys(flavor: &yaml_serde::Mapping) -> Result<(), BackendError> {
    if let Some(repodata) = flavor.get("repodata")
        && !repodata.is_null()
        && !matches!(repodata.as_str(), Some("all" | "split"))
    {
        return Err(unsupported(match repodata.as_str() {
            Some(repodata) => {
                format!("productcompose repodata {repodata:?} is not modelled; refusing")
            }
            None => "productcompose repodata is not modelled; refusing".into(),
        }));
    }
    if let Some(installcheck) = flavor.get("installcheck")
        && !installcheck.is_null()
    {
        let Some(entries) = installcheck.as_sequence() else {
            return Err(unsupported(
                "productcompose installcheck is not modelled; refusing".into(),
            ));
        };
        for entry in entries {
            if entry.as_str() != Some("ignore_errors") {
                return Err(unsupported(match entry.as_str() {
                    Some(entry) => format!(
                        "productcompose installcheck entry {entry:?} is not \
                         modelled; refusing"
                    ),
                    None => "productcompose installcheck entry is not \
                             modelled; refusing"
                        .into(),
                }));
            }
        }
    }
    Ok(())
}

/// The source/debug medium dispositions against
/// product-composer's schema, which validates the whole
/// document before merging the selected flavor: a
/// disposition outside drop/include/split in the global
/// value or any flavor dies there for the selected job
/// too, while the scheduler parser reads every non-drop
/// value as medium 1 and would declare a supply the
/// composer never builds. A null value is the unstated
/// shape and passes.
fn check_medium_keys(mapping: &yaml_serde::Mapping, what: &str) -> Result<(), BackendError> {
    for key in ["source", "debug"] {
        if let Some(value) = mapping.get(key)
            && !value.is_null()
            && !matches!(value.as_str(), Some("drop" | "include" | "split"))
        {
            return Err(unsupported(match value.as_str() {
                Some(value) => format!(
                    "productcompose {what}{key} {value:?} is not modelled; \
                     refusing"
                ),
                None => format!("productcompose {what}{key} is not modelled; refusing"),
            }));
        }
    }
    Ok(())
}

/// Build options in product-composer's schema. Every
/// stated value is judged against it, in an unselected
/// flavor too, as the schema validates the whole
/// document before merging the selected flavor. The
/// unordered-repos switch is schema-valid here; where
/// it is stated for this job is judged in
/// `parse_productcompose`.
const BUILD_OPTIONS: &[&str] = &[
    "abort_on_empty_updateinfo",
    "add_slsa_provenance",
    "base_skip_packages",
    "block_updates_under_embargo",
    "hide_flavor_in_product_directory_name",
    "ignore_missing_packages",
    "no_product_provides",
    "skip_updateinfos",
    "take_all_available_versions",
    "updateinfo_packages_only",
    "OBS_unordered_product_repos",
    "discard_artifacts",
    "enable_cmssign",
];

fn check_build_option_list(mapping: &yaml_serde::Mapping, key: &str) -> Result<(), BackendError> {
    let Some(value) = mapping.get(key) else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let Some(entries) = value.as_sequence() else {
        return Err(unsupported(format!(
            "productcompose {key} is not modelled; refusing"
        )));
    };
    for entry in entries {
        if !entry
            .as_str()
            .is_some_and(|entry| BUILD_OPTIONS.contains(&entry))
        {
            return Err(unsupported(match entry.as_str() {
                Some(entry) => format!(
                    "productcompose {key} entry {entry:?} is not modelled; \
                     refusing"
                ),
                None => format!("productcompose {key} entry is not modelled; refusing"),
            }));
        }
    }
    Ok(())
}

/// A stated schema version product-composer's
/// schema dies on refuses by name: it accepts only
/// 0.1/0.2, converting a numeric value to its
/// string form first, so the schema-0.0 shape the
/// scheduler parser still compat-reads never
/// declares a set the composer builds.
fn check_schema(mapping: &yaml_serde::Mapping) -> Result<(), BackendError> {
    let Some(value) = mapping.get("product_compose_schema") else {
        return Err(unsupported(
            "productcompose product_compose_schema is required; \
             refusing"
                .into(),
        ));
    };
    let valid = matches!(value.as_str(), Some("0.1" | "0.2"))
        || value
            .as_f64()
            .is_some_and(|schema| schema == 0.1 || schema == 0.2);
    if valid {
        Ok(())
    } else {
        Err(unsupported(
            "productcompose product_compose_schema is not modelled; \
             refusing"
                .into(),
        ))
    }
}

/// The vendor product-composer's schema requires:
/// a missing or null vendor dies there, and an
/// empty one stamps an empty product vendor and
/// cpe, so both refuse by name instead.
fn check_vendor(mapping: &yaml_serde::Mapping) -> Result<(), BackendError> {
    let Some(value) = mapping.get("vendor") else {
        return Err(unsupported(
            "productcompose vendor is required; refusing".into(),
        ));
    };
    let valid = value.as_str().is_some_and(|vendor| {
        !vendor.trim().is_empty()
            && vendor.trim() == vendor
            && vendor.chars().all(|c| !c.is_control())
    });
    if valid {
        Ok(())
    } else {
        Err(unsupported(
            "productcompose vendor is not modelled; refusing".into(),
        ))
    }
}

/// Composer string keys whose stated type the
/// schema judges in the whole document: a
/// non-string, non-null value in the global value
/// or any flavor dies there and refuses by name.
/// The effective value's shape is judged in
/// `parse_productcompose`, where the flavor merge
/// is known.
const COMPOSER_STRING_KEYS: &[&str] = &[
    "supportstatus_override_from",
    "set_updateinfo_from",
    "set_updateinfo_id_prefix",
    "block_updates_under_embargo",
];

fn check_composer_string_keys(
    mapping: &yaml_serde::Mapping,
    what: &str,
) -> Result<(), BackendError> {
    for key in COMPOSER_STRING_KEYS {
        if let Some(value) = mapping.get(key)
            && !value.is_null()
            && value.as_str().is_none()
        {
            return Err(unsupported(format!(
                "productcompose {what}{key} is not modelled; refusing"
            )));
        }
    }
    Ok(())
}

/// The `scc` product metadata against
/// product-composer's schema, which validates the
/// whole document before merging the selected
/// flavor: a schema-invalid scc in an unselected
/// flavor dies for the selected job too. A bare
/// scc reads as unset. Unknown keys and empty
/// stated fields refuse by name instead of
/// silently dropping, as the schema ignores the
/// keys and carries the empty fields.
fn check_scc(value: Option<&yaml_serde::Value>, what: &str) -> Result<(), BackendError> {
    let Some(value) = value else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let Some(scc) = value.as_mapping() else {
        return Err(unsupported(format!(
            "productcompose {what} is not modelled; refusing"
        )));
    };
    check_keys(
        scc,
        &[
            "description",
            "family",
            "product-class",
            "free",
            "predecessors",
            "product-name-prefix",
            "shortname",
            "base_products",
            "root_products",
            "recommended_for",
            "migration_extra_for",
        ],
        &format!("{what} "),
    )?;
    for key in [
        "description",
        "family",
        "product-class",
        "product-name-prefix",
        "shortname",
    ] {
        if let Some(field) = scc.get(key)
            && !field.is_null()
            && !field.as_str().is_some_and(|field| {
                !field.trim().is_empty()
                    && field
                        .chars()
                        .all(|c| !c.is_control() || matches!(c, '\n' | '\t'))
            })
        {
            return Err(unsupported(format!(
                "productcompose {what} {key} is not modelled; refusing"
            )));
        }
    }
    if let Some(free) = scc.get("free")
        && !free.is_null()
        && free.as_bool().is_none()
    {
        return Err(unsupported(format!(
            "productcompose {what} free is not modelled; refusing"
        )));
    }
    for key in [
        "predecessors",
        "base_products",
        "root_products",
        "recommended_for",
        "migration_extra_for",
    ] {
        let Some(entries) = scc.get(key) else {
            continue;
        };
        if entries.is_null() {
            continue;
        }
        let Some(entries) = entries.as_sequence() else {
            return Err(unsupported(format!(
                "productcompose {what} {key} is not modelled; refusing"
            )));
        };
        for entry in entries {
            let Some(entry) = entry.as_mapping() else {
                return Err(unsupported(format!(
                    "productcompose {what} {key} entry is not modelled; \
                     refusing"
                )));
            };
            check_keys(entry, &["cpe", "online"], &format!("{what} {key} "))?;
            if !entry.get("cpe").is_some_and(|cpe| {
                cpe.as_str().is_some_and(|cpe| {
                    !cpe.is_empty() && cpe.chars().all(|c| !c.is_whitespace() && !c.is_control())
                })
            }) {
                return Err(unsupported(format!(
                    "productcompose {what} {key} cpe is not modelled; \
                     refusing"
                )));
            }
            if let Some(online) = entry.get("online")
                && !online.is_null()
                && online.as_bool().is_none()
            {
                return Err(unsupported(format!(
                    "productcompose {what} {key} online is not modelled; \
                     refusing"
                )));
            }
        }
    }
    Ok(())
}

/// A packageset support status against the
/// vocabulary product-composer defines for it,
/// with the optional `=` override prefix: the
/// schema validates every set in the document, so
/// an unmodelled value refuses by name in any set
/// instead of stamping an unmodelled keyword on
/// the tree. A bare value reads as unset.
fn check_supportstatus(set: &yaml_serde::Mapping) -> Result<(), BackendError> {
    let Some(value) = set.get("supportstatus") else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let valid = value.as_str().is_some_and(|status| {
        matches!(
            status.strip_prefix('=').unwrap_or(status),
            "l3" | "l2" | "acc" | "unsupported"
        )
    });
    if valid {
        Ok(())
    } else {
        Err(unsupported(match value.as_str() {
            Some(status) => format!(
                "productcompose packageset supportstatus {status:?} is not \
                 modelled; refusing"
            ),
            None => "productcompose packageset supportstatus is not \
                     modelled; refusing"
                .into(),
        }))
    }
}

fn check_nested_keys(
    mapping: &yaml_serde::Mapping,
    variant: Option<&str>,
) -> Result<(), BackendError> {
    check_keys(
        mapping,
        &[
            "product_compose_schema",
            "vendor",
            "name",
            "version",
            "product-type",
            "summary",
            "architectures",
            "content",
            "unpack",
            "milestone",
            "edition",
            "update",
            "product_directory_name",
            "version_from_package",
            "bcntsynctag",
            "repodata",
            "source",
            "debug",
            "installcheck",
            "build_options",
            "remove_build_options",
            "scc",
            "supportstatus_override_from",
            "set_updateinfo_from",
            "set_updateinfo_id_prefix",
            "block_updates_under_embargo",
            "iso",
            "flavors",
            "packagesets",
        ],
        "",
    )?;
    check_schema(mapping)?;
    check_vendor(mapping)?;
    check_composer_string_keys(mapping, "")?;
    check_medium_keys(mapping, "")?;
    check_scc(mapping.get("scc"), "scc")?;
    if mapping
        .get("flavors")
        .is_some_and(|value| !value.is_null() && !value.is_mapping())
    {
        return Err(unsupported(
            "productcompose flavors is not a mapping; refusing".into(),
        ));
    }
    check_build_option_list(mapping, "build_options")?;
    check_build_option_list(mapping, "remove_build_options")?;
    if mapping
        .get("build_options")
        .is_some_and(|value| value.is_null())
    {
        // A bare global list reads as null in
        // product-composer and its option checks crash
        // on it; refuse instead of reading it as empty.
        // A bare top-level remove list is a no-op in
        // both parsers and passes.
        return Err(unsupported(
            "productcompose build_options is empty; refusing".into(),
        ));
    }
    if let Some(flavors) = mapping
        .get("flavors")
        .and_then(|flavors| flavors.as_mapping())
    {
        for (_, flavor) in flavors {
            if let Some(flavor) = flavor.as_mapping() {
                check_flavor_tree_keys(flavor)?;
                check_build_option_list(flavor, "build_options")?;
                check_build_option_list(flavor, "remove_build_options")?;
                check_composer_string_keys(flavor, "flavor ")?;
                check_medium_keys(flavor, "flavor ")?;
                check_scc(flavor.get("scc"), "flavor scc")?;
            }
        }
    }
    // A bare key reads as an empty list in stock
    // recipes; judged overrides refuse it instead of
    // falling back to the global value or the default
    // set, which is where the scheduler parser and
    // product-composer diverge.
    if mapping.get("content").is_some_and(|value| value.is_null()) {
        return Err(unsupported(
            "productcompose content is empty; refusing".into(),
        ));
    }
    if let Some(iso) = mapping.get("iso").and_then(|iso| iso.as_mapping()) {
        check_keys(iso, ISO_KEYS, "iso ")?;
        if iso.get("checksums").is_some_and(|value| value.is_null()) {
            return Err(unsupported(
                "productcompose iso checksums is empty; refusing".into(),
            ));
        }
    }
    if let Some(variant) = variant
        && let Some(flavor) = mapping
            .get("flavors")
            .and_then(|flavors| flavors.as_mapping())
            .and_then(|flavors| flavors.get(variant))
            .and_then(|flavor| flavor.as_mapping())
    {
        check_keys(
            flavor,
            &[
                "architectures",
                "name",
                "version",
                "product-type",
                "summary",
                "content",
                "unpack",
                "iso",
                "edition",
                "update",
                "product_directory_name",
                "version_from_package",
                "repodata",
                "source",
                "debug",
                "installcheck",
                "build_options",
                "remove_build_options",
                "supportstatus_override_from",
                "set_updateinfo_from",
                "set_updateinfo_id_prefix",
                "block_updates_under_embargo",
            ],
            "flavor ",
        )?;
        for (key, value) in flavor {
            // Null flavor values merge in
            // product-composer for these keys; other
            // flavor keys refuse. check_keys above
            // refused non-string keys; the refusal here
            // keeps that judgement fail-closed if the
            // checks are ever reordered.
            let Some(key) = key.as_str() else {
                return Err(BackendError::InvalidRecipe(
                    "productcompose flavor key is not a string".into(),
                ));
            };
            if value.is_null() && !NULL_FLAVOR_VALUE_KEYS.contains(&key) {
                return Err(unsupported(format!(
                    "productcompose flavor {key} is empty; refusing"
                )));
            }
        }
        if let Some(iso) = flavor.get("iso").and_then(|iso| iso.as_mapping()) {
            check_keys(iso, ISO_KEYS, "iso ")?;
            for (key, value) in iso {
                if value.is_null() {
                    let Some(key) = key.as_str() else {
                        return Err(BackendError::InvalidRecipe(
                            "productcompose iso key is not a string".into(),
                        ));
                    };
                    return Err(unsupported(format!(
                        "productcompose iso {key} is empty; refusing"
                    )));
                }
            }
        }
    }
    if let Some(sets) = mapping
        .get("packagesets")
        .and_then(|sets| sets.as_sequence())
    {
        for set in sets {
            if let Some(set) = set.as_mapping() {
                check_keys(
                    set,
                    &[
                        "name",
                        "supportstatus",
                        "flavors",
                        "architectures",
                        "packages",
                        "add",
                        "sub",
                        "intersect",
                    ],
                    "packageset ",
                )?;
                check_supportstatus(set)?;
                if set.get("name").is_some_and(|value| value.is_null()) {
                    return Err(unsupported(
                        "productcompose packageset name is empty; refusing".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Effective architectures are the stock exclarch list:
/// scheduler arch names are lowercase identifiers, and
/// an entry outside that shape can never be scheduled
/// while product-composer would still build a tree for
/// it beside the valid architectures.
fn validate_architecture(arch: &str) -> Result<(), BackendError> {
    let valid = arch.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && arch
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !arch.contains("__")
        && arch
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(unsupported(format!(
            "productcompose architecture {arch:?} is not a scheduler \
             arch name; refusing"
        )))
    }
}

/// A dotted flavor selects in full in the stock
/// scheduler parser while product-composer truncates
/// `--flavor` at the dot; refuse it at init and at
/// declare/plan instead of building another flavor.
fn check_flavor_variant(variant: Option<&str>) -> Result<(), BackendError> {
    if let Some(variant) = variant
        && variant.contains('.')
    {
        return Err(unsupported(format!(
            "productcompose flavor {variant:?} contains a dot: \
             product-composer truncates --flavor at the dot, \
             refusing"
        )));
    }
    Ok(())
}

/// A qualified reference overrides the architecture
/// and flavor a set resolves under, in the stock
/// qualifier order `architecture=` / `flavor=` /
/// `architecture=` with the last architecture winning:
/// the scheduler parser and product-composer parse the
/// same grammar and propagate the override into nested
/// `add`/`sub`/`intersect` references. An empty
/// `flavor=` diverges between them (the scheduler
/// resolves unflavored, product-composer keeps the
/// current flavor), a dotted or otherwise non-flavor
/// qualified flavor names no selectable flavor, and a
/// qualified architecture outside the scheduler arch
/// names silently drops filtered sets in both; those
/// and any malformed qualifier refuse by name instead
/// of declaring a different set than the one built.
fn parse_reference(
    reference: &str,
    arch: &str,
    flavor: Option<&str>,
) -> Result<(String, String, Option<String>), BackendError> {
    let malformed = || {
        unsupported(format!(
            "productcompose qualified packageset reference {reference:?} is \
             not modelled; refusing"
        ))
    };
    if reference.starts_with(|c: char| c.is_whitespace()) {
        return Err(malformed());
    }
    let mut tokens = reference.split_whitespace();
    let Some(name) = tokens.next() else {
        return Err(malformed());
    };
    if name == "__all__" {
        return Err(unsupported(
            "productcompose __all__ set is not modelled: only the scheduler \
             enumerates the repository; refusing"
                .into(),
        ));
    }
    if name.contains('=') {
        return Err(malformed());
    }
    validate_bare_name("productcompose packageset name", name)?;
    let mut arch = arch.to_owned();
    let mut flavor = flavor.map(str::to_owned);
    // Stock qualifier slots: architecture, flavor,
    // architecture. Anything outside that sequence is
    // not a qualified reference in either parser.
    let mut slot = 0;
    for token in tokens {
        if let Some(value) = token.strip_prefix("architecture=") {
            // Consumes the first architecture slot, or
            // the trailing one after the flavor slot.
            if slot == 0 {
                slot = 1;
            } else if slot <= 2 {
                slot = 3;
            } else {
                return Err(malformed());
            }
            if value.is_empty() {
                return Err(malformed());
            }
            validate_architecture(value)?;
            arch = value.to_owned();
        } else if let Some(value) = token.strip_prefix("flavor=") {
            if slot > 1 {
                return Err(malformed());
            }
            slot = 2;
            if !valid_flavor_name(value) {
                return Err(unsupported(format!(
                    "productcompose qualified packageset flavor {value:?} \
                     is not a flavor name; refusing"
                )));
            }
            flavor = Some(value.to_owned());
        } else {
            return Err(malformed());
        }
    }
    Ok((name.to_owned(), arch, flavor))
}

/// A selectable flavor name: the same shape packageset
/// flavor filters must name.
fn valid_flavor_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Packageset reference-chain bound: resolution recurses
/// per `add`/`sub`/`intersect` hop, so a chain past the
/// bound refuses naming it instead of recursing without
/// limit. Cycles refuse separately, by name.
const MAX_PACKAGESET_DEPTH: usize = 128;

struct Resolver<'a> {
    sets: &'a [PackageSet],
}

/// A resolved package spec with the architecture
/// it resolved under, after any qualified
/// `architecture=` override. The declared set is
/// the name with its constraint; the arch only
/// judges whether a package satisfies the
/// first-architecture `version_from_package` pool
/// lookup, which matches an rpm of the first arch
/// or noarch. Every declared raw spelling is kept
/// because a constrained `sub`/`intersect` entry
/// resolves the same in both parsers only
/// byte-identical, and dedup by name, constraint,
/// and arch must not lose a spelling.
#[derive(Clone)]
struct ResolvedPackage {
    name: String,
    constraint: Option<String>,
    raws: Vec<String>,
    arch: String,
}

impl ResolvedPackage {
    fn shares_raw(&self, other: &Self) -> bool {
        self.raws.iter().any(|raw| other.raws.contains(raw))
    }
}

/// One packageset entry: a bare name, or a
/// constrained spec `name op evr` with the
/// operator `<`, `<=`, `=`, `>=`, or `>` and an
/// `[epoch:]version[-release]` evr, as the
/// scheduler parser declares the spec verbatim
/// and product-composer selects by name, operator,
/// and evr. A shape either parser mangles or dies
/// on refuses by name: whitespace product-composer
/// silently strips, an operator outside that set
/// it misparses, and an evr with a second epoch or
/// release separator it crashes on.
fn parse_package_spec(spec: &str) -> Result<(String, Option<String>), BackendError> {
    let malformed = || {
        unsupported(format!(
            "productcompose package spec {spec:?} is not modelled; refusing"
        ))
    };
    if spec.trim() != spec || spec.chars().any(|c| c.is_control()) {
        return Err(malformed());
    }
    let Some(index) = spec.find(['<', '>', '=']) else {
        validate_bare_name("productcompose package", spec)?;
        return Ok((spec.to_owned(), None));
    };
    let name = spec[..index].strip_suffix(' ').unwrap_or(&spec[..index]);
    if validate_bare_name("productcompose package", name).is_err() {
        return Err(malformed());
    }
    let rest = &spec[index..];
    let (operator, evr) =
        if let Some(evr) = rest.strip_prefix("<=").or_else(|| rest.strip_prefix(">=")) {
            (&rest[..2], evr)
        } else {
            (&rest[..1], &rest[1..])
        };
    let evr = evr.strip_prefix(' ').unwrap_or(evr);
    let (epoch, version_release) = match evr.split_once(':') {
        Some((epoch, rest)) => (Some(epoch), rest),
        None => (None, evr),
    };
    let (version, release) = match version_release.split_once('-') {
        Some((version, release)) => (version, Some(release)),
        None => (version_release, None),
    };
    let valid_evr = !evr.is_empty()
        && evr.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '^' | ':' | '-')
        })
        && epoch.is_none_or(|epoch| !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()))
        && version
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && !version.contains([':', '-'])
        && release.is_none_or(|release| {
            release
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
                && !release.contains([':', '-'])
        });
    if !valid_evr {
        return Err(malformed());
    }
    Ok((name.to_owned(), Some(format!("{operator} {evr}"))))
}

impl Resolver<'_> {
    fn resolve(
        &self,
        name: &str,
        arch: &str,
        flavor: Option<&str>,
        stack: &mut Vec<(String, String, Option<String>)>,
    ) -> Result<Vec<ResolvedPackage>, BackendError> {
        let (name, arch, flavor) = parse_reference(name, arch, flavor)?;
        let (name, arch, flavor) = (name.as_str(), arch.as_str(), flavor.as_deref());
        // A cycle is per name/architecture/flavor, as
        // stock caches it: referencing the same set
        // under a qualified architecture or flavor is
        // a different resolution, not a cycle.
        let key = (name.to_owned(), arch.to_owned(), flavor.map(str::to_owned));
        if stack.len() >= MAX_PACKAGESET_DEPTH {
            return Err(unsupported(format!(
                "productcompose packageset chain is over the \
                 {MAX_PACKAGESET_DEPTH} depth bound; refusing"
            )));
        }
        if stack.contains(&key) {
            return Err(unsupported(format!(
                "productcompose packageset cycle through {name:?}; refusing"
            )));
        }
        let mut applicable = self
            .sets
            .iter()
            .filter(|set| set.name() == name && set.applies(arch, flavor));
        let Some(set) = applicable.next() else {
            // Declared but filtered out for this flavor or
            // architecture resolves empty, as stock does;
            // a name declared nowhere refuses.
            if self.sets.iter().any(|set| set.name() == name) {
                return Ok(Vec::new());
            }
            return Err(unsupported(format!(
                "productcompose packageset {name:?} is not declared; refusing"
            )));
        };
        if applicable.next().is_some() {
            return Err(BackendError::InvalidRecipe(format!(
                "productcompose packageset {name:?} repeats for arch {arch}"
            )));
        }
        stack.push(key);
        let resolved = self.resolve_set(set, arch, flavor, stack);
        stack.pop();
        resolved
    }

    fn resolve_set(
        &self,
        set: &PackageSet,
        arch: &str,
        flavor: Option<&str>,
        stack: &mut Vec<(String, String, Option<String>)>,
    ) -> Result<Vec<ResolvedPackage>, BackendError> {
        // Dedup by name, constraint, and resolved arch
        // together: the same package resolving under
        // two arches keeps both, so a first-arch
        // resolution beside a qualified other-arch one
        // still counts.
        let mut packages: Vec<ResolvedPackage> = Vec::new();
        fn push(packages: &mut Vec<ResolvedPackage>, package: ResolvedPackage) {
            if let Some(seen) = packages.iter_mut().find(|seen| {
                seen.name == package.name
                    && seen.constraint == package.constraint
                    && seen.arch == package.arch
            }) {
                for raw in package.raws {
                    if !seen.raws.contains(&raw) {
                        seen.raws.push(raw);
                    }
                }
            } else {
                packages.push(package);
            }
        }
        for package in &set.packages {
            if package == "__all__" {
                return Err(unsupported(
                    "productcompose __all__ set is not modelled: only the \
                     scheduler enumerates the repository; refusing"
                        .into(),
                ));
            }
            let (name, constraint) = parse_package_spec(package)?;
            push(
                &mut packages,
                ResolvedPackage {
                    name,
                    constraint,
                    raws: vec![package.clone()],
                    arch: arch.to_owned(),
                },
            );
        }
        for added in &set.add {
            for package in self.resolve(added, arch, flavor, stack)? {
                push(&mut packages, package);
            }
        }
        for subtracted in &set.sub {
            let removed = self.resolve(subtracted, arch, flavor, stack)?;
            // A bare sub entry removes the name and a
            // byte-identical constrained entry removes
            // the spec in both parsers. Any other
            // constrained sub entry for a present name
            // resolves by name alone in the scheduler
            // parser, which keeps the entry, while
            // product-composer resolves it by version;
            // refuse it by name.
            let mut kept: Vec<ResolvedPackage> = Vec::new();
            for package in packages {
                let same: Vec<&ResolvedPackage> = removed
                    .iter()
                    .filter(|seen| seen.name == package.name)
                    .collect();
                if same
                    .iter()
                    .any(|seen| seen.constraint.is_none() || seen.shares_raw(&package))
                {
                    continue;
                }
                if let Some(seen) = same.first() {
                    return Err(unsupported(format!(
                        "productcompose packageset sub entry {:?} is not \
                         modelled; refusing",
                        seen.raws[0]
                    )));
                }
                kept.push(package);
            }
            packages = kept;
        }
        for intersected in &set.intersect {
            let kept_set = self.resolve(intersected, arch, flavor, stack)?;
            // A bare intersect entry and a byte-identical
            // constrained entry keep the spec unchanged
            // in both parsers. Any other constrained
            // intersect entry for a present name keeps
            // the entry as stated in the scheduler
            // parser while product-composer resolves it
            // by version; refuse it by name.
            let mut kept: Vec<ResolvedPackage> = Vec::new();
            for package in packages {
                let same: Vec<&ResolvedPackage> = kept_set
                    .iter()
                    .filter(|seen| seen.name == package.name)
                    .collect();
                if same.is_empty() {
                    continue;
                }
                if let Some(seen) = same
                    .iter()
                    .find(|seen| seen.constraint.is_some() && !seen.shares_raw(&package))
                {
                    return Err(unsupported(format!(
                        "productcompose packageset intersect entry {:?} is \
                         not modelled; refusing",
                        seen.raws[0]
                    )));
                }
                // A kept package also resolved under the
                // intersected reference's arch, so that
                // resolution counts beside its own
                // without changing the declared spec.
                for seen in &same {
                    let mut resolved = package.clone();
                    resolved.arch = seen.arch.clone();
                    push(&mut kept, resolved);
                }
                push(&mut kept, package);
            }
            packages = kept;
        }
        Ok(packages)
    }
}

fn merged_iso(global: Option<&Iso>, flavor: Option<&Iso>) -> Iso {
    let pick = |global: &Option<String>, flavor: &Option<String>| {
        flavor.clone().or_else(|| global.clone())
    };
    let (global, flavor) = (
        global.cloned().unwrap_or_default(),
        flavor.cloned().unwrap_or_default(),
    );
    Iso {
        publisher: pick(&global.publisher, &flavor.publisher),
        volume_id: pick(&global.volume_id, &flavor.volume_id),
        tree: pick(&global.tree, &flavor.tree),
        base: pick(&global.base, &flavor.base),
        joliet: flavor.joliet.or(global.joliet),
        checksums: flavor.checksums.or(global.checksums),
    }
}

fn validate_iso(iso: &Iso) -> Result<(), BackendError> {
    for (what, value) in [("publisher", &iso.publisher), ("volume_id", &iso.volume_id)] {
        if let Some(value) = value
            && (value.is_empty() || value.chars().any(|c| c.is_control()))
        {
            return Err(BackendError::InvalidRecipe(format!(
                "productcompose iso {what} is not a plain string"
            )));
        }
    }
    if let Some(tree) = &iso.tree
        && tree != "drop"
    {
        return Err(unsupported(
            "productcompose iso tree is modelled only as drop; refusing".into(),
        ));
    }
    if let Some(checksums) = &iso.checksums {
        let mut seen: Vec<&str> = Vec::new();
        for checksum in checksums {
            if !matches!(checksum.as_str(), "sha256" | "sha512")
                || seen.contains(&checksum.as_str())
            {
                return Err(unsupported(format!(
                    "productcompose iso checksums entry {checksum:?} is not \
                     modelled; refusing"
                )));
            }
            seen.push(checksum);
        }
    }
    if let Some(base) = &iso.base {
        validate_bare_name("productcompose iso base", base)?;
    }
    Ok(())
}

/// A composer key the selected flavor overrides
/// only when truthy: a null or empty flavor value
/// inherits the global one.
fn effective_truthy<'a>(
    global: Option<&'a yaml_serde::Value>,
    flavor: Option<&'a yaml_serde::Value>,
) -> Option<&'a yaml_serde::Value> {
    match flavor {
        Some(value) if value.as_str().is_some_and(|value| !value.is_empty()) => Some(value),
        _ => global,
    }
}

/// One auxiliary medium's declared disposition from the
/// global and selected-flavor values. The scheduler
/// parser reads only the global value: it supplies the
/// packages unless that value is drop. Product-composer
/// merges a truthy flavor value over the global one and
/// links include into the main medium, split into a
/// medium of its own, and drop or an unstated value
/// nowhere. The declaration carries both halves: a
/// flavor include/split over a global drop would link
/// packages the scheduler never supplies and refuses by
/// name, while a flavor drop over a global value that
/// supplies declares supplied-unlinked, as stock does.
/// Every stated value was already judged against the
/// composer vocabulary in the pre-scan.
fn medium_disposition(
    key: &str,
    global: Option<&String>,
    flavor: Option<&String>,
) -> Result<MediumDisposition, BackendError> {
    let effective = flavor.or(global).map(String::as_str);
    match (global.map(String::as_str), effective) {
        (Some("drop"), Some("include" | "split")) => Err(unsupported(format!(
            "productcompose flavor {key} is modelled only when the \
             global {key} supplies it; refusing"
        ))),
        (Some("drop"), _) => Ok(MediumDisposition::Dropped),
        (_, Some("include")) => Ok(MediumDisposition::Included),
        (_, Some("split")) => Ok(MediumDisposition::Split),
        _ => Ok(MediumDisposition::SuppliedUnlinked),
    }
}

fn parse_productcompose(
    text: &str,
    arch: &str,
    variant: Option<&str>,
) -> Result<ProductRecipe, BackendError> {
    super::judge_yaml_bounds(text, "productcompose YAML")?;
    let value: yaml_serde::Value = yaml_serde::from_str(text)
        .map_err(|error| BackendError::InvalidRecipe(format!("productcompose YAML: {error}")))?;
    let Some(mapping) = value.as_mapping() else {
        return Err(BackendError::InvalidRecipe(
            "productcompose recipe is not a mapping".into(),
        ));
    };
    check_nested_keys(mapping, variant)?;
    let parsed: ProductCompose = yaml_serde::from_value(value)
        .map_err(|error| BackendError::InvalidRecipe(format!("productcompose YAML: {error}")))?;
    let _ = (
        &parsed.product_compose_schema,
        &parsed.scc,
        &parsed.vendor,
        &parsed.version,
        &parsed.product_type,
        &parsed.summary,
    );
    validate_bare_name("productcompose name", &parsed.name)?;

    let flavor: Option<Flavor> = match variant {
        Some(variant) => {
            check_flavor_variant(Some(variant))?;
            let value = parsed.flavors.get(variant).ok_or_else(|| {
                unsupported(format!(
                    "productcompose flavor {variant:?} is not declared; refusing"
                ))
            })?;
            if !value.is_mapping() {
                return Err(unsupported(format!(
                    "productcompose flavor {variant:?} is not a mapping; \
                     refusing"
                )));
            }
            Some(yaml_serde::from_value(value.clone()).map_err(|error| {
                BackendError::InvalidRecipe(format!("productcompose YAML: {error}"))
            })?)
        }
        None => None,
    };
    if parsed
        .content
        .as_ref()
        .is_some_and(|content| content.is_empty())
    {
        return Err(unsupported(
            "productcompose content is empty; refusing".into(),
        ));
    }
    for iso in [
        parsed.iso.as_ref(),
        flavor.as_ref().and_then(|flavor| flavor.iso.as_ref()),
    ]
    .into_iter()
    .flatten()
    {
        if iso
            .checksums
            .as_ref()
            .is_some_and(|checksums| checksums.is_empty())
        {
            return Err(unsupported(
                "productcompose iso checksums is empty; refusing".into(),
            ));
        }
    }
    if let Some(flavor) = &flavor {
        let _ = (&flavor.version, &flavor.product_type, &flavor.summary);
        // An empty flavor list overrides in the scheduler
        // parser and does not override in product-composer;
        // refuse the ambiguous shape by name.
        for (what, list) in [
            ("architectures", &flavor.architectures),
            ("content", &flavor.content),
            ("unpack", &flavor.unpack),
        ] {
            if list.as_ref().is_some_and(|list| list.is_empty()) {
                return Err(unsupported(format!(
                    "productcompose flavor {what} is empty; refusing"
                )));
            }
        }
    }

    let architectures = flavor
        .as_ref()
        .and_then(|flavor| flavor.architectures.clone())
        .unwrap_or_else(|| parsed.architectures.clone());
    for seen in &architectures {
        validate_architecture(seen)?;
    }
    if !architectures.iter().any(|seen| seen == arch) {
        return Err(unsupported(format!(
            "productcompose architectures {architectures:?} do not name \
             target arch {arch}; refusing"
        )));
    }
    let name = flavor
        .as_ref()
        .and_then(|flavor| flavor.name.clone())
        .unwrap_or_else(|| parsed.name.clone());
    validate_bare_name("productcompose name", &name)?;
    if let Some(milestone) = &parsed.milestone {
        validate_bare_name("productcompose milestone", milestone)?;
    }
    // Product identity keys are composer-delegated: the
    // scheduler parser ignores them and the selected
    // flavor's value overrides the global one in
    // product-composer only when truthy, so an empty
    // or null flavor value inherits the global one.
    // Only the effective value is judged, as with the
    // merged iso fields; an empty global value refuses
    // instead of falling back to the composer's
    // default.
    let identity = |global: &Option<String>, flavor: Option<&Option<String>>| match flavor
        .and_then(|value| value.clone())
    {
        Some(value) if !value.is_empty() => Some(value),
        _ => global.clone(),
    };
    let edition = identity(
        &parsed.edition,
        flavor.as_ref().map(|flavor| &flavor.edition),
    );
    let update = identity(&parsed.update, flavor.as_ref().map(|flavor| &flavor.update));
    let product_directory_name = identity(
        &parsed.product_directory_name,
        flavor.as_ref().map(|flavor| &flavor.product_directory_name),
    );
    let version_from_package = identity(
        &parsed.version_from_package,
        flavor.as_ref().map(|flavor| &flavor.version_from_package),
    );
    for (what, value) in [
        ("productcompose edition", &edition),
        ("productcompose update", &update),
        (
            "productcompose product_directory_name",
            &product_directory_name,
        ),
        ("productcompose version_from_package", &version_from_package),
    ] {
        if let Some(value) = value {
            validate_bare_name(what, value)?;
        }
    }
    let _ = (&edition, &update, &product_directory_name);
    // Tree keys are composer-delegated the same way:
    // the scheduler parser ignores repodata and
    // installcheck, and product-composer applies the
    // selected flavor's value only when truthy, so an
    // empty flavor installcheck list and a null flavor
    // repodata inherit the global values. Each stated
    // value is judged, not only the effective one:
    // product-composer's schema dies on a repodata
    // outside all/split (empty included) and on an
    // installcheck entry other than ignore_errors,
    // in the global value even when a valid flavor
    // value overrides it; every flavor's values,
    // unselected included, are judged in the
    // pre-scan.
    for repodata in [
        parsed.repodata.as_ref(),
        flavor.as_ref().and_then(|flavor| flavor.repodata.as_ref()),
    ]
    .into_iter()
    .flatten()
    {
        if !matches!(repodata.as_str(), "all" | "split") {
            return Err(unsupported(format!(
                "productcompose repodata {repodata:?} is not modelled; refusing"
            )));
        }
    }
    for installcheck in [
        Some(&parsed.installcheck),
        flavor
            .as_ref()
            .and_then(|flavor| flavor.installcheck.as_ref()),
    ]
    .into_iter()
    .flatten()
    {
        for entry in installcheck {
            if entry != "ignore_errors" {
                return Err(unsupported(format!(
                    "productcompose installcheck entry {entry:?} is not \
                     modelled; refusing"
                )));
            }
        }
    }
    // The build-counter sync tag is scheduler
    // metadata: the scheduler parser carries the
    // top-level value and product-composer builds
    // nothing from it, so the declared set does not
    // change. A bare tag reads as unset in both
    // parsers; an empty tag refuses instead of
    // silently reading as unset, as the scheduler
    // parser treats it.
    if let Some(bcntsynctag) = &parsed.bcntsynctag {
        validate_bare_name("productcompose bcntsynctag", bcntsynctag)?;
    }
    // Build options are composer-delegated: the
    // scheduler parser ignores them except the
    // top-level unordered-repos switch, which declares
    // unordered repository layering (stock carries it as
    // a pseudo-dependency; the declaration carries it
    // typed) and product-composer never consumes. A
    // flavor-only statement of the switch refuses, as
    // the scheduler parser silently drops it, and so
    // does a flavor remove of the global switch, as the
    // scheduler declaration stands and the stated
    // ordered intent would silently not happen; a flavor
    // restating the global switch declares the same
    // layering. The selected flavor appends its options
    // to the global list and removes its remove list
    // from the result sequentially, as product-composer
    // merges them; removing an option that is not set
    // crashes there and refuses here. A top-level remove
    // list is ignored by both parsers, so its entries
    // refuse instead of silently dropping; a bare or
    // empty one is a no-op and passes. Every stated
    // entry was already judged against the composer
    // schema in the pre-scan, unselected flavors
    // included.
    let mut build_options: Vec<&str> = Vec::new();
    let mut repository_layering = RepositoryLayering::Layered;
    for option in parsed.build_options.iter().flatten() {
        if option == "OBS_unordered_product_repos" {
            repository_layering = RepositoryLayering::Unordered;
        }
        build_options.push(option);
    }
    if let Some(remove) = &parsed.remove_build_options
        && !remove.is_empty()
    {
        return Err(unsupported(
            "productcompose remove_build_options is modelled only in a \
             flavor; refusing"
                .into(),
        ));
    }
    if let Some(flavor) = &flavor {
        for option in flavor.build_options.iter().flatten() {
            if option == "OBS_unordered_product_repos"
                && repository_layering == RepositoryLayering::Layered
            {
                return Err(unsupported(
                    "productcompose flavor build_options entry \
                     \"OBS_unordered_product_repos\" is modelled only \
                     globally; refusing"
                        .into(),
                ));
            }
            build_options.push(option);
        }
        for option in flavor.remove_build_options.iter().flatten() {
            if option == "OBS_unordered_product_repos" {
                return Err(unsupported(
                    "productcompose flavor remove_build_options entry \
                     \"OBS_unordered_product_repos\" is not modelled; \
                     refusing"
                        .into(),
                ));
            }
            let Some(index) = build_options.iter().position(|seen| seen == option) else {
                return Err(unsupported(format!(
                    "productcompose flavor remove_build_options entry \
                     {option:?} is not set; refusing"
                )));
            };
            build_options.remove(index);
        }
    }
    let _ = &build_options;
    // The override file and updateinfo keys are
    // composer-delegated: the scheduler parser
    // ignores them and product-composer applies
    // them to the tree it creates, so the declared
    // set does not change. The updateinfo keys and
    // the embargo key merge truthy-only from the
    // selected flavor; the override file merges on
    // any non-default flavor value, so a flavor
    // null disables a global file while the default
    // marker inherits it. Only the effective value
    // is judged, as with the identity keys; every
    // stated type was already judged against the
    // composer schema in the pre-scan, unselected
    // flavors included.
    let override_from = match flavor
        .as_ref()
        .and_then(|flavor| flavor.supportstatus_override_from.as_ref())
    {
        Some(value) if value.as_str() != Some("___DEFAULT___") => Some(value),
        _ => parsed.supportstatus_override_from.as_ref(),
    };
    if let Some(path) = override_from.and_then(|value| value.as_str())
        && !path.is_empty()
        && path != "___DEFAULT___"
        && !path.split('/').all(|component| {
            !component.is_empty()
                && component != "."
                && component != ".."
                && component
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        })
    {
        return Err(unsupported(format!(
            "productcompose supportstatus_override_from {path:?} is not \
             modelled; refusing"
        )));
    }
    let updateinfo_from = effective_truthy(
        parsed.set_updateinfo_from.as_ref(),
        flavor
            .as_ref()
            .and_then(|flavor| flavor.set_updateinfo_from.as_ref()),
    );
    if let Some(from) = updateinfo_from.and_then(|value| value.as_str())
        && (from.trim().is_empty() || from.trim() != from || from.chars().any(|c| c.is_control()))
    {
        return Err(unsupported(
            "productcompose set_updateinfo_from is not modelled; \
             refusing"
                .into(),
        ));
    }
    let updateinfo_prefix = effective_truthy(
        parsed.set_updateinfo_id_prefix.as_ref(),
        flavor
            .as_ref()
            .and_then(|flavor| flavor.set_updateinfo_id_prefix.as_ref()),
    );
    // A null prefix crashes the composer's
    // updateinfo stamping, which measures its
    // length, and a regex-shaped prefix is applied
    // as a pattern there instead of as the literal
    // prefix it names; both refuse by name. An
    // absent or empty prefix is the no-op shape.
    if updateinfo_prefix.is_some_and(|value| value.is_null())
        || updateinfo_prefix
            .and_then(|value| value.as_str())
            .is_some_and(|prefix| {
                !prefix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            })
    {
        return Err(unsupported(
            "productcompose set_updateinfo_id_prefix is not modelled; \
             refusing"
                .into(),
        ));
    }
    // The top-level embargo key is never read: only
    // the build_options entry blocks embargoed
    // updates, so a stated value would silently
    // drop the embargo intent and refuses by name.
    // A null or empty value is the no-op shape.
    let embargo = effective_truthy(
        parsed.block_updates_under_embargo.as_ref(),
        flavor
            .as_ref()
            .and_then(|flavor| flavor.block_updates_under_embargo.as_ref()),
    );
    if embargo
        .and_then(|value| value.as_str())
        .is_some_and(|value| !value.is_empty())
    {
        return Err(unsupported(
            "productcompose block_updates_under_embargo is modelled \
             only as a build_options entry; refusing"
                .into(),
        ));
    }
    let media = vec![
        MediumDeclaration {
            packages: AuxiliaryPackages::Source,
            disposition: medium_disposition(
                "source",
                parsed.source.as_ref(),
                flavor.as_ref().and_then(|flavor| flavor.source.as_ref()),
            )?,
        },
        MediumDeclaration {
            packages: AuxiliaryPackages::Debug,
            disposition: medium_disposition(
                "debug",
                parsed.debug.as_ref(),
                flavor.as_ref().and_then(|flavor| flavor.debug.as_ref()),
            )?,
        },
    ];
    let iso = merged_iso(
        parsed.iso.as_ref(),
        flavor.as_ref().and_then(|flavor| flavor.iso.as_ref()),
    );
    validate_iso(&iso)?;
    let _ = (&iso.publisher, &iso.volume_id, &iso.tree, &iso.joliet);

    for set in &parsed.packagesets {
        let _ = &set.supportstatus;
        validate_bare_name("productcompose packageset name", set.name())?;
        for seen in &set.architectures {
            validate_architecture(seen)?;
        }
        for seen in &set.flavors {
            if !valid_flavor_name(seen) {
                return Err(unsupported(format!(
                    "productcompose packageset flavor filter {seen:?} \
                     is not a flavor name; refusing"
                )));
            }
        }
    }

    // Entry points: flavor content/unpack override the
    // global lists; content defaults to the main set.
    let (content, content_defaulted) = match flavor
        .as_ref()
        .and_then(|flavor| flavor.content.clone())
        .or_else(|| parsed.content.clone())
    {
        Some(content) => (content, false),
        None => (vec!["main".to_owned()], true),
    };
    let unpack = flavor
        .as_ref()
        .and_then(|flavor| flavor.unpack.clone())
        .or_else(|| parsed.unpack.clone())
        .unwrap_or_default();
    let resolver = Resolver {
        sets: &parsed.packagesets,
    };
    let mut packages: Vec<(String, Option<String>)> = Vec::new();
    let mut first_arch_packages: Vec<String> = Vec::new();
    // Stock collects the declared set over every listed
    // architecture; the medium carries all of them.
    for (index, seen_arch) in architectures.iter().enumerate() {
        for entry in content.iter().chain(unpack.iter()) {
            if content_defaulted
                && entry == "main"
                && !parsed.packagesets.iter().any(|set| set.name() == "main")
            {
                continue;
            }
            for package in resolver.resolve(entry, seen_arch, variant, &mut Vec::new())? {
                // Only a resolution under the first arch
                // or noarch satisfies the composer's
                // first-architecture pool lookup; a
                // qualified architecture= override to
                // another arch resolving in this first
                // iteration does not.
                if index == 0
                    && (package.arch == architectures[0] || package.arch == "noarch")
                    && !first_arch_packages.contains(&package.name)
                {
                    first_arch_packages.push(package.name.clone());
                }
                let declared = (package.name, package.constraint);
                if !packages.contains(&declared) {
                    packages.push(declared);
                }
            }
        }
    }
    if packages.is_empty() && iso.base.is_none() {
        return Err(BackendError::InvalidRecipe(
            "productcompose recipe declares no packages".into(),
        ));
    }
    // The base image arrives as the baseiso-<name>
    // package in the closure, as stock declares it.
    if let Some(base) = &iso.base {
        let dependency = (format!("baseiso-{base}"), None);
        if !packages.contains(&dependency) {
            packages.push(dependency);
        }
    }
    // product-composer looks version_from_package up in
    // the pool for the first architecture, matching an
    // rpm of that arch or noarch, and dies without it;
    // the scheduler parser does not declare it, so
    // refuse a package the first-arch set does not
    // already carry instead of widening the closure.
    if let Some(package) = &version_from_package
        && !first_arch_packages.contains(package)
        && !iso
            .base
            .as_ref()
            .is_some_and(|base| package == &format!("baseiso-{base}"))
    {
        return Err(unsupported(format!(
            "productcompose version_from_package {package:?} is not in the \
             resolved packages for {}; refusing",
            architectures[0]
        )));
    }
    Ok(ProductRecipe {
        name,
        packages,
        flavor: variant.map(str::to_owned),
        milestone: parsed.milestone.clone(),
        baseiso: iso.base.clone(),
        media,
        repository_layering,
    })
}

/// The productcompose reproducible profile environment
/// for the composer and milestone writer steps, when an
/// epoch is declared. Without a declared epoch the map
/// is empty and no profile is invented.
fn reproducible_step_env(
    request: &BuildRequest,
) -> Result<std::collections::BTreeMap<String, StepText>, BackendError> {
    match request.source_date_epoch() {
        Some(epoch) => Ok(
            buildcrab_core::reproducible::productcompose_profile_environment(epoch)
                .map_err(|error| BackendError::Unsupported(error.to_string()))?
                .into_iter()
                .map(|(key, value)| (key, value.into()))
                .collect(),
        ),
        None => Ok(std::collections::BTreeMap::new()),
    }
}

/// The output pin script under a declared epoch, run
/// after the composer and before the milestone writer:
/// the writer-owned output shape pins instead of
/// publishing ambient wall time and modes. Every file,
/// directory, and symlink mtime in the output stamps
/// at the epoch, except a tree file hardlinked to the
/// package pool (`-links +1`), whose mtime is the
/// shared inode's and stays the pool's instead of
/// mutating an input; top-level regular files
/// (iso, report, checksums) pin mode 0644 and
/// top-level directories (the product tree) 0755,
/// while tree file modes stay the composer's under
/// the canonical umask. A special file anywhere in
/// the output, a top-level symlink or hardlinked
/// regular file (its mode pin would mutate the shared
/// inode and its mtime pin skips hardlinks), or an
/// empty output refuses instead of publishing an
/// unmodelled shape.
/// The tree file contents, iso, and report bytes stay
/// product-composer's own. GNU touch takes @epoch; BSD
/// touch takes the ISO form BSD date derives,
/// roundtrip-checked so a GNU date cannot pin a wrong
/// time, as the milestone writer spells it. Values
/// travel as positional parameters, never interpolated.
const OUTPUT_PIN_SCRIPT: &str = "set -eu; \
    fail() { echo \"productcompose output-pin: $1\" >&2; exit 1; }; \
    dir=$1; epoch=$2; \
    test -d \"$dir\" || fail \"output directory $dir is missing\"; \
    stamp_tmp=$(mktemp) || fail 'cannot create a temporary file'; \
    if touch -d @\"$epoch\" \"$stamp_tmp\" 2>/dev/null; then stamp=@$epoch; \
    else iso=$(date -u -r \"$epoch\" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) \
    && test \"$(date -u -j -f %Y-%m-%dT%H:%M:%SZ \"$iso\" +%s 2>/dev/null)\" \
    = \"$epoch\" && stamp=$iso \
    || { rm -f \"$stamp_tmp\"; fail 'cannot derive the epoch stamp'; }; fi; \
    rm -f \"$stamp_tmp\"; \
    special=$(find \"$dir\" ! -type f ! -type d ! -type l -print) \
    || fail \"cannot walk productcompose output $dir\"; \
    test -z \"$special\" \
    || fail \"productcompose output carries a special file; refusing\"; \
    found=0; \
    for file in \"$dir\"/* \"$dir\"/.[!.]* \"$dir\"/..?*; do \
    test -e \"$file\" || test -L \"$file\" || continue; \
    if test -L \"$file\"; then \
    fail \"productcompose output $file is a symlink; refusing\"; fi; \
    if test -d \"$file\"; then continue; fi; \
    test -f \"$file\" \
    || fail \"productcompose output $file is not a regular file or directory; refusing\"; \
    test -z \"$(find \"$file\" -maxdepth 0 -links +1 -print)\" \
    || fail \"productcompose output $file is hardlinked; refusing to pin the shared inode\"; done; \
    for file in \"$dir\"/* \"$dir\"/.[!.]* \"$dir\"/..?*; do \
    test -e \"$file\" || test -L \"$file\" || continue; \
    if test -d \"$file\"; then \
    chmod 0755 \"$file\" || fail \"cannot pin mode of $file\"; \
    else chmod 0644 \"$file\" || fail \"cannot pin mode of $file\"; fi; \
    found=$((found + 1)); done; \
    test \"$found\" -gt 0 || fail \"no productcompose output in $dir\"; \
    find \"$dir\" -type f -links 1 -exec touch -d \"$stamp\" -- {} + \
    || fail 'cannot pin productcompose output file mtimes'; \
    find \"$dir\" -type d -exec touch -d \"$stamp\" -- {} + \
    || fail 'cannot pin productcompose output directory mtimes'; \
    find \"$dir\" -type l -exec touch -h -d \"$stamp\" -- {} + \
    || fail 'cannot pin productcompose output symlink mtimes'";

fn output_pin_step(other: &std::path::Path, epoch: u64) -> Result<Step, BackendError> {
    Ok(Step::build(
        "productcompose-output-pin",
        BuildCommand::new_typed(
            "sh",
            vec![
                StepText::literal("-c"),
                StepText::literal(OUTPUT_PIN_SCRIPT),
                StepText::literal("buildcrab-productcompose-output-pin"),
                StepText::root_path(workdir(other)?),
                StepText::literal(epoch.to_string()),
            ],
        )?,
    ))
}

fn declaration(request: &BuildRequest, recipe: &ProductRecipe) -> Declaration {
    Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: recipe
            .packages
            .iter()
            .map(|(name, constraint)| Dependency {
                name: name.clone(),
                constraint: constraint.clone(),
            })
            .collect(),
        outputs: vec![Output {
            name: recipe.name.clone(),
            kind: "productcompose".into(),
            name_is_placeholder: false,
        }],
        conflicts: Vec::new(),
        media: recipe.media.clone(),
        repository_layering: recipe.repository_layering,
    }
}

impl RecipeBackend for ProductComposeBackend {
    fn id(&self) -> &'static str {
        "productcompose"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["*.productcompose"]
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["productcompose"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        IMAGE_EPOCH_REQUEST_FIELDS
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        IMAGE_DEPENDENCY_FLAGS
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        super::refuse_modulemd_sidecar(request, "productcompose")?;
        // The flavor variant is judged against the recipe
        // at declare/plan time, where the flavors are
        // read; a dotted variant refuses here already.
        check_flavor_variant(request.variant())?;
        productcompose_build_options(request)?;
        validate_image_init(request, "productcompose")
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        super::refuse_modulemd_sidecar(request, "productcompose")?;
        productcompose_build_options(request)?;
        recipe_inside_sources(request)?;
        let recipe =
            parse_productcompose(&read_recipe(request)?, request.arch(), request.variant())?;
        Ok(declaration(request, &recipe))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        super::refuse_modulemd_sidecar(context.request(), "productcompose")?;
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "productcompose does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(
            request,
            "productcompose",
            &["buildflags"],
            IMAGE_EPOCH_REQUEST_FIELDS,
        )?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let recipe =
            parse_productcompose(&read_recipe(request)?, request.arch(), request.variant())?;
        let other = request.root_layout().other().to_owned();
        let recipe_name = request
            .recipe()
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        // Stock invocation: build subcommand, build
        // options, release, flavor, disturl, and vcs
        // stamps when present, then recipe and output
        // directory. A baseiso build runs as root, as
        // stock does.
        let mut args = vec![StepText::literal("build")];
        for option in productcompose_build_options(request)? {
            args.push(StepText::literal(format!("--build-option={option}")));
        }
        if let Some(release) = request.release() {
            args.push(StepText::literal("--release"));
            args.push(StepText::literal(release.to_owned()));
        }
        if let Some(flavor) = &recipe.flavor {
            args.push(StepText::literal("--flavor"));
            args.push(StepText::literal(flavor.clone()));
        }
        if let Some(disturl) = request.metadata().disturl() {
            args.push(StepText::literal("--disturl"));
            args.push(StepText::literal(disturl.to_owned()));
        }
        if let Some(vcs) = request.metadata().vcs() {
            args.push(StepText::literal("--vcs"));
            args.push(StepText::literal(vcs.to_owned()));
        }
        args.extend([
            StepText::literal("-v"),
            StepText::literal("--clean"),
            StepText::root_path(workdir(&staged_recipe_dir(request).join(recipe_name))?),
            StepText::root_path(workdir(&other)?),
        ]);
        let run_as = if recipe.baseiso.is_some() {
            RunAs::Root
        } else {
            RunAs::BuildUser
        };
        let profile_env = reproducible_step_env(request)?;
        // Under the profile the composer runs under the
        // canonical umask, so tree, iso, and report modes
        // follow the profile instead of the ambient
        // umask; the epoch-less invocation is the stock
        // shape exactly.
        let command = if request.source_date_epoch().is_some() {
            let mut wrapped = vec![
                StepText::literal("-c"),
                StepText::literal("umask 0022; exec \"$@\""),
                StepText::literal("product-composer"),
                StepText::literal("product-composer"),
            ];
            wrapped.extend(args);
            BuildCommand::new_typed("sh", wrapped)?
        } else {
            BuildCommand::new_typed("product-composer", args)?
        };
        let mut steps = vec![
            Step::build("product-composer", command)
                .with_workdir(workdir(&staged_recipe_dir(request))?)
                .with_run_as(run_as)
                .with_env(profile_env.clone()),
        ];
        if let Some(epoch) = request.source_date_epoch() {
            // The writer-owned output shape pins between
            // the composer and the milestone writer, so
            // the milestone stamps beside the pinned
            // iso/report/tree keep their own pin; the
            // epoch-less plan is the stock shape exactly.
            steps.push(
                output_pin_step(&other, epoch)?
                    .with_workdir(workdir(&staged_recipe_dir(request))?)
                    .with_run_as(run_as)
                    .with_env(profile_env.clone()),
            );
        }
        if let Some(milestone) = &recipe.milestone {
            // Stock stamps the milestone beside every iso,
            // report, and product directory in the output.
            // Paths and the milestone ride as $1/$2 so no
            // shell quoting is approximated. Under a
            // declared epoch the writer-owned stamp pins
            // mode 0644 and the epoch mtime. Either way a
            // pre-existing stamp is removed first and
            // created exclusively (noclobber), so no
            // ambient mode or symlink target survives the
            // write and a replanted symlink refuses
            // instead of being written through. The stamp name derives from an output
            // name, so a dash-leading output would read as
            // a command option: rm and touch take the stamp
            // after `--`, and chmod takes it `./`-prefixed
            // (BSD chmod has no `--`). Any pin failure
            // fails the step instead of publishing an
            // unpinned stamp. GNU touch
            // takes @epoch; BSD touch takes the ISO form
            // BSD date derives, roundtrip-checked so a GNU
            // date cannot pin a wrong time.
            let milestone_script = match request.source_date_epoch() {
                Some(epoch) => format!(
                    "cd \"$1\" || exit 1; \
                     stamp() {{ rm -f -- \"$1\" \
                     && (set -C; printf '%s\\n' \"$2\" > \"$1\") \
                     && test -f \"./$1\" && test ! -L \"./$1\" \
                     && chmod 0644 \"./$1\" && {{ touch -d @{epoch} -- \"$1\" 2>/dev/null || \
                     {{ iso=$(date -u -r {epoch} +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) \
                     && test \"$(date -u -j -f %Y-%m-%dT%H:%M:%SZ \"$iso\" +%s 2>/dev/null)\" \
                     = {epoch} && touch -d \"$iso\" -- \"$1\"; }}; }} || exit 1; }}; \
                     for i in *; do case \"$i\" in \
                     *.iso) stamp \"${{i%.iso}}.milestone\" \"$2\" ;; \
                     *.report) stamp \"${{i%.report}}.milestone\" \"$2\" ;; \
                     *) test -d \"$i\" || continue; \
                     stamp \"$i.milestone\" \"$2\" ;; esac; done"
                ),
                None => "cd \"$1\" || exit 1; \
                         stamp() { rm -f -- \"$1\" \
                         && (set -C; printf '%s\\n' \"$2\" > \"$1\") \
                         && test -f \"./$1\" && test ! -L \"./$1\" || exit 1; }; \
                         for i in *; do case \"$i\" in \
                         *.iso) stamp \"${i%.iso}.milestone\" \"$2\" ;; \
                         *.report) stamp \"${i%.report}.milestone\" \"$2\" ;; \
                         *) test -d \"$i\" || continue; \
                         stamp \"$i.milestone\" \"$2\" ;; esac; done"
                    .to_owned(),
            };
            steps.push(
                Step::build(
                    "productcompose-milestone",
                    BuildCommand::new_typed(
                        "sh",
                        vec![
                            StepText::literal("-c"),
                            StepText::literal(milestone_script),
                            StepText::literal("sh"),
                            StepText::root_path(workdir(&other)?),
                            StepText::literal(milestone.clone()),
                        ],
                    )?,
                )
                .with_workdir(workdir(&staged_recipe_dir(request))?)
                .with_run_as(run_as)
                .with_env(profile_env),
            );
        }
        let plan = BuildPlan::new(declaration(request, &recipe), context.mode())
            .with_install(rpm_install_plan(request, request.source_date_epoch())?)
            .with_directories(vec![other])
            .with_build_steps(steps)
            .with_artifact_specs(vec![other_artifact_spec(request, "productcompose", "**")?]);
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const RECIPE: &str = "\
product_compose_schema: 0.2
vendor: example
name: example
version: 1.0
architectures: [x86_64]
unpack: [unpackset]
packagesets:
- name: unpackset
  packages: [skelcd-example]
- name: blacklist
  packages: [bad-package]
- add: [unpackset]
  sub: [blacklist]
";

    const FLAVORED: &str = "\
product_compose_schema: 0.2
vendor: example
name: example
version: 1.0
architectures: [x86_64]
content: [mainset]
flavors:
  extra:
    architectures: [x86_64]
    name: example-extra
    content: [extraset]
    iso:
      base: agama-installer
  arm:
    architectures: [aarch64]
    content: [extraset]
packagesets:
- name: mainset
  packages: [main-package]
- name: extraset
  packages: [extra-package]
";

    fn request_with(text: &str) -> (PathBuf, BuildRequest) {
        request_with_variant(text, None)
    }

    fn request_with_variant(text: &str, variant: Option<&str>) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-productcompose-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("example.productcompose"), text).unwrap();
        let mut request = super::super::test_request(
            "example.productcompose",
            dir.clone(),
            "x86_64",
            "openSUSE:Factory",
        );
        if let Some(variant) = variant {
            request = request.with_variant(variant).unwrap();
        }
        (dir, request)
    }

    fn deps(request: &BuildRequest) -> Vec<String> {
        ProductComposeBackend::new()
            .declare(request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| match &dep.constraint {
                Some(constraint) => format!("{} {constraint}", dep.name),
                None => dep.name.clone(),
            })
            .collect()
    }

    fn plan_args(request: &BuildRequest, step: usize) -> Vec<String> {
        let plan = ProductComposeBackend::new()
            .plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
            .unwrap();
        plan.build_steps()[step]
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect()
    }

    fn declare_error(text: &str, variant: Option<&str>) -> String {
        let (_dir, request) = request_with_variant(text, variant);
        ProductComposeBackend::new()
            .declare(&request)
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn yaml_alias_expansion_and_depth_refuse_at_the_bound() {
        // Anchor/alias expansion past the node bound
        // refuses naming the bound instead of materialising
        // the expanded value; nesting past the depth bound
        // refuses the same way.
        let anchored = vec!["\"lol\""; 1000].join(", ");
        let mut text = format!("name: example\nxa: &a [{anchored}]\n");
        let mut previous = "a";
        for name in ["b", "c", "d"] {
            let aliases = vec![format!("*{previous}"); 9].join(", ");
            text.push_str(&format!("x{name}: &{name} [{aliases}]\n"));
            previous = name;
        }
        let error = declare_error(&text, None);
        assert!(error.contains("bound"), "{error}");
        let deep = format!("name: example\nx: {}{}\n", "[".repeat(100), "]".repeat(100));
        let error = declare_error(&deep, None);
        assert!(error.contains("bound"), "{error}");
    }

    #[test]
    fn packageset_chain_past_the_depth_bound_refuses() {
        // A packageset reference chain past the resolver
        // depth bound refuses naming the bound instead of
        // recursing without limit.
        let mut text = String::from(
            "product_compose_schema: 0.2\nvendor: example\nname: example\n\
             version: 1.0\narchitectures: [x86_64]\ncontent: [set0]\npackagesets:\n",
        );
        for index in 0..200 {
            text.push_str(&format!("- name: set{index}\n  add: [set{}]\n", index + 1));
        }
        text.push_str("- name: set200\n  packages: [skelcd-example]\n");
        let error = declare_error(&text, None);
        assert!(error.contains("bound"), "{error}");
    }

    #[test]
    fn declare_and_plan_resolve_named_sets() {
        let (_dir, request) = request_with(RECIPE);
        let backend = ProductComposeBackend::new();
        assert!(backend.claimed().is_empty());
        assert_eq!(deps(&request), ["skelcd-example"]);
        let declared = backend.declare(&request).unwrap();
        assert_eq!(declared.outputs[0].name, "example");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "product-composer");
        // Stock invocation shape: build subcommand, recipe,
        // output directory; no --arch/--output-dir options.
        let args = plan_args(&request, 0);
        assert_eq!(args[0], "build");
        assert!(args.iter().any(|arg| arg == "--clean"), "{args:?}");
        assert!(
            !args
                .iter()
                .any(|arg| arg == "--arch" || arg == "--output-dir"),
            "{args:?}"
        );
        assert!(
            args.iter()
                .any(|arg| arg.ends_with("example.productcompose")),
            "{args:?}"
        );
    }

    #[test]
    fn plan_stamps_build_options_release_disturl_and_vcs() {
        let (_dir, request) = request_with(RECIPE);
        let request = request
            .with_distro(
                buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                    .unwrap()
                    .with_setting(
                        "buildflags",
                        vec![
                            "productcompose-buildoption:one".to_string(),
                            "productcompose-buildoption:two=2".to_string(),
                        ],
                    )
                    .unwrap(),
            )
            .with_release("7")
            .unwrap()
            .with_metadata(
                buildcrab_core::contract::BuildMetadata::default()
                    .with_disturl("obs://example.invalid/demo/example")
                    .unwrap()
                    .with_vcs("https://example.invalid/demo.git")
                    .unwrap(),
            );
        let args = plan_args(&request, 0);
        assert_eq!(
            &args[..9],
            [
                "build",
                "--build-option=one",
                "--build-option=two=2",
                "--release",
                "7",
                "--disturl",
                "obs://example.invalid/demo/example",
                "--vcs",
                "https://example.invalid/demo.git",
            ]
        );

        for flag in [
            "productcompose-buildoption",
            "productcompose-buildoption:",
            "productcompose-buildoption:-x",
            "productcompose-buildoption:a b",
        ] {
            let (_dir, request) = request_with(RECIPE);
            let request = request.with_distro(
                buildcrab_core::contract::DistroConfig::new("openSUSE:Factory")
                    .unwrap()
                    .with_setting("buildflags", vec![flag.to_string()])
                    .unwrap(),
            );
            let error = ProductComposeBackend::new()
                .declare(&request)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("productcompose-buildoption"),
                "{flag}: {error}"
            );
        }
    }

    #[test]
    fn flavor_variant_selects_flavor_content_name_and_baseiso() {
        let (_dir, request) = request_with_variant(FLAVORED, Some("extra"));
        let backend = ProductComposeBackend::new();
        assert!(backend.validate_init(&request).is_ok());
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        let declared = backend.declare(&request).unwrap();
        assert_eq!(declared.outputs[0].name, "example-extra");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let args = plan_args(&request, 0);
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--flavor" && pair[1] == "extra"),
            "{args:?}"
        );
        // A baseiso build runs as root, as stock does.
        assert_eq!(
            plan.build_steps()[0].run_as,
            buildcrab_core::runner::RunAs::Root
        );

        // No variant builds the unflavored product.
        let (_dir, request) = request_with(FLAVORED);
        assert_eq!(deps(&request), ["main-package"]);
        assert!(
            !plan_args(&request, 0).iter().any(|arg| arg == "--flavor"),
            "unflavored plan must not pass --flavor"
        );
    }

    #[test]
    fn flavor_variant_must_name_a_declared_flavor_for_the_target_arch() {
        // Variant naming no declared flavor refuses.
        let error = declare_error(FLAVORED, Some("missing"));
        assert!(error.contains("flavor"), "{error}");
        // Variant with no flavors declared at all refuses.
        let error = declare_error(RECIPE, Some("extra"));
        assert!(error.contains("flavor"), "{error}");
        // Flavor whose architectures exclude the target refuses.
        let error = declare_error(FLAVORED, Some("arm"));
        assert!(error.contains("architectures"), "{error}");
        // Empty flavor content is ambiguous between the
        // scheduler parser and product-composer; refuse.
        let text = FLAVORED.replace("content: [extraset]\n    iso:", "content: []\n    iso:");
        let error = declare_error(&text, Some("extra"));
        assert!(error.contains("content"), "{error}");
        // Milestone is top-level only; a flavor milestone
        // refuses.
        let text = FLAVORED.replace(
            "    content: [extraset]\n    iso:",
            "    content: [extraset]\n    milestone: Beta1\n    iso:",
        );
        let error = declare_error(&text, Some("extra"));
        assert!(error.contains("milestone"), "{error}");
    }

    #[test]
    fn milestone_and_iso_model_with_milestone_stamp_step() {
        let text = format!(
            "{RECIPE}milestone: Beta1\niso:\n  publisher: Example Publisher\n  \
             volume_id: EXAMPLE\n  tree: drop\n  joliet: false\n  \
             checksums: [sha256, sha512]\n"
        );
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["skelcd-example"]);
        let plan = ProductComposeBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 2);
        assert_eq!(plan.build_steps()[1].id, "productcompose-milestone");
        let args = plan_args(&request, 1);
        assert!(args.iter().any(|arg| arg == "Beta1"), "{args:?}");
        assert!(
            args.iter().any(|arg| arg.contains(".milestone")),
            "{args:?}"
        );
    }

    #[test]
    fn declared_epoch_arms_the_reproducible_profile() {
        let text = format!("{RECIPE}milestone: Beta1\n");
        // Epoch-less: the stock shape exactly, no step
        // environment and no writer pin on the milestone
        // stamp. Closure dependencies so both install
        // phases exist beside the composer steps.
        let (_dir, request) = request_with(&text);
        let request = {
            use buildcrab_core::contract::DependencyRef;
            let dependency = |name: &str, preinstall: bool| {
                DependencyRef::new(name)
                    .unwrap()
                    .with_location(format!("deps/{name}.rpm"))
                    .unwrap()
                    .with_preinstall(preinstall)
            };
            request
                .with_dependencies(
                    [dependency("bash", true), dependency("coreutils", false)]
                        .into_iter()
                        .collect(),
                )
                .unwrap()
        };
        let plan = ProductComposeBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 2);
        assert_eq!(plan.build_steps()[0].command.program(), "product-composer");
        for step in plan.build_steps() {
            assert!(step.env.is_empty(), "{} env", step.id);
        }
        assert_eq!(plan.install().steps().len(), 2);
        for step in plan.install().steps() {
            assert!(step.env.is_empty(), "install {} env", step.id);
            assert_eq!(step.command.program(), "rpm", "install {}", step.id);
        }
        let script = |plan: &BuildPlan| {
            plan.build_steps()
                .iter()
                .find(|step| step.id == "productcompose-milestone")
                .expect("milestone step")
                .command
                .args()
                .iter()
                .map(|arg| arg.resolve(""))
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert!(!script(&plan).contains("chmod"), "{}", script(&plan));
        assert!(!script(&plan).contains("touch"), "{}", script(&plan));
        // Epoch-less still writes exclusively: a planted
        // symlinked stamp is replaced, never written
        // through.
        assert!(script(&plan).contains("rm -f --"), "{}", script(&plan));
        assert!(script(&plan).contains("set -C"), "{}", script(&plan));
        // The regular non-symlink postcondition holds
        // epoch-less too, as in the timestamped branch.
        assert!(script(&plan).contains("test -f"), "{}", script(&plan));
        assert!(script(&plan).contains("test ! -L"), "{}", script(&plan));

        // Declared epoch: the field is honoured instead of
        // refusing, the closure install steps and every
        // composer step carry the canonical environment,
        // and the writer-owned
        // milestone stamp pins mode 0644 and the epoch
        // mtime after removing any pre-existing output.
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        assert!(
            ProductComposeBackend::new()
                .supported_request_fields()
                .contains(&"source_date_epoch")
        );
        let plan = ProductComposeBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 3);
        assert_eq!(plan.build_steps()[1].id, "productcompose-output-pin");
        for step in plan.build_steps() {
            for (key, expected) in [
                ("SOURCE_DATE_EPOCH", "1767225600"),
                ("TZ", "UTC"),
                ("LC_ALL", "C.UTF-8"),
                ("LANG", "C.UTF-8"),
                ("HOSTNAME", "reproducible"),
                ("PYTHONHASHSEED", "0"),
                ("PERL_HASH_SEED", "0"),
                ("PERL_PERTURB_KEYS", "0"),
                ("ZERO_AR_DATE", "1"),
            ] {
                assert_eq!(
                    step.env.get(key).map(|value| value.resolve("")),
                    Some(expected.to_owned()),
                    "{} {key}",
                    step.id
                );
            }
        }
        // The composer step runs under the canonical
        // umask, argv carried verbatim after it.
        let composer = &plan.build_steps()[0];
        assert_eq!(composer.command.program(), "sh");
        let composer_args: Vec<String> = composer
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect();
        assert_eq!(composer_args[1], "umask 0022; exec \"$@\"");
        assert_eq!(composer_args[3], "product-composer");
        assert_eq!(composer_args[4], "build");
        // The closure install steps carry the canonical
        // environment under the canonical umask.
        assert_eq!(plan.install().steps().len(), 2);
        for step in plan.install().steps() {
            assert_eq!(
                step.env
                    .get("SOURCE_DATE_EPOCH")
                    .map(|value| value.resolve("")),
                Some("1767225600".to_owned()),
                "install {} env",
                step.id
            );
            assert_eq!(step.command.program(), "sh", "install {}", step.id);
        }
        let milestone = script(&plan);
        for needle in [
            "rm -f --",
            "set -C",
            "chmod 0644 \"./$1\"",
            "touch -d @1767225600 --",
            "touch -d \"$iso\" --",
            ".milestone",
        ] {
            assert!(
                milestone.contains(needle),
                "milestone script carries {needle}: {milestone}"
            );
        }

        // The container-only package summaries field still
        // refuses instead of dropping.
        let request = request.with_package_summaries(true);
        let error = ProductComposeBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err()
            .to_string();
        assert!(error.contains("package_summaries"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn profile_milestone_writer_pins_mode_and_mtime() {
        use std::os::unix::fs::PermissionsExt;
        // Writer-level proof: the epoch milestone script
        // stamps beside iso, report, and product
        // directory, skips plain files, replaces a
        // pre-existing symlinked stamp instead of writing
        // through it, and pins mode 0644 and the epoch
        // mtime regardless of the ambient umask. A
        // dash-leading output name stamps beside itself:
        // the stamp path is never read as a command
        // option by the writer's rm/chmod/touch.
        let text = format!("{RECIPE}milestone: Beta1\n");
        let (dir, request) = request_with(&text);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = ProductComposeBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let script = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "productcompose-milestone")
            .expect("milestone step")
            .command
            .args()
            .iter()
            .find(|arg| arg.contains("stamp()"))
            .expect("milestone step carries the writer script")
            .resolve("");
        let other = dir.join("other");
        std::fs::create_dir_all(other.join("example")).unwrap();
        std::fs::write(other.join("disc.iso"), "iso").unwrap();
        std::fs::write(other.join("summary.report"), "report").unwrap();
        std::fs::write(other.join("plain.txt"), "plain").unwrap();
        std::fs::write(other.join("-disc.iso"), "iso").unwrap();
        std::fs::create_dir_all(other.join("-tree")).unwrap();
        let outside = dir.join("outside");
        std::fs::write(&outside, "outside").unwrap();
        std::os::unix::fs::symlink(&outside, other.join("example.milestone")).unwrap();
        std::fs::write(other.join("disc.milestone"), "stale").unwrap();
        std::fs::set_permissions(
            other.join("disc.milestone"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let output = std::process::Command::new("sh")
            .args(["-c", &script, "sh", other.to_str().unwrap(), "Beta1"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "milestone writer: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside");
        assert!(!other.join("plain.txt.milestone").exists());
        for stamp in [
            "disc.milestone",
            "summary.milestone",
            "example.milestone",
            "-disc.milestone",
            "-tree.milestone",
        ] {
            let path = other.join(stamp);
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                "Beta1\n",
                "{stamp}"
            );
            let metadata = std::fs::metadata(&path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o644, "{stamp} mode");
            let mtime = metadata
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            assert_eq!(mtime, 1_767_225_600, "{stamp} mtime");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn profile_output_pin_pins_tree_shape() {
        use std::os::unix::fs::PermissionsExt;
        // Writer-level proof: the output pin stamps every
        // file, directory, and symlink mtime at the epoch,
        // pins top-level file/directory modes, preserves
        // tree file modes, and leaves a hardlinked pool
        // file's shared inode untouched. A top-level
        // symlink, a special file, and an empty output
        // refuse instead of publishing an unmodelled
        // shape.
        let text = format!("{RECIPE}milestone: Beta1\n");
        let (dir, request) = request_with(&text);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = ProductComposeBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let ids: Vec<&str> = plan.build_steps().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "product-composer",
                "productcompose-output-pin",
                "productcompose-milestone"
            ]
        );
        let script = plan.build_steps()[1].command.args()[1].resolve("");
        let other = dir.join("other");
        std::fs::create_dir_all(other.join("example/repodata")).unwrap();
        std::fs::write(other.join("example/repodata/repomd.xml"), "<repomd/>").unwrap();
        std::fs::write(other.join("example/boot.sh"), "#!/bin/sh\n").unwrap();
        std::fs::write(other.join("disc.iso"), "iso").unwrap();
        std::fs::write(other.join("-disc.iso"), "iso").unwrap();
        std::fs::write(other.join("summary.report"), "report").unwrap();
        std::fs::write(other.join(".hidden"), "hidden").unwrap();
        std::os::unix::fs::symlink("repodata/repomd.xml", other.join("example/link.xml")).unwrap();
        let pool = dir.join("pool.rpm");
        std::fs::write(&pool, "rpm").unwrap();
        std::fs::hard_link(&pool, other.join("example/pool.rpm")).unwrap();
        for (path, mode) in [
            (other.join("disc.iso"), 0o600),
            (other.join("summary.report"), 0o640),
            (other.join("example"), 0o700),
            (other.join("example/repodata/repomd.xml"), 0o640),
            (other.join("example/boot.sh"), 0o755),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        // Perturb every mtime to a wall time the pin
        // must erase, the pool inode included.
        for path in [
            other.join("disc.iso"),
            other.join("-disc.iso"),
            other.join("summary.report"),
            other.join(".hidden"),
            other.join("example/repodata/repomd.xml"),
            other.join("example/boot.sh"),
            other.join("example/repodata"),
            other.join("example"),
            pool.clone(),
        ] {
            let status = std::process::Command::new("touch")
                .args(["-t", "202001010000"])
                .arg(&path)
                .status()
                .unwrap();
            assert!(status.success(), "touch {path:?}");
        }
        let status = std::process::Command::new("touch")
            .args(["-h", "-t", "202001010000"])
            .arg(other.join("example/link.xml"))
            .status()
            .unwrap();
        assert!(status.success());
        let pool_mtime = std::fs::metadata(&pool)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                &script,
                "buildcrab-productcompose-output-pin",
                other.to_str().unwrap(),
                "1767225600",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "output pin: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mode_mtime = |path: &std::path::Path| {
            let metadata = std::fs::metadata(path).unwrap();
            (
                metadata.permissions().mode() & 0o777,
                metadata
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            )
        };
        for file in ["disc.iso", "-disc.iso", "summary.report", ".hidden"] {
            assert_eq!(
                mode_mtime(&other.join(file)),
                (0o644, 1_767_225_600),
                "{file}"
            );
        }
        assert_eq!(
            mode_mtime(&other.join("example")),
            (0o755, 1_767_225_600),
            "product directory"
        );
        // Tree file modes stay the composer's; mtimes pin.
        assert_eq!(
            mode_mtime(&other.join("example/repodata/repomd.xml")),
            (0o640, 1_767_225_600)
        );
        assert_eq!(
            mode_mtime(&other.join("example/boot.sh")),
            (0o755, 1_767_225_600)
        );
        assert_eq!(
            std::fs::symlink_metadata(other.join("example/link.xml"))
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            1_767_225_600,
            "symlink mtime"
        );
        // The hardlinked pool inode is an input, not
        // output shape: its mtime stays the pool's.
        assert_eq!(mode_mtime(&pool).1, pool_mtime, "pool mtime untouched");
        assert_eq!(
            mode_mtime(&other.join("example/pool.rpm")).1,
            pool_mtime,
            "hardlinked tree file keeps the pool mtime"
        );
        // Refusals: a top-level symlink, a special file
        // in the tree, and an empty output.
        let refuse = |name: &str, setup: &dyn Fn(&std::path::Path)| {
            let out = dir.join(name);
            std::fs::create_dir_all(&out).unwrap();
            setup(&out);
            let output = std::process::Command::new("sh")
                .args([
                    "-c",
                    &script,
                    "buildcrab-productcompose-output-pin",
                    out.to_str().unwrap(),
                    "1767225600",
                ])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name} refuses");
        };
        refuse("refuse-symlink", &|out| {
            std::fs::write(out.join("disc.iso"), "iso").unwrap();
            std::os::unix::fs::symlink("disc.iso", out.join("link.iso")).unwrap();
        });
        refuse("refuse-fifo", &|out| {
            std::fs::create_dir_all(out.join("tree")).unwrap();
            let status = std::process::Command::new("mkfifo")
                .arg(out.join("tree/pipe"))
                .status()
                .unwrap();
            assert!(status.success());
        });
        refuse("refuse-empty", &|_out| {});
        // A top-level hardlink refuses: chmod would
        // mutate the shared pool inode and the mtime
        // pin skips hardlinked files, so neither shape
        // leg can pin it writer-owned.
        let out = dir.join("refuse-hardlink");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::hard_link(&pool, out.join("disc.iso")).unwrap();
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                &script,
                "buildcrab-productcompose-output-pin",
                out.to_str().unwrap(),
                "1767225600",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success(), "top-level hardlink refuses");
        assert_eq!(mode_mtime(&pool).1, pool_mtime, "pool inode untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn declared_epoch_without_milestone_and_implausible_epoch_refuse() {
        // No milestone declared: the epoch still arms the
        // composer step environment and the output pin,
        // and no milestone writer step is invented.
        let (_dir, request) = request_with(RECIPE);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = ProductComposeBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 2);
        assert_eq!(plan.build_steps()[0].id, "product-composer");
        assert_eq!(plan.build_steps()[1].id, "productcompose-output-pin");
        assert_eq!(
            plan.build_steps()[0]
                .env
                .get("SOURCE_DATE_EPOCH")
                .map(|value| value.resolve("")),
            Some("1767225600".to_owned())
        );

        // An implausible epoch refuses at the contract
        // boundary instead of arming the profile.
        for epoch in [0, 4_102_444_801] {
            let (_dir, request) = request_with(RECIPE);
            let error = request.with_source_date_epoch(epoch).unwrap_err();
            assert!(
                error.to_string().contains("source_date_epoch"),
                "{epoch}: {error}"
            );
        }
    }

    #[test]
    fn iso_baseiso_declares_baseiso_dependency_and_root_step() {
        let text = format!("{RECIPE}iso:\n  base: agama-installer\n");
        let (_dir, request) = request_with(&text);
        assert_eq!(
            deps(&request),
            ["skelcd-example", "baseiso-agama-installer"]
        );
        let plan = ProductComposeBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(
            plan.build_steps()[0].run_as,
            buildcrab_core::runner::RunAs::Root
        );
        // A flavor iso base overrides the global base.
        let text = FLAVORED.replace(
            "content: [mainset]\n",
            "content: [mainset]\niso:\n  base: global-base\n",
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["main-package", "baseiso-global-base"]);
        // A flavor iso without a base keeps the global base.
        let text = text.replace("      base: agama-installer", "      publisher: Example");
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-global-base"]);
    }

    #[test]
    fn packageset_flavor_and_arch_filters_resolve_per_selection() {
        // Main adds both flavor sets; only the applicable
        // entry contributes, and the inapplicable set's
        // __all__ is never evaluated.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
flavors:
  extra:
    architectures: [x86_64]
packagesets:
- name: main
  add: [extra-set, other-set]
- name: extra-set
  flavors: [extra]
  architectures: [x86_64]
  packages: [extra-package]
- name: other-set
  flavors: [other]
  add: [__all__]
";
        let (_dir, request) = request_with_variant(text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package"]);
        // Unflavored, neither filtered set applies and the
        // product declares no packages.
        let error = declare_error(text, None);
        assert!(error.contains("no packages"), "{error}");
        // Applicable __all__ refuses.
        let text = text.replace("flavors: [other]", "flavors: [extra]");
        let error = declare_error(&text, Some("extra"));
        assert!(error.contains("__all__"), "{error}");
    }

    #[test]
    fn packageset_intersect_cycles_and_qualified_references() {
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
content: [main]
packagesets:
- name: main
  packages: [keep-package, drop-package]
  intersect: [keep-set]
- name: keep-set
  packages: [keep-package]
";
        let (_dir, request) = request_with(text);
        assert_eq!(deps(&request), ["keep-package"]);

        let cyclic = text.replace("intersect: [keep-set]", "add: [main]");
        let error = declare_error(&cyclic, None);
        assert!(error.contains("cycle"), "{error}");

        // A qualified reference resolves under its
        // flavor override even in the unflavored job.
        let qualified = text.replace("intersect: [keep-set]", "add: ['extra-set flavor=extra']");
        let qualified = format!(
            "{qualified}- name: extra-set\n  flavors: [extra]\n  \
             packages: [extra-package]\n"
        );
        let (_dir, request) = request_with(&qualified);
        assert_eq!(
            deps(&request),
            ["keep-package", "drop-package", "extra-package"]
        );

        let unknown = text.replace("intersect: [keep-set]", "add: [missing-set]");
        let error = declare_error(&unknown, None);
        assert!(error.contains("missing-set"), "{error}");
    }

    #[test]
    fn multi_architectures_union_filtered_sets() {
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64, aarch64]
content: [main]
packagesets:
- name: main
  add: [x86-set, arm-set]
- name: x86-set
  architectures: [x86_64]
  packages: [x86-package]
- name: arm-set
  architectures: [aarch64]
  packages: [arm-package]
";
        let (_dir, request) = request_with(text);
        assert_eq!(deps(&request), ["x86-package", "arm-package"]);
    }

    #[test]
    fn qualified_references_resolve_under_stock_overrides() {
        // Stock-probed on both parsers: a qualified
        // architecture or flavor overrides the job's,
        // the last architecture qualifier wins, either
        // qualifier order resolves, and the override
        // propagates into nested references.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
content: [main]
packagesets:
- name: main
  add: ['archset architecture=aarch64', 'flavorset flavor=extra', 'mid architecture=aarch64']
- name: archset
  architectures: [aarch64]
  packages: [arm-package]
- name: archset
  architectures: [x86_64]
  packages: [x86-package]
- name: flavorset
  flavors: [extra]
  packages: [extra-package]
- name: mid
  add: [archset]
";
        let (_dir, request) = request_with(text);
        assert_eq!(deps(&request), ["arm-package", "extra-package"]);

        // Last architecture wins; flavor-then-architecture
        // is the same stock grammar.
        for reference in [
            "archset architecture=x86_64 architecture=aarch64",
            "archset flavor=extra architecture=aarch64",
            "archset architecture=aarch64 flavor=extra",
        ] {
            let text = text.replace(
                "'archset architecture=aarch64', 'flavorset flavor=extra', 'mid architecture=aarch64'",
                &format!("'{reference}'"),
            );
            let (_dir, request) = request_with(&text);
            assert_eq!(deps(&request), ["arm-package"], "{reference}");
        }

        // A qualified content entry resolves the same.
        let text = text.replace(
            "content: [main]",
            "content: ['archset architecture=aarch64']",
        );
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["arm-package"]);

        // Referencing the same set under a qualified
        // architecture is a different stock cache key,
        // not a cycle; the plain self-reference is.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
content: [main]
packagesets:
- name: main
  architectures: [x86_64]
  packages: [x86-package]
  add: ['main architecture=aarch64']
- name: main
  architectures: [aarch64]
  packages: [arm-package]
";
        let (_dir, request) = request_with(text);
        assert_eq!(deps(&request), ["x86-package", "arm-package"]);
        let cyclic = text.replace("main architecture=aarch64", "main");
        let error = declare_error(&cyclic, None);
        assert!(error.contains("cycle"), "{error}");

        // Divergent or malformed qualifiers refuse by
        // name: empty flavor= resolves unflavored in
        // the scheduler parser and keeps the current
        // flavor in product-composer; a bogus qualified
        // architecture silently drops filtered sets in
        // both; a malformed qualifier resolves empty
        // in the scheduler and dies in product-composer.
        for (reference, needle) in [
            ("flavorset flavor=", "flavor"),
            ("flavorset flavor=extra.foo", "flavor"),
            ("archset architecture=x86-64", "architecture"),
            ("archset architecture=", "qualified"),
            ("archset foo=bar", "qualified"),
            ("archset flavor=extra flavor=other", "qualified"),
            (
                "archset architecture=aarch64 architecture=x86_64 architecture=aarch64",
                "qualified",
            ),
            ("__all__ architecture=aarch64", "__all__"),
        ] {
            let text = format!(
                "product_compose_schema: 0.2\nvendor: example\nname: example\narchitectures: [x86_64]\ncontent: [main]\npackagesets:\n- name: main\n  packages: [main-package]\n  add: ['{reference}']\n- name: archset\n  architectures: [aarch64]\n  packages: [arm-package]\n- name: flavorset\n  flavors: [extra]\n  packages: [extra-package]\n"
            );
            let error = declare_error(&text, None);
            assert!(error.contains(needle), "{reference}: {error}");
        }
        assert!(ProductComposeBackend::new().claimed().is_empty());
    }

    #[test]
    fn product_identity_keys_model_as_composer_delegated() {
        // Stock-probed on both parsers: the scheduler
        // parser ignores edition, update,
        // product_directory_name, and version_from_package
        // (deps, name, and version unchanged), while
        // product-composer applies them with selected
        // flavor values overriding the global ones. The
        // declared set therefore does not change.
        let text = format!(
            "{RECIPE}edition: enterprise\nupdate: sp1\n\
             product_directory_name: Example-1.0\n\
             version_from_package: skelcd-example\n"
        );
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["skelcd-example"]);
        let declared = ProductComposeBackend::new().declare(&request).unwrap();
        assert_eq!(declared.outputs[0].name, "example");

        // Flavor identity keys override the global ones;
        // an unselected flavor's keys do not refuse.
        let text = FLAVORED
            .replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    edition: extra-edition\n    \
                 update: sp2\n    product_directory_name: Example-Extra\n    \
                 version_from_package: extra-package\n    iso:",
            )
            .replace(
                "  arm:\n    architectures: [aarch64]",
                "  arm:\n    edition: ''\n    architectures: [aarch64]",
            );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);

        // version_from_package names a package
        // product-composer looks up in the pool for the
        // first architecture and dies without; the
        // scheduler parser does not declare it, so a
        // package outside the resolved set refuses
        // instead of silently widening the closure.
        let text = format!("{RECIPE}version_from_package: missing-package\n");
        let error = declare_error(&text, None);
        assert!(error.contains("version_from_package"), "{error}");
        // In the union over architectures but not in the
        // first architecture's set is likewise refused:
        // the composer lookup is first-architecture only.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64, aarch64]
content: [main]
version_from_package: arm-package
packagesets:
- name: main
  add: [x86-set, arm-set]
- name: x86-set
  architectures: [x86_64]
  packages: [x86-package]
- name: arm-set
  architectures: [aarch64]
  packages: [arm-package]
";
        let error = declare_error(text, None);
        assert!(error.contains("version_from_package"), "{error}");
        // A qualified architecture= entry resolving in
        // the first iteration does not satisfy the
        // first-architecture lookup unless its arch is
        // the first arch or noarch: the composer pool
        // lookup for x86_64 matches only an x86_64 or
        // noarch rpm, so an aarch64-resolved package
        // refuses here instead of dying there. Nested
        // qualified adds propagate the same way.
        for content in [
            "content: ['arm-set architecture=aarch64']",
            "content: [main]",
        ] {
            let text = format!(
                "product_compose_schema: 0.2\nvendor: example\nname: example\narchitectures: [x86_64, aarch64]\n\
                 {content}\nversion_from_package: arm-package\n\
                 packagesets:\n- name: main\n  \
                 add: ['arm-set architecture=aarch64']\n\
                 - name: arm-set\n  architectures: [aarch64]\n  \
                 packages: [arm-package]\n"
            );
            let error = declare_error(&text, None);
            assert!(error.contains("version_from_package"), "{content}: {error}");
        }
        // Qualified to the first arch or to noarch does
        // satisfy it, as does the same package also
        // resolving unqualified under the first arch
        // beside an aarch64-qualified resolution.
        for (content, package, sets) in [
            (
                "content: ['x86-set architecture=x86_64']",
                "x86-package",
                "- name: x86-set\n  architectures: [x86_64]\n  \
                 packages: [x86-package]\n",
            ),
            (
                "content: ['noarch-set architecture=noarch']",
                "noarch-package",
                "- name: noarch-set\n  architectures: [noarch]\n  \
                 packages: [noarch-package]\n",
            ),
            (
                "content: ['arm-set architecture=aarch64', main]",
                "shared-package",
                "- name: main\n  packages: [shared-package]\n\
                 - name: arm-set\n  architectures: [aarch64]\n  \
                 packages: [shared-package]\n",
            ),
            (
                "content: ['main architecture=aarch64']",
                "shared-package",
                "- name: main\n  packages: [shared-package]\n  \
                 intersect: ['x86-set architecture=x86_64']\n\
                 - name: x86-set\n  architectures: [x86_64]\n  \
                 packages: [shared-package]\n",
            ),
        ] {
            let text = format!(
                "product_compose_schema: 0.2\nvendor: example\nname: example\narchitectures: [x86_64, aarch64]\n\
                 {content}\nversion_from_package: {package}\n\
                 packagesets:\n{sets}"
            );
            let (_dir, request) = request_with(&text);
            assert_eq!(deps(&request), [package], "{content}");
        }

        // An empty or null flavor identity value does
        // not override in product-composer (truthy
        // override only), so it inherits the global
        // value; with no global it inherits absence.
        for flavor_value in ["''", ""] {
            let text = FLAVORED
                .replace(
                    "content: [mainset]\n",
                    "content: [mainset]\nedition: enterprise\n\
                     version_from_package: extra-package\n",
                )
                .replace(
                    "    content: [extraset]\n    iso:",
                    &format!(
                        "    content: [extraset]\n    edition: {flavor_value}\n    \
                         version_from_package: {flavor_value}\n    iso:"
                    ),
                );
            let (_dir, request) = request_with_variant(&text, Some("extra"));
            assert_eq!(
                deps(&request),
                ["extra-package", "baseiso-agama-installer"],
                "flavor value {flavor_value:?}"
            );
            let text = FLAVORED.replace(
                "    content: [extraset]\n    iso:",
                &format!("    content: [extraset]\n    edition: {flavor_value}\n    iso:"),
            );
            let (_dir, request) = request_with_variant(&text, Some("extra"));
            assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        }

        // An empty global identity value still refuses:
        // it is the effective value once an empty or
        // null flavor value inherits it, and an empty
        // product_directory_name falls back to the
        // default directory in product-composer.
        for (text, variant, needle) in [
            (
                format!("{RECIPE}product_directory_name: ''\n"),
                None,
                "product_directory_name",
            ),
            (format!("{RECIPE}edition: ''\n"), None, "edition"),
            (
                FLAVORED
                    .replace("content: [mainset]\n", "content: [mainset]\nedition: ''\n")
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    edition: ''\n    iso:",
                    ),
                Some("extra"),
                "edition",
            ),
            (
                FLAVORED
                    .replace("content: [mainset]\n", "content: [mainset]\nedition: ''\n")
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    edition:\n    iso:",
                    ),
                Some("extra"),
                "edition",
            ),
            (
                format!("{RECIPE}product_directory_name: a/b\n"),
                None,
                "product_directory_name",
            ),
        ] {
            let error = declare_error(&text, variant);
            assert!(error.contains(needle), "{needle}: {error}");
        }
        assert!(ProductComposeBackend::new().claimed().is_empty());
    }

    #[test]
    fn tree_and_sync_keys_model_as_delegated() {
        // Stock-probed on both parsers: the scheduler
        // parser ignores repodata and installcheck and
        // carries the top-level bcntsynctag as the OBS
        // build-counter sync tag (a flavor tag is
        // ignored there and dropped by product-composer),
        // while product-composer applies repodata and
        // installcheck to the tree it creates. The
        // declared set therefore does not change.
        let text = format!(
            "{RECIPE}bcntsynctag: sync-tag-1\nrepodata: split\n\
             installcheck: [ignore_errors]\n"
        );
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["skelcd-example"]);

        // Bare and empty global installcheck, a null
        // repodata, and a bare bcntsynctag are the
        // no-op shapes: a null tag reads as unset in
        // both parsers, while an empty one refuses
        // below.
        for extra in [
            "installcheck:\n",
            "installcheck: []\n",
            "repodata:\n",
            "bcntsynctag:\n",
        ] {
            let text = format!("{RECIPE}{extra}");
            let (_dir, request) = request_with(&text);
            assert_eq!(deps(&request), ["skelcd-example"], "{extra}");
        }

        // Selected-flavor repodata overrides the global
        // value; an empty flavor installcheck list and
        // a null flavor repodata do not override in
        // product-composer (truthy override only), so
        // they inherit the global values. A valid tree
        // value in an unselected flavor does not refuse
        // either; a schema-invalid one does, below.
        let text = FLAVORED
            .replace(
                "content: [mainset]\n",
                "content: [mainset]\nbcntsynctag: sync-tag-1\n\
                 repodata: split\ninstallcheck: [ignore_errors]\n",
            )
            .replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    repodata: all\n    installcheck: []\n    iso:",
            )
            .replace(
                "  arm:\n    architectures: [aarch64]",
                "  arm:\n    repodata: all\n    installcheck: [ignore_errors]\n    \
                 architectures: [aarch64]",
            );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        let text = FLAVORED
            .replace(
                "content: [mainset]\n",
                "content: [mainset]\nrepodata: split\n\
                 installcheck: [ignore_errors]\n",
            )
            .replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    repodata:\n    installcheck:\n    iso:",
            );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);

        // Shapes product-composer's schema dies on
        // refuse by name instead of dying there: a
        // repodata outside all/split (empty included)
        // and an installcheck entry other than
        // ignore_errors, in the global value even when
        // a valid selected-flavor value overrides it
        // and in every flavor, unselected included,
        // because product-composer validates the whole
        // document before merging the selected flavor.
        // An empty bcntsynctag refuses: the scheduler
        // parser treats it as unset, so accepting it
        // would silently drop the sync tag. A flavor
        // bcntsynctag refuses: neither parser applies it.
        for (text, variant, needle) in [
            (format!("{RECIPE}repodata: bogus\n"), None, "repodata"),
            (format!("{RECIPE}repodata: ''\n"), None, "repodata"),
            (
                format!("{RECIPE}installcheck: [bogus]\n"),
                None,
                "installcheck",
            ),
            (format!("{RECIPE}bcntsynctag: ''\n"), None, "bcntsynctag"),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    repodata: ''\n    iso:",
                ),
                Some("extra"),
                "repodata",
            ),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    installcheck: [bogus]\n    iso:",
                ),
                Some("extra"),
                "installcheck",
            ),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    repodata: bogus\n    iso:",
                ),
                Some("extra"),
                "repodata",
            ),
            (
                FLAVORED
                    .replace(
                        "content: [mainset]\n",
                        "content: [mainset]\nrepodata: bogus\n",
                    )
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    repodata: all\n    iso:",
                    ),
                Some("extra"),
                "repodata",
            ),
            (
                FLAVORED
                    .replace(
                        "content: [mainset]\n",
                        "content: [mainset]\ninstallcheck: [bogus]\n",
                    )
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    installcheck: [ignore_errors]\n    iso:",
                    ),
                Some("extra"),
                "installcheck",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    repodata: bogus\n    architectures: [aarch64]",
                ),
                Some("extra"),
                "repodata",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    repodata: bogus\n    architectures: [aarch64]",
                ),
                None,
                "repodata",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    repodata: ''\n    architectures: [aarch64]",
                ),
                Some("extra"),
                "repodata",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    installcheck: [bogus]\n    architectures: [aarch64]",
                ),
                Some("extra"),
                "installcheck",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    repodata: [all]\n    architectures: [aarch64]",
                ),
                Some("extra"),
                "repodata",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    installcheck: ignore_errors\n    architectures: [aarch64]",
                ),
                Some("extra"),
                "installcheck",
            ),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    bcntsynctag: flavor-tag\n    iso:",
                ),
                Some("extra"),
                "bcntsynctag",
            ),
        ] {
            let error = declare_error(&text, variant);
            assert!(error.contains(needle), "{needle}: {error}");
        }
        assert!(ProductComposeBackend::new().claimed().is_empty());
    }

    #[test]
    fn source_debug_media_and_unordered_repos_declare_typed() {
        use buildcrab_core::declaration::{
            AuxiliaryPackages, MediumDeclaration, MediumDisposition, RepositoryLayering,
        };
        let medium = |packages, disposition| MediumDeclaration {
            packages,
            disposition,
        };
        let declared = |text: &str, variant: Option<&str>| {
            let (_dir, request) = request_with_variant(text, variant);
            ProductComposeBackend::new().declare(&request).unwrap()
        };
        // Absent: the scheduler supplies source/debug on
        // the main medium, product-composer links neither.
        let declaration = declared(RECIPE, None);
        assert_eq!(
            declaration.media,
            [
                medium(
                    AuxiliaryPackages::Source,
                    MediumDisposition::SuppliedUnlinked
                ),
                medium(
                    AuxiliaryPackages::Debug,
                    MediumDisposition::SuppliedUnlinked
                ),
            ]
        );
        assert_eq!(declaration.repository_layering, RepositoryLayering::Layered);
        // Stated dispositions declare as stated, in medium
        // order, and the unordered switch declares typed
        // layering instead of a pseudo-dependency.
        let text = format!(
            "{RECIPE}source: split\ndebug: include\n\
             build_options: [OBS_unordered_product_repos]\n"
        );
        let declaration = declared(&text, None);
        assert_eq!(
            declaration.media,
            [
                medium(AuxiliaryPackages::Source, MediumDisposition::Split),
                medium(AuxiliaryPackages::Debug, MediumDisposition::Included),
            ]
        );
        assert_eq!(
            declaration.repository_layering,
            RepositoryLayering::Unordered
        );
        assert!(
            !declaration
                .dependencies
                .iter()
                .any(|dep| dep.name.starts_with("--")),
            "{:?}",
            declaration.dependencies
        );
        let text = format!("{RECIPE}source: drop\ndebug: drop\n");
        let declaration = declared(&text, None);
        assert_eq!(
            declaration.media,
            [
                medium(AuxiliaryPackages::Source, MediumDisposition::Dropped),
                medium(AuxiliaryPackages::Debug, MediumDisposition::Dropped),
            ]
        );
        // A selected flavor overrides truthy-only, as
        // product-composer merges it; a flavor drop over a
        // global split keeps the scheduler supply and links
        // nowhere, and a null flavor value inherits.
        let text = FLAVORED
            .replace(
                "content: [mainset]\n",
                "content: [mainset]\nsource: split\ndebug: split\n",
            )
            .replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    source: drop\n    debug:\n    iso:",
            );
        let declaration = declared(&text, Some("extra"));
        assert_eq!(
            declaration.media,
            [
                medium(
                    AuxiliaryPackages::Source,
                    MediumDisposition::SuppliedUnlinked
                ),
                medium(AuxiliaryPackages::Debug, MediumDisposition::Split),
            ]
        );
        // A flavor include/split over a global drop would
        // link packages the scheduler never supplies, a
        // flavor-only unordered switch and a flavor remove
        // of the global switch state intent the scheduler
        // silently drops, and a disposition outside
        // drop/include/split in the global value or any
        // flavor dies in the composer schema: all refuse
        // by name.
        for (text, variant, needle) in [
            (
                FLAVORED
                    .replace("content: [mainset]\n", "content: [mainset]\nsource: drop\n")
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    source: split\n    iso:",
                    ),
                Some("extra"),
                "source",
            ),
            (
                FLAVORED
                    .replace("content: [mainset]\n", "content: [mainset]\ndebug: drop\n")
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    debug: include\n    iso:",
                    ),
                Some("extra"),
                "debug",
            ),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    \
                     build_options: [OBS_unordered_product_repos]\n    iso:",
                ),
                Some("extra"),
                "OBS_unordered_product_repos",
            ),
            (
                FLAVORED
                    .replace(
                        "content: [mainset]\n",
                        "content: [mainset]\n\
                         build_options: [OBS_unordered_product_repos]\n",
                    )
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    \
                         remove_build_options: [OBS_unordered_product_repos]\n    iso:",
                    ),
                Some("extra"),
                "OBS_unordered_product_repos",
            ),
            (format!("{RECIPE}source: banana\n"), None, "source"),
            (format!("{RECIPE}debug: 42\n"), None, "debug"),
            (format!("{RECIPE}source: ''\n"), None, "source"),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    source: banana\n    architectures: [aarch64]",
                ),
                Some("extra"),
                "source",
            ),
        ] {
            let error = declare_error(&text, variant);
            assert!(error.contains(needle), "{needle}: {error}");
        }
        // Schema-valid dispositions and the unordered
        // switch in an unselected flavor do not refuse the
        // selected job; they declare in their own job.
        let text = FLAVORED.replace(
            "  arm:\n    architectures: [aarch64]",
            "  arm:\n    source: split\n    \
             build_options: [OBS_unordered_product_repos]\n    \
             architectures: [aarch64]",
        );
        let declaration = declared(&text, Some("extra"));
        assert_eq!(declaration.repository_layering, RepositoryLayering::Layered);
        // A selected flavor restating the global unordered
        // switch declares the same Unordered layering; the
        // duplicate statement is inert, not a refusal.
        let text = FLAVORED
            .replace(
                "content: [mainset]\n",
                "content: [mainset]\n\
                 build_options: [OBS_unordered_product_repos]\n",
            )
            .replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    \
                 build_options: [OBS_unordered_product_repos]\n    iso:",
            );
        let declaration = declared(&text, Some("extra"));
        assert_eq!(
            declaration.repository_layering,
            RepositoryLayering::Unordered
        );
        // A selected-flavor-only include/split over an
        // unstated global disposition links as stated: the
        // scheduler supplies absent a global drop.
        let text = FLAVORED.replace(
            "    content: [extraset]\n    iso:",
            "    content: [extraset]\n    source: split\n    \
             debug: include\n    iso:",
        );
        let declaration = declared(&text, Some("extra"));
        assert_eq!(
            declaration.media,
            [
                medium(AuxiliaryPackages::Source, MediumDisposition::Split),
                medium(AuxiliaryPackages::Debug, MediumDisposition::Included),
            ]
        );
        assert!(ProductComposeBackend::new().claimed().is_empty());
    }

    #[test]
    fn build_options_model_as_composer_delegated() {
        // The scheduler parser ignores build options
        // except the top-level unordered-repos switch;
        // product-composer applies the rest to the tree
        // it creates, so the declared set does not
        // change. A selected flavor appends its options
        // (duplicates kept, as stock merges them) and
        // removes global ones sequentially.
        let text = format!("{RECIPE}build_options: [add_slsa_provenance, skip_updateinfos]\n");
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["skelcd-example"]);
        let text = FLAVORED
            .replace(
                "content: [mainset]\n",
                "content: [mainset]\nbuild_options: [skip_updateinfos, add_slsa_provenance]\n",
            )
            .replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    build_options: [skip_updateinfos]\n    \
             remove_build_options: [add_slsa_provenance]\n    iso:",
            );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        // Removing an option the flavor itself added is
        // the stock merge order and passes; a bare or
        // empty top-level remove list is a no-op in both
        // parsers and passes.
        let text = FLAVORED.replace(
            "    content: [extraset]\n    iso:",
            "    content: [extraset]\n    build_options: [skip_updateinfos]\n    \
             remove_build_options: [skip_updateinfos]\n    iso:",
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        for suffix in ["remove_build_options:\n", "remove_build_options: []\n"] {
            let text = format!("{RECIPE}{suffix}");
            let (_dir, request) = request_with(&text);
            assert_eq!(deps(&request), ["skelcd-example"]);
        }
        // Schema-valid options in an unselected flavor
        // do not refuse the selected job, including a
        // remove of an option that is not set globally:
        // product-composer merges only the selected
        // flavor.
        let text = FLAVORED.replace(
            "  arm:\n    architectures: [aarch64]",
            "  arm:\n    build_options: [OBS_unordered_product_repos]\n    \
             remove_build_options: [skip_updateinfos]\n    architectures: [aarch64]",
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);

        // Shapes stock dies on or silently drops refuse
        // by name: a flavor statement of the
        // unordered-repos switch (the scheduler parser
        // silently drops it there), an
        // option outside the composer schema in the
        // global value or any flavor, a bare global
        // build_options or selected-flavor list
        // product-composer crashes on, a top-level
        // remove both parsers ignore, and a flavor
        // remove of an option that is not set.
        for (text, variant, needle) in [
            (
                format!("{RECIPE}build_options: [bogus_option]\n"),
                None,
                "bogus_option",
            ),
            (format!("{RECIPE}build_options:\n"), None, "build_options"),
            (
                format!("{RECIPE}build_options: add_slsa_provenance\n"),
                None,
                "build_options",
            ),
            (
                format!(
                    "{RECIPE}build_options: [skip_updateinfos]\n\
                     remove_build_options: [skip_updateinfos]\n"
                ),
                None,
                "remove_build_options",
            ),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    \
                     build_options: [OBS_unordered_product_repos]\n    iso:",
                ),
                Some("extra"),
                "OBS_unordered_product_repos",
            ),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    build_options:\n    iso:",
                ),
                Some("extra"),
                "build_options",
            ),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    remove_build_options:\n    iso:",
                ),
                Some("extra"),
                "remove_build_options",
            ),
            (
                FLAVORED
                    .replace(
                        "content: [mainset]\n",
                        "content: [mainset]\nbuild_options: [skip_updateinfos]\n",
                    )
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    \
                     remove_build_options: [add_slsa_provenance]\n    iso:",
                    ),
                Some("extra"),
                "remove_build_options",
            ),
            (
                FLAVORED
                    .replace(
                        "content: [mainset]\n",
                        "content: [mainset]\nbuild_options: [skip_updateinfos]\n",
                    )
                    .replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    \
                     remove_build_options: [skip_updateinfos, skip_updateinfos]\n    iso:",
                    ),
                Some("extra"),
                "remove_build_options",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    build_options: [bogus_option]\n    \
                     architectures: [aarch64]",
                ),
                Some("extra"),
                "bogus_option",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    remove_build_options: [bogus_option]\n    \
                     architectures: [aarch64]",
                ),
                Some("extra"),
                "bogus_option",
            ),
        ] {
            let error = declare_error(&text, variant);
            assert!(error.contains(needle), "{needle}: {error}");
        }
        assert!(ProductComposeBackend::new().claimed().is_empty());
    }

    #[test]
    fn scc_supportstatus_and_constrained_specs_model_as_delegated() {
        // The scheduler parser ignores scc and a
        // packageset supportstatus; product-composer
        // validates the whole document against its
        // schema, carries scc as product metadata, and
        // stamps the support status on the packages of
        // the set, so the declared set does not change.
        let text = format!(
            "{}\
scc:\n  description: >\n    Example product.\n  family: sle\n  \
product-class: '7261'\n  free: true\n  shortname: EXAMPLE\n  \
product-name-prefix: Example-Product-\n  predecessors:\n  - \
cpe: cpe:/o:example:product:1\n    online: true\n  base_products:\n  \
- cpe: cpe:/o:example:product:2\n",
            RECIPE.replace(
                "- name: blacklist\n  packages: [bad-package]",
                "- name: blacklist\n  supportstatus: =l3\n  packages: [bad-package]",
            )
        );
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["skelcd-example"]);
        // A bare scc and a bare supportstatus read as
        // unset in product-composer and pass; a
        // schema-valid scc in an unselected flavor does
        // not refuse the selected job.
        let text = format!(
            "{}scc:\n",
            RECIPE.replace(
                "- name: blacklist\n  packages: [bad-package]",
                "- name: blacklist\n  supportstatus:\n  packages: [bad-package]",
            )
        );
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["skelcd-example"]);
        let text = FLAVORED.replace(
            "  arm:\n    architectures: [aarch64]",
            "  arm:\n    scc:\n      description: arm product\n    \
             architectures: [aarch64]",
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);

        // Constrained package specs declare the name
        // with its constraint, as the scheduler parser
        // declares the spec and product-composer
        // selects by it. A bare sub entry removes a
        // constrained entry and a byte-identical
        // constrained sub entry removes it in both
        // parsers; a bare or byte-identical intersect
        // entry keeps it unchanged in both.
        let constrained = "\
product_compose_schema: 0.1\nvendor: example\nname: example\nversion: 1.0\n\
architectures: [x86_64]\ncontent: [main]\npackagesets:\n\
- name: main\n  packages: ['foo >= 1.0', 'bar<2', baz]\n";
        let (_dir, request) = request_with(constrained);
        assert_eq!(deps(&request), ["foo >= 1.0", "bar < 2", "baz"]);
        for (setop, entry, expected) in [
            ("sub", "foo", ["bar < 2", "baz"].as_slice()),
            ("sub", "'foo >= 1.0'", ["bar < 2", "baz"].as_slice()),
            ("intersect", "foo", ["foo >= 1.0"].as_slice()),
            ("intersect", "'foo >= 1.0'", ["foo >= 1.0"].as_slice()),
        ] {
            let text = format!(
                "{constrained}  {setop}: [other]\n- name: other\n  \
                 packages: [{entry}]\n"
            );
            let (_dir, request) = request_with(&text);
            assert_eq!(deps(&request), expected, "{setop} {entry}");
        }
        // Duplicate raw spellings of one spec keep
        // both spellings through dedup, so a
        // byte-identical sub/intersect entry in
        // either spelling resolves instead of
        // refusing on the spelling dedup dropped.
        let spelled = "\
product_compose_schema: 0.1\nvendor: example\nname: example\nversion: 1.0\n\
architectures: [x86_64]\ncontent: [main]\npackagesets:\n\
- name: main\n  packages: ['foo>=1.0', 'foo >= 1.0', 'bar<2']\n";
        for (setop, entry, expected) in [
            ("sub", "'foo >= 1.0'", ["bar < 2"].as_slice()),
            ("sub", "'foo>=1.0'", ["bar < 2"].as_slice()),
            ("intersect", "'foo >= 1.0'", ["foo >= 1.0"].as_slice()),
            ("intersect", "'foo>=1.0'", ["foo >= 1.0"].as_slice()),
        ] {
            let text = format!(
                "{spelled}  {setop}: [other]\n- name: other\n  \
                 packages: [{entry}]\n"
            );
            let (_dir, request) = request_with(&text);
            assert_eq!(deps(&request), expected, "{setop} {entry}");
        }
        // version_from_package resolves by name, so a
        // constrained entry satisfies the pool lookup.
        let text = format!("{constrained}version_from_package: foo\n");
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["foo >= 1.0", "bar < 2", "baz"]);

        // Shapes stock dies on, silently drops, or
        // resolves differently in the two parsers
        // refuse by name: an scc outside the composer
        // schema in the global value or any flavor, a
        // selected-flavor scc product-composer never
        // merges, a supportstatus outside the composer
        // vocabulary, a stated schema outside 0.1/0.2
        // (the schema-0.0 packages/unpack_packages
        // shape included), a malformed constrained
        // spec, and a constrained sub/intersect entry
        // the scheduler parser resolves by name while
        // product-composer resolves by version.
        for (text, variant, needle) in [
            (format!("{RECIPE}scc: hello\n"), None, "scc"),
            (format!("{RECIPE}scc:\n  bogus: example\n"), None, "bogus"),
            (
                format!("{RECIPE}scc:\n  predecessors:\n  - online: true\n"),
                None,
                "scc",
            ),
            (format!("{RECIPE}scc:\n  free: yesplease\n"), None, "scc"),
            (format!("{RECIPE}scc:\n  description: 42\n"), None, "scc"),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    scc:\n      \
                     description: extra product\n    iso:",
                ),
                Some("extra"),
                "scc",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    scc: hello\n    architectures: [aarch64]",
                ),
                Some("extra"),
                "scc",
            ),
            (
                RECIPE.replace(
                    "- name: blacklist\n  packages: [bad-package]",
                    "- name: blacklist\n  supportstatus: banana\n  \
                     packages: [bad-package]",
                ),
                None,
                "supportstatus",
            ),
            (
                RECIPE.replace(
                    "- name: blacklist\n  packages: [bad-package]",
                    "- name: blacklist\n  supportstatus: 42\n  \
                     packages: [bad-package]",
                ),
                None,
                "supportstatus",
            ),
            (
                RECIPE.replace(
                    "- name: blacklist\n  packages: [bad-package]",
                    "- name: blacklist\n  supportstatus: ''\n  \
                     packages: [bad-package]",
                ),
                None,
                "supportstatus",
            ),
            (
                RECIPE.replace("product_compose_schema: 0.2", "product_compose_schema: 0.0"),
                None,
                "product_compose_schema",
            ),
            (
                RECIPE.replace("product_compose_schema: 0.2", "product_compose_schema: 0.3"),
                None,
                "product_compose_schema",
            ),
            (
                "product_compose_schema: 0.2\nvendor: example\nname: example\narchitectures: [x86_64]\npackages: [foo]\n\
                 unpack_packages: [bar]\n"
                    .to_owned(),
                None,
                "packages",
            ),
            (
                constrained.replace("'foo >= 1.0'", "'foo == 1.0'"),
                None,
                "foo == 1.0",
            ),
            (
                constrained.replace("'foo >= 1.0'", "'foo >= '"),
                None,
                "foo >=",
            ),
            (
                constrained.replace("'foo >= 1.0'", "'foo >= 1:2:3'"),
                None,
                "foo >= 1:2:3",
            ),
            (
                constrained.replace("'foo >= 1.0'", "'foo >= 1.0-2-3'"),
                None,
                "foo >= 1.0-2-3",
            ),
            (
                format!(
                    "{constrained}  sub: [other]\n- name: other\n  \
                     packages: ['foo >= 2.0']\n"
                ),
                None,
                "sub",
            ),
            (
                format!(
                    "{constrained}  sub: [other]\n- name: other\n  \
                     packages: ['foo>=1.0']\n"
                ),
                None,
                "sub",
            ),
            (
                format!(
                    "{constrained}  intersect: [other]\n- name: other\n  \
                     packages: ['foo >= 2.0']\n"
                ),
                None,
                "intersect",
            ),
        ] {
            let error = declare_error(&text, variant);
            assert!(error.contains(needle), "{needle}: {error}");
        }
        assert!(ProductComposeBackend::new().claimed().is_empty());
    }

    #[test]
    fn updateinfo_override_and_required_keys_model_as_delegated() {
        // The scheduler parser ignores
        // supportstatus_override_from, the updateinfo
        // keys, and the top-level embargo key, and
        // needs neither schema nor vendor;
        // product-composer requires schema and vendor,
        // reads the support-status override file beside
        // the recipe, stamps the updateinfo from/prefix
        // on the tree it creates, and merges the
        // selected flavor's values (truthy-only for the
        // updateinfo keys, any non-default value for
        // the override file, so a flavor null disables
        // a global file), so the declared set does not
        // change.
        let text = format!(
            "{RECIPE}supportstatus_override_from: mystatus.txt\n\
             set_updateinfo_from: maint@example.com\n\
             set_updateinfo_id_prefix: SUSE-\n\
             block_updates_under_embargo:\n"
        );
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["skelcd-example"]);
        for extra in [
            "supportstatus_override_from:\n",
            "supportstatus_override_from: ''\n",
            "supportstatus_override_from: ___DEFAULT___\n",
            "supportstatus_override_from: sub/dir.txt\n",
            "set_updateinfo_from:\n",
            "set_updateinfo_id_prefix: ''\n",
            "block_updates_under_embargo: ''\n",
            "build_options: [block_updates_under_embargo]\n",
        ] {
            let (_dir, request) = request_with(&format!("{RECIPE}{extra}"));
            assert_eq!(deps(&request), ["skelcd-example"], "{extra}");
        }
        // A selected flavor overrides the override file
        // and the updateinfo keys; a flavor null or
        // empty updateinfo value inherits the global
        // one, a flavor null override disables the
        // global file, and a flavor default marker
        // inherits it. Schema-valid values in an
        // unselected flavor do not refuse the selected
        // job, the embargo key included.
        let text = FLAVORED.replace(
            "    content: [extraset]\n    iso:",
            "    content: [extraset]\n    \
             supportstatus_override_from: extra.txt\n    \
             set_updateinfo_from: extra@example.com\n    \
             set_updateinfo_id_prefix: EXTRA-\n    iso:",
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        let text = format!(
            "{}supportstatus_override_from: ../escape.txt\n\
             set_updateinfo_from: maint@example.com\n\
             set_updateinfo_id_prefix: SUSE-\n",
            FLAVORED.replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    \
                 supportstatus_override_from:\n    \
                 set_updateinfo_from:\n    \
                 set_updateinfo_id_prefix: ''\n    iso:",
            )
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        let text = format!(
            "{}supportstatus_override_from: mystatus.txt\n",
            FLAVORED.replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    \
                 supportstatus_override_from: ___DEFAULT___\n    iso:",
            )
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        // A global shape the selected flavor
        // overrides never reaches the composer: an
        // empty global from and a null global prefix
        // pass under valid flavor values.
        let text = format!(
            "{}set_updateinfo_from: ''\nset_updateinfo_id_prefix:\n",
            FLAVORED.replace(
                "    content: [extraset]\n    iso:",
                "    content: [extraset]\n    \
                 set_updateinfo_from: extra@example.com\n    \
                 set_updateinfo_id_prefix: EXTRA-\n    iso:",
            )
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        let text = FLAVORED.replace(
            "  arm:\n    architectures: [aarch64]",
            "  arm:\n    supportstatus_override_from: ../escape.txt\n    \
             block_updates_under_embargo: 'yes'\n    \
             architectures: [aarch64]",
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);

        // Shapes product-composer's schema dies on, its
        // updateinfo stamping crashes on or silently
        // drops, or that read outside the recipe
        // directory refuse by name: a missing schema or
        // vendor, a non-string value in the global
        // value or any flavor, an override path
        // escaping the recipe directory, a null or
        // regex-shaped id prefix, an empty updateinfo
        // from, and a stated top-level embargo key,
        // which product-composer never reads (only the
        // build_options entry blocks embargoed
        // updates).
        for (text, variant, needle) in [
            (
                RECIPE.replace("product_compose_schema: 0.2\n", ""),
                None,
                "product_compose_schema",
            ),
            (
                RECIPE.replace("product_compose_schema: 0.2", "product_compose_schema:"),
                None,
                "product_compose_schema",
            ),
            (RECIPE.replace("vendor: example\n", ""), None, "vendor"),
            (RECIPE.replace("vendor: example", "vendor:"), None, "vendor"),
            (
                RECIPE.replace("vendor: example", "vendor: ''"),
                None,
                "vendor",
            ),
            (
                RECIPE.replace("vendor: example", "vendor: 42"),
                None,
                "vendor",
            ),
            (
                format!("{RECIPE}supportstatus_override_from: 42\n"),
                None,
                "supportstatus_override_from",
            ),
            (
                format!("{RECIPE}set_updateinfo_from: [maint]\n"),
                None,
                "set_updateinfo_from",
            ),
            (
                format!("{RECIPE}set_updateinfo_id_prefix: 42\n"),
                None,
                "set_updateinfo_id_prefix",
            ),
            (
                format!("{RECIPE}block_updates_under_embargo: true\n"),
                None,
                "block_updates_under_embargo",
            ),
            (
                FLAVORED.replace(
                    "  arm:\n    architectures: [aarch64]",
                    "  arm:\n    set_updateinfo_from: 42\n    \
                     architectures: [aarch64]",
                ),
                Some("extra"),
                "set_updateinfo_from",
            ),
            (
                format!("{RECIPE}supportstatus_override_from: ../escape.txt\n"),
                None,
                "supportstatus_override_from",
            ),
            (
                format!("{RECIPE}supportstatus_override_from: /abs.txt\n"),
                None,
                "supportstatus_override_from",
            ),
            (
                format!("{RECIPE}supportstatus_override_from: 'a//b.txt'\n"),
                None,
                "supportstatus_override_from",
            ),
            (
                format!(
                    "{}supportstatus_override_from: ../escape.txt\n",
                    FLAVORED.replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    \
                         supportstatus_override_from: ___DEFAULT___\n    iso:",
                    )
                ),
                Some("extra"),
                "supportstatus_override_from",
            ),
            (
                format!("{RECIPE}set_updateinfo_id_prefix:\n"),
                None,
                "set_updateinfo_id_prefix",
            ),
            (
                format!("{RECIPE}set_updateinfo_id_prefix: '['\n"),
                None,
                "set_updateinfo_id_prefix",
            ),
            (
                format!("{RECIPE}set_updateinfo_id_prefix: 'a+b'\n"),
                None,
                "set_updateinfo_id_prefix",
            ),
            (
                format!("{RECIPE}set_updateinfo_from: ''\n"),
                None,
                "set_updateinfo_from",
            ),
            (
                format!("{RECIPE}block_updates_under_embargo: 'yes'\n"),
                None,
                "block_updates_under_embargo",
            ),
            (
                FLAVORED.replace(
                    "    content: [extraset]\n    iso:",
                    "    content: [extraset]\n    \
                     block_updates_under_embargo: 'yes'\n    iso:",
                ),
                Some("extra"),
                "block_updates_under_embargo",
            ),
            (
                format!(
                    "{}block_updates_under_embargo: 'yes'\n",
                    FLAVORED.replace(
                        "    content: [extraset]\n    iso:",
                        "    content: [extraset]\n    \
                         block_updates_under_embargo:\n    iso:",
                    )
                ),
                Some("extra"),
                "block_updates_under_embargo",
            ),
        ] {
            let error = declare_error(&text, variant);
            assert!(error.contains(needle), "{needle}: {error}");
        }
        assert!(ProductComposeBackend::new().claimed().is_empty());
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (format!("{RECIPE}iso:\n  vendor_id: EXAMPLE\n"), "vendor_id"),
            (format!("{RECIPE}iso:\n  checksums: [md5]\n"), "checksums"),
            (format!("{RECIPE}iso:\n  tree: keep\n"), "tree"),
            (
                RECIPE.replace("add: [unpackset]", "add: [__all__]"),
                "__all__",
            ),
            (RECIPE.replace("[x86_64]", "[aarch64]"), "architectures"),
            (
                RECIPE.replace("architectures: [x86_64]\n", ""),
                "architectures",
            ),
        ] {
            let error = declare_error(&text, None);
            assert!(error.contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn null_lists_and_duplicate_set_names() {
        // Stock recipes write empty lists as a bare key.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
content: [main]
packagesets:
- name: empty
  packages:
- name: main
  packages: [main-package]
  add: [empty]
";
        let (_dir, request) = request_with(text);
        assert_eq!(deps(&request), ["main-package"]);

        // Two applicable sets with one name are ambiguous.
        let text = text.replace("- name: empty", "- name: main");
        let error = declare_error(&text, None);
        assert!(error.contains("repeats"), "{error}");

        // The same name under disjoint arch filters
        // resolves per architecture.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64, aarch64]
content: [main]
packagesets:
- name: main
  add: [arch-set]
- name: arch-set
  architectures: [x86_64]
  packages: [x86-package]
- name: arch-set
  architectures: [aarch64]
  packages: [arm-package]
";
        let (_dir, request) = request_with(text);
        assert_eq!(deps(&request), ["x86-package", "arm-package"]);
    }

    #[test]
    fn bare_key_and_empty_list_overrides_refuse() {
        // A bare key reads as an empty list in stock
        // recipes; in a selected flavor it must not fall
        // back to the global list.
        for (text, needle) in [
            (
                FLAVORED.replace(
                    "architectures: [x86_64]\n    name:",
                    "architectures:\n    name:",
                ),
                "architectures",
            ),
            (
                FLAVORED.replace("content: [extraset]\n    iso:", "content:\n    iso:"),
                "content",
            ),
            (
                FLAVORED.replace(
                    "content: [extraset]\n    iso:",
                    "content: [extraset]\n    unpack:\n    iso:",
                ),
                "unpack",
            ),
            (FLAVORED.replace("name: example-extra", "name:"), "name"),
            (
                FLAVORED.replace("    iso:\n      base: agama-installer", "    iso:"),
                "iso",
            ),
            (FLAVORED.replace("base: agama-installer", "base:"), "base"),
            (
                FLAVORED.replace(
                    "base: agama-installer",
                    "base: agama-installer\n      checksums: []",
                ),
                "checksums",
            ),
            (
                FLAVORED.replace(
                    "base: agama-installer",
                    "base: agama-installer\n      checksums:",
                ),
                "checksums",
            ),
        ] {
            let error = declare_error(&text, Some("extra"));
            assert!(error.contains(needle), "{needle}: {error}");
        }
        // Top-level bare or empty content must not default
        // to the main set or declare nothing.
        let text = FLAVORED
            .replace("content: [mainset]", "content:")
            .replace("- name: mainset", "- name: main");
        let error = declare_error(&text, None);
        assert!(error.contains("content"), "{error}");
        let text = text.replace("content:\n", "content: []\n");
        let error = declare_error(&text, None);
        assert!(error.contains("content"), "{error}");
        // A bare packageset name must not default to main.
        let text = RECIPE.replace("- name: unpackset", "- name:");
        let error = declare_error(&text, None);
        assert!(error.contains("packageset name"), "{error}");
        // Global empty checksums refuse like the flavor
        // override.
        let text = format!("{RECIPE}iso:\n  checksums: []\n");
        let error = declare_error(&text, None);
        assert!(error.contains("checksums"), "{error}");
    }

    #[test]
    fn unselected_flavor_keys_do_not_refuse_the_selected_job() {
        // Unmodelled iso keys and malformed shapes in an
        // unselected flavor build in their own job; only
        // the selected flavor is judged here.
        let text = FLAVORED.replace(
            "  arm:\n    architectures: [aarch64]\n    content: [extraset]",
            "  arm:\n    architectures: notalist\n    content: [extraset]\n    \
             iso:\n      vendor_id: EXAMPLE",
        );
        let (_dir, request) = request_with_variant(&text, Some("extra"));
        assert_eq!(deps(&request), ["extra-package", "baseiso-agama-installer"]);
        // The same key in the selected flavor refuses.
        let text = FLAVORED.replace(
            "      base: agama-installer",
            "      base: agama-installer\n      vendor_id: EXAMPLE",
        );
        let error = declare_error(&text, Some("extra"));
        assert!(error.contains("vendor_id"), "{error}");
    }

    #[test]
    fn named_set_add_sub_resolve_recursively() {
        // A named set carrying add/sub is the stock main-set
        // shape; it resolves instead of refusing.
        let text = RECIPE.replace(
            "- add: [unpackset]\n  sub: [blacklist]",
            "- name: main\n  packages: [main-package]\n  add: [unpackset]\n  sub: [blacklist]",
        );
        let (_dir, request) = request_with(&text);
        assert_eq!(deps(&request), ["main-package", "skelcd-example"]);
    }

    #[test]
    fn flavor_and_exclarch_stock_fixtures() {
        // Stock exclarch is the effective architecture
        // list: a flavor list replaces the global list, a
        // flavor without one inherits it, and a global
        // list is optional when every flavor names its
        // own. The unflavored job then has no exclarch
        // and refuses, as stock reports it excluded.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
flavors:
  extra:
    architectures: [x86_64]
  plain: {}
packagesets:
- packages: [main-package]
";
        let (_dir, request) = request_with_variant(text, Some("extra"));
        assert_eq!(deps(&request), ["main-package"]);
        let error = declare_error(text, None);
        assert!(error.contains("architectures"), "{error}");
        let error = declare_error(text, Some("plain"));
        assert!(error.contains("architectures"), "{error}");

        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
flavors:
  plain: {}
packagesets:
- packages: [main-package]
";
        let (_dir, request) = request_with_variant(text, Some("plain"));
        assert_eq!(deps(&request), ["main-package"]);

        // A dotted flavor selects in full in the stock
        // scheduler parser, but product-composer splits
        // --flavor at the dot and builds the truncated
        // flavor: declaring one flavor and building
        // another is refused instead of replicated.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
flavors:
  extra:
    content: [extraset]
  extra.foo:
    content: [fooset]
packagesets:
- name: extraset
  packages: [extra-package]
- name: fooset
  packages: [foo-package]
";
        let error = declare_error(text, Some("extra.foo"));
        assert!(error.contains("flavor"), "{error}");
        assert!(error.contains("dot"), "{error}");
        let (_dir, request) = request_with_variant(text, Some("extra.foo"));
        let error = ProductComposeBackend::new()
            .validate_init(&request)
            .unwrap_err()
            .to_string();
        assert!(error.contains("dot"), "{error}");

        // An effective architecture that is not a
        // scheduler arch name can never be scheduled,
        // yet product-composer would build a tree for
        // it beside the valid architectures; refuse it
        // by name instead of unioning its sets.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64, x86-64]
content: [main, bogusset]
packagesets:
- name: main
  packages: [main-package]
- name: bogusset
  architectures: [x86-64]
  packages: [bogus-package]
";
        let error = declare_error(text, None);
        assert!(error.contains("architecture"), "{error}");
        assert!(error.contains("x86-64"), "{error}");
        // Uppercase is not a scheduler arch name either.
        let text = text.replace("x86-64", "X86_64");
        let error = declare_error(&text, None);
        assert!(error.contains("X86_64"), "{error}");
        // Neither are digit-start or underscore-edge
        // shapes: no scheduler arch name looks like
        // those, so they refuse by name too.
        for bogus in ["9x86", "x86_64_", "x86__64"] {
            let text = text.replace("X86_64", bogus);
            let error = declare_error(&text, None);
            assert!(error.contains(bogus), "{bogus}: {error}");
        }
        // A bogus global list a flavor overrides is not
        // the effective exclarch for the flavor job; the
        // unflavored job refuses it.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86-64]
flavors:
  extra:
    architectures: [x86_64]
packagesets:
- packages: [main-package]
";
        let (_dir, request) = request_with_variant(text, Some("extra"));
        assert_eq!(deps(&request), ["main-package"]);
        let error = declare_error(text, None);
        assert!(error.contains("x86-64"), "{error}");
        // A packageset filter naming no scheduler arch
        // or no selectable flavor would silently drop
        // the set in stock and product-composer alike.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
content: [main]
packagesets:
- name: main
  packages: [main-package]
  add: [extraset]
- name: extraset
  architectures: [x86-64]
  packages: [extra-package]
";
        let error = declare_error(text, None);
        assert!(error.contains("x86-64"), "{error}");
        for filter in ["extra.foo", "extra foo", ""] {
            let text = format!(
                "product_compose_schema: 0.2\nvendor: example\nname: example\narchitectures: [x86_64]\ncontent: [main]\npackagesets:\n- name: main\n  packages: [main-package]\n  add: [extraset]\n- name: extraset\n  flavors: [{filter:?}]\n  packages: [extra-package]\n"
            );
            let error = declare_error(&text, None);
            assert!(error.contains("flavor filter"), "{filter:?}: {error}");
        }

        // A selected flavor that is not a mapping
        // refuses naming the flavor, as stock reports
        // the flavor not found for a bare flavor key.
        for flavor in ["extra:", "extra: hello", "extra: [x86_64]"] {
            let text = format!(
                "product_compose_schema: 0.2\nvendor: example\nname: example\narchitectures: [x86_64]\nflavors:\n  {flavor}\npackagesets:\n- packages: [main-package]\n"
            );
            let error = declare_error(&text, Some("extra"));
            assert!(error.contains("flavor \"extra\""), "{flavor}: {error}");
        }

        // A variant naming no declared flavor refuses
        // even when no flavors are declared at all: the
        // stock scheduler parser ignores the variant
        // then, but product-composer dies on the missing
        // flavor, so the shape fails closed here.
        for flavors in ["", "flavors:\n", "flavors: {}\n"] {
            let text = format!(
                "product_compose_schema: 0.2\nvendor: example\nname: example\narchitectures: [x86_64]\n{flavors}packagesets:\n- packages: [main-package]\n"
            );
            let error = declare_error(&text, Some("extra"));
            assert!(error.contains("flavor"), "{flavors:?}: {error}");
        }

        // Flavors itself not a mapping refuses by name
        // with or without a variant, as the
        // product-composer schema rejects the shape.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [x86_64]
flavors: hello
packagesets:
- packages: [main-package]
";
        for variant in [None, Some("extra")] {
            let error = declare_error(text, variant);
            assert!(error.contains("flavors"), "{error}");
        }

        // An empty flavor name override is ambiguous
        // between the scheduler parser and
        // product-composer, which both keep the global
        // name; refuse it like the bare-key shape.
        let text = FLAVORED.replace("name: example-extra", "name: \"\"");
        let error = declare_error(&text, Some("extra"));
        assert!(error.contains("name"), "{error}");

        // Stock unions the declared sets over every
        // listed architecture, local included, and a
        // repeated architecture declares its sets once.
        let text = "\
product_compose_schema: 0.2
vendor: example
name: example
architectures: [local, x86_64, x86_64]
content: [main, localset]
packagesets:
- name: main
  packages: [main-package]
- name: localset
  architectures: [local]
  packages: [local-package]
";
        let (_dir, request) = request_with(text);
        assert_eq!(deps(&request), ["main-package", "local-package"]);
        assert!(ProductComposeBackend::new().claimed().is_empty());
    }
}
