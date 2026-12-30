//! Module (modulemd) sidecar handling for rpm builds.
//!
//! Stock obs-build reads a non-empty `_modulemd.yml`,
//! `_modulemd.yaml`, or `_modulemd.pst` beside the recipe
//! (later names win) and, after packaging, stamps the built
//! RPMs into `OTHER/_modulemd.yaml`: `artifacts.rpms` carries
//! every built NEVRA, `license.content` the sorted unique
//! package licenses, and the source component's `ref` the
//! disturl. This module models that shape: the YAML document
//! is parsed and validated host-side, the parts only the
//! built packages decide travel as sentinel lines in a
//! rendered template, and [`MODULEMD_STAMP_SCRIPT`] fills
//! them in the root from the RPMs actually written, after
//! baselibs generation and the post-build checks, so the
//! stamped list is the final artifact list.
//!
//! The template renders in stock `writemodulemd` shape
//! (`Build::Modulemd` template over `Build::SimpleYAML`):
//! `---`/`...` document markers, template key order with
//! unknown keys sorted after the ordered ones, inline
//! dependency/arch/profile lists, folded `description`,
//! literal buildopts macros, and stock scalar quoting. The
//! dual-run comparator compares `_modulemd.yaml` bytes exact
//! apart from the NEVRA stamp slot, so a rendering drift is
//! a corpus difference, not a cosmetic one. Shapes the
//! stock renderer would mangle or this module cannot render
//! faithfully (non-mapping structural sections, non-string
//! dependency entries or mapping keys, reserved
//! `_order`/`_type`/`_start`/`_end` keys stock drops,
//! sentinel collisions) refuse naming the construct
//! instead of being dropped or approximated.
//!
//! The `.pst` refusal is a recorded scope decision, not
//! an unmodelled gap: the `.pst` sidecar is the
//! production OBS input (`bs_worker` writes it with
//! `Storable::nstore`, highest precedence), so refusing
//! it refuses OBS-server module-stream builds and only
//! local YAML-sidecar module builds are modelled. That
//! cost stands until a typed Storable reader exists
//! that is safe on package-controlled input. The only
//! Rust candidate, `chrysalis`, is unmaintained
//! since publish and its Storable parser aborts the
//! process on crafted nesting and counts (no depth
//! limit, unclamped capacity from the stream); a
//! hand-rolled parser and shelling to Perl
//! `Storable::retrieve` (blessed-hook execution on
//! package input) are both worse than refusing by
//! name. Revisit when `chrysalis` ships fixed
//! depth/count/trailing-byte handling or another
//! maintained reader appears; the reader then feeds
//! the validation and stamp pipeline here unchanged.
//!
//! Fail closed: a `.pst` sidecar (Perl Storable; the
//! scope decision above), a document that is not exactly
//! one `modulemd`
//! v2 document plus optional `modulemd-defaults` v1
//! documents, a sidecar that is not a regular file, and a
//! sidecar that cannot be read refuse naming the file
//! instead of building without the module artifact stock
//! would write. The stream identity and structural
//! sections refuse by field on exotic shapes: stock
//! `writemodulemd` stamps a missing name/stream/version,
//! a punctuated stream or context, an implausible arch,
//! and non-mapping profiles/api/filter/
//! buildopts sections verbatim, publishing a module
//! document no repository metadata can select on. That
//! fail-open stamp is a deliberate divergence: the
//! NSVCA identity (name, stream, version, context, arch)
//! plus summary must name a plausible stream and the
//! modelled sections must carry their modulemd v2
//! shapes, or the build
//! refuses naming the field. The stream arch must also
//! name the request arch, or a modelled baselibs target
//! arch the request actually generates: stock stamps
//! `data.arch` verbatim, so a sidecar naming another
//! arch would publish a stream for an architecture no
//! built artifact carries. Cross/qemu builds name the
//! target arch as the request arch, so they need no
//! exception. Unknown keys still render
//! sorted after the ordered ones, as stock renders them.

use std::path::PathBuf;

use buildcrab_core::backend::BackendError;
use buildcrab_core::contract::BuildRequest;
use serde::Deserialize;
use yaml_serde::{Mapping, Value};

/// Sentinel line the stamp script replaces with the
/// `artifacts:` block, or removes when no RPM was built.
const ARTIFACTS_SENTINEL: &str = "__buildcrab_modulemd_artifacts__";
/// Sentinel line the stamp script replaces with the
/// `license:` block, or removes when no built RPM carries
/// a license and the document names no module license.
const LICENSE_SENTINEL: &str = "__buildcrab_modulemd_license__";
/// Sentinel line the stamp script replaces with the
/// `license:` block, or with `license: {}` when no built
/// RPM carries a license and the document's license block
/// held nothing beside the stamped content.
const LICENSE_EMPTY_SENTINEL: &str = "__buildcrab_modulemd_license_empty__";
/// Sentinel line inside a kept `license:` block the stamp
/// script replaces with the `content:` list, or removes
/// when no built RPM carries a license.
const LICENSE_CONTENT_SENTINEL: &str = "__buildcrab_modulemd_license_content__";

const SENTINELS: [&str; 4] = [
    ARTIFACTS_SENTINEL,
    LICENSE_SENTINEL,
    LICENSE_EMPTY_SENTINEL,
    LICENSE_CONTENT_SENTINEL,
];

/// Keys stock `Build::SimpleYAML` silently drops from every
/// mapping it renders; a sidecar carrying one refuses
/// instead of losing it.
const RESERVED_KEYS: [&str; 4] = ["_order", "_type", "_start", "_end"];

/// One modelled modulemd sidecar: the source file it came
/// from and the rendered template the stamp script fills.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModulemdSidecar {
    /// Sidecar file name beside the recipe.
    pub file_name: String,
    /// Sidecar path as the declaration names it: beside
    /// the recipe path the request carries.
    pub input_path: PathBuf,
    /// Rendered YAML with sentinel lines for the parts the
    /// built packages decide.
    pub template: String,
}

/// The modulemd sidecar for a request, when a non-empty
/// `_modulemd.*` file stands beside the recipe. Stock
/// precedence: `.pst` over `.yaml` over `.yml`. The
/// disturl stamps the source component's `ref` only when
/// the build produces the source package, as stock stamps
/// it from the built source RPMs.
pub(crate) fn modulemd_for_request(
    request: &BuildRequest,
    source_package: &str,
    produces_source: bool,
    generated_target_arches: &[String],
) -> Result<Option<ModulemdSidecar>, BackendError> {
    // Detection is existence beside the recipe, without
    // resolving the tree: a declaration from a parsed
    // summary alone carries no readable source tree, and
    // no sidecar there is no module artifact to declare.
    // A sidecar that does stand there is read through
    // containment below and refuses on escape.
    // Stock `test -s` precedence, shared with the
    // non-rpm backends' refusal so the two cannot drift:
    // a non-empty entry wins by name order, whatever its
    // type. A directory standing there is present to
    // stock and fails its reader, so it is chosen here
    // and refused below instead of being silently
    // ignored.
    let dir = crate::host_recipe_dir(request);
    let Some(name) = crate::chosen_modulemd_sidecar(&dir) else {
        return Ok(None);
    };
    let path = dir.join(name);
    let file_name = name.to_owned();
    if !path.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(BackendError::Unsupported(format!(
            "{file_name} is not a regular file; refusing instead of building without the module artifact"
        )));
    }
    if file_name.ends_with(".pst") {
        return Err(BackendError::Unsupported(format!(
            "{file_name} is a Perl Storable modulemd sidecar with no typed reader; refusing instead of building without the module artifact"
        )));
    }
    // The sidecar is read through the same containment as
    // the recipe: a symlinked sidecar pointing outside the
    // source tree is never read.
    let resolved = buildcrab_core::backend::inside_sources(request, &path, "modulemd sidecar")?;
    let text = std::fs::read_to_string(&resolved).map_err(|error| {
        BackendError::InvalidRecipe(format!("cannot read {file_name}: {error}"))
    })?;
    let disturl = if produces_source {
        request.metadata().disturl()
    } else {
        None
    };
    let generated: Vec<&str> = generated_target_arches.iter().map(String::as_str).collect();
    let template = render_template(&text, source_package, disturl, request.arch(), &generated)
        .map_err(|error| BackendError::InvalidRecipe(format!("{file_name}: {error}")))?;
    let input_path = request
        .recipe()
        .parent()
        .map(|parent| parent.join(&file_name))
        .unwrap_or_else(|| PathBuf::from(&file_name));
    Ok(Some(ModulemdSidecar {
        file_name,
        input_path,
        template,
    }))
}

fn render_template(
    text: &str,
    source_package: &str,
    disturl: Option<&str>,
    request_arch: &str,
    generated_target_arches: &[&str],
) -> Result<String, String> {
    crate::judge_yaml_bounds(text, "modulemd YAML").map_err(|error| match error {
        BackendError::InvalidRecipe(message) => message,
        other => other.to_string(),
    })?;
    let mut documents: Vec<Value> = Vec::new();
    for document in yaml_serde::Deserializer::from_str(text) {
        let value =
            Value::deserialize(document).map_err(|error| format!("not valid YAML: {error}"))?;
        if !value.is_null() {
            documents.push(value);
        }
    }
    // First pass judges document kinds and the exactly-one
    // bound, so a defaults-only sidecar refuses on that
    // bound rather than on a defaults field.
    let mut kinds = Vec::new();
    for document in &documents {
        validate_keys(document)?;
        let mapping = document
            .as_mapping()
            .ok_or("modulemd document is not a mapping")?;
        let kind = mapping
            .get(Value::from("document"))
            .and_then(Value::as_str)
            .ok_or("modulemd document carries no document kind")?
            .to_owned();
        let version = mapping
            .get(Value::from("version"))
            .and_then(version_number)
            .ok_or("modulemd document carries no numeric version")?;
        match (kind.as_str(), version) {
            ("modulemd", 2) | ("modulemd-defaults", 1) => {}
            ("modulemd", _) => return Err("modulemd document version is not 2".into()),
            ("modulemd-defaults", _) => {
                return Err("modulemd-defaults document version is not 1".into());
            }
            _ => return Err(format!("unknown modulemd document kind {kind:?}")),
        }
        if !mapping
            .get(Value::from("data"))
            .is_some_and(Value::is_mapping)
        {
            return Err("modulemd document carries no data mapping".into());
        }
        kinds.push(kind);
    }
    let modulemd_count = kinds.iter().filter(|kind| *kind == "modulemd").count();
    if modulemd_count != 1 {
        return Err(format!(
            "need exactly one modulemd document, found {modulemd_count}"
        ));
    }
    let mut rendered = String::new();
    for (document, kind) in documents.iter_mut().zip(&kinds) {
        let mapping = document
            .as_mapping_mut()
            .ok_or("modulemd document is not a mapping")?;
        if kind == "modulemd" {
            stamp_data(mapping, source_package, disturl)?;
            let data = mapping
                .get(Value::from("data"))
                .and_then(Value::as_mapping)
                .ok_or("modulemd document carries no data mapping")?;
            validate_stream(data, request_arch, generated_target_arches)?;
        } else {
            let data = mapping
                .get(Value::from("data"))
                .and_then(Value::as_mapping)
                .ok_or("modulemd document carries no data mapping")?;
            validate_defaults(data)?;
        }
        let template = if kind == "modulemd-defaults" {
            defaults_template()
        } else {
            modulemd_template()
        };
        rendered.push_str("---\n");
        rendered.push_str(&render_value(document, Some(&template), 0, kind)?);
        rendered.push_str("\n...\n");
    }
    Ok(rendered)
}

/// An identity field as text: a string, or a number stock
/// quotes (`stream: 8` is the `8` stream, `stream: 5.6`
/// the `5.6` stream).
fn identity_text(value: Option<&Value>, field: &str) -> Result<String, String> {
    match value {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(Value::Number(number)) => Ok(number_text(number)),
        _ => Err(format!("modulemd {field} is missing or not a string")),
    }
}

/// A name/stream identity: alphanumerics with `.`, `_`,
/// `-`, `+` inside, never leading or trailing punctuation.
/// A colon, space, or slash would break the NSVC identity
/// and the dependency `name:stream` spelling stock
/// converts, so it refuses instead of stamping verbatim.
fn validate_identity(value: Option<&Value>, field: &str) -> Result<String, String> {
    let text = identity_text(value, field)?;
    let plausible = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && text
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric());
    if plausible {
        Ok(text)
    } else {
        Err(format!(
            "modulemd {field} {text:?} is not a plausible identity"
        ))
    }
}

fn string_list(value: &Value, field: &str) -> Result<(), String> {
    let items = value
        .as_sequence()
        .ok_or_else(|| format!("modulemd {field} is not a sequence of strings"))?;
    if items
        .iter()
        .all(|item| item.as_str().is_some_and(|text| !text.trim().is_empty()))
    {
        Ok(())
    } else {
        Err(format!("modulemd {field} is not a sequence of strings"))
    }
}

fn optional_string_list(data: &Mapping, key: &str, field: &str) -> Result<(), String> {
    match data.get(Value::from(key)) {
        Some(value) => string_list(value, field),
        None => Ok(()),
    }
}

/// A package name identity: [`validate_identity`] plus a
/// trailing `+`, which package names carry (`gcc-c++`,
/// `libstdc++`) and module/stream/profile names do not.
fn validate_package_name(value: Option<&Value>, field: &str) -> Result<String, String> {
    let text = identity_text(value, field)?;
    let plausible = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && text
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'+');
    if plausible {
        Ok(text)
    } else {
        Err(format!(
            "modulemd {field} {text:?} is not a plausible identity"
        ))
    }
}

/// A list of identities: every entry judged as
/// [`validate_identity`], so a punctuation-only profile
/// or package name refuses instead of stamping a name
/// nothing can select.
fn identity_list(value: &Value, field: &str) -> Result<(), String> {
    identity_list_judged(value, field, validate_identity)
}

/// A list of package names: [`identity_list`] with the
/// trailing-`+` package-name judgement.
fn package_list(value: &Value, field: &str) -> Result<(), String> {
    identity_list_judged(value, field, validate_package_name)
}

fn identity_list_judged(
    value: &Value,
    field: &str,
    judge: fn(Option<&Value>, &str) -> Result<String, String>,
) -> Result<(), String> {
    let items = value
        .as_sequence()
        .ok_or_else(|| format!("modulemd {field} is not a sequence of strings"))?;
    for item in items {
        // Entries are names, never numbers: a numeric
        // stream identity is stock quoting, a numeric
        // profile or package name is not a name.
        if item.as_str().is_none() {
            return Err(format!("modulemd {field} is not a sequence of strings"));
        }
        judge(Some(item), field)?;
    }
    Ok(())
}

fn optional_package_list(data: &Mapping, key: &str, field: &str) -> Result<(), String> {
    match data.get(Value::from(key)) {
        Some(value) => package_list(value, field),
        None => Ok(()),
    }
}

/// One plausible arch name: alphanumerics with `_`, `-`,
/// `.` inside, never leading or trailing punctuation --
/// the judgement `data.arch` carries, shared by every
/// arch list so a punctuation-only entry refuses there
/// too.
fn validate_arch(text: &str, field: &str) -> Result<(), String> {
    let plausible = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && text
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric());
    if plausible {
        Ok(())
    } else {
        Err(format!("modulemd {field} {text:?} is not a plausible arch"))
    }
}

fn optional_arch_list(data: &Mapping, key: &str, field: &str) -> Result<(), String> {
    match data.get(Value::from(key)) {
        Some(value) => {
            let items = value
                .as_sequence()
                .ok_or_else(|| format!("modulemd {field} is not a sequence of strings"))?;
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(format!("modulemd {field} is not a sequence of strings"));
                };
                validate_arch(text, field)?;
            }
            Ok(())
        }
        None => Ok(()),
    }
}

fn optional_string(data: &Mapping, key: &str, field: &str) -> Result<(), String> {
    match data.get(Value::from(key)) {
        Some(value) if value.as_str().is_some() => Ok(()),
        Some(_) => Err(format!("modulemd {field} is not a string")),
        None => Ok(()),
    }
}

/// The stream identity and modelled structural sections
/// of a modulemd v2 document. Runs after `stamp_data`, so
/// dependency lists are already in mapping form and the
/// rebuilt license/artifacts blocks are sentinels; the
/// input `license.content` shape is judged in
/// `stamp_data` before the sentinel replaces it.
fn validate_stream(
    data: &Mapping,
    request_arch: &str,
    generated_target_arches: &[&str],
) -> Result<(), String> {
    validate_identity(data.get(Value::from("name")), "data.name")?;
    validate_identity(data.get(Value::from("stream")), "data.stream")?;
    if data
        .get(Value::from("version"))
        .and_then(version_number)
        .is_none()
    {
        return Err("modulemd data.version is missing or not an unsigned integer".into());
    }
    let context = identity_text(data.get(Value::from("context")), "data.context")?;
    if context.is_empty()
        || context.len() > 13
        || !context
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !context
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !context
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
    {
        return Err(format!(
            "modulemd data.context {context:?} is not a plausible context"
        ));
    }
    let stream_arch = identity_text(data.get(Value::from("arch")), "data.arch")?;
    validate_arch(&stream_arch, "data.arch")?;
    // The stream arch names the architecture the stream
    // publishes for. It must be the request arch, or a
    // modelled baselibs target arch this request
    // actually generates (an i586 request generating
    // x86_64 baselibs under an x86_64 stream): stock
    // stamps the sidecar arch verbatim, so anything else
    // publishes a stream no built artifact carries. A
    // pairing without generation, a local-config-only or
    // reverse pairing, and a `noarch` stream all refuse
    // by field instead of stamping fail-open.
    if stream_arch != request_arch
        && !(generated_target_arches.contains(&stream_arch.as_str())
            && super::baselibs::modelled_baselibs_target(request_arch, &stream_arch))
    {
        return Err(format!(
            "modulemd data.arch {stream_arch:?} does not match request arch \
             {request_arch:?} and is not a modelled baselibs target generated \
             for it; refusing instead of publishing a stream for another \
             architecture"
        ));
    }
    match data.get(Value::from("summary")) {
        Some(Value::String(text)) if !text.trim().is_empty() => {}
        _ => return Err("modulemd data.summary is missing or not a string".into()),
    }
    optional_string(data, "description", "data.description")?;
    if let Some(license) = data.get(Value::from("license")).and_then(Value::as_mapping) {
        optional_package_list(license, "module", "data.license.module")?;
    }
    if let Some(profiles) = data.get(Value::from("profiles")) {
        let profiles = profiles
            .as_mapping()
            .ok_or("modulemd data.profiles is not a mapping")?;
        for (name, profile) in profiles {
            let name = key_str(name)?;
            validate_identity(Some(&Value::from(name)), "data.profiles name")?;
            let profile = profile
                .as_mapping()
                .ok_or_else(|| format!("modulemd data.profiles.{name} is not a mapping"))?;
            optional_string(profile, "description", "data.profiles description")?;
            optional_package_list(profile, "rpms", "data.profiles rpms")?;
        }
    }
    for section in ["api", "filter"] {
        if let Some(value) = data.get(Value::from(section)) {
            let mapping = value
                .as_mapping()
                .ok_or_else(|| format!("modulemd data.{section} is not a mapping"))?;
            optional_package_list(mapping, "rpms", &format!("data.{section}.rpms"))?;
        }
    }
    if let Some(buildopts) = data.get(Value::from("buildopts")) {
        let buildopts = buildopts
            .as_mapping()
            .ok_or("modulemd data.buildopts is not a mapping")?;
        optional_arch_list(buildopts, "arches", "data.buildopts.arches")?;
        if let Some(rpms) = buildopts.get(Value::from("rpms")) {
            let rpms = rpms
                .as_mapping()
                .ok_or("modulemd data.buildopts.rpms is not a mapping")?;
            optional_string(rpms, "macros", "data.buildopts.rpms.macros")?;
            optional_package_list(rpms, "whitelist", "data.buildopts.rpms.whitelist")?;
        }
    }
    if let Some(levels) = data.get(Value::from("servicelevels")) {
        let levels = levels
            .as_mapping()
            .ok_or("modulemd data.servicelevels is not a mapping")?;
        for (name, level) in levels {
            let name = key_str(name)?;
            validate_identity(Some(&Value::from(name)), "data.servicelevels name")?;
            let level = level
                .as_mapping()
                .ok_or_else(|| format!("modulemd data.servicelevels.{name} is not a mapping"))?;
            optional_string(level, "eol", "data.servicelevels eol")?;
        }
    }
    if let Some(references) = data.get(Value::from("references")) {
        let references = references
            .as_mapping()
            .ok_or("modulemd data.references is not a mapping")?;
        for (name, value) in references {
            if value.as_str().is_none() {
                let name = key_str(name)?;
                return Err(format!("modulemd data.references.{name} is not a string"));
            }
        }
    }
    if let Some(xmd) = data.get(Value::from("xmd"))
        && !xmd.is_mapping()
    {
        return Err("modulemd data.xmd is not a mapping".into());
    }
    if let Some(dependencies) = data
        .get(Value::from("dependencies"))
        .and_then(Value::as_sequence)
    {
        for dependency in dependencies {
            let Some(dependency) = dependency.as_mapping() else {
                continue;
            };
            for key in ["requires", "buildrequires"] {
                if let Some(mapping) = dependency.get(Value::from(key)).and_then(Value::as_mapping)
                {
                    for (name, streams) in mapping {
                        let name = key_str(name)?;
                        validate_identity(
                            Some(&Value::from(name)),
                            &format!("data.dependencies {key} name"),
                        )?;
                        // An empty stream list is the stock
                        // `name:` conversion, kept as stock
                        // renders it; entries are identities.
                        let streams = streams.as_sequence().ok_or_else(|| {
                            format!("modulemd data.dependencies {key} streams is not a sequence")
                        })?;
                        for stream in streams {
                            validate_identity(
                                Some(stream),
                                &format!("data.dependencies {key} stream"),
                            )?;
                        }
                    }
                }
            }
        }
    }
    if let Some(components) = data
        .get(Value::from("components"))
        .and_then(Value::as_mapping)
    {
        for section in ["rpms", "modules"] {
            let Some(entries) = components
                .get(Value::from(section))
                .and_then(Value::as_mapping)
            else {
                continue;
            };
            for (name, entry) in entries {
                let Some(entry) = entry.as_mapping() else {
                    continue;
                };
                let name = key_str(name)?;
                validate_package_name(
                    Some(&Value::from(name)),
                    &format!("data.components.{section} name"),
                )?;
                if entry.get(Value::from("name")).is_some() {
                    validate_package_name(
                        entry.get(Value::from("name")),
                        &format!("data.components.{section}.{name}.name"),
                    )?;
                }
                for key in ["rationale", "repository", "cache", "ref"] {
                    optional_string(
                        entry,
                        key,
                        &format!("data.components.{section}.{name}.{key}"),
                    )?;
                }
                for key in ["arches", "multilib"] {
                    optional_arch_list(
                        entry,
                        key,
                        &format!("data.components.{section}.{name}.{key}"),
                    )?;
                }
                optional_package_list(
                    entry,
                    "buildafter",
                    &format!("data.components.{section}.{name}.buildafter"),
                )?;
            }
        }
    }
    Ok(())
}

/// A modulemd-defaults v1 document: the module it defaults
/// for, and plausible stream/profile shapes when present.
fn validate_defaults(data: &Mapping) -> Result<(), String> {
    validate_identity(data.get(Value::from("module")), "defaults data.module")?;
    if data.get(Value::from("stream")).is_some() {
        validate_identity(data.get(Value::from("stream")), "defaults data.stream")?;
    }
    if let Some(profiles) = data.get(Value::from("profiles")) {
        let profiles = profiles
            .as_mapping()
            .ok_or("modulemd defaults data.profiles is not a mapping")?;
        for (stream, names) in profiles {
            let stream = key_str(stream)?;
            validate_identity(Some(&Value::from(stream)), "defaults data.profiles stream")?;
            identity_list(names, "defaults data.profiles")?;
        }
    }
    if let Some(intents) = data.get(Value::from("intents")) {
        let intents = intents
            .as_mapping()
            .ok_or("modulemd defaults data.intents is not a mapping")?;
        for (name, intent) in intents {
            let name = key_str(name)?;
            validate_identity(Some(&Value::from(name)), "defaults data.intents name")?;
            let intent = intent
                .as_mapping()
                .ok_or_else(|| format!("modulemd defaults data.intents.{name} is not a mapping"))?;
            if intent.get(Value::from("stream")).is_some() {
                validate_identity(
                    intent.get(Value::from("stream")),
                    "defaults data.intents stream",
                )?;
            }
            if let Some(profiles) = intent.get(Value::from("profiles")) {
                let profiles = profiles
                    .as_mapping()
                    .ok_or("modulemd defaults data.intents profiles is not a mapping")?;
                for (stream, names) in profiles {
                    let stream = key_str(stream)?;
                    validate_identity(
                        Some(&Value::from(stream)),
                        "defaults data.intents profiles stream",
                    )?;
                    identity_list(names, "defaults data.intents profiles")?;
                }
            }
        }
    }
    Ok(())
}

/// A document version as stock compares it numerically:
/// `2`, `2.0`, and `"2"` are the same version to
/// `writemodulemd`.
fn version_number(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_i64().and_then(|n| u64::try_from(n).ok()))
            .or_else(|| {
                number
                    .as_f64()
                    // `u64::MAX as f64` rounds up to 2^64, so
                    // the strict bound refuses every float
                    // the cast would saturate.
                    .filter(|n| n.fract() == 0.0 && *n >= 0.0 && *n < u64::MAX as f64)
                    .map(|n| n as u64)
            }),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// A mapping key as the string `validate_keys` already
/// proved it is; a non-string key refuses here too, so no
/// site substitutes an empty name for one.
fn key_str(key: &Value) -> Result<&str, String> {
    key.as_str()
        .ok_or_else(|| "modulemd mapping key is not a string".to_owned())
}

/// Every mapping key in the document is a plain string the
/// stock renderer would neither drop nor collide with a
/// stamp sentinel.
fn validate_keys(value: &Value) -> Result<(), String> {
    match value {
        Value::Mapping(mapping) => {
            for (key, nested) in mapping {
                let Some(key) = key.as_str() else {
                    return Err("modulemd mapping key is not a string".into());
                };
                if SENTINELS.contains(&key) {
                    return Err(format!(
                        "modulemd mapping key {key:?} collides with a reserved sentinel"
                    ));
                }
                if RESERVED_KEYS.contains(&key) {
                    return Err(format!(
                        "modulemd mapping carries reserved key {key:?} the stock renderer drops"
                    ));
                }
                validate_keys(nested)?;
            }
            Ok(())
        }
        Value::Sequence(items) => items.iter().try_for_each(validate_keys),
        Value::Tagged(_) => Err("modulemd document carries a tagged value".into()),
        _ => Ok(()),
    }
}

/// The host-side half of the stock stamp: dependency lists
/// become mappings, the built-package parts become
/// sentinels, and the source component's `ref` takes the
/// disturl. Structural sections in a shape stock would
/// die on or mangle refuse instead of being dropped.
fn stamp_data(
    document: &mut Mapping,
    source_package: &str,
    disturl: Option<&str>,
) -> Result<(), String> {
    let data = document
        .get_mut(Value::from("data"))
        .and_then(Value::as_mapping_mut)
        .ok_or("modulemd document carries no data mapping")?;
    if let Some(dependencies) = data.get_mut(Value::from("dependencies")) {
        let dependencies = dependencies
            .as_sequence_mut()
            .ok_or("modulemd dependencies is not a sequence")?;
        for dependency in dependencies {
            let dependency = dependency
                .as_mapping_mut()
                .ok_or("modulemd dependency entry is not a mapping")?;
            for key in ["requires", "buildrequires"] {
                let Some(value) = dependency.get(Value::from(key)) else {
                    continue;
                };
                if value.is_mapping() {
                    // Already the converted mapping form.
                    continue;
                }
                let Some(list) = value.as_sequence() else {
                    return Err(format!(
                        "modulemd dependencies {key} is not a sequence or mapping"
                    ));
                };
                let mut converted = Mapping::new();
                for entry in list {
                    let Some(entry) = entry.as_str() else {
                        return Err(format!("modulemd dependencies {key} entry is not a string"));
                    };
                    // Stock convertdeps is a Perl split, which
                    // drops trailing empty fields: "platform:"
                    // converts to an empty stream list.
                    let mut parts: Vec<&str> = entry.split(':').collect();
                    while parts.last().is_some_and(|part| part.is_empty()) {
                        parts.pop();
                    }
                    let (name, streams) = match parts.split_first() {
                        Some((name, streams)) => {
                            (*name, streams.iter().map(|s| Value::from(*s)).collect())
                        }
                        None => ("", Vec::new()),
                    };
                    converted.insert(Value::from(name), Value::Sequence(streams));
                }
                dependency.insert(Value::from(key), Value::Mapping(converted));
            }
        }
    }
    if let Some(components) = data.get_mut(Value::from("components")) {
        let components = components
            .as_mapping_mut()
            .ok_or("modulemd components is not a mapping")?;
        for section in ["rpms", "modules"] {
            if let Some(entries) = components.get_mut(Value::from(section)) {
                let entries = entries
                    .as_mapping_mut()
                    .ok_or_else(|| format!("modulemd components.{section} is not a mapping"))?;
                for (name, entry) in entries.iter_mut() {
                    if !entry.is_mapping() && !entry.is_null() {
                        let name = key_str(name)?;
                        return Err(format!(
                            "modulemd components.{section} entry {name:?} is not a mapping"
                        ));
                    }
                }
            }
        }
    }
    data.remove(Value::from("artifacts"));
    // The license content is rebuilt by the stamp script
    // from the built package licenses. A module license
    // (and any other license key stock preserves) stays
    // beside a content sentinel; a license block holding
    // nothing else collapses to the empty sentinel, and
    // no license block at all to the plain sentinel,
    // removed when no built package carries a license.
    match data.remove(Value::from("license")) {
        None => {
            data.insert(Value::from(LICENSE_SENTINEL), Value::from(""));
        }
        Some(Value::Mapping(mut license)) => {
            // The content shape is judged on the input
            // before the sentinel replaces it: an exotic
            // stale content refuses by field instead of
            // being silently discarded by the stamp.
            optional_string_list(&license, "content", "data.license.content")?;
            license.remove(Value::from("content"));
            if license.is_empty() {
                data.insert(Value::from(LICENSE_EMPTY_SENTINEL), Value::from(""));
            } else {
                license.insert(Value::from(LICENSE_CONTENT_SENTINEL), Value::from(""));
                data.insert(Value::from("license"), Value::Mapping(license));
            }
        }
        Some(_) => return Err("modulemd license is not a mapping".into()),
    }
    data.insert(Value::from(ARTIFACTS_SENTINEL), Value::from(""));
    if let Some(disturl) = disturl
        && let Some(component) = data
            .get_mut(Value::from("components"))
            .and_then(Value::as_mapping_mut)
            .and_then(|components| components.get_mut(Value::from("rpms")))
            .and_then(Value::as_mapping_mut)
            .and_then(|rpms| rpms.get_mut(Value::from(source_package)))
    {
        if component.is_null() {
            *component = Value::Mapping(Mapping::new());
        }
        if let Some(component) = component.as_mapping_mut() {
            // Judged on the input before the disturl
            // overwrites it, as license.content is above.
            optional_string(
                component,
                "ref",
                &format!("data.components.rpms.{source_package}.ref"),
            )?;
            component.insert(Value::from("ref"), Value::from(disturl));
        }
    }
    Ok(())
}

/// How a scalar renders under the stock template.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalarKind {
    Plain,
    Number,
    Bool,
    Folded,
    Literal,
    Inline,
}

/// One node of the stock `Build::Modulemd` render
/// template: key order, per-key child templates, a `*`
/// child template, and the scalar kind for leaf values.
struct Template {
    order: &'static [&'static str],
    children: Vec<(&'static str, Template)>,
    star: Option<Box<Template>>,
    kind: ScalarKind,
}

impl Template {
    fn plain() -> Self {
        Template {
            order: &[],
            children: Vec::new(),
            star: None,
            kind: ScalarKind::Plain,
        }
    }

    fn kind(kind: ScalarKind) -> Self {
        Template {
            kind,
            ..Template::plain()
        }
    }

    fn ordered(order: &'static [&'static str], children: Vec<(&'static str, Template)>) -> Self {
        Template {
            order,
            children,
            star: None,
            kind: ScalarKind::Plain,
        }
    }

    fn star(star: Template) -> Self {
        Template {
            star: Some(Box::new(star)),
            ..Template::plain()
        }
    }

    fn child(&self, key: &str) -> Option<&Template> {
        self.children
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, template)| template)
            .or(self.star.as_deref())
    }
}

fn component_template(order: &'static [&'static str], rpm: bool) -> Template {
    let mut children = vec![("buildorder", Template::kind(ScalarKind::Number))];
    if rpm {
        children.push(("buildroot", Template::kind(ScalarKind::Bool)));
        children.push(("srpm-buildroot", Template::kind(ScalarKind::Bool)));
        children.push(("arches", Template::kind(ScalarKind::Inline)));
        children.push(("multilib", Template::kind(ScalarKind::Inline)));
    }
    children.push(("buildonly", Template::kind(ScalarKind::Bool)));
    Template::ordered(order, children)
}

/// The stock modulemd render template.
fn modulemd_template() -> Template {
    let dependencies = Template {
        children: vec![
            (
                "requires",
                Template::star(Template::kind(ScalarKind::Inline)),
            ),
            (
                "buildrequires",
                Template::star(Template::kind(ScalarKind::Inline)),
            ),
        ],
        ..Template::plain()
    };
    let data = Template::ordered(
        &[
            "name",
            "stream",
            "version",
            "context",
            "arch",
            "summary",
            "description",
            "servicelevels",
            "license",
            "xmd",
            "dependencies",
            "references",
            "profiles",
            "api",
            "filter",
            "buildopts",
            "components",
            "artifacts",
        ],
        vec![
            ("version", Template::kind(ScalarKind::Number)),
            ("description", Template::kind(ScalarKind::Folded)),
            (
                "license",
                Template::ordered(&["module", "content"], Vec::new()),
            ),
            ("dependencies", dependencies),
            (
                "buildopts",
                Template::ordered(
                    &["rpms", "arches"],
                    vec![
                        (
                            "rpms",
                            Template::ordered(
                                &["macros", "whitelist"],
                                vec![("macros", Template::kind(ScalarKind::Literal))],
                            ),
                        ),
                        ("arches", Template::kind(ScalarKind::Inline)),
                    ],
                ),
            ),
            (
                "components",
                Template::ordered(
                    &["rpms", "modules"],
                    vec![
                        (
                            "rpms",
                            Template::star(component_template(
                                &[
                                    "rationale",
                                    "name",
                                    "repository",
                                    "cache",
                                    "ref",
                                    "buildroot",
                                    "srpm-buildroot",
                                    "buildorder",
                                    "buildafter",
                                    "buildonly",
                                    "arches",
                                    "multilib",
                                ],
                                true,
                            )),
                        ),
                        (
                            "modules",
                            Template::star(component_template(
                                &[
                                    "rationale",
                                    "repository",
                                    "ref",
                                    "buildorder",
                                    "buildafter",
                                    "buildonly",
                                ],
                                false,
                            )),
                        ),
                    ],
                ),
            ),
        ],
    );
    Template::ordered(
        &["document", "version", "data"],
        vec![
            ("version", Template::kind(ScalarKind::Number)),
            ("data", data),
        ],
    )
}

/// The stock modulemd-defaults render template.
fn defaults_template() -> Template {
    let data = Template::ordered(
        &["module", "modified", "stream", "profiles", "intents"],
        vec![
            ("modified", Template::kind(ScalarKind::Number)),
            (
                "profiles",
                Template::star(Template::kind(ScalarKind::Inline)),
            ),
            (
                "intents",
                Template::star(Template::ordered(
                    &["stream", "profiles"],
                    vec![(
                        "profiles",
                        Template::star(Template::kind(ScalarKind::Inline)),
                    )],
                )),
            ),
        ],
    );
    Template::ordered(
        &["document", "version", "data"],
        vec![
            ("version", Template::kind(ScalarKind::Number)),
            ("data", data),
        ],
    )
}

/// The ordered position a sentinel line occupies: the
/// block it stands for.
fn sentinel_position(key: &str) -> &str {
    match key {
        ARTIFACTS_SENTINEL => "artifacts",
        LICENSE_SENTINEL | LICENSE_EMPTY_SENTINEL => "license",
        LICENSE_CONTENT_SENTINEL => "content",
        other => other,
    }
}

/// Render one value in stock shape. The first line carries
/// no leading indent (the caller places it); following
/// lines are indented absolutely from `indent`, the
/// indent of the containing key or sequence item.
fn render_value(
    value: &Value,
    template: Option<&Template>,
    indent: usize,
    path: &str,
) -> Result<String, String> {
    match value {
        Value::Mapping(mapping) => render_mapping(mapping, template, indent, path),
        Value::Sequence(items) => render_sequence(items, template, indent, path),
        _ => render_scalar(value, template, indent, path),
    }
}

fn render_mapping(
    mapping: &Mapping,
    template: Option<&Template>,
    indent: usize,
    path: &str,
) -> Result<String, String> {
    if mapping.is_empty() {
        return Ok("{}".into());
    }
    let inline = template.is_some_and(|template| template.kind == ScalarKind::Inline);
    let mut keys: Vec<&str> = mapping.keys().map(key_str).collect::<Result<Vec<_>, _>>()?;
    let order: &[&str] = template.map_or(&[], |template| template.order);
    keys.sort_by(|a, b| {
        let rank = |key: &str| {
            order
                .iter()
                .position(|ordered| *ordered == sentinel_position(key))
        };
        match (rank(a), rank(b)) {
            (Some(a_rank), Some(b_rank)) => a_rank.cmp(&b_rank).then_with(|| a.cmp(b)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.cmp(b),
        }
    });
    let mut parts = Vec::new();
    for key in keys {
        let value = &mapping[Value::from(key)];
        let child = template.and_then(|template| template.child(sentinel_position(key)));
        let child_path = format!("{path}.{key}");
        if inline {
            let rendered = render_inline(value, child, &child_path)?;
            parts.push(format!("{}: {rendered}", stock_string(key, false)));
            continue;
        }
        let rendered = match value {
            Value::Mapping(nested) if !nested.is_empty() && !is_inline(child) => {
                format!(
                    "\n{}{}",
                    " ".repeat(indent + 2),
                    render_value(value, child, indent + 2, &child_path)?
                )
            }
            Value::Sequence(items) if !items.is_empty() && !is_inline(child) => {
                format!(
                    "\n{}{}",
                    " ".repeat(indent),
                    render_value(value, child, indent, &child_path)?
                )
            }
            _ => format!(" {}", render_value(value, child, indent + 2, &child_path)?),
        };
        parts.push(format!("{}:{rendered}", stock_string(key, false)));
    }
    if inline {
        Ok(format!("{{{}}}", parts.join(", ")))
    } else {
        Ok(parts.join(&format!("\n{}", " ".repeat(indent))))
    }
}

fn is_inline(template: Option<&Template>) -> bool {
    template.is_some_and(|template| template.kind == ScalarKind::Inline)
}

fn render_sequence(
    items: &[Value],
    template: Option<&Template>,
    indent: usize,
    path: &str,
) -> Result<String, String> {
    if items.is_empty() {
        return Ok("[]".into());
    }
    if is_inline(template) {
        let rendered: Result<Vec<String>, String> = items
            .iter()
            .map(|item| render_inline(item, template, path))
            .collect();
        return Ok(format!("[{}]", rendered?.join(", ")));
    }
    let mut parts = Vec::new();
    for item in items {
        parts.push(format!(
            "- {}",
            render_value(item, template, indent + 2, path)?
        ));
    }
    Ok(parts.join(&format!("\n{}", " ".repeat(indent))))
}

/// A value inside an inline list or mapping: stock renders
/// nested collections inline there too.
fn render_inline(value: &Value, template: Option<&Template>, path: &str) -> Result<String, String> {
    match value {
        Value::Mapping(mapping) => {
            if mapping.is_empty() {
                return Ok("{}".into());
            }
            let mut keys: Vec<&str> = mapping.keys().map(key_str).collect::<Result<Vec<_>, _>>()?;
            keys.sort_unstable();
            let mut parts = Vec::new();
            for key in keys {
                let child = template.and_then(|template| template.child(key));
                parts.push(format!(
                    "{}: {}",
                    stock_string(key, false),
                    render_inline(&mapping[Value::from(key)], child, path)?
                ));
            }
            Ok(format!("{{{}}}", parts.join(", ")))
        }
        Value::Sequence(items) => {
            let rendered: Result<Vec<String>, String> = items
                .iter()
                .map(|item| render_inline(item, template, path))
                .collect();
            Ok(format!("[{}]", rendered?.join(", ")))
        }
        _ => render_scalar_inline(value, path),
    }
}

fn render_scalar(
    value: &Value,
    template: Option<&Template>,
    indent: usize,
    path: &str,
) -> Result<String, String> {
    if value.is_null() {
        return Ok("~".into());
    }
    match template.map_or(ScalarKind::Plain, |template| template.kind) {
        ScalarKind::Number => stock_number(value, path),
        ScalarKind::Bool => Ok(if perl_truthy(value) {
            "true".into()
        } else {
            "false".into()
        }),
        ScalarKind::Folded => Ok(stock_folded(&scalar_text(value), indent)),
        ScalarKind::Literal => Ok(stock_literal(&scalar_text(value), indent)),
        ScalarKind::Plain | ScalarKind::Inline => Ok(match value {
            Value::String(text) => stock_string(text, false),
            Value::Bool(true) => "\"1\"".into(),
            Value::Bool(false) => "''".into(),
            Value::Number(number) => format!("\"{}\"", number_text(number)),
            _ => "~".into(),
        }),
    }
}

fn render_scalar_inline(value: &Value, path: &str) -> Result<String, String> {
    let _ = path;
    if value.is_null() {
        return Ok("~".into());
    }
    Ok(match value {
        Value::String(text) => stock_string(text, true),
        Value::Bool(true) => "\"1\"".into(),
        Value::Bool(false) => "''".into(),
        Value::Number(number) => format!("\"{}\"", number_text(number)),
        _ => "~".into(),
    })
}

/// A scalar as stock stringifies it before the folded and
/// literal renderers.
fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(true) => "1".into(),
        Value::Bool(false) => String::new(),
        Value::Number(number) => number_text(number),
        _ => String::new(),
    }
}

fn perl_truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        Value::String(text) => !text.is_empty() && text != "0",
        _ => false,
    }
}

fn number_text(number: &yaml_serde::Number) -> String {
    if let Some(n) = number.as_i64() {
        return n.to_string();
    }
    if let Some(n) = number.as_u64() {
        return n.to_string();
    }
    let n = number.as_f64().unwrap_or_default();
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{n:.0}")
    } else {
        // Perl stringifies a float with %.15g; the shortest
        // round-trip form matches it for the decimal values
        // a modulemd carries (a stream or version decimal).
        format!("{n}")
    }
}

/// Stock `unparse_number`: leading zeros stripped from an
/// integer, an integral float without a fraction, other
/// numbers in `%g` shape. A non-numeric value in a number
/// field refuses instead of numifying to zero.
fn stock_number(value: &Value, path: &str) -> Result<String, String> {
    let text = match value {
        Value::Number(number) => number_text(number),
        Value::Bool(true) => "1".into(),
        Value::Bool(false) => "0".into(),
        Value::String(text) if looks_like_number(text) => text.clone(),
        _ => {
            return Err(format!(
                "modulemd {path} is not numeric where the stock template renders a number"
            ));
        }
    };
    if let Some(stripped) = text
        .strip_prefix('0')
        .filter(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    {
        let trimmed = stripped.trim_start_matches('0');
        return Ok(if trimmed.is_empty() {
            "0".into()
        } else {
            trimmed.into()
        });
    }
    if text.bytes().all(|b| b.is_ascii_digit()) && !text.is_empty() {
        return Ok(text);
    }
    let parsed: f64 = text.parse().map_err(|_| {
        format!("modulemd {path} is not numeric where the stock template renders a number")
    })?;
    if parsed.fract() == 0.0 {
        Ok(format!("{parsed:.0}"))
    } else {
        Ok(format!("{parsed}"))
    }
}

/// Perl `Scalar::Util::looks_like_number` for the shapes a
/// modulemd scalar carries.
fn looks_like_number(text: &str) -> bool {
    let text = text.trim();
    if matches!(
        text.to_ascii_lowercase().as_str(),
        "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity" | "nan"
    ) {
        return true;
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
        index += 1;
    }
    let mut digits = 0;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
        digits += 1;
    }
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
            digits += 1;
        }
    }
    if digits == 0 {
        return false;
    }
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            index += 1;
        }
        let exponent_digits = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == exponent_digits {
            return false;
        }
    }
    index == bytes.len()
}

/// Stock `unparse_string`.
fn stock_string(text: &str, inline: bool) -> String {
    if text.is_empty() {
        return "''".into();
    }
    if looks_like_number(text) {
        return format!("\"{text}\"");
    }
    if text
        .chars()
        .any(|c| (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) || c == '\'')
    {
        let mut out = String::from("\"");
        for c in text.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\0' => out.push_str("\\0"),
                '\x07' => out.push_str("\\a"),
                '\x08' => out.push_str("\\b"),
                '\t' => out.push_str("\\t"),
                '\n' => out.push_str("\\n"),
                '\x0b' => out.push_str("\\v"),
                '\x0c' => out.push_str("\\f"),
                '\r' => out.push_str("\\r"),
                '\x1b' => out.push_str("\\e"),
                '\u{85}' => out.push_str("\\N"),
                c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => {
                    out.push_str(&format!("\\x{:X}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        return out;
    }
    let first = text.chars().next().unwrap_or_default();
    if "!&*{}[]|>@`\"'#%, ".contains(first)
        || (inline && text.chars().any(|c| ",[]{}".contains(c)))
        || text.contains(": ")
        || text.contains(" #")
        || text.ends_with([':', ' ', '\t'])
        || matches!(text, "~" | "null" | "true" | "false")
        || text.starts_with("---")
        || text.starts_with("...")
        || ((first == '-' || first == '?' || first == ':')
            && text[1..].chars().next().is_none_or(char::is_whitespace))
    {
        return format!("'{text}'");
    }
    text.to_owned()
}

/// Stock `unparse_literal` at the given content indent.
fn stock_literal(text: &str, indent: usize) -> String {
    if text.is_empty()
        || text
            .chars()
            .any(|c| ((c as u32) < 0x20 && c != '\n') || (0x7f..=0x9f).contains(&(c as u32)))
    {
        return stock_string(text, false);
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    let mut out = String::from("|");
    if lines
        .iter()
        .find(|line| !line.is_empty())
        .is_some_and(|line| line.starts_with(' '))
    {
        out.push('2');
    }
    if lines.last().is_some_and(|line| !line.is_empty()) {
        out.push('-');
    } else {
        lines.pop();
        if lines.last().is_some_and(|line| line.is_empty()) {
            out.push('+');
        }
    }
    for line in lines {
        out.push('\n');
        if !line.is_empty() {
            out.push_str(&" ".repeat(indent));
            out.push_str(line);
        }
    }
    out
}

/// Stock `unparse_folded` at the given content indent:
/// wrap at 78 columns (at least 40 of text), lines
/// starting with a space keep their shape.
fn stock_folded(text: &str, indent: usize) -> String {
    if text.is_empty()
        || text
            .chars()
            .any(|c| ((c as u32) < 0x20 && c != '\n') || (0x7f..=0x9f).contains(&(c as u32)))
    {
        return stock_string(text, false);
    }
    let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    let mut out = String::from(">");
    if lines
        .iter()
        .find(|line| !line.is_empty())
        .is_some_and(|line| line.starts_with(' '))
    {
        out.push('2');
    }
    if lines.last().is_some_and(|line| !line.is_empty()) {
        out.push('-');
    } else {
        lines.pop();
        if lines.last().is_some_and(|line| line.is_empty()) {
            out.push('+');
        }
    }
    let limit = (78usize.saturating_sub(indent)).max(40);
    let mut wrapped: Vec<String> = Vec::new();
    let mut need_blank = false;
    for line in lines {
        if line.starts_with(' ') {
            wrapped.push(line);
            need_blank = false;
            continue;
        }
        if need_blank {
            wrapped.push(String::new());
        }
        let mut rest = line.as_str();
        while rest.chars().count() > limit {
            // Stock breaks at the longest head of at most
            // limit + 1 characters ending in a non-space
            // before a space and a non-space tail, else at
            // the first such space (a long first word).
            let spaces: Vec<usize> = rest
                .char_indices()
                .filter(|(_, c)| *c == ' ')
                .map(|(at, _)| at)
                .filter(|at| {
                    *at > 0
                        && !rest[..*at].ends_with(' ')
                        && !rest[at + 1..].starts_with(' ')
                        && at + 1 < rest.len()
                })
                .collect();
            let break_at = spaces
                .iter()
                .rev()
                .find(|at| rest[..**at].chars().count() <= limit + 1)
                .or_else(|| spaces.first())
                .copied();
            let Some(at) = break_at else { break };
            wrapped.push(rest[..at].to_owned());
            rest = &rest[at + 1..];
        }
        wrapped.push(rest.to_owned());
        need_blank = true;
    }
    for line in wrapped {
        out.push('\n');
        if !line.is_empty() {
            out.push_str(&" ".repeat(indent));
            out.push_str(&line);
        }
    }
    out
}

/// In-root stamp script: fills the template sentinels from
/// the RPMs under the topdir and writes the module
/// artifact. Arguments: topdir, template, output. Every
/// record field is charset-checked before it reaches the
/// YAML; a field outside the modelled shape fails the step
/// naming the package instead of writing a document the
/// publisher would misread. Items render in stock shape:
/// sequence items at the key indent, NEVRAs plain, license
/// strings under stock quoting. The stamped artifact
/// carries canonical metadata: mode 0644 regardless of the
/// ambient umask or a pre-existing file's mode, and under
/// a declared epoch (the step environment carries
/// `SOURCE_DATE_EPOCH`/`SOURCE_DATE_EPOCH_MTIME` beside
/// rpmbuild and baselibs) the mtime clamp instead of wall
/// time; a non-numeric epoch environment (both variables
/// validated when present, leading zeros decimal, never
/// octal) or a symlinked / non-regular pre-existing
/// output refuses before anything is probed or written.
pub const MODULEMD_STAMP_SCRIPT: &str = r##"set -e
export LC_ALL=C
topdir=$1; template=$2; out=$3
# Validate the epoch environment and the output shape
# before probing the artifact tree or writing anything:
# both epoch variables validate when present, leading
# zeros are decimal (strip them, never octal arithmetic),
# and the mtime clamp is SOURCE_DATE_EPOCH_MTIME when
# set, else epoch+1.
epoch_mtime=
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
  case "$SOURCE_DATE_EPOCH" in *[!0-9]*) echo "modulemd: SOURCE_DATE_EPOCH is not numeric: $SOURCE_DATE_EPOCH" >&2; exit 1;; esac
  epoch=$SOURCE_DATE_EPOCH
  while case "$epoch" in 0?*) true;; *) false;; esac; do epoch=${epoch#0}; done
  [ "${#epoch}" -gt 10 ] && { echo "modulemd: SOURCE_DATE_EPOCH is out of range: $SOURCE_DATE_EPOCH" >&2; exit 1; }
  epoch_mtime=$((epoch + 1))
fi
if [ -n "${SOURCE_DATE_EPOCH_MTIME:-}" ]; then
  case "$SOURCE_DATE_EPOCH_MTIME" in *[!0-9]*) echo "modulemd: SOURCE_DATE_EPOCH_MTIME is not numeric: $SOURCE_DATE_EPOCH_MTIME" >&2; exit 1;; esac
  epoch_mtime=$SOURCE_DATE_EPOCH_MTIME
  while case "$epoch_mtime" in 0?*) true;; *) false;; esac; do epoch_mtime=${epoch_mtime#0}; done
  [ "${#epoch_mtime}" -gt 10 ] && { echo "modulemd: SOURCE_DATE_EPOCH_MTIME is out of range: $SOURCE_DATE_EPOCH_MTIME" >&2; exit 1; }
fi
[ -L "$out" ] && { echo "modulemd: output is a symlink: $out" >&2; exit 1; }
[ -e "$out" ] && [ ! -f "$out" ] && { echo "modulemd: output is not a regular file: $out" >&2; exit 1; }
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
# Fail closed on an artifact tree that cannot be read in
# full: a missing directory, an unreadable subtree, any
# symlink in the tree (a symlinked rpm, or a symlinked
# subdirectory find would not descend, dropping the rpms
# under it), a non-regular *.rpm entry (directory, fifo,
# device), or no built rpms at all refuses naming the
# shape instead of stamping a document with artifacts
# silently dropped. A tree whose only rpm is the empty
# module hack still stamps with no artifacts.
for dir in "$topdir/RPMS" "$topdir/SRPMS"; do
  [ -L "$dir" ] && { echo "modulemd: artifact directory is a symlink: $dir" >&2; exit 1; }
  [ -d "$dir" ] || { echo "modulemd: artifact directory missing: $dir" >&2; exit 1; }
done
find "$topdir/RPMS" "$topdir/SRPMS" -type l > "$work/links" || { echo "modulemd: cannot read artifact tree under $topdir; refusing" >&2; exit 1; }
[ -s "$work/links" ] && { echo "modulemd: artifact tree contains a symlink: $(head -n 1 "$work/links")" >&2; exit 1; }
find "$topdir/RPMS" "$topdir/SRPMS" -name '*.rpm' > "$work/rpms.unsorted" || { echo "modulemd: cannot read artifact tree under $topdir; refusing" >&2; exit 1; }
sort "$work/rpms.unsorted" > "$work/rpms" || exit 1
[ -s "$work/rpms" ] || { echo "modulemd: no built rpms under $topdir; refusing" >&2; exit 1; }
: > "$work/artifacts"; : > "$work/licenses"
while IFS= read -r rpm; do
  [ -n "$rpm" ] || continue
  [ -L "$rpm" ] && { echo "modulemd: built rpm is a symlink: $rpm" >&2; exit 1; }
  [ -f "$rpm" ] || { echo "modulemd: built rpm is not a regular file: $rpm" >&2; exit 1; }
  rec=$(rpm -qp --queryformat '%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}' "$rpm") || exit 1
  license=$(rpm -qp --queryformat '%{LICENSE}' "$rpm") || exit 1
  name=${rec%%|*}; rest=${rec#*|}
  epoch=${rest%%|*}; rest=${rest#*|}
  version=${rest%%|*}; rest=${rest#*|}
  release=${rest%%|*}; arch=${rest#*|}
  # The NEVRA arch is the filename arch stock stamps: a
  # source rpm carries ARCH noarch in its header, so
  # trusting the tag stamps the binary arch twice and
  # drops the .src entry. A filename with no arch
  # component refuses instead of guessing.
  base=${rpm##*/}
  stem=${base%.rpm}
  case "$stem" in
    *.*) arch=${stem##*.} ;;
    *) echo "modulemd: built rpm filename carries no arch: $base" >&2; exit 1 ;;
  esac
  # The arch dot must sit after the release component: an
  # arch-less filename with a dotted version or release
  # would otherwise stamp a version fragment as the arch.
  # Release is charset-checked below before any use in
  # output, and quoted here so it cannot inject a glob.
  case "$stem" in
    *-"$release"."$arch") ;;
    *) echo "modulemd: built rpm filename carries no arch: $base" >&2; exit 1 ;;
  esac
  # A modelled arch is a letter-led word: a hyphenated or
  # numeric fragment is a version or release piece the
  # arch-less filename leaked, never an arch.
  case "$arch" in
    [A-Za-z]*[!A-Za-z0-9_]*|[!A-Za-z]*|'')
      echo "modulemd: built rpm filename carries no arch: $base" >&2; exit 1 ;;
  esac
  [ "$name" = empty-modulemd-hack ] && continue
  [ "$epoch" = '(none)' ] && epoch=0
  for field in "$name" "$version" "$release" "$arch"; do
    case "$field" in ''|*[!A-Za-z0-9._+~^-]*) echo "modulemd: package field is not modelled: $field" >&2; exit 1;; esac
  done
  case "$epoch" in ''|*[!0-9]*) echo "modulemd: epoch is not modelled: $epoch" >&2; exit 1;; esac
  case "$license" in *[![:print:]]*) echo "modulemd: license of $name is not printable; refusing" >&2; exit 1;; esac
  printf '%s\n' "$name-$epoch:$version-$release.$arch" >> "$work/artifacts"
  [ -n "$license" ] && printf '%s\n' "$license" >> "$work/licenses"
done < "$work/rpms"
sort -u "$work/licenses" > "$work/licenses.sorted"
awk -v artifacts="$work/artifacts" -v licenses="$work/licenses.sorted" '
  function quote(s,   t, sq) {
    sq = sprintf("%c", 39)
    if (s == "") return sq sq
    if (s ~ /^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?$/) return "\"" s "\""
    if (index(s, sq)) {
      t = s; gsub(/\\/, "\\\\", t); gsub(/"/, "\\\"", t)
      return "\"" t "\""
    }
    if (index("!&*{}[]|>@`\"#%, ", substr(s, 1, 1))) return sq s sq
    if (s ~ /: / || s ~ / #/ || s ~ /[: ]$/) return sq s sq
    if (s == "~" || s == "null" || s == "true" || s == "false") return sq s sq
    if (s ~ /^---/ || s ~ /^\.\.\./) return sq s sq
    if (s ~ /^[-?:]([ ]|$)/) return sq s sq
    return s
  }
  function emit_items(file, quoted,   line) {
    while ((getline line < file) > 0) {
      if (quoted) line = quote(line)
      printf "    - %s\n", line
    }
    close(file)
  }
  function count(file,   n, line) {
    n = 0
    while ((getline line < file) > 0) n++
    close(file)
    return n
  }
  /^  __buildcrab_modulemd_artifacts__:/ {
    seen_artifacts++
    if (count(artifacts) > 0) {
      print "  artifacts:"
      print "    rpms:"
      emit_items(artifacts, 0)
    }
    next
  }
  /^  __buildcrab_modulemd_license__:/ {
    seen_license++
    if (count(licenses) > 0) {
      print "  license:"
      print "    content:"
      emit_items(licenses, 1)
    }
    next
  }
  /^  __buildcrab_modulemd_license_empty__:/ {
    seen_license++
    if (count(licenses) > 0) {
      print "  license:"
      print "    content:"
      emit_items(licenses, 1)
    } else {
      print "  license: {}"
    }
    next
  }
  /^    __buildcrab_modulemd_license_content__:/ {
    seen_license++
    if (count(licenses) > 0) {
      print "    content:"
      emit_items(licenses, 1)
    }
    next
  }
  { print }
  END {
    if (seen_artifacts != 1 || seen_license != 1) {
      print "modulemd: template sentinel missing; refusing" > "/dev/stderr"
      exit 1
    }
  }
' "$template" > "$work/out" || exit 1
[ -s "$work/out" ] || { echo "modulemd: stamped document is empty; refusing" >&2; exit 1; }
outdir=$(dirname "$out")
[ -L "$outdir" ] && { echo "modulemd: output directory is a symlink: $outdir" >&2; exit 1; }
mkdir -p "$outdir" || exit 1
[ -L "$outdir" ] && { echo "modulemd: output directory is a symlink: $outdir" >&2; exit 1; }
# Publish exclusively: the rpm queries above run recipe-
# adjacent tooling, so a symlink planted at the output
# meanwhile must never be stamped through. Removing the
# writer-owned output and creating it with noclobber
# refuses a replant instead of truncating its target; a
# pre-existing regular output is replaced as before.
rm -f "$out" || exit 1
(set -C; cat "$work/out" > "$out") || exit 1
[ -f "$out" ] && [ ! -L "$out" ] || { echo "modulemd: output is not a regular file: $out" >&2; exit 1; }
chmod 644 "$out" || exit 1
if [ -n "$epoch_mtime" ]; then
  # GNU touch takes @epoch; BSD touch takes an ISO
  # timestamp, which BSD date derives from the epoch.
  touch -d "@$epoch_mtime" "$out" 2>/dev/null || {
    # BSD touch clamps past 9223372036 instead of
    # refusing; the roundtrip keeps a GNU date (where
    # -r names a reference file) from pinning wrong.
    [ "$epoch_mtime" -le 9223372036 ] &&
    iso=$(date -u -r "$epoch_mtime" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null) &&
    [ "$(date -u -j -f %Y-%m-%dT%H:%M:%SZ "$iso" +%s 2>/dev/null)" = "$epoch_mtime" ] &&
    touch -d "$iso" "$out"
  } || exit 1
fi
"##;

#[cfg(test)]
mod tests {
    use super::*;

    const SIDECAR: &str = "\
document: modulemd
version: 2
data:
  name: demo
  stream: stable
  version: 20260101000000
  context: abc123
  arch: x86_64
  summary: Demo module
  license:
    module:
      - MIT
    content:
      - StaleLicense
  dependencies:
    - buildrequires:
        - platform:el9
      requires:
        - platform:el9
        - other:1:2
  components:
    rpms:
      demo:
        rationale: The demo package
        ref: oldref
  artifacts:
    rpms:
      - stale-0:1-1.x86_64
";

    #[test]
    fn version_number_refuses_floats_past_u64() {
        for (text, expected) in [
            ("2", Some(2)),
            ("2.0", Some(2)),
            ("1.5", None),
            ("-1.0", None),
            ("1.0e30", None),
            ("18446744073709551616.0", None),
        ] {
            let value: Value = yaml_serde::from_str(text).unwrap();
            assert_eq!(version_number(&value), expected, "{text}");
        }
        // The same bound at the document surface: a huge
        // float data.version refuses by field instead of
        // saturating into an accepted version.
        let error = render_template(
            &SIDECAR.replace("version: 20260101000000", "version: 1.0e30"),
            "demo",
            None,
            "x86_64",
            &[],
        )
        .unwrap_err();
        assert!(error.contains("data.version"), "{error}");
    }

    #[test]
    fn mapping_key_refuses_non_string() {
        assert_eq!(key_str(&Value::from("name")).unwrap(), "name");
        let error = key_str(&Value::from(42)).unwrap_err();
        assert!(error.contains("not a string"), "{error}");
    }

    #[test]
    fn template_stamps_host_side_parts() {
        let template =
            render_template(SIDECAR, "demo", Some("obs://example/demo"), "x86_64", &[]).unwrap();
        assert!(template.contains(ARTIFACTS_SENTINEL), "{template}");
        assert!(template.contains(LICENSE_CONTENT_SENTINEL), "{template}");
        assert!(template.contains("MIT"), "{template}");
        assert!(!template.contains("StaleLicense"), "{template}");
        assert!(!template.contains("stale-0"), "{template}");
        assert!(template.contains("obs://example/demo"), "{template}");
        assert!(!template.contains("oldref"), "{template}");
        // Dependency lists become inline mappings, numeric
        // stream names quoted as stock quotes them.
        assert!(template.contains("platform: [el9]"), "{template}");
        assert!(template.contains("other: [\"1\", \"2\"]"), "{template}");
        let template = render_template(
            &SIDECAR.replace("- other:1:2", "- 'other:'"),
            "demo",
            None,
            "x86_64",
            &[],
        )
        .unwrap();
        assert!(template.contains("other: []"), "{template}");
    }

    #[test]
    fn template_renders_stock_document_shape() {
        // Stock writemodulemd renders through Build::Modulemd /
        // Build::SimpleYAML: ---/... document markers, template
        // key order (license before components, artifacts last),
        // folded description, block sequences at the key indent,
        // and inline dependency/arch lists. The dual-run
        // comparator compares _modulemd.yaml bytes exact apart
        // from the NEVRA stamp slot, so the template the stamp
        // script fills must already carry that shape.
        let text = "\
document: modulemd
version: 2
data:
  components:
    rpms:
      demo:
        ref: oldref
        rationale: The demo package
        buildroot: true
        arches: [x86_64, aarch64]
  license:
    module: [MIT]
    content: [StaleLicense]
  description: >-
    Corpus module for the buildcrab OBS harness dual-run.
  summary: Demo module
  arch: x86_64
  context: abc123
  version: 20260101000000
  stream: stable
  name: demo
  dependencies:
    - requires: [platform:el9]
      buildrequires: [platform:el9]
";
        let template =
            render_template(text, "demo", Some("obs://example/demo"), "x86_64", &[]).unwrap();
        let expected = "\
---
document: modulemd
version: 2
data:
  name: demo
  stream: stable
  version: 20260101000000
  context: abc123
  arch: x86_64
  summary: Demo module
  description: >-
    Corpus module for the buildcrab OBS harness dual-run.
  license:
    module:
    - MIT
    __buildcrab_modulemd_license_content__: ''
  dependencies:
  - buildrequires:
      platform: [el9]
    requires:
      platform: [el9]
  components:
    rpms:
      demo:
        rationale: The demo package
        ref: obs://example/demo
        buildroot: true
        arches: [x86_64, aarch64]
  __buildcrab_modulemd_artifacts__: ''
...
";
        assert_eq!(template, expected);
    }

    #[test]
    fn template_keeps_unknown_license_keys_and_defaults_shape() {
        let text = format!(
            "{SIDECAR}---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  stream: stable\n  profiles:\n    stable: [default]\n  module: demo\n"
        );
        let template = render_template(&text, "demo", None, "x86_64", &[]).unwrap();
        assert!(
            template.contains("---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  stream: stable\n  profiles:\n    stable: [default]\n...\n"),
            "{template}"
        );
        // An unknown license key beside module/content is
        // preserved after the content sentinel, as stock
        // preserves it, instead of being dropped with the
        // rebuilt license block.
        let text = SIDECAR.replace(
            "    content:\n      - StaleLicense\n",
            "    content:\n      - StaleLicense\n    x-note: keepme\n",
        );
        let template = render_template(&text, "demo", None, "x86_64", &[]).unwrap();
        assert!(template.contains("x-note: keepme"), "{template}");
        assert!(!template.contains("StaleLicense"), "{template}");
    }

    #[test]
    fn template_refuses_silent_drop_shapes() {
        for (text, needle) in [
            (
                "document: modulemd\nversion: 2\ndata:\n  dependencies: platform\n",
                "dependencies is not a sequence",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  dependencies: [platform]\n",
                "dependency entry is not a mapping",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  dependencies:\n    - requires: [42]\n",
                "requires entry is not a string",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  dependencies:\n    - requires: platform\n",
                "requires is not a sequence or mapping",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  license: MIT\n",
                "license is not a mapping",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  components: demo\n",
                "components is not a mapping",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  components:\n    rpms: [demo]\n",
                "components.rpms is not a mapping",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  __buildcrab_modulemd_artifacts__: x\n",
                "reserved sentinel",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  _order: [name]\n",
                "reserved key",
            ),
            (
                "document: modulemd\nversion: 2\ndata:\n  42: x\n",
                "mapping key is not a string",
            ),
        ] {
            let error = render_template(text, "demo", None, "x86_64", &[]).unwrap_err();
            assert!(error.contains(needle), "{error} lacks {needle}");
        }
    }

    #[test]
    fn template_refuses_yaml_past_the_bound() {
        // Nesting past the YAML depth bound refuses
        // naming the bound before the sidecar materialises.
        let deep = format!(
            "document: modulemd\nx: {}{}\n",
            "[".repeat(100),
            "]".repeat(100)
        );
        let error = render_template(&deep, "demo", None, "x86_64", &[]).unwrap_err();
        assert!(error.contains("bound"), "{error}");
    }

    #[test]
    fn template_refuses_exotic_stream_identity() {
        // Stock writemodulemd stamps every shape below
        // verbatim (probed against stock obs-build):
        // a missing name/stream/version, a stream carrying
        // a space, slash, or colon, an overlong or
        // punctuated context, and an unknown arch all exit
        // 0. The stamped document is the module stream
        // identity (NSVCA) repository metadata selects on,
        // so an identity that cannot name a stream refuses
        // by field instead of publishing a broken module:
        // deliberate fail-closed divergence from stock.
        for (text, needle) in [
            (SIDECAR.replace("  name: demo\n", ""), "data.name"),
            (SIDECAR.replace("name: demo", "name: 'de mo'"), "data.name"),
            (
                SIDECAR.replace("name: demo", "name: 'demo:stable'"),
                "data.name",
            ),
            (SIDECAR.replace("  stream: stable\n", ""), "data.stream"),
            (
                SIDECAR.replace("stream: stable", "stream: 'sta ble/x'"),
                "data.stream",
            ),
            (
                SIDECAR.replace("stream: stable", "stream: 'a:b'"),
                "data.stream",
            ),
            (
                SIDECAR.replace("  version: 20260101000000\n", ""),
                "data.version",
            ),
            (
                SIDECAR.replace("version: 20260101000000", "version: -1"),
                "data.version",
            ),
            (
                SIDECAR.replace("version: 20260101000000", "version: 1.5"),
                "data.version",
            ),
            (SIDECAR.replace("  context: abc123\n", ""), "data.context"),
            (
                SIDECAR.replace("context: abc123", "context: 'a b-c!'"),
                "data.context",
            ),
            (
                SIDECAR.replace("context: abc123", "context: abcdefghijklmn"),
                "data.context",
            ),
            (SIDECAR.replace("  arch: x86_64\n", ""), "data.arch"),
            (
                SIDECAR.replace("arch: x86_64", "arch: 'x86 64'"),
                "data.arch",
            ),
            (SIDECAR.replace("arch: x86_64", "arch: '.'"), "data.arch"),
            (
                SIDECAR.replace("context: abc123", "context: '___'"),
                "data.context",
            ),
            (
                SIDECAR.replace("  summary: Demo module\n", ""),
                "data.summary",
            ),
            (
                SIDECAR.replace("summary: Demo module", "summary: [Demo]"),
                "data.summary",
            ),
        ] {
            let error = render_template(&text, "demo", None, "x86_64", &[]).unwrap_err();
            assert!(error.contains(needle), "{error} lacks {needle}");
        }
        // The stream arch equals the request arch here;
        // the pairing judgement itself is pinned in
        // `template_judges_stream_arch_against_request`.
        assert!(render_template(SIDECAR, "demo", None, "x86_64", &[]).is_ok());
        // A numeric stream spelling stock quotes is the
        // same stream, not an exotic shape.
        let text = SIDECAR.replace("stream: stable", "stream: 5.6");
        let template = render_template(&text, "demo", None, "x86_64", &[]).unwrap();
        assert!(template.contains("stream: \"5.6\""), "{template}");
    }

    #[test]
    fn template_judges_stream_arch_against_request() {
        // Equality passes; a stream for another arch
        // refuses naming both, however plausible it is.
        assert!(render_template(SIDECAR, "demo", None, "x86_64", &[]).is_ok());
        let other = SIDECAR.replace("arch: x86_64", "arch: aarch64");
        let error = render_template(&other, "demo", None, "x86_64", &[]).unwrap_err();
        assert!(
            error.contains("aarch64") && error.contains("x86_64"),
            "{error}"
        );
        // A modelled baselibs pairing passes only when
        // the request actually generates the stream arch:
        // an i586 request under an x86_64 stream with no
        // generation publishes i586 artifacts as x86_64.
        let error = render_template(SIDECAR, "demo", None, "i586", &[]).unwrap_err();
        assert!(error.contains("baselibs"), "{error}");
        assert!(render_template(SIDECAR, "demo", None, "i586", &["x86_64"]).is_ok());
        // Pairings generation does not model refuse even
        // when a target of that arch is generated: the
        // ia64 and x86-64-v3 global targets, a reverse
        // local pairing, and a noarch stream.
        for (stream, request, generated) in [
            ("ia64", "i586", &["ia64"][..]),
            ("x86_64", "x86_64_v3", &["x86_64"][..]),
            ("i586", "x86_64", &["i586"][..]),
            ("noarch", "x86_64", &[][..]),
        ] {
            let text = SIDECAR.replace("arch: x86_64", &format!("arch: {stream}"));
            let error = render_template(&text, "demo", None, request, generated).unwrap_err();
            assert!(error.contains("data.arch"), "{stream}/{request}: {error}");
        }
    }

    #[test]
    fn template_refuses_exotic_stream_sections() {
        // Stock stamps each structural section below in
        // whatever shape it arrives (probed); a section
        // that is not the modulemd v2 shape cannot be
        // consumed as module metadata, so it refuses by
        // section instead of being carried into the
        // published document.
        for (insert, needle) in [
            ("  profiles: [default]\n", "data.profiles"),
            (
                "  profiles:\n    'a:b':\n      rpms: [demo]\n",
                "data.profiles",
            ),
            (
                "  profiles:\n    default:\n      rpms: demo\n",
                "data.profiles",
            ),
            ("  api: [demo]\n", "data.api"),
            ("  api:\n    rpms: demo\n", "data.api"),
            ("  filter:\n    rpms: [42]\n", "data.filter"),
            ("  buildopts: [x]\n", "data.buildopts"),
            (
                "  buildopts:\n    rpms:\n      macros:\n        _foo: bar\n",
                "data.buildopts",
            ),
            ("  buildopts:\n    arches: x86_64\n", "data.buildopts"),
            ("  buildopts:\n    arches: ['.']\n", "data.buildopts.arches"),
            (
                "  profiles:\n    default:\n      rpms: ['...']\n",
                "data.profiles rpms",
            ),
            ("  servicelevels: [rawhide]\n", "data.servicelevels"),
            ("  references: [x]\n", "data.references"),
            ("  xmd: hello\n", "data.xmd"),
            ("  description: [Demo]\n", "data.description"),
        ] {
            let text = SIDECAR.replace("  components:", &format!("{insert}  components:"));
            let error = render_template(&text, "demo", None, "x86_64", &[]).unwrap_err();
            assert!(error.contains(needle), "{error} lacks {needle}");
        }
        for (text, needle) in [
            (
                SIDECAR.replace("module:\n      - MIT", "module: MIT"),
                "data.license",
            ),
            (
                SIDECAR.replace("content:\n      - StaleLicense", "content: StaleLicense"),
                "data.license.content",
            ),
            (
                SIDECAR.replace("- StaleLicense", "- 42"),
                "data.license.content",
            ),
            (
                SIDECAR.replace(
                    "        rationale: The demo package",
                    "        rationale: [demo]",
                ),
                "components.rpms",
            ),
            (
                SIDECAR.replace(
                    "        rationale: The demo package",
                    "        arches: x86_64",
                ),
                "components.rpms",
            ),
        ] {
            let error = render_template(&text, "demo", None, "x86_64", &[]).unwrap_err();
            assert!(error.contains(needle), "{error} lacks {needle}");
        }
        // A defaults document without its module, or with
        // an exotic stream/profile shape, refuses by field.
        for (defaults, needle) in [
            (
                "document: modulemd-defaults\nversion: 1\ndata:\n  stream: stable\n",
                "defaults data.module",
            ),
            (
                "document: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  stream: 'a:b'\n",
                "defaults data.stream",
            ),
            (
                "document: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  profiles:\n    stable: default\n",
                "defaults data.profiles",
            ),
            (
                "document: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  profiles:\n    'a:b': [default]\n",
                "defaults data.profiles stream",
            ),
            (
                "document: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  intents:\n    default:\n      stream: 'a:b'\n",
                "defaults data.intents stream",
            ),
            (
                "document: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  intents:\n    default:\n      profiles:\n        'a:b': [default]\n",
                "defaults data.intents profiles stream",
            ),
        ] {
            let text = format!("{SIDECAR}---\n{defaults}");
            let error = render_template(&text, "demo", None, "x86_64", &[]).unwrap_err();
            assert!(error.contains(needle), "{error} lacks {needle}");
        }
        // A source component ref the disturl stamp would
        // overwrite is judged on the input shape, not
        // silently discarded by the stamp.
        let text = SIDECAR.replace("ref: oldref", "ref: [oldref]");
        let error =
            render_template(&text, "demo", Some("obs://example/demo"), "x86_64", &[]).unwrap_err();
        assert!(
            error.contains("data.components.rpms.demo.ref"),
            "{error} lacks ref field"
        );
    }

    #[test]
    fn template_keeps_plausible_stream_sections() {
        // The plausible modulemd v2 section shapes render
        // as before: profiles, api, filter, buildopts,
        // servicelevels, references, and xmd mappings.
        let text = SIDECAR.replace(
            "  components:",
            "  profiles:\n    default:\n      description: Default profile\n      rpms: [demo]\n  api:\n    rpms: [demo]\n  filter:\n    rpms: [demo-debug]\n  buildopts:\n    rpms:\n      whitelist: [demo]\n    arches: [x86_64]\n  servicelevels:\n    rawhide:\n      eol: '2027-01-01'\n  references:\n    documentation: https://example.invalid/demo\n  xmd:\n    obs: demo\n  components:",
        );
        let template = render_template(&text, "demo", None, "x86_64", &[]).unwrap();
        for needle in ["profiles:", "api:", "filter:", "servicelevels:", "xmd:"] {
            assert!(template.contains(needle), "{template} lacks {needle}");
        }
        // Numeric streams in defaults: the stream value
        // parses as a YAML number and is the same stream
        // stock quotes; profile keys carry it quoted, as
        // modulemd authoring requires (an unquoted numeric
        // key is not a string key and refuses above).
        let text = format!(
            "{SIDECAR}---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  stream: 5.6\n  profiles:\n    '5.6': [default]\n    '8': [minimal]\n  intents:\n    default:\n      stream: 8\n      profiles:\n        '8': [default]\n"
        );
        let template = render_template(&text, "demo", None, "x86_64", &[]).unwrap();
        assert!(template.contains("modulemd-defaults"), "{template}");
        // A defaults profile list naming a punctuation-only
        // profile selects a profile that can never be
        // defined; it refuses like a punctuation-only
        // profile key, in profiles and intents alike.
        for defaults in [
            "  profiles:\n    stable: ['...']\n",
            "  intents:\n    default:\n      profiles:\n        stable: ['...']\n",
        ] {
            let text = format!(
                "{SIDECAR}---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n{defaults}"
            );
            let error = render_template(&text, "demo", None, "x86_64", &[]).unwrap_err();
            assert!(error.contains("profiles"), "{error}");
        }
        // Package names carry a trailing plus: gcc-c++
        // stamps as a profile package and a component.
        let text = SIDECAR.replace(
            "  components:",
            "  profiles:\n    default:\n      rpms: [gcc-c++, libstdc++]\n  components:",
        );
        assert!(render_template(&text, "demo", None, "x86_64", &[]).is_ok());
        // Component arch lists and component names carry
        // the same judgements as data.arch and the stream
        // identity.
        for (text, needle) in [
            (
                SIDECAR.replace(
                    "        rationale: The demo package",
                    "        rationale: The demo package\n        arches: ['.']",
                ),
                "arches",
            ),
            (
                SIDECAR.replace(
                    "      demo:\n        rationale",
                    "      '...':\n        rationale",
                ),
                "components.rpms name",
            ),
        ] {
            let error = render_template(&text, "demo", None, "x86_64", &[]).unwrap_err();
            assert!(error.contains(needle), "{error} lacks {needle}");
        }
    }

    #[test]
    fn template_without_disturl_keeps_ref() {
        let template = render_template(SIDECAR, "demo", None, "x86_64", &[]).unwrap();
        assert!(template.contains("oldref"), "{template}");
    }

    #[test]
    fn template_refuses_unmodelled_documents() {
        for (text, needle) in [
            (
                "document: modulemd\nversion: 1\ndata: {}\n",
                "version is not 2",
            ),
            (
                "document: modulemd-defaults\nversion: 2\ndata: {}\n",
                "version is not 1",
            ),
            ("document: other\nversion: 1\ndata: {}\n", "unknown"),
            ("version: 2\ndata: {}\n", "no document kind"),
            ("document: modulemd\nversion: 2\n", "no data mapping"),
            ("not: [valid\n", "not valid YAML"),
            (
                "document: modulemd-defaults\nversion: 1\ndata: {}\n",
                "exactly one",
            ),
        ] {
            let error = render_template(text, "demo", None, "x86_64", &[]).unwrap_err();
            assert!(error.contains(needle), "{error} lacks {needle}");
        }
    }

    #[test]
    fn template_keeps_defaults_document() {
        let text = format!(
            "{SIDECAR}---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  stream: stable\n"
        );
        let template = render_template(&text, "demo", None, "x86_64", &[]).unwrap();
        assert!(template.contains("modulemd-defaults"), "{template}");
    }
    #[test]
    fn template_renders_stock_scalar_and_block_shapes() {
        let text = "\
document: modulemd
version: 2
data:
  name: demo
  stream: 8
  version: '20260101000000'
  context: '0123'
  arch: x86_64
  summary: 'true'
  description: >-
    A long module description that keeps going with enough
    words to wrap past the stock folded width in the
    rendered document shape for sure.
  license:
    content: [StaleLicense]
  buildopts:
    rpms:
      macros: |
        %global demo 1
        %global other 2
      whitelist: [demo]
    arches: [x86_64]
  components:
    rpms:
      demo:
        rationale: demo
        buildorder: '3'
        buildonly: false
  x-custom: after-artifacts
";
        let template = render_template(text, "demo", None, "x86_64", &[]).unwrap();
        // Numeric stream/context and a boolean-looking
        // summary quote as stock quotes them; the data
        // version renders as a number.
        assert!(template.contains("  stream: \"8\"\n"), "{template}");
        assert!(
            template.contains("  version: 20260101000000\n"),
            "{template}"
        );
        assert!(template.contains("  context: \"0123\"\n"), "{template}");
        assert!(template.contains("  summary: 'true'\n"), "{template}");
        // Folded description wraps at the stock width.
        assert!(
            template.contains(
                "  description: >-\n    A long module description that keeps going with enough words to wrap past\n    the stock folded width in the rendered document shape for sure.\n"
            ),
            "{template}"
        );
        // A license block holding only stamped content
        // collapses to the empty sentinel; literal macros
        // and inline arches keep stock shape; buildorder
        // and buildonly render number/bool.
        assert!(template.contains(LICENSE_EMPTY_SENTINEL), "{template}");
        assert!(
            template.contains("      macros: |\n        %global demo 1\n        %global other 2\n"),
            "{template}"
        );
        assert!(template.contains("    arches: [x86_64]\n"), "{template}");
        assert!(template.contains("        buildorder: 3\n"), "{template}");
        assert!(
            template.contains("        buildonly: false\n"),
            "{template}"
        );
        // Unknown data keys sort after the ordered ones,
        // artifacts sentinel included.
        let artifacts_at = template.find(ARTIFACTS_SENTINEL).unwrap();
        let custom_at = template.find("x-custom").unwrap();
        assert!(artifacts_at < custom_at, "{template}");
    }

    #[test]
    fn template_refuses_tagged_values() {
        let error = render_template(
            "document: modulemd\nversion: 2\ndata:\n  name: !custom demo\n",
            "demo",
            None,
            "x86_64",
            &[],
        )
        .unwrap_err();
        assert!(error.contains("tagged"), "{error}");
    }

    // The stamp script is a /bin/sh script for the build root;
    // its execution test is unix-only like the root it runs in.
    #[cfg(unix)]
    #[test]
    fn stamp_script_fills_sentinels_from_built_rpms() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("buildcrab-modulemd-stamp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let topdir = dir.join("topdir");
        std::fs::create_dir_all(topdir.join("RPMS/x86_64")).unwrap();
        std::fs::create_dir_all(topdir.join("SRPMS")).unwrap();
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        for rpm in [
            "RPMS/x86_64/demo-1-1.x86_64.rpm",
            "RPMS/x86_64/demo-devel-1-1.x86_64.rpm",
            "SRPMS/demo-1-1.src.rpm",
        ] {
            std::fs::write(topdir.join(rpm), b"rpm").unwrap();
        }
        // Stub rpm query: fields and license are separate
        // queries, so a license carrying the field
        // separator still stamps. The devel version carries
        // the rpm caret, and the source license a colon
        // space stock quoting must single-quote.
        let stub = dir.join("bin/rpm");
        std::fs::write(
            &stub,
            "#!/bin/sh\nfor last; do :; done\ncase \"$3\" in\n  *LICENSE*) case \"$last\" in\n    *demo-devel*) echo 'MIT | Apache-2.0' ;;\n    *.src.rpm) echo 'Foo: Bar' ;;\n    *) echo 'Apache-2.0' ;;\n  esac ;;\n  *) case \"$last\" in\n    *demo-devel*) echo 'demo-devel|(none)|1^git1|1|x86_64' ;;\n    *.src.rpm) echo 'demo|(none)|1|1|noarch' ;;\n    *) echo 'demo|2|1|1|x86_64' ;;\n  esac ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let template =
            render_template(SIDECAR, "demo", Some("obs://example/demo"), "x86_64", &[]).unwrap();
        let template_path = dir.join("template.yaml");
        std::fs::write(&template_path, &template).unwrap();
        let out = topdir.join("OTHER/_modulemd.yaml");
        let path = format!(
            "{}:{}",
            dir.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                MODULEMD_STAMP_SCRIPT,
                "buildcrab-modulemd",
                topdir.to_str().unwrap(),
                template_path.to_str().unwrap(),
                out.to_str().unwrap(),
            ])
            .env("PATH", path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stamp script: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stamped = std::fs::read_to_string(&out).unwrap();
        // Stock shape: markers, license before components,
        // sequence items at the key indent, NEVRAs plain,
        // licenses under stock quoting, sorted unique.
        assert!(stamped.starts_with("---\n"), "{stamped}");
        assert!(stamped.ends_with("...\n"), "{stamped}");
        assert!(stamped.contains("    - demo-2:1-1.x86_64\n"), "{stamped}");
        assert!(
            stamped.contains("    - demo-devel-0:1^git1-1.x86_64\n"),
            "{stamped}"
        );
        assert!(stamped.contains("    - demo-0:1-1.src\n"), "{stamped}");
        assert!(
            stamped.contains(
                "    content:\n    - Apache-2.0\n    - 'Foo: Bar'\n    - MIT | Apache-2.0\n"
            ),
            "{stamped}"
        );
        let license_at = stamped.find("  license:").unwrap();
        let components_at = stamped.find("  components:").unwrap();
        let artifacts_at = stamped.find("  artifacts:").unwrap();
        assert!(
            license_at < components_at && components_at < artifacts_at,
            "{stamped}"
        );
        assert!(!stamped.contains("__buildcrab"), "{stamped}");
        // The stamped document still parses as YAML.
        let value: Value = yaml_serde::from_str(&stamped).unwrap();
        assert_eq!(
            value["data"]["artifacts"]["rpms"]
                .as_sequence()
                .map(Vec::len),
            Some(3)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The stamped artifact carries canonical metadata: mode
    // 0644 whatever the ambient umask or a pre-existing
    // file's mode, and under a declared epoch the mtime
    // clamp (SOURCE_DATE_EPOCH_MTIME, else epoch+1) instead
    // of wall time. A non-numeric epoch environment or a
    // symlinked output refuses instead of stamping through
    // it with ambient metadata.
    #[cfg(unix)]
    #[test]
    fn stamp_script_pins_output_mode_and_mtime_under_epoch() {
        use std::os::unix::fs::PermissionsExt;

        fn run(
            case: &str,
            epoch: &str,
            epoch_mtime: &str,
            setup: impl Fn(&std::path::Path),
        ) -> (bool, String, Option<(u32, u64, bool)>) {
            let dir = std::env::temp_dir().join(format!(
                "buildcrab-modulemd-stamp-{case}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let topdir = dir.join("topdir");
            std::fs::create_dir_all(topdir.join("RPMS/x86_64")).unwrap();
            std::fs::create_dir_all(topdir.join("SRPMS")).unwrap();
            std::fs::create_dir_all(dir.join("bin")).unwrap();
            std::fs::write(topdir.join("RPMS/x86_64/demo-1-1.x86_64.rpm"), b"rpm").unwrap();
            std::fs::write(topdir.join("SRPMS/demo-1-1.src.rpm"), b"rpm").unwrap();
            let stub = dir.join("bin/rpm");
            std::fs::write(
                &stub,
                format!("#!/bin/sh\nif [ -e {0}/plant ]; then mkdir -p {0}/topdir/OTHER; printf 'stale\\n' > {0}/target.yaml; rm -f {0}/topdir/OTHER/_modulemd.yaml; ln -s {0}/target.yaml {0}/topdir/OTHER/_modulemd.yaml; fi\nfor last; do :; done\ncase \"$3\" in\n  *LICENSE*) echo 'MIT'; exit 0 ;;\nesac\ncase \"$last\" in\n  *.src.rpm) echo 'demo|(none)|1|1|src' ;;\n  *) echo 'demo|(none)|1|1|x86_64' ;;\nesac\n", dir.display()),
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
            let template = render_template(SIDECAR, "demo", None, "x86_64", &[]).unwrap();
            let template_path = dir.join("template.yaml");
            std::fs::write(&template_path, &template).unwrap();
            let out = topdir.join("OTHER/_modulemd.yaml");
            setup(&out);
            let path = format!(
                "{}:{}",
                dir.join("bin").display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let output = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    MODULEMD_STAMP_SCRIPT,
                    "buildcrab-modulemd",
                    topdir.to_str().unwrap(),
                    template_path.to_str().unwrap(),
                    out.to_str().unwrap(),
                ])
                .env("PATH", path)
                .env("SOURCE_DATE_EPOCH", epoch)
                .env("SOURCE_DATE_EPOCH_MTIME", epoch_mtime)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let metadata = std::fs::metadata(&out).ok().map(|metadata| {
                (
                    metadata.permissions().mode() & 0o777,
                    metadata
                        .modified()
                        .unwrap()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                    std::fs::symlink_metadata(&out)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false),
                )
            });
            let _ = std::fs::remove_dir_all(&dir);
            (output.status.success(), stderr, metadata)
        }

        // Pre-existing 0600 output: mode and mtime pin to the
        // declared clamp, not the file's ambient metadata.
        let (ok, stderr, metadata) = run("epoch-mtime", "1765972800", "1765972801", |out| {
            std::fs::create_dir_all(out.parent().unwrap()).unwrap();
            std::fs::write(out, "stale\n").unwrap();
            std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600)).unwrap();
        });
        assert!(ok, "epoch stamp: {stderr}");
        assert_eq!(metadata, Some((0o644, 1_765_972_801, false)));
        // Epoch alone derives the same clamp (epoch+1).
        let (ok, stderr, metadata) = run("epoch-only", "1765972800", "", |_| {});
        assert!(ok, "epoch-only stamp: {stderr}");
        assert_eq!(metadata, Some((0o644, 1_765_972_801, false)));
        // No epoch: mode still canonical, mtime unpinned.
        let (ok, stderr, metadata) = run("no-epoch", "", "", |out| {
            std::fs::create_dir_all(out.parent().unwrap()).unwrap();
            std::fs::write(out, "stale\n").unwrap();
            std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600)).unwrap();
        });
        assert!(ok, "epoch-less stamp: {stderr}");
        assert_eq!(metadata.map(|(mode, _, _)| mode), Some(0o644));
        // Leading zeros are decimal, never octal: 010
        // derives mtime 11, 08 derives 9, and a zero-padded
        // mtime clamps to its decimal value.
        for (case, epoch, epoch_mtime, mtime) in [
            ("leading-zero-epoch", "010", "", 11),
            ("octal-digit-epoch", "08", "", 9),
            ("padded-epoch", "0000000008", "", 9),
            ("padded-mtime", "1765972800", "0001765972801", 1_765_972_801),
        ] {
            let (ok, stderr, metadata) = run(case, epoch, epoch_mtime, |_| {});
            assert!(ok, "{case}: {stderr}");
            assert_eq!(metadata, Some((0o644, mtime, false)), "{case}");
        }
        // Non-numeric epoch environment refuses by name,
        // both variables validated when present (a valid
        // mtime does not excuse a non-numeric epoch), and
        // refusal is before any stamp: a pre-existing
        // output keeps its content, mode, and mtime.
        for (case, epoch, epoch_mtime) in [
            ("bad-epoch", "notanepoch", ""),
            ("bad-mtime", "1765972800", "notanepoch"),
            ("bad-epoch-valid-mtime", "notanepoch", "1765972801"),
            ("bad-mtime-valid-epoch", "1765972800", "08x"),
        ] {
            let (ok, stderr, metadata) = run(case, epoch, epoch_mtime, |out| {
                std::fs::create_dir_all(out.parent().unwrap()).unwrap();
                std::fs::write(out, "stale\n").unwrap();
                std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600)).unwrap();
                // GNU touch takes @epoch; BSD touch takes
                // the ISO spelling of the same instant.
                let mut status = std::process::Command::new("touch")
                    .args(["-d", "@1234567890"])
                    .stderr(std::process::Stdio::null())
                    .arg(out)
                    .status()
                    .unwrap();
                if !status.success() {
                    status = std::process::Command::new("touch")
                        .args(["-d", "2009-02-13T23:31:30Z"])
                        .arg(out)
                        .status()
                        .unwrap();
                }
                assert!(status.success());
            });
            assert!(
                !ok && stderr.contains("SOURCE_DATE_EPOCH"),
                "{case}: {stderr}"
            );
            assert_eq!(
                metadata,
                Some((0o600, 1_234_567_890, false)),
                "{case}: refusal must precede the stamp"
            );
        }
        // A symlinked output is never stamped through.
        let (ok, stderr, _) = run("symlinked-out", "1765972800", "1765972801", |out| {
            std::fs::create_dir_all(out.parent().unwrap()).unwrap();
            let target = out.parent().unwrap().join("target.yaml");
            std::fs::write(&target, "stale\n").unwrap();
            std::os::unix::fs::symlink(&target, out).unwrap();
        });
        assert!(!ok && stderr.contains("symlink"), "symlinked out: {stderr}");
        // A symlink planted at the output while the rpm
        // queries run is never stamped through: publish
        // replaces it exclusively and the target is intact.
        let (ok, stderr, metadata) = run("replanted-out", "1765972800", "1765972801", |out| {
            std::fs::write(
                out.parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("plant"),
                "",
            )
            .unwrap();
        });
        assert!(ok, "replanted out stamps: {stderr}");
        assert_eq!(metadata, Some((0o644, 1_765_972_801, false)));
    }

    // The stamp script fails closed on an artifact tree it
    // cannot fully read: a missing RPMS/SRPMS directory, a
    // symlinked rpm, or no built rpms at all refuses naming
    // the shape instead of stamping a document with the
    // unread artifacts silently dropped.
    #[cfg(unix)]
    #[test]
    fn stamp_script_refuses_unreadable_artifact_tree() {
        use std::os::unix::fs::PermissionsExt;

        fn run(case: &str, setup: impl Fn(&std::path::Path)) -> (bool, String, String) {
            let dir = std::env::temp_dir().join(format!(
                "buildcrab-modulemd-stamp-{case}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let topdir = dir.join("topdir");
            std::fs::create_dir_all(topdir.join("RPMS/x86_64")).unwrap();
            std::fs::create_dir_all(topdir.join("SRPMS")).unwrap();
            std::fs::create_dir_all(dir.join("bin")).unwrap();
            std::fs::write(topdir.join("RPMS/x86_64/demo-1-1.x86_64.rpm"), b"rpm").unwrap();
            std::fs::write(topdir.join("SRPMS/demo-1-1.src.rpm"), b"rpm").unwrap();
            setup(&topdir);
            let stub = dir.join("bin/rpm");
            std::fs::write(
                &stub,
                "#!/bin/sh\nfor last; do :; done\ncase \"$3\" in\n  *LICENSE*) echo 'MIT'; exit 0 ;;\nesac\ncase \"$last\" in\n  *empty-modulemd-hack*) echo 'empty-modulemd-hack|(none)|1|1|x86_64' ;;\n  *.src.rpm) echo 'demo|(none)|1|1|src' ;;\n  *) echo 'demo|(none)|1|1|x86_64' ;;\nesac\n",
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
            let template = render_template(SIDECAR, "demo", None, "x86_64", &[]).unwrap();
            let template_path = dir.join("template.yaml");
            std::fs::write(&template_path, &template).unwrap();
            let out = topdir.join("OTHER/_modulemd.yaml");
            let path = format!(
                "{}:{}",
                dir.join("bin").display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let output = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    MODULEMD_STAMP_SCRIPT,
                    "buildcrab-modulemd",
                    topdir.to_str().unwrap(),
                    template_path.to_str().unwrap(),
                    out.to_str().unwrap(),
                ])
                .env("PATH", path)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let stamped = std::fs::read_to_string(&out).unwrap_or_default();
            let _ = std::process::Command::new("chmod")
                .args(["-R", "u+rwX"])
                .arg(&dir)
                .output();
            let _ = std::fs::remove_dir_all(&dir);
            (output.status.success(), stderr, stamped)
        }

        let (ok, stderr, stamped) = run("intact", |_| {});
        assert!(ok, "intact tree stamps: {stderr}");
        assert!(
            stamped.contains("demo-0:1-1.x86_64") && stamped.contains("demo-0:1-1.src"),
            "binary and source records stamp: {stamped}"
        );
        // An arch-less filename refuses even when the
        // version carries the dot the arch derivation
        // would otherwise mistake for the arch dot.
        let (ok, stderr, _) = run("archless-dotted", |topdir| {
            std::fs::write(topdir.join("RPMS/x86_64/demo-1.0-1.rpm"), b"rpm").unwrap();
        });
        assert!(
            !ok && stderr.contains("carries no arch"),
            "archless dotted: {stderr}"
        );
        let (ok, stderr, _) = run("missing-srpms", |topdir| {
            std::fs::remove_dir_all(topdir.join("SRPMS")).unwrap();
        });
        assert!(!ok && stderr.contains("SRPMS"), "missing SRPMS: {stderr}");
        let (ok, stderr, _) = run("symlinked-rpm", |topdir| {
            std::os::unix::fs::symlink(
                topdir.join("RPMS/x86_64/demo-1-1.x86_64.rpm"),
                topdir.join("RPMS/x86_64/demo-link-1-1.x86_64.rpm"),
            )
            .unwrap();
        });
        assert!(!ok && stderr.contains("symlink"), "symlinked rpm: {stderr}");
        let (ok, stderr, _) = run("empty-tree", |topdir| {
            std::fs::remove_file(topdir.join("RPMS/x86_64/demo-1-1.x86_64.rpm")).unwrap();
            std::fs::remove_file(topdir.join("SRPMS/demo-1-1.src.rpm")).unwrap();
        });
        assert!(!ok && stderr.contains("no built rpms"), "empty: {stderr}");
        // Non-regular *.rpm entries refuse by name; no
        // artifact is silently dropped.
        let (ok, stderr, _) = run("directory-rpm", |topdir| {
            std::fs::create_dir(topdir.join("RPMS/x86_64/evil-1-1.x86_64.rpm")).unwrap();
        });
        assert!(
            !ok && stderr.contains("not a regular file"),
            "directory rpm: {stderr}"
        );
        let (ok, stderr, _) = run("fifo-rpm", |topdir| {
            let status = std::process::Command::new("mkfifo")
                .arg(topdir.join("RPMS/x86_64/fifo-1-1.x86_64.rpm"))
                .status()
                .unwrap();
            assert!(status.success(), "mkfifo fixture");
        });
        assert!(
            !ok && stderr.contains("not a regular file"),
            "fifo rpm: {stderr}"
        );
        // A symlinked subdirectory is not descended, so rpms
        // under it would drop silently; refuse the symlink.
        let (ok, stderr, _) = run("symlinked-subdir", |topdir| {
            let outside = topdir.parent().unwrap().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("hidden-1-1.x86_64.rpm"), b"rpm").unwrap();
            std::os::unix::fs::symlink(&outside, topdir.join("RPMS/x86_64/linked")).unwrap();
        });
        assert!(
            !ok && stderr.contains("symlink"),
            "symlinked subdir: {stderr}"
        );
        // An unreadable subtree refuses instead of stamping
        // the readable remainder (root reads regardless).
        let euid = std::process::Command::new("id")
            .arg("-u")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();
        if euid != "0" {
            let (ok, stderr, _) = run("unreadable-subtree", |topdir| {
                std::fs::set_permissions(
                    topdir.join("RPMS/x86_64"),
                    std::fs::Permissions::from_mode(0o000),
                )
                .unwrap();
            });
            assert!(
                !ok && stderr.contains("cannot read artifact tree"),
                "unreadable subtree: {stderr}"
            );
        }
        // The empty module hack alone stamps with no
        // artifacts block.
        let (ok, stderr, stamped) = run("hack-only", |topdir| {
            std::fs::remove_file(topdir.join("RPMS/x86_64/demo-1-1.x86_64.rpm")).unwrap();
            std::fs::remove_file(topdir.join("SRPMS/demo-1-1.src.rpm")).unwrap();
            std::fs::write(
                topdir.join("RPMS/x86_64/empty-modulemd-hack-1-1.x86_64.rpm"),
                b"rpm",
            )
            .unwrap();
        });
        assert!(ok, "hack-only tree stamps: {stderr}");
        assert!(
            !stamped.contains("artifacts:") && !stamped.contains("demo-0:"),
            "hack-only stamps no artifacts: {stamped}"
        );
    }

    #[test]
    fn pst_sidecar_bound_covers_precedence_siblings() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        // The .pst bound is precedence-shaped, not just
        // presence-shaped: stock `test -s` picks the last
        // non-empty name in .yml/.yaml/.pst order, so a
        // non-empty .pst refuses even beside a valid YAML
        // sidecar, while an empty or dangling .pst never
        // shadows the YAML stock would stamp.
        fn probe(
            case: &str,
            setup: impl Fn(&std::path::Path),
        ) -> Result<Option<ModulemdSidecar>, BackendError> {
            let dir = std::env::temp_dir().join(format!(
                "buildcrab-modulemd-pst-{case}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            setup(&dir);
            let request = BuildRequest::new(
                None,
                "demo.spec",
                dir.clone(),
                "x86_64",
                DistroConfig::new("example").unwrap(),
                RootLayout::new(crate::test_root()).unwrap(),
            )
            .unwrap();
            let result = modulemd_for_request(&request, "demo", true, &[]);
            let _ = std::fs::remove_dir_all(&dir);
            result
        }

        let yaml = |dir: &std::path::Path| {
            std::fs::write(dir.join("_modulemd.yaml"), SIDECAR).unwrap();
        };
        // Non-empty .pst wins over a valid .yaml: refuse.
        let error = probe("pst-over-yaml", |dir| {
            yaml(dir);
            std::fs::write(dir.join("_modulemd.pst"), b"storable").unwrap();
        })
        .unwrap_err();
        assert!(
            error.to_string().contains("_modulemd.pst"),
            "pst precedence refusal names the file: {error}"
        );
        // A .pst directory is present to stock and wins
        // the same way; it refuses as not a regular file.
        let error = probe("pst-dir-over-yaml", |dir| {
            yaml(dir);
            std::fs::create_dir(dir.join("_modulemd.pst")).unwrap();
        })
        .unwrap_err();
        assert!(
            error.to_string().contains("_modulemd.pst"),
            "pst directory refusal names the file: {error}"
        );
        // Empty .pst is absent to stock `test -s`: the
        // YAML sidecar stamps as if it were not there.
        let sidecar = probe("empty-pst", |dir| {
            yaml(dir);
            std::fs::write(dir.join("_modulemd.pst"), b"").unwrap();
        })
        .unwrap()
        .expect("yaml sidecar beside empty pst");
        assert_eq!(sidecar.file_name, "_modulemd.yaml");
        // Every name empty: no sidecar, no artifact.
        let none = probe("all-empty", |dir| {
            for name in ["_modulemd.yml", "_modulemd.yaml", "_modulemd.pst"] {
                std::fs::write(dir.join(name), b"").unwrap();
            }
        })
        .unwrap();
        assert!(none.is_none(), "empty sidecars stamp nothing: {none:?}");
        #[cfg(unix)]
        {
            // A dangling .pst symlink is absent to stock
            // `test -s`; the YAML sidecar still stamps.
            let sidecar = probe("dangling-pst", |dir| {
                yaml(dir);
                std::os::unix::fs::symlink(dir.join("missing"), dir.join("_modulemd.pst")).unwrap();
            })
            .unwrap()
            .expect("yaml sidecar beside dangling pst symlink");
            assert_eq!(sidecar.file_name, "_modulemd.yaml");
            // A .pst symlink to a regular file is the
            // non-empty .pst stock picks: refuse, never
            // follow it into a stamp.
            let error = probe("pst-symlink", |dir| {
                yaml(dir);
                std::fs::write(dir.join("payload"), b"storable").unwrap();
                std::os::unix::fs::symlink(dir.join("payload"), dir.join("_modulemd.pst")).unwrap();
            })
            .unwrap_err();
            assert!(
                error.to_string().contains("_modulemd.pst"),
                "pst symlink refusal names the file: {error}"
            );
        }
    }
}
