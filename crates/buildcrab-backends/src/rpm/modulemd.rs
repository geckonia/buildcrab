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
//! Fail closed: a `.pst` sidecar (Perl Storable, no typed
//! reader), a document that is not exactly one `modulemd`
//! v2 document plus optional `modulemd-defaults` v1
//! documents, and a sidecar that cannot be read refuse
//! naming the file instead of building without the module
//! artifact stock would write.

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
/// Sentinel line inside a kept `license:` block the stamp
/// script replaces with the `content:` list, or removes
/// when no built RPM carries a license.
const LICENSE_CONTENT_SENTINEL: &str = "__buildcrab_modulemd_license_content__";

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
) -> Result<Option<ModulemdSidecar>, BackendError> {
    // Detection is existence beside the recipe, without
    // resolving the tree: a declaration from a parsed
    // summary alone carries no readable source tree, and
    // no sidecar there is no module artifact to declare.
    // A sidecar that does stand there is read through
    // containment below and refuses on escape.
    let dir = match request.recipe().parent() {
        Some(parent) if request.recipe().is_absolute() => parent.to_owned(),
        Some(parent) => request.sources().join(parent),
        None => request.sources().to_owned(),
    };
    let mut chosen: Option<PathBuf> = None;
    for name in ["_modulemd.yml", "_modulemd.yaml", "_modulemd.pst"] {
        let candidate = dir.join(name);
        if candidate
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.len() > 0)
        {
            chosen = Some(candidate);
        }
    }
    let Some(path) = chosen else {
        return Ok(None);
    };
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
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
    let template = render_template(&text, source_package, disturl)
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
) -> Result<String, String> {
    let mut documents: Vec<Value> = Vec::new();
    for document in yaml_serde::Deserializer::from_str(text) {
        let value =
            Value::deserialize(document).map_err(|error| format!("not valid YAML: {error}"))?;
        if !value.is_null() {
            documents.push(value);
        }
    }
    let mut modulemd_count = 0;
    for document in &mut documents {
        let mapping = document
            .as_mapping_mut()
            .ok_or("modulemd document is not a mapping")?;
        let kind = mapping
            .get(Value::from("document"))
            .and_then(Value::as_str)
            .ok_or("modulemd document carries no document kind")?;
        let version = mapping
            .get(Value::from("version"))
            .and_then(Value::as_u64)
            .ok_or("modulemd document carries no numeric version")?;
        match (kind, version) {
            ("modulemd", 2) => modulemd_count += 1,
            ("modulemd-defaults", 1) => {}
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
        if kind == "modulemd" {
            stamp_data(mapping, source_package, disturl)?;
        }
    }
    if modulemd_count != 1 {
        return Err(format!(
            "need exactly one modulemd document, found {modulemd_count}"
        ));
    }
    let mut out = String::new();
    for (index, document) in documents.iter().enumerate() {
        if index > 0 {
            out.push_str("---\n");
        }
        out.push_str(
            &yaml_serde::to_string(document)
                .map_err(|error| format!("cannot render modulemd template: {error}"))?,
        );
    }
    Ok(out)
}

/// The host-side half of the stock stamp: dependency lists
/// become mappings, the built-package parts become
/// sentinels, and the source component's `ref` takes the
/// disturl.
fn stamp_data(
    document: &mut Mapping,
    source_package: &str,
    disturl: Option<&str>,
) -> Result<(), String> {
    let data = document
        .get_mut(Value::from("data"))
        .and_then(Value::as_mapping_mut)
        .ok_or("modulemd document carries no data mapping")?;
    if let Some(dependencies) = data
        .get_mut(Value::from("dependencies"))
        .and_then(Value::as_sequence_mut)
    {
        for dependency in dependencies {
            let Some(dependency) = dependency.as_mapping_mut() else {
                continue;
            };
            for key in ["requires", "buildrequires"] {
                if let Some(list) = dependency
                    .get(Value::from(key))
                    .and_then(Value::as_sequence)
                    .cloned()
                {
                    let mut converted = Mapping::new();
                    for entry in &list {
                        let Some(entry) = entry.as_str() else {
                            continue;
                        };
                        let mut parts = entry.split(':');
                        let Some(name) = parts.next() else {
                            continue;
                        };
                        let streams: Vec<Value> = parts.map(Value::from).collect();
                        converted.insert(Value::from(name), Value::Sequence(streams));
                    }
                    dependency.insert(Value::from(key), Value::Mapping(converted));
                }
            }
        }
    }
    data.remove(Value::from("artifacts"));
    // The license content is rebuilt by the stamp script
    // from the built package licenses. A module license
    // stays as written beside a content sentinel; without
    // one the whole license block is a sentinel, removed
    // when no built package carries a license.
    let module_license = data
        .get(Value::from("license"))
        .and_then(Value::as_mapping)
        .and_then(|license| license.get(Value::from("module")))
        .cloned();
    data.remove(Value::from("license"));
    match module_license {
        Some(module) => {
            let mut license = Mapping::new();
            license.insert(Value::from("module"), module);
            license.insert(Value::from(LICENSE_CONTENT_SENTINEL), Value::from(""));
            data.insert(Value::from("license"), Value::Mapping(license));
        }
        None => {
            data.insert(Value::from(LICENSE_SENTINEL), Value::from(""));
        }
    }
    data.insert(Value::from(ARTIFACTS_SENTINEL), Value::from(""));
    if let Some(disturl) = disturl
        && let Some(component) = data
            .get_mut(Value::from("components"))
            .and_then(Value::as_mapping_mut)
            .and_then(|components| components.get_mut(Value::from("rpms")))
            .and_then(Value::as_mapping_mut)
            .and_then(|rpms| rpms.get_mut(Value::from(source_package)))
            .and_then(Value::as_mapping_mut)
    {
        component.insert(Value::from("ref"), Value::from(disturl));
    }
    Ok(())
}

/// In-root stamp script: fills the template sentinels from
/// the RPMs under the topdir and writes the module
/// artifact. Arguments: topdir, template, output. Every
/// record field is charset-checked before it reaches the
/// YAML; a field outside the modelled shape fails the step
/// naming the package instead of writing a document the
/// publisher would misread.
pub const MODULEMD_STAMP_SCRIPT: &str = r#"set -e
topdir=$1; template=$2; out=$3
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
find "$topdir/RPMS" "$topdir/SRPMS" -type f -name '*.rpm' 2>/dev/null | sort > "$work/rpms" || true
: > "$work/artifacts"; : > "$work/licenses"
while IFS= read -r rpm; do
  [ -n "$rpm" ] || continue
  rec=$(rpm -qp --queryformat '%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{LICENSE}' "$rpm") || exit 1
  name=${rec%%|*}; rest=${rec#*|}
  epoch=${rest%%|*}; rest=${rest#*|}
  version=${rest%%|*}; rest=${rest#*|}
  release=${rest%%|*}; rest=${rest#*|}
  arch=${rest%%|*}; license=${rest#*|}
  case "$license" in *'|'*) echo "modulemd: license of $rpm carries a separator; refusing" >&2; exit 1;; esac
  [ "$name" = empty-modulemd-hack ] && continue
  [ "$epoch" = '(none)' ] && epoch=0
  for field in "$name" "$version" "$release" "$arch"; do
    case "$field" in ''|*[!A-Za-z0-9._+~-]*) echo "modulemd: package field is not modelled: $field" >&2; exit 1;; esac
  done
  case "$epoch" in ''|*[!0-9]*) echo "modulemd: epoch is not modelled: $epoch" >&2; exit 1;; esac
  case "$license" in *[![:print:]]*) echo "modulemd: license of $name is not printable; refusing" >&2; exit 1;; esac
  printf '%s\n' "$name-$epoch:$version-$release.$arch" >> "$work/artifacts"
  [ -n "$license" ] && printf '%s\n' "$license" >> "$work/licenses"
done < "$work/rpms"
sort -u "$work/licenses" > "$work/licenses.sorted"
awk -v artifacts="$work/artifacts" -v licenses="$work/licenses.sorted" '
  function emit_items(file, indent,   line) {
    while ((getline line < file) > 0) {
      gsub(/'\''/, "'\'''\''", line)
      printf "%s- '\''%s'\''\n", indent, line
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
      emit_items(artifacts, "      ")
    }
    next
  }
  /^  __buildcrab_modulemd_license__:/ {
    seen_license++
    if (count(licenses) > 0) {
      print "  license:"
      print "    content:"
      emit_items(licenses, "      ")
    }
    next
  }
  /^    __buildcrab_modulemd_license_content__:/ {
    seen_license++
    if (count(licenses) > 0) {
      print "    content:"
      emit_items(licenses, "      ")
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
mkdir -p "$(dirname "$out")" || exit 1
cat "$work/out" > "$out"
"#;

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
    fn template_stamps_host_side_parts() {
        let template = render_template(SIDECAR, "demo", Some("obs://example/demo")).unwrap();
        assert!(template.contains(ARTIFACTS_SENTINEL), "{template}");
        assert!(template.contains(LICENSE_CONTENT_SENTINEL), "{template}");
        assert!(template.contains("MIT"), "{template}");
        assert!(!template.contains("StaleLicense"), "{template}");
        assert!(!template.contains("stale-0"), "{template}");
        assert!(template.contains("obs://example/demo"), "{template}");
        assert!(!template.contains("oldref"), "{template}");
        // Dependency lists become mappings.
        assert!(template.contains("platform:"), "{template}");
        assert!(template.contains("- el9"), "{template}");
    }

    #[test]
    fn template_without_disturl_keeps_ref() {
        let template = render_template(SIDECAR, "demo", None).unwrap();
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
            let error = render_template(text, "demo", None).unwrap_err();
            assert!(error.contains(needle), "{error} lacks {needle}");
        }
    }

    #[test]
    fn template_keeps_defaults_document() {
        let text = format!(
            "{SIDECAR}---\ndocument: modulemd-defaults\nversion: 1\ndata:\n  module: demo\n  stream: stable\n"
        );
        let template = render_template(&text, "demo", None).unwrap();
        assert!(template.contains("modulemd-defaults"), "{template}");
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
        // Stub rpm query: name/epoch/license by file name.
        let stub = dir.join("bin/rpm");
        std::fs::write(
            &stub,
            "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in\n  *demo-devel*) echo 'demo-devel|(none)|1|1|x86_64|MIT' ;;\n  *.src.rpm) echo 'demo|(none)|1|1|src|MIT' ;;\n  *) echo 'demo|2|1|1|x86_64|Apache-2.0' ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let template = render_template(SIDECAR, "demo", Some("obs://example/demo")).unwrap();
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
        assert!(stamped.contains("- 'demo-2:1-1.x86_64'"), "{stamped}");
        assert!(stamped.contains("- 'demo-devel-0:1-1.x86_64'"), "{stamped}");
        assert!(stamped.contains("- 'demo-0:1-1.src'"), "{stamped}");
        assert!(stamped.contains("content:"), "{stamped}");
        assert!(stamped.contains("- 'Apache-2.0'"), "{stamped}");
        assert!(stamped.contains("- 'MIT'"), "{stamped}");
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
}
