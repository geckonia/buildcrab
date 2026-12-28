# Spec model adoption

Decision: buildcrab consumes the shared spec model through
`opensuse-spec-model` directly, not through
`opensuse-source-validator`. No further adoption slice is
merit-positive against the published 0.5.5 API: every remaining
candidate deletes zero buildcrab lines without changing
behaviour, so no dependency is added for its own sake. The
gaps that would change that are tracked in geectl (below);
adoption resumes when one lands with a measured net deletion.

## Already adopted

`crates/buildcrab-backends` pins `opensuse-spec-model` from the
registry. The taint scan (`rpm/scan.rs`) classifies through the
shared model — section, conditional and parser-directive kinds
(classification, enumeration, canonical names), macro spans, and
the macro definition/undefinition readers — and the declaration
summary (`rpm/spec.rs`) reads macro spans and definition options
from it. What stays local is the stricter layer on top:
generation/splice/taint refusal in the scan, and the fail-closed
summary over the `rpm-spec` AST in `spec.rs`.

The 0.5.3 and 0.5.5 crate sources are identical apart from
version metadata, so moving the pin between them deletes
nothing and rides the normal dependency update path.

## Audit

Non-test lines: `rpm/scan.rs` 8,436, `rpm/spec.rs` 3,088,
`rpm/changelog.rs` 223, `crates/buildcrab/src/changes.rs` 791.
Candidate shared layers in the 0.5.5 crates, judged by lines
deleted with behaviour preserved fail-closed:

| Candidate | Deletable | Why |
| --- | ---: | --- |
| `opensuse-source-validator` as a whole | 0 | It re-exports the spec model buildcrab already consumes directly, and adds the source-package validator registry and `.changes` validation rules — surface a build engine does not run — plus `pgp`, `zip`, `quick-xml`, `md5`, `minisign-verify`, `tempfile` and `time` dependencies. Consuming the model through it is strictly heavier than consuming it directly. |
| `document::parse_document` under the scan | 0 | The document model is shape classification for lint-shaped consumers: indented section headers classify as sections, lines after `%changelog` stop classifying, CR is stripped, indentation is Unicode whitespace, and there is no definition/`%dnl` continuation consumption, taint, or hazard model. The scan needs column-0 section formation, rpm whitespace (VT/FF), CR preserved, continuation consumption, and hazards inside the old `%changelog`. Reading both models deletes nothing and creates a second judgement. |
| `spec::parse_spec` / `SpecInfo` for the summary | 0 | `SpecInfo` is a lenient literal read (first-wins tags, macro numbers unjudged). The summary is a fail-closed union over every conditional branch with generation refusal; replacing its literal reads with `SpecInfo` would drop refusals, not lines. |
| Validator `.changes` parser for the converter | 0 | Validation-lenient grammar: exact-case `Day Mon DD HH:MM:SS UTC YYYY - author` headers only, separator is a whole line of 20+ dashes, entries form only after a separator, deviation is `None`. The converter implements stock `changelog2spec` fail-closed: optional time, named/numeric zones, case-insensitive names, `* ` headings, leap-second fold, 14-dash/24-equals separator prefixes, first entry without a separator, and a malformed-heading versus body distinction. |
| Validator changelog rules for the stamp | 0 | The validator judges `.changes` text; `rpm/changelog.rs` replaces the `%changelog` section hazard-aware over the scan. No shared literal section-body model exists yet. |
| `version` / `text` helpers | 0 | Buildcrab has no local EVR ordering or mixed-encoding spec decode to delete; version judgement stays with `rpmbuild` and the summary grammar. |

Small local predicates beside the model (bare-name classification
wrappers, separator whitespace, macro-name validity) total under
twenty lines and do not justify an API addition on their own;
they fold into the invocation-interior work below if it lands.

## API gaps

Each gap is a geectl design leaf; the blocker is the same in
every case — the shared literal-layer guarantee versus
buildcrab's fail-closed refusal split must be decided before
typed additions, because a guessed bound is fail-open in the
taint scan. Buildcrab stays on its local model meanwhile, with
no copied workaround.

- Macro invocation interior model:
  <https://github.com/geckonia/geectl/issues/1527>
- Document definition/`%dnl` continuation line kind:
  <https://github.com/geckonia/geectl/issues/1528>
- Changelog section literal model versus stamp split:
  <https://github.com/geckonia/geectl/issues/1529>
- Rpm builtin macro classification model (the scan's builtin
  lists encode refusal policy, not only rpm facts):
  <https://github.com/geckonia/geectl/issues/1532>
- Stock `.changes` heading/separator literal model for the
  converter (about 185 converter lines potentially shared;
  rendering, Debian conversion and epoch policy stay local):
  <https://github.com/geckonia/geectl/issues/1539>

The geectl-side audit is
<https://github.com/geckonia/geectl/issues/1514>; buildcrab
tracking is <https://github.com/geckonia/buildcrab/issues/79>.

## Revisit trigger

An adoption slice lands when a gap above ships in a published
registry release and the buildcrab change proves, with
equivalence tests over the existing refusal corpus, a net line
deletion with the fail-closed layer intact. Registry pins only;
no git or path dependencies, and no interim substitution while
a gap is open.
