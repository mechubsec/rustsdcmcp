//! Junos API catalog check for template `set` lines (roadmap item 6).
//!
//! A template write has no target device of its own, so the check follows the
//! devices the template is assigned to: when they all resolve to one catalog
//! family and train, an unknown path is rejected with nearest suggestions;
//! when they span families or trains, or the catalog only approximates a
//! device, unknown paths are reported as warnings and nothing is rejected.

use junos_catalog::{
    Catalog, CatalogError, ConfigPayload, check_config_paths, unknown_config_paths,
};

/// A device a template is assigned to, as its `model` and `version` facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateTarget {
    /// Hardware model, for example `SRX345`.
    pub model: String,
    /// Junos version, for example `24.4R1.9`.
    pub version: String,
}

/// Checks the `set` lines of a template against the Junos API catalog.
///
/// Returns warnings on success and `Err` naming each unknown line with its
/// nearest catalog paths only when every resolvable target shares one exact
/// family and train. Targets outside the catalog are skipped with a warning.
///
/// The first call per family loads about 100 MB and takes about a second, so
/// call this from `spawn_blocking`, not directly on the async executor.
///
/// # Errors
///
/// [`CatalogError::Validation`] when a path is unknown on a single exact train.
pub fn check_template_set_lines(
    targets: &[TemplateTarget],
    set_lines: &str,
) -> Result<Vec<String>, CatalogError> {
    check_with(Catalog::embedded(), targets, set_lines)
}

fn check_with(
    catalog: &Catalog,
    targets: &[TemplateTarget],
    set_lines: &str,
) -> Result<Vec<String>, CatalogError> {
    let payload = ConfigPayload::Set(set_lines.to_owned());
    let mut warnings = Vec::new();
    let mut resolutions = Vec::new();
    for target in targets {
        match catalog.resolve_config_for(&target.model, &target.version) {
            Some(resolution) if !resolutions.contains(&resolution) => resolutions.push(resolution),
            Some(_) => {}
            None => warnings.push(format!(
                "{} {} is outside the Junos API catalog; its template paths were not checked",
                target.model, target.version
            )),
        }
    }
    let [only] = resolutions.as_slice() else {
        if resolutions.len() > 1 {
            warnings.push(format!(
                "template targets span {} catalog family/train combinations; unknown paths are warnings, not errors",
                resolutions.len()
            ));
        }
        for resolution in &resolutions {
            for unknown in unknown_config_paths(catalog, resolution, &payload) {
                warnings.push(format!(
                    "`{}` is not in the {} {} catalog (nearest: {})",
                    unknown.line,
                    resolution.family,
                    resolution.used,
                    unknown.nearest.join(", ")
                ));
            }
        }
        return Ok(warnings);
    };
    warnings.extend(check_config_paths(catalog, only, &payload)?);
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(model: &str, version: &str) -> TemplateTarget {
        TemplateTarget {
            model: model.into(),
            version: version.into(),
        }
    }

    #[test]
    fn known_path_on_one_train_passes() {
        let result =
            check_template_set_lines(&[target("SRX345", "24.4R1.9")], "set system host-name r1");
        assert_eq!(result.expect("check passes"), Vec::<String>::new());
    }

    #[test]
    fn unknown_path_on_one_train_is_rejected_with_suggestion() {
        let error =
            check_template_set_lines(&[target("SRX345", "24.4R1.9")], "set system host-nam r1")
                .expect_err("unknown path is rejected")
                .to_string();
        assert!(error.contains("set system host-nam r1"), "{error}");
        assert!(error.contains("nearest"), "{error}");
    }

    #[test]
    fn identical_targets_still_count_as_one_train() {
        let targets = [target("SRX345", "24.4R1.9"), target("SRX345", "24.4R1.9")];
        assert!(check_template_set_lines(&targets, "set system host-nam r1").is_err());
    }

    #[test]
    fn spanning_trains_only_warns() {
        let targets = [target("SRX345", "24.4R1.9"), target("SRX345", "23.4R2.13")];
        let warnings =
            check_template_set_lines(&targets, "set system host-nam r1").expect("check passes");
        assert!(warnings.iter().any(|w| w.contains("span")), "{warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("host-nam")),
            "{warnings:?}"
        );
    }

    #[test]
    fn unresolvable_target_is_skipped_with_warning() {
        let warnings = check_template_set_lines(&[target("not-a-model", "x")], "set bogus path")
            .expect("check passes");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("outside"), "{warnings:?}");
    }
}
