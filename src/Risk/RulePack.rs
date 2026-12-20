use std::{collections::HashSet, fs, path::Path};

use regex::Regex;
use serde::{Deserialize, Serialize};

use super::yaml_subset;

const EMBEDDED_EXAMPLE_YAML: &str = include_str!("../../rules.example.yaml");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleGroup {
    PRC,
    NET,
    BF,
    SYS,
}

impl RuleGroup {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PRC => "PRC",
            Self::NET => "NET",
            Self::BF => "BF",
            Self::SYS => "SYS",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    ContextTag,
    Alert,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoringConfig {
    #[serde(default = "default_window_seconds")]
    pub window_seconds: i64,
    #[serde(default = "default_half_life_seconds")]
    pub half_life_seconds: f64,
    #[serde(default = "default_observed_quality")]
    pub observed_quality: f64,
    #[serde(default = "default_inferred_quality")]
    pub inferred_quality: f64,
    #[serde(default = "default_diversity_min_weight")]
    pub diversity_min_weight: f64,
    #[serde(default = "default_diversity_window_seconds")]
    pub diversity_window_seconds: i64,
    #[serde(default = "default_diversity_bonus_two")]
    pub diversity_bonus_two: f64,
    #[serde(default = "default_diversity_bonus_three")]
    pub diversity_bonus_three: f64,
    #[serde(default = "default_medium_threshold")]
    pub medium_threshold: f64,
    #[serde(default = "default_high_threshold")]
    pub high_threshold: f64,
    #[serde(default = "default_critical_threshold")]
    pub critical_threshold: f64,
    #[serde(default = "default_dns_cache_ttl_seconds")]
    pub dns_cache_ttl_seconds: i64,
    #[serde(default = "default_auth_join_window_seconds")]
    pub auth_join_window_seconds: i64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            window_seconds: default_window_seconds(),
            half_life_seconds: default_half_life_seconds(),
            observed_quality: default_observed_quality(),
            inferred_quality: default_inferred_quality(),
            diversity_min_weight: default_diversity_min_weight(),
            diversity_window_seconds: default_diversity_window_seconds(),
            diversity_bonus_two: default_diversity_bonus_two(),
            diversity_bonus_three: default_diversity_bonus_three(),
            medium_threshold: default_medium_threshold(),
            high_threshold: default_high_threshold(),
            critical_threshold: default_critical_threshold(),
            dns_cache_ttl_seconds: default_dns_cache_ttl_seconds(),
            auth_join_window_seconds: default_auth_join_window_seconds(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleExclusions {
    #[serde(default)]
    pub trusted_path_prefixes: Vec<String>,
    #[serde(default)]
    pub trusted_image_names: Vec<String>,
    #[serde(default)]
    pub trusted_remote_ips: Vec<String>,
    #[serde(default)]
    pub ignored_ports: Vec<u16>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleParams {
    #[serde(default)]
    pub threshold_count: Option<usize>,
    #[serde(default)]
    pub window_seconds: Option<i64>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub excluded_ports: Vec<u16>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub allowed_prefixes: Vec<String>,
    #[serde(default)]
    pub excluded_prefixes: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub children: Vec<String>,
    #[serde(default)]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub granted_access_masks: Vec<String>,
    #[serde(default)]
    pub registry_keys: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDefinition {
    pub id: String,
    #[serde(default = "default_rule_version")]
    pub version: String,
    pub group: RuleGroup,
    pub mode: RuleMode,
    #[serde(default)]
    pub mitre: String,
    pub points: f64,
    #[serde(default)]
    pub requires_cmdline: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub tag: Option<String>,
    pub summary: String,
    #[serde(default)]
    pub params: RuleParams,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePack {
    pub version: String,
    #[serde(default)]
    pub scoring: ScoringConfig,
    #[serde(default = "default_root_stoppers")]
    pub root_stoppers: Vec<String>,
    #[serde(default)]
    pub exclusions: RuleExclusions,
    pub rules: Vec<RuleDefinition>,
}

impl RulePack {
    pub fn from_yaml_str(yaml: &str) -> Result<Self, String> {
        let value = yaml_subset::parse_yaml(yaml)?;
        let pack: Self = serde_json::from_value(value)
            .map_err(|err| format!("invalid rule pack schema: {err}"))?;
        pack.validate()?;
        Ok(pack)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|err| format!("failed to read rule pack '{}': {err}", path.display()))?;
        Self::from_yaml_str(&text)
    }

    pub fn embedded_default() -> Result<Self, String> {
        Self::from_yaml_str(EMBEDDED_EXAMPLE_YAML)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version.trim().is_empty() {
            return Err("rule pack version must not be empty".into());
        }
        let s = &self.scoring;
        if s.window_seconds <= 0 || s.window_seconds > 86_400 {
            return Err("scoring.window_seconds must be within 1..=86400".into());
        }
        if !s.half_life_seconds.is_finite() || s.half_life_seconds <= 0.0 {
            return Err("scoring.half_life_seconds must be > 0".into());
        }
        if !s.observed_quality.is_finite()
            || !s.inferred_quality.is_finite()
            || s.inferred_quality <= 0.0
            || s.inferred_quality > s.observed_quality
            || s.observed_quality > 1.0
        {
            return Err(
                "scoring quality factors must satisfy 0 < inferred <= observed <= 1".into(),
            );
        }
        if !s.diversity_min_weight.is_finite()
            || s.diversity_min_weight < 0.0
            || s.diversity_min_weight > 10.0
        {
            return Err("scoring.diversity_min_weight must be within 0.0..=10.0".into());
        }
        if s.diversity_window_seconds <= 0 || s.diversity_window_seconds > s.window_seconds {
            return Err(
                "scoring.diversity_window_seconds must be within 1..=window_seconds".into(),
            );
        }
        if !s.diversity_bonus_two.is_finite()
            || !s.diversity_bonus_three.is_finite()
            || s.diversity_bonus_two < 0.0
            || s.diversity_bonus_three < s.diversity_bonus_two
            || s.diversity_bonus_three > 10.0
        {
            return Err("scoring diversity bonuses are out of bounds".into());
        }
        if !s.medium_threshold.is_finite()
            || !s.high_threshold.is_finite()
            || !s.critical_threshold.is_finite()
            || s.medium_threshold <= 0.0
            || s.medium_threshold >= s.high_threshold
            || s.high_threshold >= s.critical_threshold
            || s.critical_threshold > 10.0
        {
            return Err(
                "scoring thresholds must satisfy 0 < medium < high < critical <= 10.0".into(),
            );
        }
        if s.dns_cache_ttl_seconds <= 0 || s.auth_join_window_seconds <= 0 {
            return Err("dns_cache_ttl_seconds and auth_join_window_seconds must be > 0".into());
        }
        if self.root_stoppers.iter().any(|name| name.trim().is_empty()) {
            return Err("root_stoppers must not contain empty names".into());
        }
        if self.rules.is_empty() {
            return Err("rule pack must declare at least one rule".into());
        }

        let mut seen_ids = HashSet::new();
        for rule in &self.rules {
            let id = rule.id.trim();
            if id.is_empty() {
                return Err("rule id must not be empty".into());
            }
            if !seen_ids.insert(id.to_ascii_uppercase()) {
                return Err(format!("duplicate rule id '{id}'"));
            }
            if rule.summary.trim().is_empty() {
                return Err(format!("rule '{id}' summary must not be empty"));
            }
            if !rule.points.is_finite() || rule.points <= 0.0 || rule.points > 10.0 {
                return Err(format!("rule '{id}' points must be within (0.0, 10.0]"));
            }
            if let Some(count) = rule.params.threshold_count
                && count == 0
            {
                return Err(format!("rule '{id}' threshold_count must be > 0"));
            }
            if let Some(window) = rule.params.window_seconds
                && window <= 0
            {
                return Err(format!("rule '{id}' window_seconds must be > 0"));
            }
            for pattern in &rule.params.patterns {
                Regex::new(pattern)
                    .map_err(|err| format!("rule '{id}' has invalid regex '{pattern}': {err}"))?;
            }
        }
        Ok(())
    }

    pub fn rule(&self, id: &str) -> Option<&RuleDefinition> {
        self.rules
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(id) && r.enabled)
    }

    pub fn severity_for(&self, score: f64) -> &'static str {
        if score >= self.scoring.critical_threshold {
            "critical"
        } else if score >= self.scoring.high_threshold {
            "high"
        } else if score >= self.scoring.medium_threshold {
            "medium"
        } else if score > 0.0 {
            "low"
        } else {
            "info"
        }
    }

    pub fn is_root_stopper(&self, image_name: &str) -> bool {
        let needle = image_name.trim();
        !needle.is_empty()
            && self
                .root_stoppers
                .iter()
                .any(|stopper| stopper.eq_ignore_ascii_case(needle))
    }

    pub fn is_trusted_path(&self, path: &str) -> bool {
        let normalized = path.replace('/', "\\").to_ascii_lowercase();
        self.exclusions.trusted_path_prefixes.iter().any(|prefix| {
            let p = prefix.replace('/', "\\").to_ascii_lowercase();
            !p.is_empty() && normalized.starts_with(&p)
        })
    }
}

fn default_window_seconds() -> i64 {
    900
}
fn default_half_life_seconds() -> f64 {
    300.0
}
fn default_observed_quality() -> f64 {
    1.0
}
fn default_inferred_quality() -> f64 {
    0.7
}
fn default_diversity_min_weight() -> f64 {
    1.5
}
fn default_diversity_window_seconds() -> i64 {
    300
}
fn default_diversity_bonus_two() -> f64 {
    1.5
}
fn default_diversity_bonus_three() -> f64 {
    3.0
}
fn default_medium_threshold() -> f64 {
    4.0
}
fn default_high_threshold() -> f64 {
    7.0
}
fn default_critical_threshold() -> f64 {
    9.0
}
fn default_dns_cache_ttl_seconds() -> i64 {
    1800
}
fn default_auth_join_window_seconds() -> i64 {
    60
}
fn default_rule_version() -> String {
    "1.0".into()
}
fn default_true() -> bool {
    true
}
fn default_root_stoppers() -> Vec<String> {
    vec![
        "explorer.exe".into(),
        "services.exe".into(),
        "svchost.exe".into(),
        "wininit.exe".into(),
        "userinit.exe".into(),
        "winlogon.exe".into(),
        "sihost.exe".into(),
        "taskhostw.exe".into(),
        "runtimebroker.exe".into(),
        "wmiprvse.exe".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_example_rule_pack_parses_and_validates() {
        let pack = RulePack::embedded_default().expect("rules.example.yaml must parse");
        assert_eq!(pack.version, "1.0.0");
        assert!(pack.rules.len() >= 15);
        assert!(pack.is_root_stopper("EXPLORER.EXE"));
        assert!(pack.is_root_stopper("services.exe"));
        assert!(!pack.is_root_stopper("updater.exe"));
        assert_eq!(pack.severity_for(1.5), "low");
        assert_eq!(pack.severity_for(4.0), "medium");
        assert_eq!(pack.severity_for(7.0), "high");
        assert_eq!(pack.severity_for(9.0), "critical");
        assert!(pack.rule("PRC-01").is_some());
        assert!(pack.rule("NET-02").is_some());
        assert!(pack.rule("SYS-01").is_some());
    }

    #[test]
    fn rejects_duplicate_rule_ids() {
        let err = RulePack::from_yaml_str(
            r#"
version: '1.0.0'
rules:
  - id: PRC-01
    group: PRC
    mode: alert
    points: 6.5
    summary: 'first'
  - id: prc-01
    group: PRC
    mode: alert
    points: 5.0
    summary: 'duplicate'
"#,
        )
        .unwrap_err();
        assert!(err.contains("duplicate rule id"));
    }

    #[test]
    fn rejects_points_outside_ten_point_scale() {
        let err = RulePack::from_yaml_str(
            r#"
version: '1.0.0'
rules:
  - id: PRC-01
    group: PRC
    mode: alert
    points: 12.0
    summary: 'too high'
"#,
        )
        .unwrap_err();
        assert!(err.contains("points"));
    }

    #[test]
    fn rejects_invalid_regex_in_rule_params() {
        let err = RulePack::from_yaml_str(
            r#"
version: '1.0.0'
rules:
  - id: PRC-06
    group: PRC
    mode: alert
    points: 5.5
    summary: 'bad regex'
    params:
      patterns: ['(?i)[unclosed']
"#,
        )
        .unwrap_err();
        assert!(err.contains("invalid regex"));
    }

    #[test]
    fn rejects_misordered_thresholds() {
        let err = RulePack::from_yaml_str(
            r#"
version: '1.0.0'
scoring:
  medium_threshold: 7.5
  high_threshold: 7.0
  critical_threshold: 9.0
rules:
  - id: PRC-01
    group: PRC
    mode: alert
    points: 5.0
    summary: 'test'
"#,
        )
        .unwrap_err();
        assert!(err.contains("thresholds"));
    }
}
