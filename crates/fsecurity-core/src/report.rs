// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Deterministic report exporters: Markdown, SARIF 2.1.0 and HackerOne-style
//! responsible disclosure drafts.
//!
//! Exporters are pure functions over the ordered ledger rows. They never
//! inject wall-clock timestamps, so the same ledger state always renders the
//! same bytes. Untrusted finding fields are escaped for inline Markdown and
//! code blocks use fences longer than any backtick run in the content.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::VERSION;
use crate::findings::{Finding, Severity, SurfaceItem, sort_findings};

/// Supported report formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    /// Deterministic Markdown assessment report.
    Markdown,
    /// SARIF 2.1.0 static analysis results interchange format.
    Sarif,
    /// HackerOne-style responsible disclosure drafts.
    HackerOne,
}

impl ReportFormat {
    /// Parse a format flag value.
    ///
    /// # Errors
    ///
    /// Returns an error message for unknown formats.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "md" | "markdown" => Ok(Self::Markdown),
            "sarif" | "sarif-2.1.0" => Ok(Self::Sarif),
            "h1" | "hackerone" | "disclosure" => Ok(Self::HackerOne),
            other => Err(format!(
                "invalid report format `{other}` (expected md|sarif|h1)"
            )),
        }
    }

    /// Stable format name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Sarif => "sarif",
            Self::HackerOne => "h1",
        }
    }

    /// Canonical file extension.
    #[must_use]
    pub fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Sarif => "sarif",
            Self::HackerOne => "md",
        }
    }
}

/// Render any supported report format.
#[must_use]
pub fn export_report(
    engagement: &str,
    format: ReportFormat,
    findings: &[Finding],
    surface: &[SurfaceItem],
) -> String {
    match format {
        ReportFormat::Markdown => export_markdown(engagement, findings, surface),
        ReportFormat::Sarif => export_sarif(findings),
        ReportFormat::HackerOne => export_hackerone(engagement, findings),
    }
}

fn sorted(findings: &[Finding]) -> Vec<Finding> {
    let mut ordered = findings.to_vec();
    sort_findings(&mut ordered);
    ordered
}

fn severity_summary(findings: &[Finding]) -> BTreeMap<&'static str, usize> {
    let mut counts = BTreeMap::new();
    for severity in Severity::all() {
        counts.insert(severity.as_str(), 0);
    }
    for finding in findings {
        *counts.entry(finding.severity.as_str()).or_insert(0) += 1;
    }
    counts
}

/// Escape untrusted text for inline Markdown fields and table cells.
fn md_inline(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' => {
                output.push('\\');
                output.push(ch);
            }
            '\n' | '\r' => output.push(' '),
            other => output.push(other),
        }
    }
    output
}

/// Render untrusted text inside a fenced code block whose fence is longer
/// than any backtick run in the content.
fn md_block(content: &str) -> String {
    let content = content.trim();
    let mut longest = 0usize;
    let mut current = 0usize;
    for ch in content.chars() {
        if ch == '`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    let fence = "`".repeat((longest + 1).max(4));
    format!("{fence}text\n{content}\n{fence}")
}

/// Deterministic Markdown assessment report.
#[must_use]
pub fn export_markdown(engagement: &str, findings: &[Finding], surface: &[SurfaceItem]) -> String {
    let ordered = sorted(findings);
    let counts = severity_summary(&ordered);
    let mut output = String::new();
    output.push_str(&format!(
        "# {} Security Assessment Report\n\n",
        md_inline(engagement)
    ));
    output.push_str(&format!(
        "Exported deterministically by fsecurity {VERSION} from the evidence ledger.\n\n"
    ));
    output.push_str("## Summary\n\n");
    output.push_str("| Severity | Count |\n| :--- | ---: |\n");
    for severity in Severity::all() {
        output.push_str(&format!(
            "| {} | {} |\n",
            severity.as_str(),
            counts.get(severity.as_str()).copied().unwrap_or(0)
        ));
    }
    output.push_str(&format!("| **Total** | **{}** |\n\n", ordered.len()));

    if ordered.is_empty() {
        output.push_str("No findings recorded.\n");
    } else {
        output.push_str("## Findings\n\n");
        for (index, finding) in ordered.iter().enumerate() {
            output.push_str(&format!(
                "### {}. [{}] {}\n\n",
                index + 1,
                finding.severity.as_str().to_ascii_uppercase(),
                md_inline(&finding.title)
            ));
            output.push_str(&format!("- **ID:** {}\n", md_inline(&finding.id)));
            output.push_str(&format!(
                "- **Dedup key:** `{}`\n",
                md_inline(&finding.dedup_key)
            ));
            output.push_str(&format!("- **Module:** {}\n", md_inline(&finding.module)));
            output.push_str(&format!("- **Source:** {}\n", finding.source.as_str()));
            output.push_str(&format!("- **Asset:** `{}`\n", md_inline(&finding.asset)));
            if let Some(location) = &finding.location {
                output.push_str(&format!("- **Location:** `{}`\n", md_inline(location)));
            }
            if let Some(cwe) = &finding.cwe {
                output.push_str(&format!("- **CWE:** {}\n", md_inline(cwe)));
            }
            if let Some(owasp) = &finding.owasp {
                output.push_str(&format!("- **OWASP:** {}\n", md_inline(owasp)));
            }
            if let Some(cvss) = finding.cvss {
                output.push_str(&format!("- **CVSS:** {cvss:.1}\n"));
            }
            if let Some(vector) = &finding.cvss_vector {
                output.push_str(&format!("- **CVSS vector:** `{}`\n", md_inline(vector)));
            }
            output.push_str(&format!(
                "- **Proof SHA-256:** `{}`\n",
                md_inline(&finding.proof_hash)
            ));
            output.push_str(&format!(
                "- **First seen:** {} | **Last seen:** {} | **Occurrences:** {}\n\n",
                md_inline(&finding.first_seen),
                md_inline(&finding.last_seen),
                finding.occurrences
            ));
            output.push_str("**Description**\n\n");
            output.push_str(&md_inline(finding.description.trim()));
            output.push_str("\n\n**Evidence**\n\n");
            output.push_str(&md_block(&finding.evidence));
            output.push_str("\n\n");
            if let Some(reproduction) = &finding.reproduction {
                output.push_str("**Reproduction**\n\n");
                output.push_str(&md_block(reproduction));
                output.push_str("\n\n");
            }
            output.push_str("**Remediation**\n\n");
            output.push_str(&md_inline(finding.remediation.trim()));
            output.push_str("\n\n");
        }
    }

    if !surface.is_empty() {
        output.push_str("## Observed Surface\n\n");
        output.push_str(
            "| URL | Method | Status | Kind | Notes |\n| :--- | :--- | ---: | :--- | :--- |\n",
        );
        for item in surface {
            output.push_str(&format!(
                "| `{}` | {} | {} | {} | {} |\n",
                md_inline(&item.url),
                md_inline(&item.method),
                item.status
                    .map(|status| status.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                md_inline(&item.kind),
                md_inline(&item.notes)
            ));
        }
        output.push('\n');
    }
    output
}

fn sarif_rule_id(module: &str) -> String {
    module
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect()
}

fn start_line(location: Option<&str>) -> Option<u32> {
    let location = location?;
    let (_, line) = location.rsplit_once(':')?;
    line.trim().parse::<u32>().ok().filter(|line| *line > 0)
}

/// Deterministic SARIF 2.1.0 log.
#[must_use]
pub fn export_sarif(findings: &[Finding]) -> String {
    let ordered = sorted(findings);
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(ordered.len());
    for finding in &ordered {
        let rule_id = sarif_rule_id(&finding.module);
        rules.entry(rule_id.clone()).or_insert_with(|| {
            let help_uri = finding
                .cwe
                .as_ref()
                .and_then(|cwe| cwe.strip_prefix("CWE-"))
                .map(|number| format!("https://cwe.mitre.org/data/definitions/{number}.html"))
                .unwrap_or_else(|| {
                    "https://github.com/ftooling/fsecurity/blob/main/docs/RULES.md".to_string()
                });
            json!({
                "id": rule_id,
                "name": finding.module,
                "shortDescription": { "text": format!("fsecurity analyzer or probe: {}", finding.module) },
                "helpUri": help_uri,
                "properties": {
                    "tags": ["security", finding.source.as_str(), finding.module],
                }
            })
        });
        let region =
            start_line(finding.location.as_deref()).map(|line| json!({ "startLine": line }));
        let physical = match region {
            Some(region) => json!({
                "artifactLocation": { "uri": finding.asset },
                "region": region
            }),
            None => json!({ "artifactLocation": { "uri": finding.asset } }),
        };
        results.push(json!({
            "ruleId": rule_id,
            "level": finding.severity.sarif_level(),
            "message": { "text": format!("{}: {}", finding.title, finding.description) },
            "locations": [ { "physicalLocation": physical } ],
            "partialFingerprints": { "fsecurity/v1": finding.dedup_key },
            "properties": {
                "id": finding.id,
                "severity": finding.severity.as_str(),
                "source": finding.source.as_str(),
                "module": finding.module,
                "asset": finding.asset,
                "location": finding.location,
                "cwe": finding.cwe,
                "owasp": finding.owasp,
                "cvss": finding.cvss,
                "cvss_vector": finding.cvss_vector,
                "proof_sha256": finding.proof_hash,
                "occurrences": finding.occurrences,
                "first_seen": finding.first_seen,
                "last_seen": finding.last_seen,
            }
        }));
    }
    let rules: Vec<Value> = rules.into_values().collect();
    let log = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fsecurity",
                        "version": VERSION,
                        "informationUri": "https://github.com/ftooling/fsecurity",
                        "semanticVersion": VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ]
    });
    let mut rendered = serde_json::to_string_pretty(&log).expect("SARIF log serializes");
    rendered.push('\n');
    rendered
}

/// Deterministic HackerOne-style responsible disclosure drafts.
#[must_use]
pub fn export_hackerone(engagement: &str, findings: &[Finding]) -> String {
    let ordered = sorted(findings);
    let mut output = String::new();
    output.push_str(&format!(
        "# HackerOne-style Disclosure Drafts: {}\n\n",
        md_inline(engagement)
    ));
    output.push_str(&format!(
        "Prepared with fsecurity {VERSION}. Review every draft manually before submission; never submit automatically.\n\n"
    ));
    if ordered.is_empty() {
        output.push_str("No findings recorded.\n");
        return output;
    }
    for (index, finding) in ordered.iter().enumerate() {
        output.push_str(&format!(
            "---\n\n## {}. {}\n\n",
            index + 1,
            md_inline(&finding.title)
        ));
        output.push_str(&format!("**Title:** {}\n\n", md_inline(&finding.title)));
        output.push_str(&format!("**Severity:** {}\n\n", finding.severity.as_str()));
        if let Some(cvss) = finding.cvss {
            output.push_str(&format!("**CVSS:** {cvss:.1}\n\n"));
        }
        if let Some(vector) = &finding.cvss_vector {
            output.push_str(&format!("**CVSS Vector:** `{}`\n\n", md_inline(vector)));
        }
        if let Some(cwe) = &finding.cwe {
            output.push_str(&format!("**Weakness:** {}\n\n", md_inline(cwe)));
        }
        if let Some(owasp) = &finding.owasp {
            output.push_str(&format!("**OWASP:** {}\n\n", md_inline(owasp)));
        }
        output.push_str(&format!("**Asset:** `{}`\n\n", md_inline(&finding.asset)));
        if let Some(location) = &finding.location {
            output.push_str(&format!("**Location:** `{}`\n\n", md_inline(location)));
        }
        output.push_str("### Summary\n\n");
        output.push_str(&md_inline(finding.description.trim()));
        output.push_str("\n\n### Steps To Reproduce\n\n");
        let reproduction = finding
            .reproduction
            .as_deref()
            .unwrap_or("See evidence below.");
        output.push_str(&md_block(reproduction));
        output.push_str("\n\n### Supporting Material\n\n");
        output.push_str(&md_block(&finding.evidence));
        output.push_str("\n\n");
        output.push_str(&format!(
            "**Atomically verifiable fingerprint:** `{}` (proof `{}`)\n\n",
            md_inline(&finding.dedup_key),
            md_inline(&finding.proof_hash)
        ));
        output.push_str("### Impact\n\n");
        output.push_str(&format!(
            "An attacker able to reach `{}` can trigger the weakness described above. Reassess impact against the engagement threat model before submission.\n\n",
            md_inline(&finding.asset)
        ));
        output.push_str("### Remediation\n\n");
        output.push_str(&md_inline(finding.remediation.trim()));
        output.push_str("\n\n");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{FindingDraft, FindingSource};

    fn finding(title: &str, severity: Severity, asset: &str, location: Option<&str>) -> Finding {
        Finding::build(
            FindingDraft {
                title: title.to_string(),
                severity,
                cvss: Some(7.5),
                cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".to_string()),
                cwe: Some("CWE-79".to_string()),
                owasp: Some("A03:2021".to_string()),
                asset: asset.to_string(),
                location: location.map(ToString::to_string),
                module: "sink-xss".to_string(),
                source: FindingSource::Whitebox,
                description: "Unescaped user input reaches innerHTML.".to_string(),
                evidence: "src/app.js:4: target.innerHTML = userInput".to_string(),
                reproduction: Some("fsecurity audit .".to_string()),
                remediation: "Use textContent or a sanitizer.".to_string(),
            },
            "2026-12-23T01:00:00Z",
        )
        .expect("finding")
    }

    #[test]
    fn markdown_report_is_deterministic_and_ordered() {
        let low = finding(
            "Missing header",
            Severity::Low,
            "http://127.0.0.1:8080/",
            None,
        );
        let high = finding(
            "DOM XSS",
            Severity::High,
            "src/app.js",
            Some("src/app.js:4"),
        );
        let surface = vec![SurfaceItem {
            url: "http://127.0.0.1:8080/".to_string(),
            method: "GET".to_string(),
            status: Some(200),
            content_type: None,
            length: Some(10),
            kind: "page".to_string(),
            notes: "ok".to_string(),
            observed_at: "2026-12-23T01:00:00Z".to_string(),
        }];
        let first = export_markdown("local-lab", &[low.clone(), high.clone()], &surface);
        let second = export_markdown("local-lab", &[low, high], &surface);
        assert_eq!(first, second);
        let high_pos = first.find("[HIGH] DOM XSS").expect("high");
        let low_pos = first.find("[LOW] Missing header").expect("low");
        assert!(high_pos < low_pos);
        assert!(first.contains("## Observed Surface"));
        assert!(first.contains("Proof SHA-256"));
        assert!(first.contains("| high | 1 |"));
    }

    #[test]
    fn sarif_report_matches_2_1_0_shape() {
        let high = finding(
            "DOM XSS",
            Severity::High,
            "src/app.js",
            Some("src/app.js:4"),
        );
        let text = export_sarif(std::slice::from_ref(&high));
        let value: Value = serde_json::from_str(&text).expect("sarif json");
        assert_eq!(value["version"], "2.1.0");
        assert_eq!(value["runs"][0]["tool"]["driver"]["name"], "fsecurity");
        assert_eq!(
            value["runs"][0]["results"]
                .as_array()
                .expect("results")
                .len(),
            1
        );
        let result = &value["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "sink-xss");
        assert_eq!(result["level"], "error");
        assert_eq!(
            result["partialFingerprints"]["fsecurity/v1"],
            high.dedup_key
        );
        assert_eq!(
            result["locations"][0]["physicalLocation"]["region"]["startLine"],
            4
        );
        assert_eq!(
            value["runs"][0]["tool"]["driver"]["rules"][0]["id"],
            "sink-xss"
        );
    }

    #[test]
    fn empty_exports_are_valid() {
        let md = export_markdown("empty", &[], &[]);
        assert!(md.contains("No findings recorded."));
        let sarif: Value = serde_json::from_str(&export_sarif(&[])).expect("sarif");
        assert_eq!(
            sarif["runs"][0]["results"]
                .as_array()
                .expect("results")
                .len(),
            0
        );
        let h1 = export_hackerone("empty", &[]);
        assert!(h1.contains("No findings recorded."));
    }

    #[test]
    fn markdown_and_h1_escape_untrusted_fields() {
        let mut evil = finding(
            "XSS\n# Injected `title`",
            Severity::High,
            "http://127.0.0.1:8080/|pipe",
            Some("src/app.js:4"),
        );
        evil.evidence = "x\n````\n# Injected\n````".to_string();
        evil.reproduction = Some("echo ````` done".to_string());
        let md = export_markdown("lab", std::slice::from_ref(&evil), &[]);
        assert!(md.contains("XSS \\# Injected \\`title\\`"), "{md}");
        assert!(md.contains("\\|pipe"), "{md}");
        assert!(
            md.contains("`````text"),
            "fence must outgrow 4-backtick evidence"
        );
        assert!(!md.contains("### 1. [HIGH] XSS\n"));
        let h1 = export_hackerone("lab", std::slice::from_ref(&evil));
        assert!(h1.contains("\\# Injected \\`title\\`"), "{h1}");
        assert!(h1.contains("\\|pipe"), "{h1}");
        assert!(
            h1.contains("``````text"),
            "fence must outgrow 5-backtick reproduction"
        );
    }

    #[test]
    fn hackerone_draft_contains_required_fields() {
        let high = finding(
            "DOM XSS",
            Severity::High,
            "src/app.js",
            Some("src/app.js:4"),
        );
        let draft = export_hackerone("local-lab", &[high]);
        for needle in [
            "**Title:** DOM XSS",
            "### Summary",
            "### Steps To Reproduce",
            "### Supporting Material",
            "### Impact",
            "### Remediation",
            "never submit automatically",
        ] {
            assert!(draft.contains(needle), "missing {needle}");
        }
    }
}
