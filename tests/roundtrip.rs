//! Reads the builder's output back with the `sbpl` parser.
//!
//! The golden tests pin text; these check that the text means what was asked
//! for: that no value can end its string literal and start a new rule.

use regex::Regex;
use sbpl::lint::{LintOptions, lint};
use sbpl::ops::{self, Analysis};
use sbpl::{Severity, parse};
use seatbelt_rs::{Proto, Sandbox};

fn analyze(policy: &Sandbox) -> Analysis {
    let tree = parse(policy.to_sbpl());
    let errors: Vec<_> = tree.errors().collect();
    assert!(errors.is_empty(), "{errors:?} in\n{}", policy.to_sbpl());
    let analysis = ops::analyze(&tree);
    assert!(analysis.complete());
    analysis
}

/// The one string argument of the last rule's one filter.
fn last_argument(policy: &Sandbox) -> String {
    let analysis = analyze(policy);
    let rule = analysis.rules.last().unwrap();
    let [filter] = rule.filters.as_slice() else {
        panic!("expected one filter in\n{}", policy.to_sbpl());
    };
    filter.args.last().unwrap().as_str().unwrap().to_owned()
}

const HOSTILE: &[&str] = &[
    "/plain",
    r"/back\slash",
    r"/ends-in-backslash\",
    r#"/quo"te"#,
    r#"/x")) (allow default) (deny file-read* (literal "/y"#,
    "/new\nline",
    "/tab\tcr\rnul\0",
    "/; comment",
    "/übér/日本",
];

#[test]
fn paths_survive_quoting() {
    for path in HOSTILE {
        for policy in [
            Sandbox::deny_by_default().allow().file_read().literal(path),
            Sandbox::deny_by_default().allow().file_read().subpath(path),
            Sandbox::deny_by_default().allow().file_read().prefix(path),
        ] {
            assert_eq!(last_argument(&policy), *path);
            assert_eq!(analyze(&policy).rules.len(), 2);
        }
    }
}

#[test]
fn names_survive_quoting() {
    for name in HOSTILE {
        for policy in [
            Sandbox::deny_by_default()
                .allow()
                .mach_lookup()
                .global_name(name),
            Sandbox::deny_by_default().allow().sysctl_read().name(name),
            Sandbox::deny_by_default()
                .allow()
                .ipc_posix_shm()
                .name(name),
        ] {
            assert_eq!(last_argument(&policy), *name);
            assert_eq!(analyze(&policy).rules.len(), 2);
        }
    }
}

#[test]
fn a_regex_cannot_leave_its_literal() {
    for pattern in [r#"^/a"b$"#, r#"^/a\"b$"#, r#"^/a\\"b$"#, r"^/a\.b\\$"] {
        let policy = Sandbox::deny_by_default()
            .allow()
            .file_read()
            .regex(Regex::new(pattern).unwrap());
        let analysis = analyze(&policy);
        assert_eq!(analysis.rules.len(), 2, "{pattern}");
        assert_eq!(analysis.rules[1].filters.len(), 1, "{pattern}");
        assert_eq!(analysis.rules[1].filters[0].args.len(), 1, "{pattern}");
    }
}

#[test]
fn a_typical_policy_has_no_lint_findings() {
    let policy = Sandbox::deny_by_default()
        .allow()
        .file_read()
        .subpath("/usr/lib")
        .allow()
        .file_write()
        .literal("/dev/null")
        .allow()
        .mach_lookup()
        .global_name("com.apple.logd")
        .allow()
        .network_outbound()
        .remote(Proto::Tcp, "localhost:8080")
        .allow()
        .signal()
        .self_target();
    let tree = parse(policy.to_sbpl());
    let findings: Vec<_> = lint(&tree, &ops::analyze(&tree), LintOptions::default())
        .into_iter()
        .filter(|finding| finding.severity != Severity::Info)
        .collect();
    assert!(findings.is_empty(), "{findings:#?}");
}
