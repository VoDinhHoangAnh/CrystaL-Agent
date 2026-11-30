use crystal_agent::Privacy::PrivacyPolicy;
use serde_json::json;

const CANARY: &str = "LIVE_SYNTHETIC_SECRET";
const BLOCKS: &[&str] = &[
    "try { [Console]::OutputEncoding=[System.Text.Encoding]::UTF8 } catch {}",
    "{ [System.IO.File]::Exists('safe.txt') }",
    "{ \"safe message\"; Write-Output 'keep' }",
    r#"{ "C:\safe\file.txt"; "C:\safe\" }"#,
    r#"{ "safe `"quoted`" text" }"#,
    "{ { [Some.Namespace.Type]::Method() }; & { \"keep\" } }",
];

#[test]
fn live_powershell_blocks_preserve_safe_text() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for block in BLOCKS {
        for text in [
            block.to_string(),
            format!("powershell.exe -Command \"{block}\" --safe keep"),
        ] {
            let input = json!({"text":text});
            assert_eq!(policy.sanitize(&input).unwrap(), input);
            for field in ["CommandLine", "ParentCommandLine"] {
                let xml = format!(
                    "<Event><EventData><Data Name=\"{field}\">{}</Data></EventData></Event>",
                    quick_xml::escape::escape(&text)
                );
                assert_eq!(policy.xml(&xml, 0).unwrap(), xml);
            }
        }
    }
}

#[test]
fn live_powershell_secrets_and_structures() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for block in BLOCKS {
        for secret in [
            format!("{{ $token='{CANARY}' }}"),
            format!("{{ [Some.Type]::Method(); $password = {{ $nested = '{CANARY}' }} }}"),
            format!("{{ \"Authorization: Bearer {CANARY}\" }}"),
            format!(r#"{{"nested":{{"token":"{CANARY}"}}}}"#),
            format!("<Root><Token>{CANARY}</Token></Root>"),
        ] {
            let text = format!("{block}; {secret} --safe keep");
            let safe = policy.sanitize(&json!({"text":text})).unwrap();
            assert!(!safe.to_string().contains(CANARY));
            assert!(safe["text"].as_str().unwrap().ends_with(" --safe keep"));
            assert_eq!(policy.sanitize(&safe).unwrap(), safe);
            for field in ["CommandLine", "ParentCommandLine"] {
                let xml = format!(
                    "<Event><EventData><Data Name=\"{field}\">{}</Data></EventData></Event>",
                    quick_xml::escape::escape(&text)
                );
                let safe = policy.xml(&xml, 0).unwrap();
                assert!(!safe.contains(CANARY));
                assert_eq!(policy.xml(&safe, 0).unwrap(), safe);
            }
        }
    }
}

#[test]
fn live_powershell_malformed_carriers_still_closed() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for text in [
        "{ [Some.Type]::Method() }",
        "{\"token\":",
        "[1,]",
        "<Event><Data>",
    ] {
        assert!(policy.sanitize(&json!({"payload":text})).is_err());
        assert!(policy.sanitize(&json!({"xml":text})).is_err());
    }
    for malformed in [
        r#"{"to\u006ben" "LIVE_SYNTHETIC_SECRET"}"#,
        "{\"to\\u006ben\"\n \"LIVE_SYNTHETIC_SECRET\"}",
        "{\"token\":\"LIVE_SYNTHETIC_SECRET",
        "[{\"token\":",
        "<Token>LIVE_SYNTHETIC_SECRET",
        "{\"unterminated",
    ] {
        assert!(policy.sanitize(&json!({"text":format!("try {{ [Some.Type]::Method() }} catch {{}}; {malformed}")})).is_err());
    }
}
