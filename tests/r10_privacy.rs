use crystal_agent::Privacy::PrivacyPolicy;
use serde_json::json;

#[test]
fn r10_windows_command_text_modes_and_canaries() {
    // Representative command syntaxes, not a reproduction of record 209033..209533.
    for command in [
        r#"powershell.exe -Command "try { [IO.File]::ReadAllText('C:\Program Files\x') } catch {}""#,
        r#"cmd.exe /d /s /c "echo {"token":CANARY_R10 & exit /b""#,
        r#"tool.exe --data {\"token\":\"CANARY_R10\"} --safe keep"#,
        r#"powershell.exe -Command "$a = @{token='CANARY_R10'}; Write-Output $a""#,
        r#"tool.exe --data {"to\u006ben":"CANARY_R10"} --safe keep"#,
        r#"tool.exe {"token":"CANARY_R10"#,
        r#"tool.exe <Token>CANARY_R10"#,
        r#"C:\Program Files\tool.exe --password CANARY_R10 --safe keep"#,
    ] {
        for collect_command_line in [false, true] {
            let policy = PrivacyPolicy {
                collect_command_line,
            };
            let xml = format!(
                "<Event><System><EventRecordID>500</EventRecordID></System><EventData><Data Name=\"CommandLine\">{}</Data><Data Name=\"ParentCommandLine\">{}</Data></EventData></Event>",
                quick_xml::escape::escape(command),
                quick_xml::escape::escape(command)
            );
            let safe = policy.xml(&xml, 0).unwrap();
            assert!(!safe.contains("CANARY_R10"), "{command}");
            assert!(safe.contains("<EventRecordID>500</EventRecordID>"));
            assert_eq!(safe.contains("Name=\"CommandLine\""), collect_command_line);
            assert_eq!(policy.xml(&safe, 0).unwrap(), safe);
            let value = policy.sanitize(&json!({"command_line":command})).unwrap();
            assert!(!value.to_string().contains("CANARY_R10"));
            assert_eq!(value.get("command_line").is_some(), collect_command_line);
            let named = policy
                .sanitize(&json!({"Name":"CommandLine", "Value":command}))
                .unwrap();
            assert!(!named.to_string().contains("CANARY_R10"));
            assert_eq!(named.get("Value").is_some(), collect_command_line);
        }
    }
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    assert!(
        policy
            .xml(
                "<Event><Data Name=\"CommandLine\">{&quot;token&quot;:</Data></Event>",
                0
            )
            .unwrap()
            .contains("[OMITTED: ambiguous telemetry text]")
    );
}

#[test]
fn r10_structural_carriers_stay_closed_in_both_modes() {
    for collect_command_line in [false, true] {
        let policy = PrivacyPolicy {
            collect_command_line,
        };
        for xml in [
            "<Event><Data Name=\"CommandLine\">discard</Event>",
            "<!DOCTYPE Event><Event/>",
            "<Event><CommandLine>&unknown;</CommandLine></Event>",
            "<Event><Data Name=\"CommandLine\" Name=\"x\">discard</Data></Event>",
        ] {
            assert!(policy.xml(xml, 0).is_err());
        }
        assert!(policy.sanitize(&json!({"payload":"{broken"})).is_err());
        assert!(policy.sanitize(&json!({"xml":"<Event>"})).is_err());
    }
}
