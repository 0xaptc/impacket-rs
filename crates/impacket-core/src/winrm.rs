//! WS-Management (WinRM / `[MS-WSMV]`) SOAP/XML protocol engine.
//!
//! Provides pure Rust client request generation and response parsing for executing commands
//! over WinRM (port 5985 HTTP / 5986 HTTPS) without external CLI dependencies.

use crate::CoreError;

pub const WINRM_HTTP_PORT: u16 = 5985;
pub const WINRM_HTTPS_PORT: u16 = 5986;
pub const WINRM_RESOURCE_SHELL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";

/// WinRM client configuration.
#[derive(Debug, Clone)]
pub struct WinRmConfig {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub auth_header: Option<String>,
}

impl WinRmConfig {
    pub fn new(host: impl Into<String>, port: u16, use_tls: bool) -> Self {
        Self {
            host: host.into(),
            port,
            use_tls,
            auth_header: None,
        }
    }
}

/// Builds a WS-Management SOAP XML request to open a new remote command shell.
pub fn build_create_shell_soap(message_id: &str, resource_uri: &str) -> String {
    format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:To>http://windows-host:5985/wsman</a:To><w:ResourceURI s:mustUnderstand="true">{}</w:ResourceURI><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo><a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action><w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><a:MessageID>uuid:{}</a:MessageID><w:OperationTimeout>PT60S</w:OperationTimeout></s:Header><s:Body><p:Shell><p:InputStreams>stdin</p:InputStreams><p:OutputStreams>stdout stderr</p:OutputStreams></p:Shell></s:Body></s:Envelope>"#,
        resource_uri, message_id
    )
}

/// Builds a WS-Management SOAP XML request to execute a command within an open shell.
pub fn build_command_soap(message_id: &str, shell_id: &str, command: &str, arguments: &[&str]) -> String {
    let mut args_xml = String::new();
    for arg in arguments {
        args_xml.push_str(&format!(r#"<p:Arguments>{}</p:Arguments>"#, escape_xml(arg)));
    }

    format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:To>http://windows-host:5985/wsman</a:To><w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo><a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</a:Action><w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><a:MessageID>uuid:{}</a:MessageID><w:SelectorSet><w:Selector Name="ShellId">{}</w:Selector></w:SelectorSet><w:OperationTimeout>PT60S</w:OperationTimeout></s:Header><s:Body><p:CommandLine><p:Command>{}</p:Command>{}</p:CommandLine></s:Body></s:Envelope>"#,
        message_id, shell_id, escape_xml(command), args_xml
    )
}

/// Builds a WS-Management SOAP XML request to fetch command execution output (stdout/stderr).
pub fn build_receive_soap(message_id: &str, shell_id: &str, command_id: &str) -> String {
    format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:To>http://windows-host:5985/wsman</a:To><w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo><a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action><w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><a:MessageID>uuid:{}</a:MessageID><w:SelectorSet><w:Selector Name="ShellId">{}</w:Selector></w:SelectorSet><w:OperationTimeout>PT60S</w:OperationTimeout></s:Header><s:Body><p:Receive><p:DesiredStream CommandId="{}">stdout stderr</p:DesiredStream></p:Receive></s:Body></s:Envelope>"#,
        message_id, shell_id, command_id
    )
}

/// Builds a WS-Management SOAP XML request to terminate and close a remote shell.
pub fn build_delete_shell_soap(message_id: &str, shell_id: &str) -> String {
    format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header><a:To>http://windows-host:5985/wsman</a:To><w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo><a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete</a:Action><w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><a:MessageID>uuid:{}</a:MessageID><w:SelectorSet><w:Selector Name="ShellId">{}</w:Selector></w:SelectorSet><w:OperationTimeout>PT60S</w:OperationTimeout></s:Header><s:Body/></s:Envelope>"#,
        message_id, shell_id
    )
}

/// Extracts the ShellId UUID from a Create shell SOAP response.
pub fn parse_shell_id(xml: &str) -> Result<String, CoreError> {
    extract_tag_value(xml, "w:Selector")
        .or_else(|| extract_tag_value(xml, "Selector"))
        .or_else(|| extract_tag_value(xml, "ShellId"))
        .ok_or_else(|| CoreError::ProtocolError("Failed to extract ShellId from WinRM Create response".into()))
}

/// Extracts the CommandId UUID from a Command execution SOAP response.
pub fn parse_command_id(xml: &str) -> Result<String, CoreError> {
    extract_tag_value(xml, "p:CommandId")
        .or_else(|| extract_tag_value(xml, "CommandId"))
        .ok_or_else(|| CoreError::ProtocolError("Failed to extract CommandId from WinRM Command response".into()))
}

/// Extracts stdout, stderr, and execution completion status from a Receive SOAP response.
pub fn parse_command_output(xml: &str) -> Result<(String, String, bool), CoreError> {
    let mut stdout = String::new();
    let mut stderr = String::new();

    // Look for <p:Stream Name="stdout">BASE64</p:Stream>
    let mut search_pos = 0;
    while let Some(start) = xml[search_pos..].find("<p:Stream") {
        let abs_start = search_pos + start;
        if let Some(tag_end) = xml[abs_start..].find('>') {
            let tag_header = &xml[abs_start..abs_start + tag_end];
            let is_stdout = tag_header.contains(r#"Name="stdout""#);
            let is_stderr = tag_header.contains(r#"Name="stderr""#);

            if let Some(close_tag) = xml[abs_start + tag_end..].find("</p:Stream>") {
                let content_start = abs_start + tag_end + 1;
                let content_end = abs_start + tag_end + close_tag;
                let raw_b64 = xml[content_start..content_end].trim();

                if let Ok(decoded) = base64_decode(raw_b64) {
                    let text = String::from_utf8_lossy(&decoded).to_string();
                    if is_stdout {
                        stdout.push_str(&text);
                    } else if is_stderr {
                        stderr.push_str(&text);
                    }
                }
                search_pos = content_end + 11;
                continue;
            }
        }
        search_pos = abs_start + 9;
    }

    let is_done = xml.contains(r#"State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done""#)
        || xml.contains("CommandState/Done");

    Ok((stdout, stderr, is_done))
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn extract_tag_value(xml: &str, tag_name: &str) -> Option<String> {
    let open_pattern = format!("<{}>", tag_name);
    let open_pattern_attr = format!("<{} ", tag_name);
    let close_pattern = format!("</{}>", tag_name);

    if let Some(start) = xml.find(&open_pattern) {
        let val_start = start + open_pattern.len();
        if let Some(end) = xml[val_start..].find(&close_pattern) {
            return Some(xml[val_start..val_start + end].trim().to_string());
        }
    }

    if let Some(start) = xml.find(&open_pattern_attr) {
        if let Some(attr_close) = xml[start..].find('>') {
            let val_start = start + attr_close + 1;
            if let Some(end) = xml[val_start..].find(&close_pattern) {
                return Some(xml[val_start..val_start + end].trim().to_string());
            }
        }
    }

    None
}

fn base64_decode(input: &str) -> Result<Vec<u8>, CoreError> {
    // Pure standard base64 decoding
    const B64_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut lookup = [0xFFu8; 256];
    for (idx, &byte) in B64_CHARS.iter().enumerate() {
        lookup[byte as usize] = idx as u8;
    }

    let clean: Vec<u8> = input.bytes().filter(|&b| b != b'\r' && b != b'\n' && b != b' ').collect();
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);

    let (chunks, rem) = clean.as_chunks::<4>();

    for chunk in chunks {
        if chunk[0] == b'=' || chunk[1] == b'=' {
            break;
        }
        let b0 = lookup[chunk[0] as usize];
        let b1 = lookup[chunk[1] as usize];
        if b0 == 0xFF || b1 == 0xFF {
            return Err(CoreError::ProtocolError("Invalid base64 char".into()));
        }
        out.push((b0 << 2) | (b1 >> 4));

        if chunk[2] != b'=' {
            let b2 = lookup[chunk[2] as usize];
            if b2 == 0xFF {
                return Err(CoreError::ProtocolError("Invalid base64 char".into()));
            }
            out.push(((b1 & 0x0F) << 4) | (b2 >> 2));

            if chunk[3] != b'=' {
                let b3 = lookup[chunk[3] as usize];
                if b3 == 0xFF {
                    return Err(CoreError::ProtocolError("Invalid base64 char".into()));
                }
                out.push(((b2 & 0x03) << 6) | b3);
            }
        }
    }

    if !rem.is_empty() {
        return Err(CoreError::ProtocolError("Unaligned base64 chunk".into()));
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_create_shell_soap() {
        let soap = build_create_shell_soap("test-uuid-1", WINRM_RESOURCE_SHELL);
        assert!(soap.contains("http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"));
        assert!(soap.contains("uuid:test-uuid-1"));
        assert!(soap.contains("<p:InputStreams>stdin</p:InputStreams>"));
    }

    #[test]
    fn test_build_command_and_receive_soap() {
        let cmd = build_command_soap("test-uuid-2", "SHELL-1234", "whoami", &["/all"]);
        assert!(cmd.contains("windows/shell/Command"));
        assert!(cmd.contains("SHELL-1234"));
        assert!(cmd.contains("<p:Command>whoami</p:Command>"));
        assert!(cmd.contains("<p:Arguments>/all</p:Arguments>"));

        let recv = build_receive_soap("test-uuid-3", "SHELL-1234", "CMD-5678");
        assert!(recv.contains("windows/shell/Receive"));
        assert!(recv.contains("DesiredStream CommandId=\"CMD-5678\""));
    }

    #[test]
    fn test_parse_shell_id_and_command_id() {
        let mock_create_resp = r#"<s:Envelope><s:Header></s:Header><s:Body><w:ResourceCreated><w:SelectorSet><w:Selector Name="ShellId">8A092305-6A05-4B80-BE80-606BCDA68128</w:Selector></w:SelectorSet></w:ResourceCreated></s:Body></s:Envelope>"#;
        let shell_id = parse_shell_id(mock_create_resp).unwrap();
        assert_eq!(shell_id, "8A092305-6A05-4B80-BE80-606BCDA68128");

        let mock_cmd_resp = r#"<s:Envelope><s:Body><p:CommandResponse><p:CommandId>99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD</p:CommandId></p:CommandResponse></s:Body></s:Envelope>"#;
        let cmd_id = parse_command_id(mock_cmd_resp).unwrap();
        assert_eq!(cmd_id, "99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD");
    }

    #[test]
    fn test_parse_command_output() {
        // "nt authority\system\r\n" in base64: "bnQgYXV0aG9yaXR5XHN5c3RlbQ0K"
        let mock_recv_resp = r#"<s:Envelope><s:Body><p:ReceiveResponse><p:Stream Name="stdout">bnQgYXV0aG9yaXR5XHN5c3RlbQ0K</p:Stream><p:CommandState State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"/></p:ReceiveResponse></s:Body></s:Envelope>"#;
        let (stdout, stderr, is_done) = parse_command_output(mock_recv_resp).unwrap();
        assert_eq!(stdout, "nt authority\\system\r\n");
        assert!(stderr.is_empty());
        assert!(is_done);
    }
}
