//! Explain: ask Claude what a function does, and for a name and comments.
//!
//! Only runs when you click Explain. The window gathers what rekit already
//! shows for the function (decompiled C, disassembly, callers, callees, your
//! names) and this module sends it to the Anthropic API, then hands back a
//! summary, a suggested name and suggested comments. Nothing is saved here:
//! the window applies only what you tick, through `rekit rename` / `rekit comment`.
//!
//! The API key lives in the operating system's credential store (Windows
//! Credential Manager), never in localStorage or the .rekit.json project file,
//! and never goes back to the page.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

const API_URL: &str = "https://api.anthropic.com/v1/messages";
const API_VERSION: &str = "2026-10-21";
/// Lets a declined request be retried on Anthropic's recommended fallback model.
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
pub const DEFAULT_MODEL: &str = "claude-opus-5-5";
const KEYRING_SERVICE: &str = "rekit";
const KEYRING_USER: &str = "anthropic-api-key";

/// Caps on what is sent, so one huge function can't run up a big bill.
const MAX_C_CHARS: usize = 60_000;
const MAX_ASM_LINES: usize = 1_500;
const MAX_LIST: usize = 60;

// ------------------------------------------------------------ the key

fn entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| format!("credential store: {e}"))
}

fn stored_key() -> Option<String> {
    entry().ok()?.get_password().ok().filter(|k| !k.trim().is_empty())
}

/// The key to use: the one saved in Settings, else $ANTHROPIC_API_KEY.
fn api_key() -> Option<String> {
    stored_key().or_else(|| std::env::var("ANTHROPIC_API_KEY").ok().filter(|k| !k.trim().is_empty()))
}

#[derive(Serialize)]
pub struct KeyStatus {
    /// "saved", "environment" or "none".
    source: &'static str,
    /// Last 4 characters, so you can tell which key it is.
    hint: Option<String>,
}

#[tauri::command]
pub fn ai_key_status() -> KeyStatus {
    let tail = |k: &str| k.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect::<String>();
    if let Some(k) = stored_key() {
        return KeyStatus { source: "saved", hint: Some(tail(&k)) };
    }
    match std::env::var("ANTHROPIC_API_KEY") {
        Ok(k) if !k.trim().is_empty() => KeyStatus { source: "environment", hint: Some(tail(&k)) },
        _ => KeyStatus { source: "none", hint: None },
    }
}

#[tauri::command]
pub fn ai_set_key(key: String) -> Result<(), String> {
    let key = key.trim();
    if key.is_empty() {
        return Err("paste a key first".into());
    }
    if key.len() > 400 || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("that doesn't look like an API key".into());
    }
    entry()?.set_password(key).map_err(|e| format!("could not save the key: {e}"))
}

#[tauri::command]
pub fn ai_clear_key() -> Result<(), String> {
    match entry()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(format!("could not remove the key: {e}")),
    }
}

// ------------------------------------------------------------ the request

/// What the window knows about the function, as it shows it.
#[derive(Deserialize, Default)]
pub struct FnContext {
    pub file: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub build_hints: Vec<String>,
    pub name: String,
    pub addr: String,
    #[serde(default)]
    pub size: u64,
    /// Decompiled C (may be empty when no decompiler is available).
    #[serde(default)]
    pub c: String,
    /// Disassembly, one instruction per line, "0x401000  mov eax, 1  ; note".
    #[serde(default)]
    pub asm: Vec<String>,
    #[serde(default)]
    pub callers: Vec<String>,
    #[serde(default)]
    pub callees: Vec<String>,
    /// Your comment on the function, if any.
    #[serde(default)]
    pub comment: String,
}

#[derive(Deserialize)]
pub struct AiOptions {
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub effort: String,
}

const SYSTEM: &str = "You help someone recover the source of a program they wrote years ago, \
using rekit, a reverse-engineering toolkit. You get one function as rekit shows it: decompiled C \
(Ghidra-style, with placeholder names such as FUN_, DAT_, local_, param_) and its disassembly, \
plus who calls it and what it calls.\n\
Explain what the function does in plain English for someone who knows programming but not this \
codebase. Then suggest:\n\
- name: a C identifier in snake_case that says what the function does. Use letters, digits and _ \
only, start with a letter, and don't start it with sub_ or FUN_. If it is too unclear to name \
honestly, return the current name unchanged.\n\
- function_comment: one or two sentences to keep as the function's comment.\n\
- comments: a few short comments (at most 8) on instructions where something important happens. \
Each address must be one of the instruction addresses in the disassembly, written exactly as \
shown. Skip the obvious.\n\
Say how sure you are. Don't invent facts the code doesn't show; when you're guessing, say so.";

fn schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["summary", "name", "name_reason", "function_comment", "comments", "confidence"],
        "properties": {
            "summary": { "type": "string", "description": "What the function does, a short paragraph or a few bullet lines." },
            "name": { "type": "string" },
            "name_reason": { "type": "string", "description": "One line on why this name." },
            "function_comment": { "type": "string" },
            "comments": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["address", "text"],
                    "properties": {
                        "address": { "type": "string" },
                        "text": { "type": "string" }
                    }
                }
            },
            "confidence": { "type": "string", "enum": ["low", "medium", "high"] }
        }
    })
}

fn cut(s: &str, max: usize) -> (&str, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        return "(none found)".into();
    }
    let mut out = items.iter().take(MAX_LIST).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > MAX_LIST {
        out.push_str(&format!(", and {} more", items.len() - MAX_LIST));
    }
    out
}

pub fn user_prompt(c: &FnContext) -> String {
    let file = c.file.rsplit(['/', '\\']).next().unwrap_or(&c.file);
    let mut p = format!(
        "Program: {file} ({} {})\nBuild hints: {}\nFunction: {} at {}, {} bytes\n",
        c.format,
        c.arch,
        if c.build_hints.is_empty() { "none".into() } else { c.build_hints.join("; ") },
        c.name,
        c.addr,
        c.size
    );
    if !c.comment.trim().is_empty() {
        p.push_str(&format!("Current comment: {}\n", c.comment.trim()));
    }
    p.push_str(&format!("Called from: {}\nCalls: {}\n\n", list(&c.callers), list(&c.callees)));
    if c.c.trim().is_empty() {
        p.push_str("Decompiled C: not available for this function.\n\n");
    } else {
        let (code, cut_off) = cut(&c.c, MAX_C_CHARS);
        p.push_str("Decompiled C:\n```c\n");
        p.push_str(code);
        p.push_str(if cut_off { "\n/* ... cut off here, the function is longer ... */\n```\n\n" } else { "\n```\n\n" });
    }
    p.push_str("Disassembly:\n```asm\n");
    for l in c.asm.iter().take(MAX_ASM_LINES) {
        p.push_str(l);
        p.push('\n');
    }
    if c.asm.len() > MAX_ASM_LINES {
        p.push_str(&format!("; ... {} more instructions not shown\n", c.asm.len() - MAX_ASM_LINES));
    }
    p.push_str("```\n");
    p
}

pub fn request_body(c: &FnContext, o: &AiOptions) -> Value {
    let model = if o.model.trim().is_empty() { DEFAULT_MODEL } else { o.model.trim() };
    let effort = match o.effort.as_str() {
        "low" | "medium" | "high" | "xhigh" | "max" => o.effort.as_str(),
        _ => "medium",
    };
    let mut body = json!({
        "model": model,
        "max_tokens": 16000,
        "system": SYSTEM,
        "messages": [{ "role": "user", "content": user_prompt(c) }],
        "output_config": {
            "effort": effort,
            "format": { "type": "json_schema", "schema": schema() }
        }
    });
    // Haiku has no server-side fallback; the other current models do.
    if !model.contains("haiku") {
        body["fallbacks"] = json!("default");
    }
    body
}

// ------------------------------------------------------------ the answer

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct LineComment {
    pub address: String,
    pub text: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Explanation {
    pub summary: String,
    pub name: String,
    pub name_reason: String,
    pub function_comment: String,
    pub comments: Vec<LineComment>,
    pub confidence: String,
    /// Filled in here, not by Claude: which model answered and what it cost in tokens.
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
}

/// Turn the API's reply (any status) into an explanation or a plain error.
pub fn parse_response(status: u16, body: &str) -> Result<Explanation, String> {
    let v: Value = serde_json::from_str(body).map_err(|_| {
        if status == 200 {
            "the API's reply wasn't JSON".to_string()
        } else {
            format!("the API answered HTTP {status}")
        }
    })?;
    if status != 200 {
        let msg = v["error"]["message"].as_str().unwrap_or("").to_string();
        let kind = v["error"]["type"].as_str().unwrap_or("");
        return Err(match (status, kind) {
            (401, _) | (_, "authentication_error") => {
                "Anthropic didn't accept the API key. Check it in Settings › AI.".into()
            }
            (403, _) | (_, "permission_error") => format!("This key isn't allowed to do that: {msg}"),
            (404, _) | (_, "not_found_error") => format!("Model not found. Check the model name in Settings › AI. ({msg})"),
            (429, _) | (_, "rate_limit_error") => {
                format!("Rate limit or spend limit reached. Wait a minute and try again. ({msg})")
            }
            (529, _) | (_, "overloaded_error") => "Anthropic's API is busy right now. Try again in a minute.".into(),
            _ => format!("The API answered HTTP {status}: {msg}"),
        });
    }
    match v["stop_reason"].as_str() {
        Some("refusal") => {
            let why = v["stop_details"]["explanation"].as_str().unwrap_or("");
            return Err(format!(
                "Claude declined to explain this function{}.",
                if why.is_empty() { String::new() } else { format!(": {why}") }
            ));
        }
        Some("max_tokens") => return Err("The answer was cut off before it finished. Try a lower effort level.".into()),
        _ => {}
    }
    let text: String = v["content"]
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .collect()
        })
        .unwrap_or_default();
    let mut e: Explanation =
        serde_json::from_str(text.trim()).map_err(|_| "Claude's answer wasn't in the expected form. Try again.".to_string())?;
    e.model = v["model"].as_str().unwrap_or("").to_string();
    e.input_tokens = v["usage"]["input_tokens"].as_u64().unwrap_or(0);
    e.output_tokens = v["usage"]["output_tokens"].as_u64().unwrap_or(0);
    Ok(e)
}

/// Keep only suggestions rekit can apply: comments at instructions that are
/// really in this function, one per address, with no blank text.
pub fn tidy(mut e: Explanation, c: &FnContext) -> Explanation {
    let addrs: Vec<u64> = c.asm.iter().filter_map(|l| parse_addr(l.split_whitespace().next()?)).collect();
    let mut seen = std::collections::HashSet::new();
    e.comments.retain_mut(|lc| {
        lc.text = lc.text.trim().chars().take(500).collect();
        match parse_addr(lc.address.trim()) {
            Some(a) if addrs.contains(&a) && !lc.text.is_empty() && seen.insert(a) => {
                lc.address = format!("{a:#x}");
                true
            }
            _ => false,
        }
    });
    e.name = e.name.trim().to_string();
    e.function_comment = e.function_comment.trim().chars().take(2000).collect();
    e
}

fn parse_addr(s: &str) -> Option<u64> {
    let s = s.trim_end_matches(':');
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(h, 16).ok()
}

fn api_url() -> String {
    std::env::var("REKIT_ANTHROPIC_URL").unwrap_or_else(|_| API_URL.to_string())
}

/// Ask Claude about one function. Runs off the UI thread (async command).
#[tauri::command]
pub async fn ai_explain(context: FnContext, options: AiOptions) -> Result<Explanation, String> {
    let key = api_key().ok_or("No API key yet. Add one in Settings › AI.")?;
    let body = request_body(&context, &options);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(api_url())
        .header("x-api-key", key)
        .header("anthropic-version", API_VERSION)
        .header("anthropic-beta", FALLBACK_BETA)
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "No answer after 5 minutes. Try again, or a lower effort level.".to_string()
            } else {
                format!("Couldn't reach Anthropic's API. Check your internet connection. ({e})")
            }
        })?;
    let status = resp.status().as_u16();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    parse_response(status, &text).map(|e| tidy(e, &context))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> FnContext {
        FnContext {
            file: r"C:\Games\game.exe".into(),
            format: "PE".into(),
            arch: "x86".into(),
            name: "sub_401000".into(),
            addr: "0x401000".into(),
            size: 12,
            c: "int FUN_00401000(void) { return DAT_00403000 - 1; }".into(),
            asm: vec!["0x401000  mov eax, [0x403000]".into(), "0x401005  dec eax".into(), "0x401006  ret".into()],
            callers: vec!["main".into()],
            ..Default::default()
        }
    }

    fn reply(answer: Value) -> String {
        json!({
            "model": "claude-opus-5-5",
            "stop_reason": "end_turn",
            "content": [{ "type": "thinking", "thinking": "" }, { "type": "text", "text": answer.to_string() }],
            "usage": { "input_tokens": 900, "output_tokens": 200 }
        })
        .to_string()
    }

    #[test]
    fn body_has_model_schema_and_fallback() {
        let b = request_body(&ctx(), &AiOptions { model: String::new(), effort: "bogus".into() });
        assert_eq!(b["model"], DEFAULT_MODEL);
        assert_eq!(b["output_config"]["effort"], "medium");
        assert_eq!(b["output_config"]["format"]["type"], "json_schema");
        assert_eq!(b["fallbacks"], "default");
        assert!(b.get("thinking").is_none() && b.get("temperature").is_none());
        let p = b["messages"][0]["content"].as_str().unwrap();
        assert!(p.contains("Program: game.exe (PE x86)") && p.contains("0x401005  dec eax") && p.contains("Called from: main"));
        let h = request_body(&ctx(), &AiOptions { model: "claude-haiku-5-5".into(), effort: "low".into() });
        assert!(h.get("fallbacks").is_none());
    }

    #[test]
    fn big_functions_are_capped() {
        let mut c = ctx();
        c.c = "x".repeat(MAX_C_CHARS + 10);
        c.asm = (0..MAX_ASM_LINES + 5).map(|i| format!("0x{:x}  nop", 0x401000 + i)).collect();
        let p = user_prompt(&c);
        assert!(p.contains("cut off here") && p.contains("5 more instructions not shown"));
    }

    #[test]
    fn good_answer_is_parsed_and_tidied() {
        let body = reply(json!({
            "summary": "Takes one life away.", "name": " lose_life ", "name_reason": "decrements lives",
            "function_comment": "Returns lives - 1.",
            "comments": [
                { "address": "0x401005", "text": "one fewer life" },
                { "address": "0x00401005", "text": "duplicate" },
                { "address": "0x999999", "text": "not in this function" },
                { "address": "0x401006", "text": "  " }
            ],
            "confidence": "high"
        }));
        let e = tidy(parse_response(200, &body).unwrap(), &ctx());
        assert_eq!(e.name, "lose_life");
        assert_eq!(e.comments, vec![LineComment { address: "0x401005".into(), text: "one fewer life".into() }]);
        assert_eq!((e.model.as_str(), e.input_tokens, e.output_tokens), ("claude-opus-5-5", 900, 200));
    }

    #[test]
    fn errors_are_plain_english() {
        let err = |s, b: Value| parse_response(s, &b.to_string()).unwrap_err();
        assert!(err(401, json!({"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}})).contains("Settings › AI"));
        assert!(err(429, json!({"type":"error","error":{"type":"rate_limit_error","message":"slow down"}})).contains("Rate limit"));
        assert!(err(529, json!({"type":"error","error":{"type":"overloaded_error","message":""}})).contains("busy"));
        assert!(err(200, json!({"stop_reason":"refusal","stop_details":{"explanation":"policy"},"content":[]})).contains("declined"));
        assert!(err(200, json!({"stop_reason":"max_tokens","content":[]})).contains("cut off"));
        assert!(parse_response(502, "<html>").unwrap_err().contains("HTTP 502"));
    }

    /// The whole path through a fake Anthropic server: headers, body, answer.
    #[test]
    fn explain_against_a_fake_server() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answer = reply(json!({
            "summary": "s", "name": "lose_life", "name_reason": "r", "function_comment": "c",
            "comments": [{ "address": "0x401005", "text": "t" }], "confidence": "medium"
        }));
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 65536];
            loop {
                let n = sock.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(h) = text.find("\r\n\r\n") {
                    let len = text[..h]
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    if buf.len() >= h + 4 + len {
                        break;
                    }
                }
            }
            write!(sock, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", answer.len(), answer).unwrap();
            String::from_utf8_lossy(&buf).to_string()
        });
        std::env::set_var("REKIT_ANTHROPIC_URL", format!("http://127.0.0.1:{port}/v1/messages"));
        std::env::set_var("ANTHROPIC_API_KEY", "sk-test-key");
        let opts = AiOptions { model: String::new(), effort: "high".into() };
        let got = tauri::async_runtime::block_on(ai_explain(ctx(), opts));
        let request = server.join().unwrap().to_ascii_lowercase();
        if stored_key().is_none() {
            assert!(request.contains("x-api-key: sk-test-key"));
        }
        assert!(request.contains("anthropic-version: 2026-10-21"));
        assert!(request.contains("anthropic-beta: server-side-fallback-2026-07-01"));
        assert!(request.contains("\"effort\":\"high\""));
        let e = got.unwrap();
        assert_eq!(e.name, "lose_life");
        assert_eq!(e.comments.len(), 1);
    }
}
