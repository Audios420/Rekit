//! Explain's request and answer: what is sent to the Anthropic API about one
//! function, and how the reply becomes a summary, a name and comments.
//!
//! Shared by the desktop window (ai.rs, key in the OS credential store) and
//! the web server (server/, key in a file on the server), so both ask Claude
//! the same way. No key storage and no UI framework here.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

const API_URL: &str = "https://api.anthropic.com/v1/messages";
pub const API_VERSION: &str = "2026-10-21";
/// Lets a declined request be retried on Anthropic's recommended fallback model.
pub const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
pub const DEFAULT_MODEL: &str = "claude-opus-5-5";

/// Caps on what is sent, so one huge function can't run up a big bill.
const MAX_C_CHARS: usize = 60_000;
const MAX_ASM_LINES: usize = 1_500;
const MAX_LIST: usize = 60;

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
    /// Which agent answered (Settings › AI › Agents), and the ones tried before it.
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub skipped: Vec<String>,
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
    let parsed = serde_json::from_str::<Explanation>(text.trim())
        .ok()
        .or_else(|| crate::providers::json_in(&text).and_then(|v| serde_json::from_value(v).ok()));
    let mut e: Explanation = parsed.ok_or_else(|| "The answer wasn't in the expected form. Try again.".to_string())?;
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

pub fn api_url() -> String {
    std::env::var("REKIT_ANTHROPIC_URL").unwrap_or_else(|_| API_URL.to_string())
}

/// Ask each agent in turn until one answers (Settings › AI › Agents).
pub async fn explain_chain(chain: &[crate::providers::Ready], skipped: &[String], context: &FnContext, options: &AiOptions) -> Result<Explanation, String> {
    if chain.is_empty() {
        let why = if skipped.is_empty() { String::new() } else { format!(" ({})", skipped.join("; ")) };
        return Err(format!("No AI agent is ready. Add an API key or an agent in Settings › AI.{why}"));
    }
    let client = reqwest::Client::builder().timeout(Duration::from_secs(300)).build().map_err(|e| e.to_string())?;
    let mut tried: Vec<String> = skipped.to_vec();
    for r in chain {
        let mut body = request_body(context, &AiOptions { model: r.provider.model.clone(), effort: options.effort.clone() });
        let mut answer = crate::providers::send(&client, r, &body).await;
        // Some OpenAI-compatible servers don't do structured output: ask for JSON in words instead.
        if r.provider.kind == "openai" && matches!(answer, Err((400 | 422, _, _))) {
            if let Some(o) = body["output_config"].as_object_mut() {
                o.remove("format");
            }
            body["system"] = json!(format!(
                "{SYSTEM}\n\nAnswer with only one JSON object, no other text, with exactly these keys: summary, name, name_reason, function_comment, comments (a list of objects with address and text), confidence (low, medium or high)."
            ));
            let mut b2 = body.clone();
            if let Some(o) = b2.as_object_mut() {
                o.remove("output_config");
            }
            answer = crate::providers::send(&client, r, &b2).await;
        }
        match answer.map_err(|(_, _, m)| m).and_then(|v| parse_response(200, &v.to_string())) {
            Ok(e) => {
                let mut e = tidy(e, context);
                if e.model.is_empty() {
                    e.model = r.provider.model.clone();
                }
                e.provider = r.provider.name.clone();
                e.skipped = tried;
                return Ok(e);
            }
            Err(m) => tried.push(m),
        }
    }
    Err(format!("No agent could answer. {}", tried.join(" · ")))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Tests that point REKIT_ANTHROPIC_URL at a fake server take turns.
    pub(crate) static FAKE_API: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(crate) fn ctx() -> FnContext {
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

    pub(crate) fn reply(answer: Value) -> String {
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
}
