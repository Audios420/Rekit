//! Several AI agents in priority order, for Explain, Clean up and Make it build.
//!
//! An agent ("provider") is one model at one service: Anthropic's API (or any
//! service that speaks the same Messages API), or any OpenAI-compatible chat
//! completions endpoint: OpenAI, OpenRouter, Groq, a local Ollama or LM Studio.
//! rekit tries them in the order you put them in. When one runs out (credit,
//! quota or rate limit, its own spend cap, an error it won't recover from),
//! the agent run pauses, writes a handoff and continues with the next one.
//!
//! The list itself (names, URLs, models, caps, prices) is plain settings; the
//! keys are kept apart from it by whoever stores them (the OS credential store
//! in the window, a 0600 file on the server) and never go back to the page.
//!
//! Requests are written in Anthropic's Messages format everywhere in rekit;
//! this module turns them into chat completions for OpenAI-compatible agents
//! and turns the answers back, so the agent loop doesn't care which it talks to.
//!
//! Shared by the desktop window and the web server, like ai_core.rs.

use crate::agent_core::{price, Price};
use crate::ai_core::{api_url, API_VERSION, DEFAULT_MODEL, FALLBACK_BETA};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The id the original single Anthropic key belongs to, so keys saved before
/// agents existed keep working as the first agent.
pub const DEFAULT_ID: &str = "anthropic";
pub const MAX_PROVIDERS: usize = 12;
/// The Claude Code command-line tool on this machine, signed in to your own
/// Claude plan: it runs Clean up / Make it build with its own tools, no API key.
pub const CLAUDE_CODE: &str = "claude-code";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Provider {
    /// Stable id: letters, digits, - and _. Keys are stored under it.
    pub id: String,
    pub name: String,
    /// "anthropic", "openai" (any OpenAI-compatible chat completions endpoint)
    /// or "claude-code" (the Claude Code CLI on this machine, on your Claude plan).
    pub kind: String,
    /// Empty: Anthropic's API, or https://api.openai.com/v1.
    #[serde(default)]
    pub base_url: String,
    pub model: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// This agent's own limit per run, in dollars. 0: only the run's cap applies.
    #[serde(default)]
    pub cap_usd: f64,
    /// Dollars per million tokens. 0 and 0: rekit's own price list for Claude
    /// models, free for a local server, unknown otherwise.
    #[serde(default)]
    pub price_in: f64,
    #[serde(default)]
    pub price_out: f64,
}

fn yes() -> bool {
    true
}

pub fn default_list() -> Vec<Provider> {
    vec![Provider {
        id: DEFAULT_ID.into(),
        name: "Claude (Anthropic API)".into(),
        kind: "anthropic".into(),
        base_url: String::new(),
        model: DEFAULT_MODEL.into(),
        enabled: true,
        cap_usd: 0.0,
        price_in: 0.0,
        price_out: 0.0,
    }]
}

/// The saved list, or the default one (just Anthropic) when there's none yet.
pub fn load(path: &std::path::Path) -> Vec<Provider> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<Provider>>(&b).ok())
        .and_then(|l| validate(l).ok())
        .unwrap_or_else(default_list)
}

pub fn save(path: &std::path::Path, list: &[Provider]) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("could not save the agents: {e}"))?;
    }
    let b = serde_json::to_vec_pretty(list).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.new");
    std::fs::write(&tmp, b).map_err(|e| format!("could not save the agents: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("could not save the agents: {e}"))
}

/// Check and tidy a list from the page.
pub fn validate(list: Vec<Provider>) -> Result<Vec<Provider>, String> {
    if list.is_empty() {
        return Err("keep at least one agent".into());
    }
    if list.len() > MAX_PROVIDERS {
        return Err(format!("at most {MAX_PROVIDERS} agents"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(list.len());
    for mut p in list {
        p.id = p.id.trim().to_string();
        if p.id.is_empty() || p.id.len() > 40 || !p.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(format!("'{}' isn't a usable agent id", p.id));
        }
        if !seen.insert(p.id.clone()) {
            return Err(format!("two agents have the id '{}'", p.id));
        }
        p.name = p.name.trim().chars().take(80).collect();
        if p.name.is_empty() {
            p.name = p.model.clone();
        }
        if p.kind != "anthropic" && p.kind != "openai" && p.kind != CLAUDE_CODE {
            return Err(format!("{}: the kind must be anthropic, openai or claude-code", p.name));
        }
        if p.kind == CLAUDE_CODE {
            // Claude Code has its own sign-in and needs no address.
            p.base_url.clear();
        }
        p.model = p.model.trim().to_string();
        if p.model.is_empty() || p.model.len() > 200 || p.model.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("{}: give a model name", p.name));
        }
        p.base_url = p.base_url.trim().trim_end_matches('/').to_string();
        if !p.base_url.is_empty() {
            let ok = (p.base_url.starts_with("https://") || p.base_url.starts_with("http://"))
                && p.base_url.len() <= 300
                && !p.base_url.chars().any(|c| c.is_control() || c.is_whitespace());
            if !ok {
                return Err(format!("{}: the address must start with https:// or http://", p.name));
            }
        }
        let money = |x: f64| if x.is_finite() && x > 0.0 { x.min(10_000.0) } else { 0.0 };
        p.cap_usd = money(p.cap_usd);
        p.price_in = money(p.price_in);
        p.price_out = money(p.price_out);
        out.push(p);
    }
    Ok(out)
}

/// A local server (Ollama, LM Studio, llama.cpp): no key needed, no cost.
pub fn is_local(p: &Provider) -> bool {
    let u = p.base_url.to_ascii_lowercase();
    let host = u.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("");
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "host.docker.internal") || host.ends_with(".local")
}

/// What this agent costs per token: the prices you set, else rekit's own list
/// for Claude models, else free for a local server. `known` is false when it's
/// a guess (then the spend cap can't really hold it).
pub fn price_of(p: &Provider, model: &str, prompt_tokens: u64) -> (Price, bool) {
    if p.kind == CLAUDE_CODE {
        // Counts toward the Claude plan's usage limits, not dollars.
        return (Price { input: 0.0, output: 0.0, cache_write: 0.0, cache_read: 0.0 }, true);
    }
    if p.price_in > 0.0 || p.price_out > 0.0 {
        let cache_read = if p.kind == "anthropic" { p.price_in * 0.1 } else { p.price_in * 0.5 };
        let cache_write = if p.kind == "anthropic" { p.price_in * 1.25 } else { p.price_in };
        return (Price { input: p.price_in, output: p.price_out, cache_write, cache_read }, true);
    }
    if is_local(p) {
        return (Price { input: 0.0, output: 0.0, cache_write: 0.0, cache_read: 0.0 }, true);
    }
    let (pr, known) = price(model, prompt_tokens);
    if p.kind == "anthropic" || model.starts_with("claude-") {
        (pr, known)
    } else {
        (Price { input: 0.0, output: 0.0, cache_write: 0.0, cache_read: 0.0 }, false)
    }
}

/// Where requests go.
pub fn endpoint(p: &Provider) -> String {
    if p.kind == "anthropic" {
        if p.base_url.is_empty() {
            return api_url();
        }
        if p.base_url.ends_with("/messages") {
            return p.base_url.clone();
        }
        if p.base_url.ends_with("/v1") {
            return format!("{}/messages", p.base_url);
        }
        return format!("{}/v1/messages", p.base_url);
    }
    let base = if p.base_url.is_empty() { "https://api.openai.com/v1".to_string() } else { p.base_url.clone() };
    if base.ends_with("/chat/completions") {
        base
    } else {
        format!("{base}/chat/completions")
    }
}

/// An agent ready to ask: its settings and its key (None for a local server).
#[derive(Clone, Debug)]
pub struct Ready {
    pub provider: Provider,
    pub key: Option<String>,
}

/// The agents to try, in order: enabled, and with a key unless they don't need one.
/// `start` (an agent id) moves that one to the front for this run.
/// Also gives a line for each one left out, and why.
pub fn chain(list: &[Provider], key_for: &dyn Fn(&str) -> Option<String>, start: &str) -> (Vec<Ready>, Vec<String>) {
    let mut ready = vec![];
    let mut skipped = vec![];
    let mut order: Vec<&Provider> = list.iter().collect();
    if let Some(i) = order.iter().position(|p| p.id == start) {
        let p = order.remove(i);
        order.insert(0, p);
    }
    for p in order {
        if !p.enabled {
            continue;
        }
        if p.kind == CLAUDE_CODE {
            if crate::agent_core::claude_code_bin().is_none() {
                skipped.push(format!("{}: Claude Code isn't installed here", p.name));
                continue;
            }
            ready.push(Ready { provider: p.clone(), key: None });
            continue;
        }
        let key = key_for(&p.id).filter(|k| !k.trim().is_empty());
        if key.is_none() && p.kind == "anthropic" {
            skipped.push(format!("{}: no API key saved", p.name));
            continue;
        }
        if key.is_none() && p.kind == "openai" && !is_local(p) && p.base_url.is_empty() {
            skipped.push(format!("{}: no API key saved", p.name));
            continue;
        }
        ready.push(Ready { provider: p.clone(), key });
    }
    (ready, skipped)
}

// ------------------------------------------------------------ OpenAI-compatible translation

/// Anthropic-style tools -> chat completions tools.
fn oa_tools(tools: &Value) -> Value {
    Value::Array(
        tools
            .as_array()
            .map(|t| {
                t.iter()
                    .map(|x| {
                        json!({ "type": "function", "function": {
                            "name": x["name"], "description": x["description"],
                            "parameters": if x["input_schema"].is_object() { x["input_schema"].clone() } else { json!({"type":"object","properties":{}}) }
                        }})
                    })
                    .collect()
            })
            .unwrap_or_default(),
    )
}

fn block_text(c: &Value) -> String {
    match c {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join("\n"),
        _ => String::new(),
    }
}

/// Anthropic-style conversation -> chat completions messages.
pub fn oa_messages(system: &str, messages: &[Value]) -> Vec<Value> {
    let mut out = vec![json!({ "role": "system", "content": system })];
    for m in messages {
        let role = m["role"].as_str().unwrap_or("user");
        let content = &m["content"];
        if role == "assistant" {
            let text = block_text(content);
            let calls: Vec<Value> = content
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter(|b| b["type"] == "tool_use")
                        .map(|b| json!({ "id": b["id"], "type": "function", "function": { "name": b["name"], "arguments": b["input"].to_string() } }))
                        .collect()
                })
                .unwrap_or_default();
            let mut msg = json!({ "role": "assistant", "content": if text.is_empty() { Value::Null } else { json!(text) } });
            if !calls.is_empty() {
                msg["tool_calls"] = Value::Array(calls);
            }
            out.push(msg);
            continue;
        }
        match content {
            Value::Array(blocks) => {
                let mut extra = vec![];
                for b in blocks {
                    if b["type"] == "tool_result" {
                        let mut text = block_text(&b["content"]);
                        if b["is_error"] == true {
                            text = format!("Error: {text}");
                        }
                        out.push(json!({ "role": "tool", "tool_call_id": b["tool_use_id"], "content": text }));
                    } else if b["type"] == "text" {
                        extra.push(b["text"].as_str().unwrap_or("").to_string());
                    }
                }
                if !extra.is_empty() {
                    out.push(json!({ "role": "user", "content": extra.join("\n") }));
                }
            }
            c => out.push(json!({ "role": "user", "content": block_text(c) })),
        }
    }
    out
}

/// An Anthropic Messages request body -> a chat completions body for `p`.
pub fn oa_body(p: &Provider, body: &Value) -> Value {
    let system = body["system"].as_str().unwrap_or("");
    let messages = body["messages"].as_array().cloned().unwrap_or_default();
    let mut b = json!({ "model": p.model, "messages": oa_messages(system, &messages) });
    let max = body["max_tokens"].as_u64().unwrap_or(16_000);
    // OpenAI's newer models only take max_completion_tokens; most others want max_tokens.
    if endpoint(p).contains("api.openai.com") {
        b["max_completion_tokens"] = json!(max);
    } else {
        b["max_tokens"] = json!(max);
    }
    if body["tools"].as_array().is_some_and(|t| !t.is_empty()) {
        b["tools"] = oa_tools(&body["tools"]);
    }
    if let Some(schema) = body.pointer("/output_config/format/schema") {
        b["response_format"] = json!({ "type": "json_schema", "json_schema": { "name": "answer", "schema": schema, "strict": true } });
    }
    b
}

/// A chat completions answer -> the Anthropic shape the rest of rekit reads.
pub fn oa_reply(v: &Value, model: &str) -> Value {
    let choice = &v["choices"][0];
    let msg = &choice["message"];
    let mut content = vec![];
    if let Some(t) = msg["content"].as_str().filter(|t| !t.trim().is_empty()) {
        content.push(json!({ "type": "text", "text": t }));
    }
    let mut n = 0;
    for c in msg["tool_calls"].as_array().cloned().unwrap_or_default() {
        n += 1;
        let args = c["function"]["arguments"].as_str().unwrap_or("{}");
        let input: Value = serde_json::from_str(args).unwrap_or_else(|_| json!({}));
        let id = c["id"].as_str().filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| format!("call_{n}"));
        content.push(json!({ "type": "tool_use", "id": id, "name": c["function"]["name"], "input": input }));
    }
    let stop = match choice["finish_reason"].as_str().unwrap_or("") {
        "tool_calls" | "function_call" => "tool_use",
        "length" => "max_tokens",
        "content_filter" => "refusal",
        _ if n > 0 => "tool_use",
        _ => "end_turn",
    };
    let u = &v["usage"];
    let prompt = u["prompt_tokens"].as_u64().unwrap_or(0);
    let cached = u["prompt_tokens_details"]["cached_tokens"].as_u64().unwrap_or(0).min(prompt);
    json!({
        "model": v["model"].as_str().filter(|m| !m.is_empty()).unwrap_or(model),
        "stop_reason": stop,
        "content": content,
        "usage": {
            "input_tokens": prompt - cached,
            "output_tokens": u["completion_tokens"].as_u64().unwrap_or(0),
            "cache_read_input_tokens": cached,
            "cache_creation_input_tokens": 0
        }
    })
}

// ------------------------------------------------------------ sending

/// An API's error, in plain words, with the agent's name.
pub fn error_text(p: &Provider, status: u16, body: &str) -> String {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let msg = v["error"]["message"].as_str().or_else(|| v["error"].as_str()).or_else(|| v["message"].as_str()).unwrap_or("").chars().take(300).collect::<String>();
    let what = match status {
        0 => "couldn't be reached".to_string(),
        401 => "didn't accept the API key".to_string(),
        402 => "is out of credit".to_string(),
        403 => "refused the request (key not allowed)".to_string(),
        404 => "doesn't know that model".to_string(),
        413 => "got a request too big for it".to_string(),
        429 => "hit a rate limit or ran out of quota".to_string(),
        529 | 503 => "is overloaded".to_string(),
        _ if msg.to_ascii_lowercase().contains("credit balance") => "is out of credit".to_string(),
        _ => format!("answered HTTP {status}"),
    };
    if msg.is_empty() {
        format!("{} {what}", p.name)
    } else {
        format!("{} {what}: {msg}", p.name)
    }
}

/// One request to `r` (no retries): the body is Anthropic-style, and so is the answer.
/// Err carries (HTTP status or 0, retry-after seconds, message).
pub async fn send(client: &reqwest::Client, r: &Ready, body: &Value) -> Result<Value, (u16, Option<u64>, String)> {
    let p = &r.provider;
    let req = if p.kind == "anthropic" {
        let mut b = body.clone();
        b["model"] = json!(p.model);
        // Anthropic's server-side fallback only exists on Anthropic's own API.
        let own = p.base_url.is_empty() || p.base_url.contains("api.anthropic.com");
        if !own || p.model.contains("haiku") {
            if let Some(o) = b.as_object_mut() {
                o.remove("fallbacks");
            }
        } else {
            b["fallbacks"] = json!("default");
        }
        let mut rq = client.post(endpoint(p)).header("anthropic-version", API_VERSION).json(&b);
        if own {
            rq = rq.header("anthropic-beta", FALLBACK_BETA);
        }
        if let Some(k) = &r.key {
            rq = rq.header("x-api-key", k);
        }
        rq
    } else {
        let mut rq = client.post(endpoint(p)).json(&oa_body(p, body));
        if let Some(k) = &r.key {
            rq = rq.bearer_auth(k);
        }
        rq
    };
    let resp = req.send().await.map_err(|e| {
        (0, None, if e.is_timeout() { format!("{} didn't answer in time", p.name) } else { format!("{} couldn't be reached ({e})", p.name) })
    })?;
    let status = resp.status().as_u16();
    let retry = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    let text = resp.text().await.unwrap_or_default();
    if status != 200 {
        return Err((status, retry, error_text(p, status, &text)));
    }
    let v: Value = serde_json::from_str(&text).map_err(|_| (status, None, format!("{}'s answer wasn't JSON", p.name)))?;
    if p.kind == "anthropic" {
        Ok(v)
    } else {
        Ok(oa_reply(&v, &p.model))
    }
}

/// Worth waiting and asking the same agent again?
pub fn temporary(status: u16) -> bool {
    matches!(status, 0 | 408 | 429 | 500 | 502 | 503 | 504 | 529)
}

/// A tiny request, to check an agent's address, key and model from Settings.
pub async fn test(r: &Ready) -> Result<Value, String> {
    if r.provider.kind == CLAUDE_CODE {
        return crate::agent_core::claude_code_test(&r.provider).await;
    }
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(60)).build().map_err(|e| e.to_string())?;
    let body = json!({
        "model": r.provider.model, "max_tokens": 200,
        "system": "You are being tested by rekit. Answer in a few words.",
        "messages": [{ "role": "user", "content": "Say OK and the name of your model." }]
    });
    let t0 = std::time::Instant::now();
    let v = send(&client, r, &body).await.map_err(|(_, _, m)| m)?;
    let text: String = v["content"].as_array().map(|a| a.iter().filter_map(|b| b["text"].as_str()).collect()).unwrap_or_default();
    Ok(json!({ "ok": true, "model": v["model"], "text": text.chars().take(200).collect::<String>(), "ms": t0.elapsed().as_millis() as u64 }))
}

/// Pull a JSON object out of a model's text (```json fences, words around it).
pub fn json_in(text: &str) -> Option<Value> {
    let t = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        return Some(v);
    }
    let (a, b) = (t.find('{')?, t.rfind('}')?);
    serde_json::from_str(&t[a..=b]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oa(base: &str) -> Provider {
        Provider { id: "o".into(), name: "Local".into(), kind: "openai".into(), base_url: base.into(), model: "qwen3".into(), enabled: true, cap_usd: 0.0, price_in: 0.0, price_out: 0.0 }
    }

    #[test]
    fn validate_checks_and_tidies() {
        let mut l = default_list();
        l.push(oa("http://localhost:11434/v1/"));
        let v = validate(l.clone()).unwrap();
        assert_eq!(v[1].base_url, "http://localhost:11434/v1");
        let mut dup = l.clone();
        dup[1].id = DEFAULT_ID.into();
        assert!(validate(dup).unwrap_err().contains("two agents"));
        let mut bad = l.clone();
        bad[1].base_url = "file:///etc".into();
        assert!(validate(bad).is_err());
        assert!(validate(vec![]).is_err());
    }

    #[test]
    fn endpoints_and_prices() {
        assert_eq!(endpoint(&oa("http://localhost:11434/v1")), "http://localhost:11434/v1/chat/completions");
        assert_eq!(endpoint(&oa("")), "https://api.openai.com/v1/chat/completions");
        let mut a = default_list().remove(0);
        a.base_url = "https://gw.example.com".into();
        assert_eq!(endpoint(&a), "https://gw.example.com/v1/messages");
        assert!(is_local(&oa("http://localhost:11434/v1")));
        assert_eq!(price_of(&oa("http://127.0.0.1:1234/v1"), "x", 0), (Price { input: 0.0, output: 0.0, cache_write: 0.0, cache_read: 0.0 }, true));
        assert!(!price_of(&oa("https://api.openrouter.ai/v1"), "x", 0).1);
        let mut priced = oa("https://api.example.com/v1");
        priced.price_in = 1.0;
        priced.price_out = 4.0;
        assert_eq!(price_of(&priced, "x", 0).0.output, 4.0);
        assert_eq!(price_of(&default_list()[0], "claude-sonnet-5-5", 0).0.input, 2.0);
    }

    #[test]
    fn chain_orders_and_skips() {
        let mut l = default_list();
        l.push(oa("http://localhost:11434/v1"));
        let mut off = oa("https://api.openai.com/v1");
        off.id = "off".into();
        off.enabled = false;
        l.push(off);
        let (r, s) = chain(&l, &|_| None, "");
        assert_eq!(r.len(), 1, "anthropic without a key is skipped, the local one stays");
        assert_eq!(r[0].provider.id, "o");
        assert!(s[0].contains("no API key"));
        let (r, _) = chain(&l, &|id| (id == DEFAULT_ID).then(|| "k".into()), "o");
        assert_eq!(r.iter().map(|x| x.provider.id.as_str()).collect::<Vec<_>>(), vec!["o", DEFAULT_ID]);
    }

    #[test]
    fn conversation_translates_both_ways() {
        let msgs = vec![
            json!({ "role": "user", "content": "overview" }),
            json!({ "role": "assistant", "content": [
                { "type": "thinking", "thinking": "", "signature": "s" },
                { "type": "text", "text": "Looking." },
                { "type": "tool_use", "id": "t1", "name": "read_file", "input": { "path": "a.c" } }
            ]}),
            json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "t1", "content": "int x;", "is_error": false },
                { "type": "text", "text": "[rekit: half the cap used]" }
            ]}),
        ];
        let m = oa_messages("sys", &msgs);
        assert_eq!(m[0]["role"], "system");
        assert_eq!(m[2]["tool_calls"][0]["function"]["arguments"], "{\"path\":\"a.c\"}");
        assert_eq!(m[2]["content"], "Looking.");
        assert_eq!((m[3]["role"].as_str(), m[3]["tool_call_id"].as_str()), (Some("tool"), Some("t1")));
        assert_eq!(m[4]["content"], "[rekit: half the cap used]");
        let body = json!({ "system": "sys", "messages": msgs, "max_tokens": 100, "tools": [{ "name": "read_file", "description": "d", "input_schema": { "type": "object" } }] });
        let b = oa_body(&oa("http://localhost:11434/v1"), &body);
        assert_eq!(b["max_tokens"], 100);
        assert_eq!(b["tools"][0]["function"]["name"], "read_file");
        let reply = json!({
            "model": "qwen3", "choices": [{ "finish_reason": "tool_calls", "message": { "content": null,
                "tool_calls": [{ "id": "c9", "type": "function", "function": { "name": "edit_file", "arguments": "{\"path\":\"a.c\"}" } }] } }],
            "usage": { "prompt_tokens": 1000, "completion_tokens": 50, "prompt_tokens_details": { "cached_tokens": 800 } }
        });
        let a = oa_reply(&reply, "qwen3");
        assert_eq!(a["stop_reason"], "tool_use");
        assert_eq!(a["content"][0]["input"]["path"], "a.c");
        assert_eq!((a["usage"]["input_tokens"].as_u64(), a["usage"]["cache_read_input_tokens"].as_u64()), (Some(200), Some(800)));
    }

    #[test]
    fn json_is_found_in_text() {
        assert_eq!(json_in("```json\n{\"a\":1}\n```").unwrap()["a"], 1);
        assert!(json_in("no json here").is_none());
    }
}
