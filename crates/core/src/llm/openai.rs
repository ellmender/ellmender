//! Translation between the canonical (Anthropic Messages) format and the OpenAI Responses API.
//!
//! Requests are stateless (`store: false`): the whole history is sent every turn. Reasoning items
//! come back with `encrypted_content` and are kept in the canonical history as
//! `{"type": "openai_reasoning", "item": <raw item>}` blocks, then sent back unchanged, so the
//! model keeps its reasoning across tool calls.

use anyhow::{bail, Result};
use serde_json::{json, Value};

use super::{Message, Response, Usage};

pub(super) fn request(model: &str, system: &str, tools: &Value, messages: &[Message], max_tokens: u32, effort: &str) -> Value {
    json!({
        "model": model,
        "instructions": system,
        "input": to_input(messages),
        "tools": to_tools(tools),
        "store": false,
        "include": ["reasoning.encrypted_content"],
        "reasoning": {"effort": effort},
        "max_output_tokens": max_tokens,
    })
}

fn to_tools(tools: &Value) -> Value {
    Value::Array(
        tools
            .as_array()
            .into_iter()
            .flatten()
            .map(|t| json!({"type": "function", "name": t["name"], "description": t["description"], "parameters": t["input_schema"]}))
            .collect(),
    )
}

pub(super) fn to_input(messages: &[Message]) -> Vec<Value> {
    let mut out = Vec::new();
    for m in messages {
        let blocks: Vec<Value> = match &m.content {
            Value::String(s) => vec![json!({"type": "text", "text": s})],
            Value::Array(a) => a.clone(),
            _ => vec![],
        };
        let assistant = m.role == "assistant";
        for b in &blocks {
            match b["type"].as_str() {
                Some("text") => {
                    let (role, kind) = if assistant { ("assistant", "output_text") } else { ("user", "input_text") };
                    out.push(json!({"role": role, "content": [{"type": kind, "text": b["text"]}]}));
                }
                Some("openai_reasoning") if assistant => out.push(b["item"].clone()),
                Some("tool_use") if assistant => out.push(json!({
                    "type": "function_call", "call_id": b["id"], "name": b["name"], "arguments": b["input"].to_string(),
                })),
                Some("tool_result") => {
                    let output = match &b["content"] {
                        Value::String(s) => s.clone(),
                        Value::Array(parts) => parts.iter().filter_map(|p| p["text"].as_str()).collect::<Vec<_>>().join("\n"),
                        other => other.to_string(),
                    };
                    out.push(json!({"type": "function_call_output", "call_id": b["tool_use_id"], "output": output}));
                }
                // Anthropic thinking blocks (from a history under another model) are dropped.
                _ => {}
            }
        }
    }
    out
}

pub(super) fn response(v: &Value) -> Result<Response> {
    if v["status"] == "failed" {
        bail!("response failed: {}", v["error"]);
    }
    let mut content = Vec::new();
    let mut refused = false;
    for item in v["output"].as_array().into_iter().flatten() {
        match item["type"].as_str() {
            Some("reasoning") => content.push(json!({"type": "openai_reasoning", "item": item})),
            Some("message") => {
                for part in item["content"].as_array().into_iter().flatten() {
                    match part["type"].as_str() {
                        Some("output_text") => content.push(json!({"type": "text", "text": part["text"]})),
                        Some("refusal") => {
                            refused = true;
                            content.push(json!({"type": "text", "text": part["refusal"]}));
                        }
                        _ => {}
                    }
                }
            }
            Some("function_call") => {
                let input: Value =
                    item["arguments"].as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_else(|| json!({}));
                content.push(json!({"type": "tool_use", "id": item["call_id"], "name": item["name"], "input": input}));
            }
            _ => {}
        }
    }
    let stop_reason = if refused {
        "refusal"
    } else if content.iter().any(|b| b["type"] == "tool_use") {
        "tool_use"
    } else if v["status"] == "incomplete" {
        if v["incomplete_details"]["reason"] == "content_filter" { "refusal" } else { "max_tokens" }
    } else {
        "end_turn"
    };
    // `input_tokens` includes cached tokens; bill those at the cache-read price.
    let cached = v["usage"]["input_tokens_details"]["cached_tokens"].as_u64().unwrap_or(0);
    let input = v["usage"]["input_tokens"].as_u64().unwrap_or(0);
    Ok(Response {
        content: Value::Array(content),
        stop_reason: stop_reason.into(),
        usage: Usage {
            input_tokens: input.saturating_sub(cached),
            output_tokens: v["usage"]["output_tokens"].as_u64().unwrap_or(0),
            cache_read_input_tokens: cached,
            cache_write_input_tokens: 0,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_reasoning_and_tool_call() {
        let r = response(&json!({
            "status": "completed",
            "output": [
                {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "gAAA"},
                {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "read_file", "arguments": "{\"path\":\"a\"}"}
            ],
            "usage": {"input_tokens": 100, "input_tokens_details": {"cached_tokens": 60}, "output_tokens": 7}
        }))
        .unwrap();
        assert_eq!(r.stop_reason, "tool_use");
        assert_eq!(r.tool_uses()[0].2["path"], "a");
        assert_eq!((r.usage.input_tokens, r.usage.cache_read_input_tokens, r.usage.output_tokens), (40, 60, 7));

        let msgs = vec![
            Message { role: "user".into(), content: json!("fix the bug") },
            Message { role: "assistant".into(), content: r.content.clone() },
            Message { role: "user".into(), content: json!([{"type": "tool_result", "tool_use_id": "call_1", "content": "hello"}]) },
        ];
        let input = to_input(&msgs);
        assert_eq!(input.len(), 4);
        assert_eq!(input[0]["content"][0]["type"], "input_text");
        // The reasoning item goes back byte for byte, including its encrypted content.
        assert_eq!(input[1], json!({"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "gAAA"}));
        assert_eq!(input[2]["type"], "function_call");
        assert_eq!(input[2]["call_id"], "call_1");
        assert_eq!(input[3], json!({"type": "function_call_output", "call_id": "call_1", "output": "hello"}));

        let body = request("gpt-6.2-sol", "sys", &json!([{"name": "bash", "description": "d", "input_schema": {"type": "object"}}]), &msgs, 100, "high");
        assert_eq!(body["store"], false);
        assert_eq!(body["tools"][0]["name"], "bash");
        assert_eq!(body["tools"][0]["parameters"]["type"], "object");
    }

    #[test]
    fn stop_reasons() {
        let text = |status: &str, reason: &str| {
            response(&json!({"status": status, "incomplete_details": {"reason": reason},
                "output": [{"type": "message", "content": [{"type": "output_text", "text": "x"}]}]}))
            .unwrap()
            .stop_reason
        };
        assert_eq!(text("completed", ""), "end_turn");
        assert_eq!(text("incomplete", "max_output_tokens"), "max_tokens");
        assert_eq!(text("incomplete", "content_filter"), "refusal");
        let r = response(&json!({"status": "completed", "output": [{"type": "message", "content": [{"type": "refusal", "refusal": "no"}]}]})).unwrap();
        assert_eq!(r.stop_reason, "refusal");
        assert!(response(&json!({"status": "failed", "error": {"code": "server_error"}})).is_err());
    }
}
