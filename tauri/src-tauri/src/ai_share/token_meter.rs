//! Provider-aware token counting for forwarded AI responses (count-only, zero billing).
//!
//! Extracts exact `input_tokens`, `output_tokens`, and `total_tokens` from:
//! - OpenAI Chat Completions JSON & SSE (`usage.{prompt_tokens, completion_tokens, total_tokens}`)
//! - OpenAI Responses API JSON & SSE (`response.usage.{input_tokens, output_tokens, total_tokens}`)
//! - Anthropic Messages JSON & SSE (`message_start` input + cache tokens, `message_delta` output)
//! - Google Gemini JSON & SSE (`usageMetadata.{promptTokenCount, candidatesTokenCount, totalTokenCount}`)
//!
//! Falls back to a conservative `chars / 4` estimate only when an upstream stream
//! ends without delivering explicit token usage metadata.

use serde_json::Value;

/// Normalized token count summary for a single forwarded request/stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TokenCounts {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    /// True when counts came from upstream usage metadata rather than byte fallback.
    pub exact: bool,
}

impl TokenCounts {
    fn reconcile(mut self) -> Self {
        if self.total_tokens == 0 && (self.input_tokens > 0 || self.output_tokens > 0) {
            self.total_tokens = self.input_tokens.saturating_add(self.output_tokens);
        }
        self
    }

    fn merge_observed(&mut self, next: TokenCounts) {
        if !next.exact {
            return;
        }
        // Anthropic sends input_tokens in `message_start` and output_tokens in `message_delta`,
        // so taking the max per field cleanly accumulates split usage events without double-counting.
        self.input_tokens = self.input_tokens.max(next.input_tokens);
        self.output_tokens = self.output_tokens.max(next.output_tokens);
        self.total_tokens = self
            .total_tokens
            .max(next.total_tokens)
            .max(self.input_tokens.saturating_add(self.output_tokens));
        self.exact = true;
    }
}

/// Extracts token usage from a single parsed JSON response or SSE `data:` payload.
pub fn extract_usage_from_json(val: &Value) -> Option<TokenCounts> {
    // 1. OpenAI Responses SSE event wraps usage under `response.usage`.
    if let Some(resp_usage) = val.get("response").and_then(|r| r.get("usage")) {
        if let Some(counts) = parse_usage_object(resp_usage) {
            return Some(counts);
        }
    }
    // 2. Anthropic `message_start` wraps usage under `message.usage`.
    if let Some(msg_usage) = val.get("message").and_then(|m| m.get("usage")) {
        if let Some(counts) = parse_usage_object(msg_usage) {
            return Some(counts);
        }
    }
    // 3. Top-level OpenAI Chat / Responses / Anthropic `message_delta` `usage`.
    if let Some(usage) = val.get("usage") {
        if let Some(counts) = parse_usage_object(usage) {
            return Some(counts);
        }
    }
    // 4. Google Gemini `usageMetadata`.
    if let Some(meta) = val.get("usageMetadata") {
        if let Some(counts) = parse_gemini_usage(meta) {
            return Some(counts);
        }
    }
    None
}

fn parse_usage_object(u: &Value) -> Option<TokenCounts> {
    let obj = u.as_object()?;
    let base_in = obj
        .get("prompt_tokens")
        .or_else(|| obj.get("input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    // Anthropic reports uncached `input_tokens` separately from cache read/creation tokens;
    // OpenAI reports inclusive `prompt_tokens` with `prompt_tokens_details.cached_tokens`.
    let cache_read = obj
        .get("cache_read_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_creation = obj
        .get("cache_creation_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let input_tokens = base_in
        .saturating_add(cache_read)
        .saturating_add(cache_creation);
    let output_tokens = obj
        .get("completion_tokens")
        .or_else(|| obj.get("output_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_tokens = obj
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if input_tokens == 0 && output_tokens == 0 && total_tokens == 0 {
        return None;
    }
    Some(
        TokenCounts {
            input_tokens,
            output_tokens,
            total_tokens,
            exact: true,
        }
        .reconcile(),
    )
}

fn parse_gemini_usage(meta: &Value) -> Option<TokenCounts> {
    let obj = meta.as_object()?;
    let input_tokens = obj
        .get("promptTokenCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let candidates = obj
        .get("candidatesTokenCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let thoughts = obj
        .get("thoughtsTokenCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = candidates.saturating_add(thoughts);
    let total_tokens = obj
        .get("totalTokenCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if input_tokens == 0 && output_tokens == 0 && total_tokens == 0 {
        return None;
    }
    Some(
        TokenCounts {
            input_tokens,
            output_tokens,
            total_tokens,
            exact: true,
        }
        .reconcile(),
    )
}

/// Incremental SSE/JSON response observer attached to each forwarded HTTP stream.
pub struct StreamUsageObserver {
    line_buf: Vec<u8>,
    counts: TokenCounts,
    request_bytes: usize,
    response_bytes: usize,
    is_sse: bool,
    json_buf: Vec<u8>,
}

impl StreamUsageObserver {
    /// Creates a new observer knowing the outgoing request body byte length for fallback estimation.
    pub fn new(request_bytes: usize, is_sse: bool) -> Self {
        Self {
            line_buf: Vec::new(),
            counts: TokenCounts::default(),
            request_bytes,
            response_bytes: 0,
            is_sse,
            json_buf: Vec::new(),
        }
    }

    /// Feeds a raw chunk of upstream response bytes without delaying forwarding.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        self.response_bytes = self.response_bytes.saturating_add(chunk.len());
        if !self.is_sse {
            // Cap buffered non-SSE JSON inspection at 2 MiB to bound memory on huge payloads.
            if self.json_buf.len() < 2 * 1024 * 1024 {
                let take = (2 * 1024 * 1024 - self.json_buf.len()).min(chunk.len());
                self.json_buf.extend_from_slice(&chunk[..take]);
            }
            return;
        }
        self.line_buf.extend_from_slice(chunk);
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line = self.line_buf.drain(..=pos).collect::<Vec<u8>>();
            self.process_sse_line(&line);
        }
    }

    fn process_sse_line(&mut self, raw_line: &[u8]) {
        let Ok(text) = std::str::from_utf8(raw_line) else {
            return;
        };
        let trimmed = text.trim();
        let Some(data) = trimmed.strip_prefix("data:") else {
            return;
        };
        let payload = data.trim();
        if payload.is_empty() || payload == "[DONE]" {
            return;
        }
        if let Ok(val) = serde_json::from_str::<Value>(payload) {
            if let Some(observed) = extract_usage_from_json(&val) {
                self.counts.merge_observed(observed);
            }
        }
    }

    /// Finalizes the stream and returns observed exact counts, or a byte-based fallback
    /// if the upstream never emitted usage metadata.
    pub fn finish(mut self) -> TokenCounts {
        if self.is_sse && !self.line_buf.is_empty() {
            let trailing = std::mem::take(&mut self.line_buf);
            self.process_sse_line(&trailing);
        } else if !self.is_sse && !self.json_buf.is_empty() {
            if let Ok(val) = serde_json::from_slice::<Value>(&self.json_buf) {
                if let Some(observed) = extract_usage_from_json(&val) {
                    self.counts.merge_observed(observed);
                }
            }
        }
        if self.counts.exact {
            return self.counts.reconcile();
        }
        // Conservative ~4 bytes/token fallback only when upstream usage metadata is absent.
        let est_in = ((self.request_bytes as u64) + 3) / 4;
        let est_out = ((self.response_bytes as u64) + 3) / 4;
        TokenCounts {
            input_tokens: est_in,
            output_tokens: est_out,
            total_tokens: est_in.saturating_add(est_out),
            exact: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openai_anthropic_and_gemini_sse_streams() {
        // OpenAI Chat SSE
        let mut obs = StreamUsageObserver::new(100, true);
        obs.push_chunk(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n");
        obs.push_chunk(b"data: {\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":30,\"total_tokens\":150}}\n\ndata: [DONE]\n");
        let got = obs.finish();
        assert_eq!(
            got,
            TokenCounts {
                input_tokens: 120,
                output_tokens: 30,
                total_tokens: 150,
                exact: true
            }
        );

        // Anthropic split message_start + message_delta SSE
        let mut anth = StreamUsageObserver::new(200, true);
        anth.push_chunk(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":50,\"cache_read_input_tokens\":25}}}\n\n");
        anth.push_chunk(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":40}}\n\n");
        let got_anth = anth.finish();
        assert_eq!(got_anth.input_tokens, 75);
        assert_eq!(got_anth.output_tokens, 40);
        assert_eq!(got_anth.total_tokens, 115);

        // Gemini non-streaming JSON
        let mut gem = StreamUsageObserver::new(64, false);
        gem.push_chunk(br#"{"usageMetadata":{"promptTokenCount":80,"candidatesTokenCount":15,"thoughtsTokenCount":5,"totalTokenCount":100}}"#);
        let got_gem = gem.finish();
        assert_eq!(got_gem.input_tokens, 80);
        assert_eq!(got_gem.output_tokens, 20);
        assert_eq!(got_gem.total_tokens, 100);
    }
}
