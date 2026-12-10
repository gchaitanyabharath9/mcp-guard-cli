//! Pre-parse JSON value limiter for newline-delimited JSON-RPC frames on stdin.
//!
//! Bounds the number of JSON values (`[`, `{`, `,` outside strings, plus 1) per line
//! *before* `rmcp` / `serde_json` parses the frame, preventing memory amplification
//! from dense arrays/objects (audit finding F-04).
//!
//! Each complete line is also checked before rmcp sees it (security review 2026-12-10):
//! - nesting deeper than `max_depth` (F4: serde_json's limit of 128 made rmcp drop such frames
//!   without any reply, so the client waited for its own timeout);
//! - a repeated object key at any depth (F1: rmcp's parser keeps the last value, so the server
//!   could evaluate a different call from the one a first-value parser downstream would run).
//!
//! Such a line is replaced with a request for the method `$/rejected/<reason>` carrying the
//! original id, so rmcp answers the client with a "method not found" error tied to that id.
//! Without a readable top-level id the line becomes the id-less frame below.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};

const REJECT_FRAME: &[u8] =
    b"{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"$/frame_limit_exceeded\"}\n";

/// `AsyncRead` adapter that caps the number of JSON values per newline-delimited frame.
///
/// Buffers at most `max_bytes` of one incoming line. If a line exceeds `max_values`, the
/// partial line is discarded and replaced with a tiny JSON-RPC message
/// (`$/frame_limit_exceeded`) that `rmcp` rejects cheaply, keeping the session alive.
/// A line longer than `max_bytes` is passed through unbuffered, so `rmcp`'s own line-length
/// limit drops it exactly as before this adapter existed; buffering it would let one line
/// without a newline grow memory without bound.
pub struct ValueBoundedRead<R> {
    inner: R,
    max_values: usize,
    max_bytes: usize,
    max_depth: usize,
    values: usize,
    depth: usize,
    too_deep: bool,
    in_string: bool,
    escaped: bool,
    discarding: bool,
    passthrough: bool,
    line_buf: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    eof: bool,
    scratch: Vec<u8>,
}

impl<R> ValueBoundedRead<R> {
    pub fn new(inner: R, max_values: usize, max_bytes: usize, max_depth: usize) -> Self {
        Self {
            inner,
            max_values,
            max_bytes,
            max_depth,
            values: 1,
            depth: 0,
            too_deep: false,
            in_string: false,
            escaped: false,
            discarding: false,
            passthrough: false,
            line_buf: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
            eof: false,
            scratch: vec![0u8; 8192],
        }
    }

    fn reset_line(&mut self) {
        self.values = 1;
        self.depth = 0;
        self.too_deep = false;
        self.in_string = false;
        self.escaped = false;
        self.discarding = false;
        self.passthrough = false;
        self.line_buf.clear();
    }

    /// Advance scanner state by one byte. Returns `true` if this byte pushes the
    /// current line over `max_values`.
    fn step_byte(&mut self, b: u8) -> bool {
        if self.in_string {
            if self.escaped {
                self.escaped = false;
            } else if b == b'\\' {
                self.escaped = true;
            } else if b == b'"' {
                self.in_string = false;
            }
            return false;
        }
        match b {
            b'"' => {
                self.in_string = true;
                false
            }
            b'[' | b'{' => {
                self.depth += 1;
                if self.depth > self.max_depth {
                    self.too_deep = true;
                }
                self.values = self.values.saturating_add(1);
                self.values > self.max_values
            }
            b',' => {
                self.values = self.values.saturating_add(1);
                self.values > self.max_values
            }
            b']' | b'}' => {
                self.depth = self.depth.saturating_sub(1);
                false
            }
            _ => false,
        }
    }

    /// Emit the buffered line, or its replacement when it is too deep or repeats a key.
    fn finish_line(&mut self) {
        let why = if self.too_deep {
            Some("nesting_too_deep")
        } else {
            match mcp_guard_cli::strict_json::from_slice(&self.line_buf) {
                Err(e) if mcp_guard_cli::strict_json::is_duplicate_key(&e) => {
                    Some("duplicate_object_key")
                }
                // valid, or invalid for another reason: rmcp handles it as before
                _ => None,
            }
        };
        match why {
            None => self.out_buf.extend_from_slice(&self.line_buf),
            Some(why) => match top_level_id(&self.line_buf) {
                Some(id) => self.out_buf.extend_from_slice(
                    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"$/rejected/{why}\"}}")
                        .as_bytes(),
                ),
                None => self
                    .out_buf
                    .extend_from_slice(REJECT_FRAME.strip_suffix(b"\n").unwrap_or(REJECT_FRAME)),
            },
        }
    }

    fn drain_out(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if self.out_pos >= self.out_buf.len() {
            return false;
        }
        let avail = &self.out_buf[self.out_pos..];
        let take = avail.len().min(buf.remaining());
        buf.put_slice(&avail[..take]);
        self.out_pos += take;
        if self.out_pos >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
        }
        true
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ValueBoundedRead<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if this.drain_out(buf) {
            return Poll::Ready(Ok(()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            let mut tmp = ReadBuf::new(&mut this.scratch);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = tmp.filled().len();
                    if n == 0 {
                        this.eof = true;
                        if !this.line_buf.is_empty() && !this.discarding {
                            this.finish_line();
                            this.line_buf.clear();
                            this.drain_out(buf);
                        }
                        return Poll::Ready(Ok(()));
                    }

                    for i in 0..n {
                        let b = this.scratch[i];
                        if this.passthrough {
                            this.out_buf.push(b);
                            if b == b'\n' {
                                this.reset_line();
                            }
                            continue;
                        }
                        if this.discarding {
                            if b == b'\n' {
                                this.reset_line();
                            }
                            continue;
                        }

                        if b == b'\n' {
                            this.finish_line();
                            this.out_buf.push(b'\n');
                            this.reset_line();
                            continue;
                        }

                        if this.step_byte(b) {
                            this.out_buf.extend_from_slice(REJECT_FRAME);
                            this.line_buf.clear();
                            this.discarding = true;
                            continue;
                        }

                        this.line_buf.push(b);
                        if this.line_buf.len() > this.max_bytes {
                            // oversize line: hand it to rmcp unbuffered; rmcp drops it
                            this.out_buf.append(&mut this.line_buf);
                            this.passthrough = true;
                        }
                    }

                    if this.drain_out(buf) {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

/// The value of the top-level `"id"` member of a JSON object line, re-serialised, if it is a
/// number or a string. Scans bytes without building a tree, so it works on lines too deep for
/// the JSON parser. Only the first `"id"` member is used.
fn top_level_id(line: &[u8]) -> Option<String> {
    let start = line.iter().position(|b| !b.is_ascii_whitespace())?;
    if line[start] != b'{' {
        return None;
    }
    let skip_ws = |mut i: usize| {
        while i < line.len() && line[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    // returns the index just past the closing quote
    let end_of_string = |mut i: usize| {
        i += 1;
        while i < line.len() {
            match line[i] {
                b'\\' => i += 2,
                b'"' => return Some(i + 1),
                _ => i += 1,
            }
        }
        None
    };
    let mut depth = 0usize;
    let mut expect_key = false;
    let mut i = start;
    while i < line.len() {
        match line[i] {
            b'"' => {
                let end = end_of_string(i)?;
                if depth == 1 && expect_key {
                    expect_key = false;
                    if &line[i..end] == b"\"id\"" {
                        let mut j = skip_ws(end);
                        if line.get(j) != Some(&b':') {
                            return None;
                        }
                        j = skip_ws(j + 1);
                        let vend = if line.get(j) == Some(&b'"') {
                            end_of_string(j)?
                        } else {
                            let mut k = j;
                            while k < line.len() && !b",} \t\r\n".contains(&line[k]) {
                                k += 1;
                            }
                            k
                        };
                        let v: serde_json::Value = serde_json::from_slice(&line[j..vend]).ok()?;
                        return match v {
                            serde_json::Value::Number(_) | serde_json::Value::String(_) => {
                                Some(v.to_string())
                            }
                            _ => None,
                        };
                    }
                }
                i = end;
                continue;
            }
            b'{' => {
                depth += 1;
                expect_key = depth == 1;
            }
            b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 1 => expect_key = true,
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn ignores_brackets_commas_and_escaped_quotes_inside_strings() {
        let input = b"{\"s\":\"[a,b,{c,\\\"d\\\"},e]\"}\n";
        let mut reader = ValueBoundedRead::new(&input[..], 3, 1 << 20, 64);
        let mut out = String::new();
        reader.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, std::str::from_utf8(input).unwrap());
    }

    #[tokio::test]
    async fn replaces_oversize_line_and_recovers_on_next_line() {
        let input = b"[1,2,3,4,5]\n{\"ok\":true}\n";
        let mut reader = ValueBoundedRead::new(&input[..], 4, 1 << 20, 64);
        let mut out = String::new();
        reader.read_to_string(&mut out).await.unwrap();
        let expected = format!(
            "{}{}",
            std::str::from_utf8(REJECT_FRAME).unwrap(),
            "{\"ok\":true}\n"
        );
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn a_line_over_the_byte_limit_is_passed_through_not_buffered() {
        // few values, many bytes: must not be held in memory; rmcp's line limit drops it
        let mut input = b"{\"s\":\"".to_vec();
        input.extend(std::iter::repeat_n(b'x', 100));
        input.extend_from_slice(b"\"}\n{\"ok\":true}\n");
        let mut reader = ValueBoundedRead::new(&input[..], 1000, 32, 64);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, input, "bytes pass through unchanged");
        assert!(
            reader.line_buf.capacity() <= 64,
            "line buffer stayed bounded"
        );
    }

    async fn filter(input: &str) -> String {
        let mut reader = ValueBoundedRead::new(input.as_bytes(), 1000, 1 << 20, 4);
        let mut out = String::new();
        reader.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn a_repeated_key_becomes_a_rejected_request_with_the_same_id() {
        let out = filter(
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"a\",\"name\":\"b\"}}\n{\"ok\":true}\n",
        )
        .await;
        assert_eq!(
            out,
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"$/rejected/duplicate_object_key\"}\n{\"ok\":true}\n"
        );
    }

    #[tokio::test]
    async fn a_too_deep_line_is_rejected_with_its_string_id() {
        let out =
            filter("{\"params\":{\"a\":[[[[1]]]]},\"id\":\"x,}\\\"y\",\"jsonrpc\":\"2.0\"}\n")
                .await;
        assert_eq!(
            out,
            "{\"jsonrpc\":\"2.0\",\"id\":\"x,}\\\"y\",\"method\":\"$/rejected/nesting_too_deep\"}\n"
        );
    }

    #[tokio::test]
    async fn without_a_readable_top_level_id_the_id_less_frame_is_used() {
        // the only "id" is nested, and the line ends at EOF without a newline
        let out = filter("{\"params\":{\"id\":1,\"k\":1,\"k\":2}}").await;
        assert_eq!(out.as_bytes(), REJECT_FRAME.strip_suffix(b"\n").unwrap());
    }

    #[tokio::test]
    async fn nesting_at_the_limit_and_distinct_keys_pass_unchanged() {
        let line = "{\"id\":1,\"a\":{\"b\":[{\"c\":1,\"d\":2}]}}\n";
        assert_eq!(filter(line).await, line);
    }
}
