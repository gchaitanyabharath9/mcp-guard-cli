//! Pre-parse JSON value limiter for newline-delimited JSON-RPC frames on stdin.
//!
//! Bounds the number of JSON values (`[`, `{`, `,` outside strings, plus 1) per line
//! *before* `rmcp` / `serde_json` parses the frame, preventing memory amplification
//! from dense arrays/objects (audit finding F-04).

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
    values: usize,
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
    pub fn new(inner: R, max_values: usize, max_bytes: usize) -> Self {
        Self {
            inner,
            max_values,
            max_bytes,
            values: 1,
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
            b'[' | b'{' | b',' => {
                self.values = self.values.saturating_add(1);
                self.values > self.max_values
            }
            _ => false,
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
                            this.out_buf.extend_from_slice(&this.line_buf);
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
                            this.out_buf.extend_from_slice(&this.line_buf);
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn ignores_brackets_commas_and_escaped_quotes_inside_strings() {
        let input = b"{\"s\":\"[a,b,{c,\\\"d\\\"},e]\"}\n";
        let mut reader = ValueBoundedRead::new(&input[..], 3, 1 << 20);
        let mut out = String::new();
        reader.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, std::str::from_utf8(input).unwrap());
    }

    #[tokio::test]
    async fn replaces_oversize_line_and_recovers_on_next_line() {
        let input = b"[1,2,3,4,5]\n{\"ok\":true}\n";
        let mut reader = ValueBoundedRead::new(&input[..], 4, 1 << 20);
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
        let mut reader = ValueBoundedRead::new(&input[..], 1000, 32);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, input, "bytes pass through unchanged");
        assert!(
            reader.line_buf.capacity() <= 64,
            "line buffer stayed bounded"
        );
    }
}
