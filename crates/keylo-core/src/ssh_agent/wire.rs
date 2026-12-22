//! SSH's wire encoding (RFC 4251 §5): big-endian u32s, length-prefixed strings, and mpints.

/// Builds a message.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn string(&mut self, s: &[u8]) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s);
    }

    /// A non-negative integer from its big-endian bytes: leading zeros dropped, and one 0 added when
    /// the top bit is set, so it isn't read as negative.
    pub fn mpint(&mut self, big_endian: &[u8]) {
        let trimmed = match big_endian.iter().position(|&b| b != 0) {
            Some(i) => &big_endian[i..],
            None => &[][..],
        };
        if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
            self.u32(trimmed.len() as u32 + 1);
            self.buf.push(0);
            self.buf.extend_from_slice(trimmed);
        } else {
            self.string(trimmed);
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Reads a message. Every read checks the length first: a short or lying message is an error, never
/// a panic.
#[derive(Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// What's left, unread.
    pub fn rest(&self) -> &'a [u8] {
        self.buf
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.buf.len() < n {
            return None;
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Some(head)
    }

    pub fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    /// An mpint's magnitude, without the leading 0 a positive number may carry.
    pub fn mpint(&mut self) -> Option<&'a [u8]> {
        let s = self.string()?;
        Some(match s.first() {
            Some(0) => &s[1..],
            _ => s,
        })
    }

    /// The `n`th string from here (0-based), skipping the ones before it.
    pub fn nth_string(mut self, n: usize) -> Option<&'a [u8]> {
        for _ in 0..n {
            self.string()?;
        }
        self.string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_short_input() {
        let mut w = Writer::new();
        w.byte(13);
        w.string(b"key");
        w.u32(7);
        w.mpint(&[0x00, 0x80, 0x01]);
        w.mpint(&[0x7f]);
        w.mpint(&[0, 0]);
        let bytes = w.into_bytes();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.byte(), Some(13));
        assert_eq!(r.string(), Some(&b"key"[..]));
        assert_eq!(r.u32(), Some(7));
        assert_eq!(r.mpint(), Some(&[0x80, 0x01][..]));
        assert_eq!(r.mpint(), Some(&[0x7f][..]));
        assert_eq!(r.mpint(), Some(&[][..]));
        assert!(r.is_empty());
        // A string that says it's longer than what's left.
        let lying = [0, 0, 0, 9, 1, 2];
        assert_eq!(Reader::new(&lying).string(), None);
        assert_eq!(Reader::new(&[0, 0]).u32(), None);
    }

    #[test]
    fn mpint_matches_rfc4251_examples() {
        let enc = |b: &[u8]| {
            let mut w = Writer::new();
            w.mpint(b);
            w.into_bytes()
        };
        assert_eq!(enc(&[]), [0, 0, 0, 0]);
        assert_eq!(enc(&[0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]), [0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]);
        assert_eq!(enc(&[0x80]), [0, 0, 0, 2, 0x00, 0x80]);
    }
}
