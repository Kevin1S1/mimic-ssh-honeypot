use super::digest::finish_sha256_hex;
use super::{growth_cost, MAX_INLINE_COST};
use sha2::{Digest, Sha256};

const ACK: u8 = 0;
const MAX_CONTROL_LINE: usize = 8192;
const MAX_SCP_DEPTH: usize = 32;

// The body is hashed byte by byte, which takes longer than copying it.
const MAX_INLINE_BODY: usize = 64 * 1024;

// NAME_MAX. Every file repeats the names of all directories above it, so long
// ones would multiply. Longer names are cut, not refused, to keep the payload.
const MAX_NAME_BYTES: usize = 255;
const UNNAMED_FILE: &str = "unnamed";

pub enum ScpMode {
    Sink { target: String, recursive: bool },

    Source { path: String },
}

#[derive(Default)]
struct ScpArgs {
    sink: bool,
    source: bool,
    recursive: bool,
    path: Option<String>,
}

impl ScpArgs {
    fn parse(operands: &[String]) -> Self {
        let mut args = Self::default();
        for token in operands.iter().filter(|token| *token != "--") {
            match token.strip_prefix('-') {
                Some(flags) => args.apply_flags(flags),
                None => args.path = Some(token.clone()),
            }
        }
        args
    }

    fn apply_flags(&mut self, flags: &str) {
        for flag in flags.chars() {
            match flag {
                't' => self.sink = true,
                'f' => self.source = true,
                'r' => self.recursive = true,
                _ => {}
            }
        }
    }
}

pub fn parse_scp(cmd: &str) -> Option<ScpMode> {
    let argv = crate::shell::parser::tokenize(cmd);
    let program = argv.first()?;
    let program_name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    if program_name != "scp" {
        return None;
    }

    let args = ScpArgs::parse(&argv[1..]);
    let path = args.path?;
    if args.sink {
        Some(ScpMode::Sink {
            target: path,
            recursive: args.recursive,
        })
    } else if args.source {
        Some(ScpMode::Source { path })
    } else {
        None
    }
}

pub struct CompletedFile {
    pub name: String,

    pub rel_dir: String,

    pub mode: u32,

    pub data: Vec<u8>,

    pub size: u64,

    pub payload_sha256: String,

    pub truncated: bool,

    pub interrupted: bool,
}

struct Incoming {
    name: String,
    mode: u32,
    size: u64,
    remaining: u64,
    data: Vec<u8>,

    hasher: Sha256,
    truncated: bool,
}

impl Incoming {
    fn new(name: String, mode: u32, size: u64) -> Self {
        Self {
            name,
            mode,
            size,
            remaining: size,
            data: Vec::new(),
            hasher: Sha256::new(),
            truncated: false,
        }
    }

    fn body_complete(&self) -> bool {
        self.remaining == 0
    }

    fn accept_body_byte(&mut self, byte: u8, max_bytes: u64) {
        self.hasher.update([byte]);
        if (self.data.len() as u64) < max_bytes {
            self.data.push(byte);
        } else {
            self.truncated = true;
        }
        self.remaining -= 1;
    }

    fn into_completed(self, rel_dir: String) -> CompletedFile {
        CompletedFile {
            name: self.name,
            rel_dir,
            mode: self.mode,
            data: self.data,
            size: self.size,
            payload_sha256: finish_sha256_hex(self.hasher),
            truncated: self.truncated,
            interrupted: false,
        }
    }
}

struct ControlEntry {
    mode: u32,
    size: u64,
    name: String,
}

pub struct ScpSink {
    target: String,
    recursive: bool,
    max_bytes: u64,
    dirs: Vec<String>,
    buf: Vec<u8>,
    file: Option<Incoming>,
}

impl ScpSink {
    pub fn new(target: String, recursive: bool, max_bytes: u64) -> Self {
        Self {
            target,
            recursive,
            max_bytes,
            dirs: Vec::new(),
            buf: Vec::new(),
            file: None,
        }
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn recursive(&self) -> bool {
        self.recursive
    }

    /// Whether `data` only continues the current file and is cheap enough for the
    /// async worker.
    pub fn is_light(&self, data: &[u8]) -> bool {
        self.file.as_ref().is_some_and(|file| {
            let received = data.len() as u64;
            let end = (file.data.len() as u64 + received).min(self.max_bytes);
            received <= file.remaining
                && data.len() <= MAX_INLINE_BODY
                && growth_cost(&file.data, end) <= MAX_INLINE_COST
        })
    }

    /// Reads up to the end of the next file and returns it with the unread
    /// rest, so that the caller stores one file before the next is parsed.
    pub fn feed_until_file<'a>(
        &mut self,
        data: &'a [u8],
    ) -> (Vec<u8>, Option<CompletedFile>, &'a [u8]) {
        let mut acks = Vec::new();

        for (at, &byte) in data.iter().enumerate() {
            match self.file.as_mut() {
                Some(file) if !file.body_complete() => file.accept_body_byte(byte, self.max_bytes),
                Some(_) => {
                    acks.push(ACK);
                    return (acks, Some(self.finish_file()), &data[at + 1..]);
                }
                None => {
                    if self.accept_control_byte(byte) {
                        acks.push(ACK);
                    }
                }
            }
        }

        (acks, None, &[])
    }

    /// The file still being received when the transfer broke off. Its size and
    /// hash describe the bytes that arrived, not the size the client announced.
    pub fn take_unfinished(&mut self) -> Option<CompletedFile> {
        let file = self.file.take()?;
        let received = file.size - file.remaining;
        let interrupted = !file.body_complete();
        if received == 0 && interrupted {
            return None;
        }
        Some(CompletedFile {
            size: received,
            interrupted,
            ..file.into_completed(self.dirs.join("/"))
        })
    }

    fn finish_file(&mut self) -> CompletedFile {
        let file = self.file.take().expect("file present");
        file.into_completed(self.dirs.join("/"))
    }

    fn accept_control_byte(&mut self, byte: u8) -> bool {
        match byte {
            b'\n' => {
                let line = std::mem::take(&mut self.buf);
                self.handle_control(&line);
                true
            }
            b'\r' => false,
            _ if self.buf.len() < MAX_CONTROL_LINE => {
                self.buf.push(byte);
                false
            }
            _ => {
                self.buf.clear();
                self.dirs.clear();
                false
            }
        }
    }

    fn handle_control(&mut self, line: &[u8]) {
        let text = String::from_utf8_lossy(line);
        match text.chars().next() {
            Some('C') => {
                if let Some(entry) = parse_cd(&text) {
                    self.file = Some(Incoming::new(entry.name, entry.mode, entry.size));
                }
            }
            Some('D') => {
                if let Some(entry) = parse_cd(&text) {
                    if self.dirs.len() < MAX_SCP_DEPTH {
                        self.dirs.push(entry.name);
                    }
                }
            }
            Some('E') => {
                self.dirs.pop();
            }

            _ => {}
        }
    }
}

fn parse_cd(line: &str) -> Option<ControlEntry> {
    let mut fields = line.splitn(3, ' ');
    let mode_field = fields.next()?;
    let size_field = fields.next()?;
    let raw_name = fields.next()?.trim();
    let mode = u32::from_str_radix(mode_field.get(1..)?, 8).ok()?;
    let size = size_field.parse::<u64>().ok()?;
    Some(ControlEntry {
        mode,
        size,
        name: sanitize_file_name(raw_name),
    })
}

fn sanitize_file_name(raw_name: &str) -> String {
    let without_controls: String = raw_name.chars().filter(|c| !c.is_control()).collect();
    let mut name = without_controls
        .replace(['/', '\\'], "_")
        .replace("..", "_");
    if name.is_empty() {
        return UNNAMED_FILE.to_string();
    }
    name.truncate(crate::commands::floor_char_boundary(&name, MAX_NAME_BYTES));
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::digest::sha256_hex;

    impl ScpSink {
        pub(in crate::network) fn feed(
            &mut self,
            mut data: &[u8],
        ) -> (Vec<u8>, Vec<CompletedFile>) {
            let (mut acks, mut files) = (Vec::new(), Vec::new());
            while !data.is_empty() {
                let (more_acks, file, rest) = self.feed_until_file(data);
                acks.extend(more_acks);
                files.extend(file);
                data = rest;
            }
            (acks, files)
        }
    }

    #[test]
    fn a_finished_file_is_handed_over_before_the_next_one_is_read() {
        let mut sink = ScpSink::new("/tmp".into(), false, 1024);
        let next = b"C0644 1 b\ny\0";
        let packet = [&b"C0644 1 a\nx\0"[..], next].concat();

        let (acks, file, rest) = sink.feed_until_file(&packet);
        assert_eq!(acks, [ACK, ACK]);
        assert_eq!(file.expect("first file").name, "a");
        assert_eq!(rest, next);
    }

    #[test]
    fn names_are_cut_at_the_length_a_real_filesystem_allows() {
        let long = "\u{e4}".repeat(4000);
        let mut sink = ScpSink::new("/tmp".into(), true, 1024);
        for _ in 0..=MAX_SCP_DEPTH {
            sink.feed(format!("D0755 0 {long}\n").as_bytes());
        }
        let (_, files) = sink.feed(format!("C0644 4 {long}\nbody\0").as_bytes());

        assert_eq!(files[0].name, "\u{e4}".repeat(127));
        assert!(files[0].rel_dir.len() <= MAX_SCP_DEPTH * (MAX_NAME_BYTES + 1));
        assert_eq!(files[0].data, b"body");
    }

    #[test]
    fn parses_sink_and_source() {
        match parse_scp("scp -t /tmp/") {
            Some(ScpMode::Sink { target, recursive }) => {
                assert_eq!(target, "/tmp/");
                assert!(!recursive);
            }
            _ => panic!("expected sink"),
        }
        match parse_scp("scp -r -t /var/www") {
            Some(ScpMode::Sink { recursive, .. }) => assert!(recursive),
            _ => panic!("expected recursive sink"),
        }
        assert!(matches!(
            parse_scp("scp -f /etc/passwd"),
            Some(ScpMode::Source { .. })
        ));
        assert!(parse_scp("ls -la").is_none());
        assert!(parse_scp("scp").is_none());
    }

    #[test]
    fn receives_a_single_file() {
        let mut sink = ScpSink::new("/tmp/".into(), false, 1024);
        let body = b"#!/bin/sh\nrm -rf /\n";
        let mut stream = Vec::new();
        stream.extend_from_slice(format!("C0755 {} payload.sh\n", body.len()).as_bytes());
        stream.extend_from_slice(body);
        stream.push(0);

        let (acks, files) = sink.feed(&stream);

        assert_eq!(acks.len(), 2);
        assert!(acks.iter().all(|&b| b == 0));
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "payload.sh");
        assert_eq!(files[0].mode, 0o755);
        assert_eq!(files[0].data, body);
        assert!(!files[0].truncated);
    }

    #[test]
    fn truncates_oversized_file() {
        let mut sink = ScpSink::new("/tmp/".into(), false, 4);
        let body = b"AAAAAAAAAA";
        let mut stream = Vec::new();
        stream.extend_from_slice(format!("C0644 {} big.bin\n", body.len()).as_bytes());
        stream.extend_from_slice(body);
        stream.push(0);

        let (_, files) = sink.feed(&stream);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].data.len(), 4);
        assert!(files[0].truncated);
        assert_eq!(files[0].size, 10);

        assert_eq!(files[0].payload_sha256, sha256_hex(body));
        assert_ne!(files[0].payload_sha256, sha256_hex(&body[..4]));
    }

    #[test]
    fn a_transfer_that_breaks_off_yields_the_bytes_received() {
        let mut sink = ScpSink::new("/tmp/".into(), false, 1024);
        assert!(sink.take_unfinished().is_none(), "nothing announced yet");

        sink.feed(b"C0755 100 bot.elf\n");
        assert!(sink.take_unfinished().is_none(), "announced, nothing sent");

        sink.feed(b"C0755 100 bot.elf\npartial");
        let file = sink.take_unfinished().expect("partial file");
        assert_eq!((file.name.as_str(), file.size), ("bot.elf", 7));
        assert_eq!(file.data, b"partial");
        assert_eq!(file.payload_sha256, sha256_hex(b"partial"));
        assert!(file.interrupted && !file.truncated);

        sink.feed(b"C0755 4 whole\ndata");
        let file = sink.take_unfinished().expect("body arrived in full");
        assert!(!file.interrupted, "only the final status byte is missing");
    }

    #[test]
    fn handles_byte_at_a_time_streaming() {
        let mut sink = ScpSink::new("/tmp/x".into(), false, 1024);
        let body = b"data";
        let mut stream = Vec::new();
        stream.extend_from_slice(format!("C0644 {} x\n", body.len()).as_bytes());
        stream.extend_from_slice(body);
        stream.push(0);

        let mut files = Vec::new();
        for b in stream {
            let (_, mut f) = sink.feed(&[b]);
            files.append(&mut f);
        }
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].data, body);
    }

    #[test]
    fn traversal_filename_is_neutralised() {
        let mut sink = ScpSink::new("/tmp/".into(), false, 1024);
        let body = b"x";
        let mut stream = Vec::new();
        stream
            .extend_from_slice(format!("C0644 {} ....//....//etc/passwd\n", body.len()).as_bytes());
        stream.extend_from_slice(body);
        stream.push(0);

        let (_, files) = sink.feed(&stream);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "________etc_passwd");
    }

    #[test]
    fn sanitises_hostile_control_names() {
        let cases = [
            ("../../etc/passwd", "____etc_passwd"),
            ("....//....//etc/passwd", "________etc_passwd"),
            ("....\\....\\etc\\passwd", "______etc_passwd"),
            ("a/b\\c", "a_b_c"),
            ("evil\0.sh", "evil.sh"),
            ("..\0../secret", "___secret"),
            (".\0.", "_"),
            ("..\0.", "_."),
            ("a\0.\0.\0b", "a_b"),
        ];
        for (raw, expected) in cases {
            let line = format!("C0644 1 {raw}");
            let name = parse_cd(&line).expect("control line parses").name;
            assert_eq!(name, expected, "raw={raw:?}");
        }
    }
}
