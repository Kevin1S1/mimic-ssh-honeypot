use super::{event, is_own_log_file};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const REMEASURE_INTERVAL: Duration = Duration::from_secs(60);

/// Stops writing log files once the ones in `dir` add up to `max_total_bytes`.
///
/// Retention deletes by age, which bounds nothing within its window: a client
/// that floods events could fill the disk that also holds the host keys and
/// the quarantine. New records are dropped rather than old files deleted, so a
/// flood cannot be used to erase earlier evidence. Stdout is not affected.
pub(super) struct CappedWriter<W> {
    inner: W,
    dir: PathBuf,
    max_total_bytes: Option<u64>,
    used: u64,
    full_since: Option<Instant>,
}

impl<W: Write> CappedWriter<W> {
    pub(super) fn new(inner: W, dir: &Path, max_total_bytes: Option<u64>) -> Self {
        Self {
            inner,
            dir: dir.to_path_buf(),
            max_total_bytes,
            used: measure(dir),
            full_since: None,
        }
    }

    fn has_room_for(&mut self, len: u64) -> bool {
        let Some(cap) = self.max_total_bytes else {
            return true;
        };
        if let Some(since) = self.full_since {
            if since.elapsed() < REMEASURE_INTERVAL {
                return false;
            }
            self.used = measure(&self.dir);
        }
        if self.used.saturating_add(len) <= cap {
            self.full_since = None;
            return true;
        }
        if self.full_since.replace(Instant::now()).is_none() {
            event::log_file_cap(cap);
        }
        false
    }
}

impl<W: Write> Write for CappedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.has_room_for(buf.len() as u64) {
            return Ok(buf.len());
        }
        let written = self.inner.write(buf)?;
        self.used += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn measure(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(is_own_log_file))
        .filter_map(|entry| entry.metadata().ok())
        .map(|meta| meta.len())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writing_stops_at_the_cap_and_counts_what_was_already_there() {
        let dir = std::env::temp_dir().join(format!("mimic-logcap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("mimic.2026-01-01.jsonl"), [b'x'; 60]).unwrap();
        std::fs::write(dir.join("unrelated.txt"), [b'x'; 500]).unwrap();

        let mut writer = CappedWriter::new(Vec::new(), &dir, Some(100));
        writer.write_all(&[b'a'; 40]).unwrap();
        writer.write_all(b"b").unwrap();
        assert_eq!(
            writer.inner, [b'a'; 40],
            "the record past the cap is dropped"
        );

        std::fs::remove_file(dir.join("mimic.2026-01-01.jsonl")).unwrap();
        writer.full_since = Instant::now().checked_sub(REMEASURE_INTERVAL);
        writer.write_all(b"c").unwrap();
        assert_eq!(
            writer.inner.last(),
            Some(&b'c'),
            "room freed by retention is used again"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_cap_means_no_limit() {
        let mut writer = CappedWriter::new(Vec::new(), Path::new("does-not-exist"), None);
        writer.write_all(&[0; 4096]).unwrap();
        assert_eq!(writer.inner.len(), 4096);
    }
}
