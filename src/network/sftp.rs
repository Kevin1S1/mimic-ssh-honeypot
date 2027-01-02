use super::digest::{finish_sha256_hex, sha256_hex};
use super::{growth_cost, MAX_INLINE_COST};
use crate::shell::Shell;
use crate::vfs::{Metadata, NodeKind, Vfs, DEFAULT_FILE_MODE, S_IFDIR, S_IFREG};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Instant;

const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_FSTAT: u8 = 8;
const SSH_FXP_SETSTAT: u8 = 9;
const SSH_FXP_FSETSTAT: u8 = 10;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_READLINK: u8 = 19;
const SSH_FXP_SYMLINK: u8 = 20;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;
#[allow(dead_code)]
const SSH_FXP_EXTENDED: u8 = 200;

const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;
const SSH_FX_NO_SUCH_FILE: u32 = 2;
const SSH_FX_FAILURE: u32 = 4;
const SSH_FX_BAD_MESSAGE: u32 = 5;
const SSH_FX_OP_UNSUPPORTED: u32 = 8;

const SSH_FXF_READ: u32 = 0x00000001;
const SSH_FXF_WRITE: u32 = 0x00000002;

const MAX_SFTP_PACKET_LEN: usize = 256 * 1024;
const MAX_SFTP_HANDLES: usize = 64;

// PATH_MAX without its terminating NUL.
const MAX_PATH_BYTES: usize = 4095;

// Not part of the `max_upload_bytes` budget, which may be configured too small
// for an ordinary listing.
const MAX_OPEN_LISTING_BYTES: usize = 16 * 1024 * 1024;

const SFTP_SESSION_BUFFER_MULTIPLIER: u64 = 2;

const MAX_SFTP_BATCH_RESPONSE: usize = 1024 * 1024;
const MAX_READ_CHUNK: usize = 32 * 1024;
const MAX_DIR_ENTRIES_PER_READ: usize = 64;

type SftpNameEntry<'a> = (&'a str, &'a str, Option<(&'a Metadata, u64)>);

pub struct SftpCompletedUpload {
    pub name: String,

    pub dest_path: String,

    #[allow(dead_code)]
    pub mode: u32,

    pub data: Vec<u8>,

    pub size: u64,

    pub payload_sha256: String,

    pub truncated: bool,

    pub interrupted: bool,
}

pub struct SftpBatch {
    pub replies: Vec<u8>,

    pub uploads: Vec<SftpCompletedUpload>,

    pub requests_left: bool,
}

type DirEntry = (String, String, Metadata, u64);

fn held_bytes((name, long_name, ..): &DirEntry) -> usize {
    size_of::<DirEntry>() + name.capacity() + long_name.capacity()
}

enum SftpHandle {
    Dir {
        entries: Vec<DirEntry>,
        offset: usize,
        bytes: usize,
    },
    ReadFile {
        data: Vec<u8>,
        meta: Metadata,
    },
    WriteFile {
        dest_path: String,
        name: String,
        data: Vec<u8>,
        size: u64,
        hasher: Sha256,
        out_of_order: bool,
        mode: u32,
        truncated: bool,
    },
}

// The streamed hash covers uploads larger than what is stored, but it is only
// the hash of the file while the client writes front to back. After a seek the
// stored bytes are the only correct source.
fn payload_digest(streamed: Sha256, out_of_order: bool, stored: &[u8]) -> String {
    if out_of_order {
        sha256_hex(stored)
    } else {
        finish_sha256_hex(streamed)
    }
}

pub struct SftpSession {
    buf: Vec<u8>,
    handles: BTreeMap<Vec<u8>, SftpHandle>,
    next_handle: u32,

    buffered_bytes: usize,
}

impl Default for SftpSession {
    fn default() -> Self {
        Self::new()
    }
}

impl SftpSession {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            handles: BTreeMap::new(),
            next_handle: 1,
            buffered_bytes: 0,
        }
    }

    fn buffer_cap(max_upload_bytes: u64) -> usize {
        max_upload_bytes
            .saturating_mul(SFTP_SESSION_BUFFER_MULTIPLIER)
            .min(usize::MAX as u64) as usize
    }

    fn open_listing_bytes(&self) -> usize {
        self.handles
            .values()
            .map(|handle| match handle {
                SftpHandle::Dir { bytes, .. } => *bytes,
                _ => 0,
            })
            .sum()
    }

    fn can_buffer(&self, extra: usize, max_upload_bytes: u64) -> bool {
        self.buffered_bytes.saturating_add(extra) <= Self::buffer_cap(max_upload_bytes)
    }

    pub fn buffer(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Whether all requests waiting together are cheap enough for the async
    /// worker. The costs are summed, because one packet can carry many requests
    /// that are harmless on their own.
    pub fn is_light(&self, max_upload_bytes: u64) -> bool {
        let mut cursor = self.buf.as_slice();
        let mut cost = 0;
        while let Some(len) = get_u32(&mut cursor) {
            let len = len as usize;
            if len > MAX_SFTP_PACKET_LEN {
                return false;
            }
            let Some((request, rest)) = cursor.split_at_checked(len) else {
                break;
            };
            let Some(request_cost) = self.inline_cost(request, max_upload_bytes) else {
                return false;
            };
            cost = (cost + MAX_READ_CHUNK).saturating_add(request_cost);
            if cost > MAX_INLINE_COST {
                return false;
            }
            cursor = rest;
        }
        true
    }

    /// The bytes a READ or WRITE fills or moves beyond its own data, or nothing
    /// for a request that never runs on the async worker.
    fn inline_cost(&self, request: &[u8], max_upload_bytes: u64) -> Option<usize> {
        let (&kind, mut cursor) = request.split_first()?;
        let _id = get_u32(&mut cursor)?;
        let handle = self.handles.get(get_bytes(&mut cursor)?)?;
        let offset = get_u64(&mut cursor)?;
        match (kind, handle) {
            (SSH_FXP_READ, SftpHandle::ReadFile { .. }) => Some(0),
            (SSH_FXP_WRITE, SftpHandle::WriteFile { data, .. }) => {
                let chunk = get_bytes(&mut cursor)?;
                let end = offset
                    .saturating_add(chunk.len() as u64)
                    .min(max_upload_bytes);
                Some(growth_cost(data, end))
            }
            _ => None,
        }
    }

    /// Runs at least one complete request, then stops at the deadline, at
    /// `MAX_SFTP_BATCH_RESPONSE` or at a completed upload. An upload no longer
    /// counts towards `buffered_bytes`, so the caller has to store it before
    /// the next request runs.
    pub fn run_requests(
        &mut self,
        data: &[u8],
        shell: &mut Shell,
        max_upload_bytes: u64,
        deadline: Instant,
    ) -> SftpBatch {
        let mut out = Vec::new();
        let mut completed = Vec::new();

        self.buffer(data);

        let mut read_pos = 0;
        while self.buf.len() - read_pos >= 4 {
            let pkt_len = u32::from_be_bytes([
                self.buf[read_pos],
                self.buf[read_pos + 1],
                self.buf[read_pos + 2],
                self.buf[read_pos + 3],
            ]) as usize;

            if pkt_len > MAX_SFTP_PACKET_LEN {
                self.buf.clear();
                read_pos = 0;
                break;
            }

            if self.buf.len() - read_pos < 4 + pkt_len {
                break;
            }

            let pkt_start = read_pos + 4;
            let pkt_end = pkt_start + pkt_len;
            let pkt = self.buf[pkt_start..pkt_end].to_vec();
            self.handle_packet(&pkt, shell, max_upload_bytes, &mut out, &mut completed);
            read_pos = pkt_end;

            if out.len() >= MAX_SFTP_BATCH_RESPONSE
                || !completed.is_empty()
                || Instant::now() >= deadline
            {
                break;
            }
        }

        if read_pos > 0 {
            self.buf.drain(0..read_pos);
        }

        SftpBatch {
            replies: out,
            uploads: completed,
            requests_left: self.has_request_waiting(),
        }
    }

    // An oversized packet counts as well: only `run_requests` discards it.
    fn has_request_waiting(&self) -> bool {
        let mut cursor = self.buf.as_slice();
        get_u32(&mut cursor)
            .is_some_and(|len| len as usize > MAX_SFTP_PACKET_LEN || cursor.len() >= len as usize)
    }

    pub fn into_pending_uploads(self, shell: &mut Shell) -> Vec<SftpCompletedUpload> {
        let mut completed = Vec::new();
        for (_, handle) in self.handles {
            if let SftpHandle::WriteFile {
                dest_path,
                name,
                data,
                size,
                hasher,
                out_of_order,
                mode,
                truncated,
            } = handle
            {
                if size > 0 || !data.is_empty() {
                    let (dir_path, _) = Vfs::split_path(&dest_path);

                    if let Some(parent) = shell.vfs.mkdir_p(dir_path, 0o755, shell.uid, shell.gid) {
                        shell.vfs.add_file(
                            parent,
                            &name,
                            data.as_slice(),
                            mode,
                            shell.uid,
                            shell.gid,
                        );
                    }
                    let payload_sha256 = payload_digest(hasher, out_of_order, &data);
                    completed.push(SftpCompletedUpload {
                        name,
                        dest_path,
                        mode,
                        data,
                        size,
                        payload_sha256,
                        truncated,
                        interrupted: true,
                    });
                }
            }
        }
        completed
    }

    fn alloc_handle(&mut self) -> Vec<u8> {
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1);
        h.to_be_bytes().to_vec()
    }

    fn handle_packet(
        &mut self,
        pkt: &[u8],
        shell: &mut Shell,
        max_upload_bytes: u64,
        out: &mut Vec<u8>,
        completed: &mut Vec<SftpCompletedUpload>,
    ) {
        if pkt.is_empty() {
            return;
        }
        let msg_type = pkt[0];
        let mut cursor = &pkt[1..];

        if msg_type == SSH_FXP_INIT {
            let _version = get_u32(&mut cursor).unwrap_or(3);
            send_packet(out, SSH_FXP_VERSION, |p| {
                put_u32(p, 3);
            });
            return;
        }

        let Some(id) = get_u32(&mut cursor) else {
            return;
        };

        match msg_type {
            SSH_FXP_REALPATH => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let canonical = normalize_path(&cwd_str, path);
                put_name_pkt(out, id, &[(&canonical, &canonical, None)]);
            }
            SSH_FXP_STAT => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                if let Some(node_id) = shell.vfs.resolve(shell.cwd, &abs) {
                    let node = shell.vfs.node(node_id);
                    let size = crate::commands::fs::node_size(node);
                    put_attrs_pkt(out, id, &node.meta, size);
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            SSH_FXP_LSTAT => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                if abs == "/" {
                    let node = shell.vfs.node(shell.vfs.root());
                    let size = crate::commands::fs::node_size(node);
                    put_attrs_pkt(out, id, &node.meta, size);
                } else {
                    let (parent_path, name) = Vfs::split_path(&abs);
                    let resolved = shell
                        .vfs
                        .resolve(shell.cwd, parent_path)
                        .and_then(|p_id| shell.vfs.child(p_id, name));
                    if let Some(node_id) = resolved {
                        let node = shell.vfs.node(node_id);
                        let size = crate::commands::fs::node_size(node);
                        put_attrs_pkt(out, id, &node.meta, size);
                    } else {
                        put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                    }
                }
            }
            SSH_FXP_OPENDIR => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                let dir_node = shell.vfs.resolve(shell.cwd, &abs);
                if let Some(dir_id) = dir_node {
                    let node = shell.vfs.node(dir_id);
                    if node.meta.is_dir() {
                        if self.handles.len() >= MAX_SFTP_HANDLES {
                            put_status(out, id, SSH_FX_FAILURE, "Too many open handles");
                            return;
                        }
                        let mut entries = Vec::new();

                        let dir_meta = node.meta.clone();
                        let dot_long = format_dir_entry(".", &dir_meta, 4096, None);
                        entries.push((".".to_string(), dot_long, dir_meta, 4096));

                        let parent_id = node.parent.unwrap_or(dir_id);
                        let parent_meta = shell.vfs.node(parent_id).meta.clone();
                        let dotdot_long = format_dir_entry("..", &parent_meta, 4096, None);
                        entries.push(("..".to_string(), dotdot_long, parent_meta, 4096));

                        let already_open = self.open_listing_bytes();
                        let mut bytes = entries.iter().map(held_bytes).sum::<usize>();
                        if let Some(child_list) = shell.vfs.entries(dir_id) {
                            entries.reserve_exact(child_list.len());
                            for (c_name, c_id) in child_list {
                                let c_node = shell.vfs.node(c_id);
                                let c_size = crate::commands::fs::node_size(c_node);
                                let c_meta = c_node.meta.clone();
                                let target = if let NodeKind::Symlink { target } = &c_node.kind {
                                    Some(target.as_str())
                                } else {
                                    None
                                };
                                let long = format_dir_entry(&c_name, &c_meta, c_size, target);
                                let entry = (c_name, long, c_meta, c_size);
                                bytes += held_bytes(&entry);
                                if already_open + bytes > MAX_OPEN_LISTING_BYTES {
                                    put_status(out, id, SSH_FX_FAILURE, "Too many open handles");
                                    return;
                                }
                                entries.push(entry);
                            }
                        }

                        let handle_bytes = self.alloc_handle();
                        self.handles.insert(
                            handle_bytes.clone(),
                            SftpHandle::Dir {
                                entries,
                                offset: 0,
                                bytes,
                            },
                        );
                        put_handle(out, id, &handle_bytes);
                    } else {
                        put_status(out, id, SSH_FX_FAILURE, "Not a directory");
                    }
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            SSH_FXP_READDIR => {
                let Some(handle) = get_bytes(&mut cursor) else {
                    put_status(out, id, SSH_FX_BAD_MESSAGE, "Malformed packet");
                    return;
                };
                if let Some(SftpHandle::Dir {
                    entries, offset, ..
                }) = self.handles.get_mut(handle)
                {
                    if *offset >= entries.len() {
                        put_status(out, id, SSH_FX_EOF, "End of file");
                    } else {
                        let end = (*offset + MAX_DIR_ENTRIES_PER_READ).min(entries.len());
                        let slice = &entries[*offset..end];
                        *offset = end;
                        let formatted: Vec<SftpNameEntry> = slice
                            .iter()
                            .map(|(n, l, m, s)| (n.as_str(), l.as_str(), Some((m, *s))))
                            .collect();
                        put_name_pkt(out, id, &formatted);
                    }
                } else {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid handle");
                }
            }
            SSH_FXP_OPEN => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let Some(pflags) = get_u32(&mut cursor) else {
                    put_status(out, id, SSH_FX_BAD_MESSAGE, "Malformed packet");
                    return;
                };
                let attrs = get_attrs(&mut cursor);
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                let (_, name) = Vfs::split_path(&abs);
                if name.is_empty() {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid path");
                    return;
                }
                let name = name.to_string();

                if self.handles.len() >= MAX_SFTP_HANDLES {
                    put_status(out, id, SSH_FX_FAILURE, "Too many open handles");
                    return;
                }

                if pflags & SSH_FXF_WRITE != 0 {
                    let mode = attrs
                        .as_ref()
                        .and_then(|a| a.permissions)
                        .unwrap_or(DEFAULT_FILE_MODE)
                        & 0o7777;
                    let handle_bytes = self.alloc_handle();
                    self.handles.insert(
                        handle_bytes.clone(),
                        SftpHandle::WriteFile {
                            dest_path: abs,
                            name,
                            data: Vec::new(),
                            size: 0,
                            hasher: Sha256::new(),
                            out_of_order: false,
                            mode,
                            truncated: false,
                        },
                    );
                    put_handle(out, id, &handle_bytes);
                } else if pflags & SSH_FXF_READ != 0 {
                    if let Some(node_id) = shell.vfs.resolve(shell.cwd, &abs) {
                        let node = shell.vfs.node(node_id);
                        if let Some(data) = node.file_bytes() {
                            if !self.can_buffer(data.len(), max_upload_bytes) {
                                put_status(out, id, SSH_FX_FAILURE, "Too many open handles");
                                return;
                            }
                            let data = data.into_owned();
                            let meta = node.meta.clone();
                            self.buffered_bytes += data.len();
                            let handle_bytes = self.alloc_handle();
                            self.handles
                                .insert(handle_bytes.clone(), SftpHandle::ReadFile { data, meta });
                            put_handle(out, id, &handle_bytes);
                        } else {
                            put_status(out, id, SSH_FX_FAILURE, "Not a regular file");
                        }
                    } else {
                        put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                    }
                } else {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid open flags");
                }
            }
            SSH_FXP_READ => {
                let (Some(handle), Some(raw_offset), Some(len)) = (
                    get_bytes(&mut cursor),
                    get_u64(&mut cursor),
                    get_u32(&mut cursor),
                ) else {
                    put_status(out, id, SSH_FX_BAD_MESSAGE, "Malformed packet");
                    return;
                };
                let len = len as usize;

                if let Some(SftpHandle::ReadFile { data, .. }) = self.handles.get(handle) {
                    if raw_offset > usize::MAX as u64 || (raw_offset as usize) >= data.len() {
                        put_status(out, id, SSH_FX_EOF, "End of file");
                    } else {
                        let offset = raw_offset as usize;
                        let read_len = len.min(MAX_READ_CHUNK).min(data.len() - offset);
                        put_data(out, id, &data[offset..offset + read_len]);
                    }
                } else {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid handle");
                }
            }
            SSH_FXP_WRITE => {
                let (Some(handle), Some(raw_offset), Some(chunk)) = (
                    get_bytes(&mut cursor),
                    get_u64(&mut cursor),
                    get_bytes(&mut cursor),
                ) else {
                    put_status(out, id, SSH_FX_BAD_MESSAGE, "Malformed packet");
                    return;
                };

                let budget_left =
                    Self::buffer_cap(max_upload_bytes).saturating_sub(self.buffered_bytes);
                let mut grew = 0usize;

                if let Some(SftpHandle::WriteFile {
                    data,
                    size,
                    hasher,
                    out_of_order,
                    truncated,
                    ..
                }) = self.handles.get_mut(handle)
                {
                    if raw_offset == *size {
                        hasher.update(chunk);
                    } else {
                        *out_of_order = true;
                    }

                    let mut grow_to = |data: &mut Vec<u8>, end: usize| -> bool {
                        if end <= data.len() {
                            return true;
                        }
                        let extra = end - data.len();
                        if extra > budget_left - grew {
                            return false;
                        }
                        data.resize(end, 0);
                        grew += extra;
                        true
                    };

                    let raw_end = raw_offset.saturating_add(chunk.len() as u64);
                    *size = (*size).max(raw_end);
                    if raw_end <= max_upload_bytes && raw_end <= usize::MAX as u64 {
                        let offset = raw_offset as usize;
                        let end = raw_end as usize;
                        if grow_to(data, end) {
                            data[offset..end].copy_from_slice(chunk);
                        } else {
                            *truncated = true;
                        }
                    } else {
                        *truncated = true;
                        if raw_offset < max_upload_bytes && raw_offset < usize::MAX as u64 {
                            let offset = raw_offset as usize;
                            let allowed = (max_upload_bytes - raw_offset)
                                .min(usize::MAX as u64 - raw_offset)
                                as usize;
                            let take = allowed.min(chunk.len());
                            let chunk_end = offset + take;
                            if grow_to(data, chunk_end) {
                                data[offset..chunk_end].copy_from_slice(&chunk[..take]);
                            }
                        }
                    }
                    put_status(out, id, SSH_FX_OK, "OK");
                } else {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid handle");
                }
                self.buffered_bytes += grew;
            }
            SSH_FXP_CLOSE => {
                let Some(handle) = get_bytes(&mut cursor) else {
                    put_status(out, id, SSH_FX_BAD_MESSAGE, "Malformed packet");
                    return;
                };
                if let Some(h) = self.handles.remove(handle) {
                    self.buffered_bytes = self.buffered_bytes.saturating_sub(match &h {
                        SftpHandle::WriteFile { data, .. } | SftpHandle::ReadFile { data, .. } => {
                            data.len()
                        }
                        SftpHandle::Dir { .. } => 0,
                    });
                    if let SftpHandle::WriteFile {
                        dest_path,
                        name,
                        data,
                        size,
                        hasher,
                        out_of_order,
                        mode,
                        truncated,
                    } = h
                    {
                        let (dir_path, _) = Vfs::split_path(&dest_path);

                        if let Some(parent) =
                            shell.vfs.mkdir_p(dir_path, 0o755, shell.uid, shell.gid)
                        {
                            shell.vfs.add_file(
                                parent,
                                &name,
                                data.as_slice(),
                                mode,
                                shell.uid,
                                shell.gid,
                            );
                        }
                        let payload_sha256 = payload_digest(hasher, out_of_order, &data);
                        completed.push(SftpCompletedUpload {
                            name,
                            dest_path,
                            mode,
                            data,
                            size,
                            payload_sha256,
                            truncated,
                            interrupted: false,
                        });
                    }
                    put_status(out, id, SSH_FX_OK, "OK");
                } else {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid handle");
                }
            }
            SSH_FXP_FSTAT => {
                let Some(handle) = get_bytes(&mut cursor) else {
                    put_status(out, id, SSH_FX_BAD_MESSAGE, "Malformed packet");
                    return;
                };
                match self.handles.get(handle) {
                    Some(SftpHandle::ReadFile { meta, data }) => {
                        put_attrs_pkt(out, id, meta, data.len() as u64);
                    }
                    Some(SftpHandle::WriteFile { mode, size, .. }) => {
                        let meta = Metadata::new(S_IFREG, *mode, shell.uid, shell.gid);
                        put_attrs_pkt(out, id, &meta, *size);
                    }
                    Some(SftpHandle::Dir { .. }) => {
                        let meta = Metadata::new(S_IFDIR, 0o755, shell.uid, shell.gid);
                        put_attrs_pkt(out, id, &meta, 4096);
                    }
                    None => {
                        put_status(out, id, SSH_FX_FAILURE, "Invalid handle");
                    }
                }
            }
            SSH_FXP_SETSTAT => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let attrs = get_attrs(&mut cursor);
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                if let Some(node_id) = shell.vfs.resolve(shell.cwd, &abs) {
                    if let Some(attrs) = attrs {
                        if let Some(perms) = attrs.permissions {
                            shell.vfs.chmod(node_id, perms);
                        }
                        if let Some((uid, gid)) = attrs.uid_gid {
                            shell.vfs.chown(node_id, uid, gid);
                        }
                        if let Some((_, mtime)) = attrs.acmodtime {
                            shell.vfs.set_mtime(node_id, mtime as i64);
                        }
                    }
                    put_status(out, id, SSH_FX_OK, "OK");
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            SSH_FXP_FSETSTAT => {
                let Some(handle) = get_bytes(&mut cursor) else {
                    put_status(out, id, SSH_FX_BAD_MESSAGE, "Malformed packet");
                    return;
                };
                let attrs = get_attrs(&mut cursor);
                if let Some(SftpHandle::WriteFile { mode, .. }) = self.handles.get_mut(handle) {
                    if let Some(attrs) = attrs {
                        if let Some(perms) = attrs.permissions {
                            *mode = perms & 0o7777;
                        }
                    }
                    put_status(out, id, SSH_FX_OK, "OK");
                } else if self.handles.contains_key(handle) {
                    put_status(out, id, SSH_FX_OK, "OK");
                } else {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid handle");
                }
            }
            SSH_FXP_REMOVE => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                let (parent_path, name) = Vfs::split_path(&abs);
                if name.is_empty() {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid path");
                    return;
                }
                if let Some(parent_id) = shell.vfs.resolve(shell.cwd, parent_path) {
                    if shell.vfs.unlink(parent_id, name).is_some() {
                        put_status(out, id, SSH_FX_OK, "OK");
                    } else {
                        put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                    }
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            SSH_FXP_MKDIR => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let attrs = get_attrs(&mut cursor);
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                let (parent_path, name) = Vfs::split_path(&abs);
                if name.is_empty() {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid path");
                    return;
                }
                if let Some(parent_id) = shell.vfs.resolve(shell.cwd, parent_path) {
                    let perms = attrs.and_then(|a| a.permissions).unwrap_or(0o755) & 0o7777;
                    shell
                        .vfs
                        .mkdir(parent_id, name, perms, shell.uid, shell.gid);
                    put_status(out, id, SSH_FX_OK, "OK");
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            SSH_FXP_RMDIR => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                let (parent_path, name) = Vfs::split_path(&abs);
                if name.is_empty() {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid path");
                    return;
                }
                if let Some(parent_id) = shell.vfs.resolve(shell.cwd, parent_path) {
                    if let Some(child_id) = shell.vfs.child(parent_id, name) {
                        if let Some(entries) = shell.vfs.entries(child_id) {
                            if entries.is_empty() {
                                shell.vfs.unlink(parent_id, name);
                                put_status(out, id, SSH_FX_OK, "OK");
                            } else {
                                put_status(out, id, SSH_FX_FAILURE, "Directory not empty");
                            }
                        } else {
                            put_status(out, id, SSH_FX_FAILURE, "Not a directory");
                        }
                    } else {
                        put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                    }
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            SSH_FXP_RENAME => {
                let Some(oldpath) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let Some(newpath) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let old_abs = normalize_path(&cwd_str, oldpath);
                let new_abs = normalize_path(&cwd_str, newpath);
                let (new_parent_path, new_name) = Vfs::split_path(&new_abs);
                if new_name.is_empty() {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid path");
                    return;
                }
                let old_node = shell.vfs.resolve(shell.cwd, &old_abs);
                let new_parent = shell.vfs.resolve(shell.cwd, new_parent_path);
                if let (Some(old_id), Some(new_p_id)) = (old_node, new_parent) {
                    if shell.vfs.rename(old_id, new_p_id, new_name) {
                        put_status(out, id, SSH_FX_OK, "OK");
                    } else {
                        put_status(out, id, SSH_FX_FAILURE, "Rename failed");
                    }
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            SSH_FXP_READLINK => {
                let Some(path) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs = normalize_path(&cwd_str, path);
                let (parent_path, name) = Vfs::split_path(&abs);
                if name.is_empty() {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid path");
                    return;
                }
                let resolved = shell
                    .vfs
                    .resolve(shell.cwd, parent_path)
                    .and_then(|p_id| shell.vfs.child(p_id, name));
                if let Some(node_id) = resolved {
                    let node = shell.vfs.node(node_id);
                    if let NodeKind::Symlink { target } = &node.kind {
                        put_name_pkt(out, id, &[(target, target, None)]);
                    } else {
                        put_status(out, id, SSH_FX_FAILURE, "Not a symlink");
                    }
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            SSH_FXP_SYMLINK => {
                let Some(linkpath) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let Some(targetpath) = get_path(&mut cursor, out, id) else {
                    return;
                };
                let cwd_str = shell.vfs.path_of(shell.cwd);
                let abs_link = normalize_path(&cwd_str, linkpath);
                let (parent_path, name) = Vfs::split_path(&abs_link);
                if name.is_empty() {
                    put_status(out, id, SSH_FX_FAILURE, "Invalid path");
                    return;
                }
                let target_sanitized: String = targetpath
                    .replace('\\', "/")
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect();
                if let Some(parent_id) = shell.vfs.resolve(shell.cwd, parent_path) {
                    shell.vfs.add_symlink(parent_id, name, &target_sanitized);
                    put_status(out, id, SSH_FX_OK, "OK");
                } else {
                    put_status(out, id, SSH_FX_NO_SUCH_FILE, "No such file or directory");
                }
            }
            _ => {
                put_status(out, id, SSH_FX_OP_UNSUPPORTED, "Operation unsupported");
            }
        }
    }
}

fn normalize_path(cwd: &str, path: &str) -> String {
    let sanitized: String = path
        .replace('\\', "/")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let raw = if sanitized.starts_with('/') {
        sanitized
    } else if cwd == "/" {
        format!("/{sanitized}")
    } else {
        format!("{cwd}/{sanitized}")
    };
    let mut parts = Vec::new();
    for comp in raw.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn format_dir_entry(
    name: &str,
    meta: &Metadata,
    size: u64,
    symlink_target: Option<&str>,
) -> String {
    let mode = crate::commands::fs::mode_string(meta.mode);
    let nlink = if meta.is_dir() { 2 } else { 1 };
    let owner = crate::commands::fs::uid_name(meta.uid);
    let group = crate::commands::fs::gid_name(meta.gid);
    let date = crate::commands::fs::format_time(meta.mtime);
    let suffix = if let Some(target) = symlink_target {
        format!(" -> {target}")
    } else {
        String::new()
    };
    format!("{mode} {nlink:>2} {owner:<8} {group:<8} {size:>8} {date} {name}{suffix}")
}

fn send_packet(out: &mut Vec<u8>, pkt_type: u8, payload_fn: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0, pkt_type]);
    payload_fn(out);
    let total_len = out.len() - start;
    let pkt_len = (total_len - 4) as u32;
    out[start..start + 4].copy_from_slice(&pkt_len.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, val: u64) {
    out.extend_from_slice(&val.to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, data: &[u8]) {
    put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

fn put_attrs(out: &mut Vec<u8>, meta: &Metadata, size: u64) {
    const ATTR_SIZE: u32 = 0x01;
    const ATTR_UIDGID: u32 = 0x02;
    const ATTR_PERMS: u32 = 0x04;
    const ATTR_ACMODTIME: u32 = 0x08;
    put_u32(out, ATTR_SIZE | ATTR_UIDGID | ATTR_PERMS | ATTR_ACMODTIME);
    put_u64(out, size);
    put_u32(out, meta.uid);
    put_u32(out, meta.gid);
    put_u32(out, meta.mode);
    put_u32(out, meta.mtime as u32);
    put_u32(out, meta.mtime as u32);
}

fn put_status(out: &mut Vec<u8>, id: u32, code: u32, msg: &str) {
    send_packet(out, SSH_FXP_STATUS, |p| {
        put_u32(p, id);
        put_u32(p, code);
        put_str(p, msg);
        put_str(p, "");
    });
}

fn put_handle(out: &mut Vec<u8>, id: u32, handle: &[u8]) {
    send_packet(out, SSH_FXP_HANDLE, |p| {
        put_u32(p, id);
        put_bytes(p, handle);
    });
}

fn put_data(out: &mut Vec<u8>, id: u32, data: &[u8]) {
    send_packet(out, SSH_FXP_DATA, |p| {
        put_u32(p, id);
        put_bytes(p, data);
    });
}

fn put_attrs_pkt(out: &mut Vec<u8>, id: u32, meta: &Metadata, size: u64) {
    send_packet(out, SSH_FXP_ATTRS, |p| {
        put_u32(p, id);
        put_attrs(p, meta, size);
    });
}

fn put_name_pkt(out: &mut Vec<u8>, id: u32, entries: &[SftpNameEntry]) {
    send_packet(out, SSH_FXP_NAME, |p| {
        put_u32(p, id);
        put_u32(p, entries.len() as u32);
        for (name, longname, attrs) in entries {
            put_str(p, name);
            put_str(p, longname);
            if let Some((meta, size)) = attrs {
                put_attrs(p, meta, *size);
            } else {
                put_u32(p, 0);
            }
        }
    });
}

fn get_u32(cursor: &mut &[u8]) -> Option<u32> {
    if cursor.len() < 4 {
        return None;
    }
    let val = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]);
    *cursor = &cursor[4..];
    Some(val)
}

fn get_u64(cursor: &mut &[u8]) -> Option<u64> {
    if cursor.len() < 8 {
        return None;
    }
    let val = u64::from_be_bytes([
        cursor[0], cursor[1], cursor[2], cursor[3], cursor[4], cursor[5], cursor[6], cursor[7],
    ]);
    *cursor = &cursor[8..];
    Some(val)
}

fn get_bytes<'a>(cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = get_u32(cursor)? as usize;
    if cursor.len() < len {
        return None;
    }
    let slice = &cursor[..len];
    *cursor = &cursor[len..];
    Some(slice)
}

fn get_str<'a>(cursor: &mut &'a [u8]) -> Option<&'a str> {
    let bytes = get_bytes(cursor)?;
    std::str::from_utf8(bytes).ok()
}

fn get_path<'a>(cursor: &mut &'a [u8], out: &mut Vec<u8>, id: u32) -> Option<&'a str> {
    let Some(path) = get_str(cursor) else {
        put_status(out, id, SSH_FX_BAD_MESSAGE, "Malformed packet");
        return None;
    };
    // What sftp-server makes of ENAMETOOLONG.
    if path.len() > MAX_PATH_BYTES {
        put_status(out, id, SSH_FX_BAD_MESSAGE, "Bad message");
        return None;
    }
    Some(path)
}

struct ParsedAttrs {
    permissions: Option<u32>,
    uid_gid: Option<(u32, u32)>,
    acmodtime: Option<(u32, u32)>,
}

fn get_attrs(cursor: &mut &[u8]) -> Option<ParsedAttrs> {
    let flags = get_u32(cursor)?;
    if flags & 0x00000001 != 0 {
        get_u64(cursor)?;
    }
    let uid_gid = if flags & 0x00000002 != 0 {
        Some((get_u32(cursor)?, get_u32(cursor)?))
    } else {
        None
    };
    let permissions = if flags & 0x00000004 != 0 {
        Some(get_u32(cursor)?)
    } else {
        None
    };
    let acmodtime = if flags & 0x00000008 != 0 {
        Some((get_u32(cursor)?, get_u32(cursor)?))
    } else {
        None
    };
    if flags & 0x80000000 != 0 {
        let count = get_u32(cursor)?;
        for _ in 0..count {
            get_bytes(cursor)?;
            get_bytes(cursor)?;
        }
    }
    Some(ParsedAttrs {
        permissions,
        uid_gid,
        acmodtime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_shell() -> Shell {
        Shell::new("root", "debian")
    }

    impl SftpSession {
        fn feed(
            &mut self,
            data: &[u8],
            shell: &mut Shell,
            max_upload_bytes: u64,
        ) -> (Vec<u8>, Vec<SftpCompletedUpload>) {
            let deadline = Instant::now() + std::time::Duration::from_secs(600);
            let batch = self.run_requests(data, shell, max_upload_bytes, deadline);
            (batch.replies, batch.uploads)
        }
    }

    fn make_pkt(pkt_type: u8, payload_fn: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut out = Vec::new();
        send_packet(&mut out, pkt_type, payload_fn);
        out
    }

    #[test]
    fn sftp_init_returns_version_3() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();
        let init_pkt = make_pkt(SSH_FXP_INIT, |p| put_u32(p, 3));
        let (out, completed) = session.feed(&init_pkt, &mut shell, 1024 * 1024);

        assert!(completed.is_empty());
        assert_eq!(out.len(), 9);
        assert_eq!(out[4], SSH_FXP_VERSION);
        assert_eq!(u32::from_be_bytes([out[5], out[6], out[7], out[8]]), 3);
    }

    #[test]
    fn sftp_realpath_resolves_dot_and_relative_paths() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let realpath_pkt = make_pkt(SSH_FXP_REALPATH, |p| {
            put_u32(p, 42);
            put_str(p, ".");
        });
        let (out, _) = session.feed(&realpath_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out[4], SSH_FXP_NAME);
        let mut cur = &out[5..];
        let id = get_u32(&mut cur).unwrap();
        assert_eq!(id, 42);
        let count = get_u32(&mut cur).unwrap();
        assert_eq!(count, 1);
        let path = get_str(&mut cur).unwrap();
        assert_eq!(path, "/root");
    }

    #[test]
    fn sftp_stat_and_lstat() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let stat_pkt = make_pkt(SSH_FXP_STAT, |p| {
            put_u32(p, 100);
            put_str(p, "/etc/hostname");
        });
        let (out, _) = session.feed(&stat_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out[4], SSH_FXP_ATTRS);
        let mut cur = &out[5..];
        let id = get_u32(&mut cur).unwrap();
        assert_eq!(id, 100);

        let lstat_pkt = make_pkt(SSH_FXP_LSTAT, |p| {
            put_u32(p, 101);
            put_str(p, "/nonexistent");
        });
        let (out, _) = session.feed(&lstat_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out[4], SSH_FXP_STATUS);
        let mut cur = &out[5..];
        let id = get_u32(&mut cur).unwrap();
        assert_eq!(id, 101);
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_NO_SUCH_FILE);
    }

    #[test]
    fn sftp_file_upload_quarantine_and_vfs() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let open_pkt = make_pkt(SSH_FXP_OPEN, |p| {
            put_u32(p, 1);
            put_str(p, "/tmp/malware.elf");
            put_u32(p, SSH_FXF_WRITE);
            put_u32(p, 0);
        });
        let (out1, _) = session.feed(&open_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out1[4], SSH_FXP_HANDLE);
        let mut cur = &out1[5..];
        let _id = get_u32(&mut cur).unwrap();
        let handle = get_bytes(&mut cur).unwrap().to_vec();

        let write_pkt = make_pkt(SSH_FXP_WRITE, |p| {
            put_u32(p, 2);
            put_bytes(p, &handle);
            put_u64(p, 0);
            put_bytes(p, b"\x7fELFfakebinarycontent");
        });
        let (out2, _) = session.feed(&write_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out2[4], SSH_FXP_STATUS);
        let mut cur = &out2[5..];
        let _id = get_u32(&mut cur).unwrap();
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_OK);

        let close_pkt = make_pkt(SSH_FXP_CLOSE, |p| {
            put_u32(p, 3);
            put_bytes(p, &handle);
        });
        let (out3, completed) = session.feed(&close_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out3[4], SSH_FXP_STATUS);
        assert_eq!(completed.len(), 1);

        let upload = &completed[0];
        assert_eq!(upload.name, "malware.elf");
        assert_eq!(upload.dest_path, "/tmp/malware.elf");
        assert_eq!(upload.data, b"\x7fELFfakebinarycontent");
        assert_eq!(upload.size, 21);
        assert!(!upload.truncated);

        let node_id = shell.vfs.resolve(shell.cwd, "/tmp/malware.elf").unwrap();
        let node = shell.vfs.node(node_id);
        if let NodeKind::File { contents } = &node.kind {
            assert_eq!(contents, b"\x7fELFfakebinarycontent");
        } else {
            panic!("expected regular file");
        }
    }

    #[test]
    fn sftp_upload_truncation_at_cap() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();
        let max_upload = 10u64;

        let open_pkt = make_pkt(SSH_FXP_OPEN, |p| {
            put_u32(p, 1);
            put_str(p, "/tmp/big.bin");
            put_u32(p, SSH_FXF_WRITE);
            put_u32(p, 0);
        });
        let (out1, _) = session.feed(&open_pkt, &mut shell, max_upload);
        let mut cur = &out1[5..];
        let _id = get_u32(&mut cur).unwrap();
        let handle = get_bytes(&mut cur).unwrap().to_vec();

        let write_pkt = make_pkt(SSH_FXP_WRITE, |p| {
            put_u32(p, 2);
            put_bytes(p, &handle);
            put_u64(p, 0);
            put_bytes(p, b"0123456789abcdefghij");
        });
        session.feed(&write_pkt, &mut shell, max_upload);

        let close_pkt = make_pkt(SSH_FXP_CLOSE, |p| {
            put_u32(p, 3);
            put_bytes(p, &handle);
        });
        let (_, completed) = session.feed(&close_pkt, &mut shell, max_upload);
        assert_eq!(completed.len(), 1);
        let upload = &completed[0];
        assert_eq!(upload.size, 20);
        assert_eq!(upload.data.len(), 10);
        assert!(upload.truncated);
    }

    #[test]
    fn sftp_into_pending_uploads_on_dropped_session() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let open_pkt = make_pkt(SSH_FXP_OPEN, |p| {
            put_u32(p, 1);
            put_str(p, "/tmp/dropped.bin");
            put_u32(p, SSH_FXF_WRITE);
            put_u32(p, 0);
        });
        let (out1, _) = session.feed(&open_pkt, &mut shell, 1024);
        let mut cur = &out1[5..];
        let _id = get_u32(&mut cur).unwrap();
        let handle = get_bytes(&mut cur).unwrap().to_vec();

        let write_pkt = make_pkt(SSH_FXP_WRITE, |p| {
            put_u32(p, 2);
            put_bytes(p, &handle);
            put_u64(p, 0);
            put_bytes(p, b"data-before-drop");
        });
        session.feed(&write_pkt, &mut shell, 1024);

        let pending = session.into_pending_uploads(&mut shell);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].name, "dropped.bin");
        assert_eq!(pending[0].data, b"data-before-drop");
        assert!(pending[0].interrupted);
    }

    #[test]
    fn an_upload_written_out_of_order_is_hashed_as_the_file_it_became() {
        let upload = |writes: &[(u64, &[u8])]| {
            let mut session = SftpSession::new();
            let mut shell = test_shell();
            let open = make_pkt(SSH_FXP_OPEN, |p| {
                put_u32(p, 1);
                put_str(p, "/tmp/x");
                put_u32(p, SSH_FXF_WRITE);
                put_u32(p, 0);
            });
            let (reply, _) = session.feed(&open, &mut shell, 1024);
            let handle = get_bytes(&mut &reply[9..]).unwrap().to_vec();
            for (offset, chunk) in writes {
                let write = make_pkt(SSH_FXP_WRITE, |p| {
                    put_u32(p, 2);
                    put_bytes(p, &handle);
                    put_u64(p, *offset);
                    put_bytes(p, chunk);
                });
                session.feed(&write, &mut shell, 1024);
            }
            session.into_pending_uploads(&mut shell).remove(0)
        };

        for (writes, file) in [
            (vec![(0, &b"AAAA"[..]), (0, b"BBBB")], &b"BBBB"[..]),
            (vec![(4, &b"tail"[..]), (0, b"head")], b"headtail"),
            (vec![(0, &b"head"[..]), (4, b"tail")], b"headtail"),
        ] {
            let done = upload(&writes);
            assert_eq!(done.data, file);
            assert_eq!(done.size, file.len() as u64);
            assert_eq!(done.payload_sha256, sha256_hex(file));
        }
    }

    #[test]
    fn sftp_file_read_download() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let open_pkt = make_pkt(SSH_FXP_OPEN, |p| {
            put_u32(p, 10);
            put_str(p, "/etc/hostname");
            put_u32(p, SSH_FXF_READ);
            put_u32(p, 0);
        });
        let (out1, _) = session.feed(&open_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out1[4], SSH_FXP_HANDLE);
        let mut cur = &out1[5..];
        let _id = get_u32(&mut cur).unwrap();
        let handle = get_bytes(&mut cur).unwrap().to_vec();

        let read_pkt = make_pkt(SSH_FXP_READ, |p| {
            put_u32(p, 11);
            put_bytes(p, &handle);
            put_u64(p, 0);
            put_u32(p, 1024);
        });
        let (out2, _) = session.feed(&read_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out2[4], SSH_FXP_DATA);
        let mut cur = &out2[5..];
        let _id = get_u32(&mut cur).unwrap();
        let data = get_bytes(&mut cur).unwrap();
        assert_eq!(data, b"debian\n");

        let read_eof = make_pkt(SSH_FXP_READ, |p| {
            put_u32(p, 12);
            put_bytes(p, &handle);
            put_u64(p, 7);
            put_u32(p, 1024);
        });
        let (out3, _) = session.feed(&read_eof, &mut shell, 1024 * 1024);
        assert_eq!(out3[4], SSH_FXP_STATUS);
        let mut cur = &out3[5..];
        let _id = get_u32(&mut cur).unwrap();
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_EOF);
    }

    #[test]
    fn sftp_opendir_and_readdir() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let opendir_pkt = make_pkt(SSH_FXP_OPENDIR, |p| {
            put_u32(p, 20);
            put_str(p, "/etc");
        });
        let (out1, _) = session.feed(&opendir_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out1[4], SSH_FXP_HANDLE);
        let mut cur = &out1[5..];
        let _id = get_u32(&mut cur).unwrap();
        let handle = get_bytes(&mut cur).unwrap().to_vec();

        let readdir_pkt = make_pkt(SSH_FXP_READDIR, |p| {
            put_u32(p, 21);
            put_bytes(p, &handle);
        });
        let (out2, _) = session.feed(&readdir_pkt, &mut shell, 1024 * 1024);
        assert_eq!(out2[4], SSH_FXP_NAME);
        let mut cur = &out2[5..];
        let _id = get_u32(&mut cur).unwrap();
        let count = get_u32(&mut cur).unwrap();
        assert!(count >= 2);

        let readdir_eof = make_pkt(SSH_FXP_READDIR, |p| {
            put_u32(p, 22);
            put_bytes(p, &handle);
        });
        let (out3, _) = session.feed(&readdir_eof, &mut shell, 1024 * 1024);
        assert_eq!(out3[4], SSH_FXP_STATUS);
        let mut cur = &out3[5..];
        let _id = get_u32(&mut cur).unwrap();
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_EOF);
    }

    #[test]
    fn sftp_mkdir_rmdir_remove_rename_symlink() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let mkdir_pkt = make_pkt(SSH_FXP_MKDIR, |p| {
            put_u32(p, 1);
            put_str(p, "/tmp/testdir");
            put_u32(p, 0);
        });
        let (out, _) = session.feed(&mkdir_pkt, &mut shell, 1024);
        assert_eq!(out[4], SSH_FXP_STATUS);

        let symlink_pkt = make_pkt(SSH_FXP_SYMLINK, |p| {
            put_u32(p, 2);
            put_str(p, "/tmp/testlink");
            put_str(p, "/tmp/testdir");
        });
        let (out, _) = session.feed(&symlink_pkt, &mut shell, 1024);
        assert_eq!(out[4], SSH_FXP_STATUS);

        let readlink_pkt = make_pkt(SSH_FXP_READLINK, |p| {
            put_u32(p, 3);
            put_str(p, "/tmp/testlink");
        });
        let (out, _) = session.feed(&readlink_pkt, &mut shell, 1024);
        assert_eq!(out[4], SSH_FXP_NAME);

        let rename_pkt = make_pkt(SSH_FXP_RENAME, |p| {
            put_u32(p, 4);
            put_str(p, "/tmp/testlink");
            put_str(p, "/tmp/renamedlink");
        });
        let (out, _) = session.feed(&rename_pkt, &mut shell, 1024);
        assert_eq!(out[4], SSH_FXP_STATUS);

        let remove_pkt = make_pkt(SSH_FXP_REMOVE, |p| {
            put_u32(p, 5);
            put_str(p, "/tmp/renamedlink");
        });
        let (out, _) = session.feed(&remove_pkt, &mut shell, 1024);
        assert_eq!(out[4], SSH_FXP_STATUS);

        let rmdir_pkt = make_pkt(SSH_FXP_RMDIR, |p| {
            put_u32(p, 6);
            put_str(p, "/tmp/testdir");
        });
        let (out, _) = session.feed(&rmdir_pkt, &mut shell, 1024);
        assert_eq!(out[4], SSH_FXP_STATUS);
    }

    #[test]
    fn sftp_rejects_empty_final_path_components_and_sanitizes_separators() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        assert_eq!(normalize_path("/root", r"a\b\c"), "/root/a/b/c");
        assert_eq!(
            normalize_path("/root", "/tmp/bot\x00\x1b.elf"),
            "/tmp/bot.elf"
        );

        let open_root_pkt = make_pkt(SSH_FXP_OPEN, |p| {
            put_u32(p, 10);
            put_str(p, "/");
            put_u32(p, SSH_FXF_WRITE);
            put_u32(p, 0);
        });
        let (out1, _) = session.feed(&open_root_pkt, &mut shell, 1024);
        assert_eq!(out1[4], SSH_FXP_STATUS);
        let mut cur = &out1[5..];
        let _id = get_u32(&mut cur).unwrap();
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_FAILURE);

        let mkdir_root_pkt = make_pkt(SSH_FXP_MKDIR, |p| {
            put_u32(p, 11);
            put_str(p, "/");
            put_u32(p, 0);
        });
        let (out2, _) = session.feed(&mkdir_root_pkt, &mut shell, 1024);
        assert_eq!(out2[4], SSH_FXP_STATUS);
        let mut cur = &out2[5..];
        let _id = get_u32(&mut cur).unwrap();
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_FAILURE);

        let symlink_root_pkt = make_pkt(SSH_FXP_SYMLINK, |p| {
            put_u32(p, 12);
            put_str(p, "/");
            put_str(p, "/tmp/target");
        });
        let (out3, _) = session.feed(&symlink_root_pkt, &mut shell, 1024);
        assert_eq!(out3[4], SSH_FXP_STATUS);
        let mut cur = &out3[5..];
        let _id = get_u32(&mut cur).unwrap();
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_FAILURE);
    }

    #[test]
    fn sftp_read_and_write_huge_offset_does_not_overflow() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let open_pkt = make_pkt(SSH_FXP_OPEN, |p| {
            put_u32(p, 1);
            put_str(p, "/etc/hostname");
            put_u32(p, SSH_FXF_READ);
            put_u32(p, 0);
        });
        let (out1, _) = session.feed(&open_pkt, &mut shell, 1024);
        let mut cur = &out1[5..];
        let _id = get_u32(&mut cur).unwrap();
        let handle = get_bytes(&mut cur).unwrap().to_vec();

        let read_pkt = make_pkt(SSH_FXP_READ, |p| {
            put_u32(p, 2);
            put_bytes(p, &handle);
            put_u64(p, u64::MAX);
            put_u32(p, 100);
        });
        let (out2, _) = session.feed(&read_pkt, &mut shell, 1024);
        assert_eq!(out2[4], SSH_FXP_STATUS);
        let mut cur = &out2[5..];
        let _id = get_u32(&mut cur).unwrap();
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_EOF);
    }

    #[test]
    fn sftp_truncated_or_malformed_packets_return_bad_message() {
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let malformed_stat = make_pkt(SSH_FXP_STAT, |p| {
            put_u32(p, 42);
        });
        let (out, _) = session.feed(&malformed_stat, &mut shell, 1024);
        assert_eq!(out[4], SSH_FXP_STATUS);
        let mut cur = &out[5..];
        let id = get_u32(&mut cur).unwrap();
        assert_eq!(id, 42);
        let code = get_u32(&mut cur).unwrap();
        assert_eq!(code, SSH_FX_BAD_MESSAGE);
    }

    fn stat_pkt(id: u32, path: &str) -> Vec<u8> {
        make_pkt(SSH_FXP_STAT, |p| {
            put_u32(p, id);
            put_str(p, path);
        })
    }

    fn sparse_upload(handle: u32, max_upload_bytes: u64) -> Vec<u8> {
        let handle = handle.to_be_bytes();
        let mut packets = make_pkt(SSH_FXP_OPEN, |p| {
            put_u32(p, 1);
            put_str(p, "/tmp/sparse");
            put_u32(p, SSH_FXF_WRITE);
        });
        packets.extend(make_pkt(SSH_FXP_WRITE, |p| {
            put_u32(p, 2);
            put_bytes(p, &handle);
            put_u64(p, max_upload_bytes - 1);
            put_bytes(p, b"x");
        }));
        packets.extend(make_pkt(SSH_FXP_CLOSE, |p| {
            put_u32(p, 3);
            put_bytes(p, &handle);
        }));
        packets
    }

    #[test]
    fn a_finished_upload_is_handed_over_before_the_next_request_runs() {
        const ROUNDS: u32 = 5;
        let max_upload_bytes = 1024;
        let later = Instant::now() + std::time::Duration::from_secs(600);
        let mut session = SftpSession::new();
        let mut shell = test_shell();
        let packet: Vec<u8> = (1..=ROUNDS)
            .flat_map(|handle| sparse_upload(handle, max_upload_bytes))
            .collect();

        let mut data = &packet[..];
        for round in 1..=ROUNDS {
            let batch = session.run_requests(data, &mut shell, max_upload_bytes, later);
            data = &[];
            assert_eq!(batch.uploads.len(), 1, "round {round}");
            assert_eq!(batch.requests_left, round < ROUNDS, "round {round}");
        }
    }

    #[test]
    fn requests_past_the_deadline_wait_and_are_answered_with_the_same_bytes() {
        let packet = [
            stat_pkt(1, "/etc/hostname"),
            stat_pkt(2, "/nonexistent"),
            stat_pkt(3, "/etc"),
        ]
        .concat();
        let mut shell = test_shell();
        let (at_once, _) = SftpSession::new().feed(&packet, &mut shell, 1024);

        let mut session = SftpSession::new();
        let mut data = &packet[..];
        let mut one_by_one = Vec::new();
        for requests_left in [true, true, false] {
            let batch = session.run_requests(data, &mut shell, 1024, Instant::now());
            data = &[];
            assert!(!batch.replies.is_empty(), "a batch runs one request");
            assert_eq!(batch.requests_left, requests_left);
            one_by_one.extend(batch.replies);
        }
        assert_eq!(one_by_one, at_once);
    }

    #[test]
    fn an_oversized_packet_behind_a_stopped_batch_is_still_discarded() {
        let mut packet = stat_pkt(1, "/etc");
        put_u32(&mut packet, MAX_SFTP_PACKET_LEN as u32 + 1);
        packet.extend([0; 100]);
        let mut session = SftpSession::new();
        let mut shell = test_shell();

        let batch = session.run_requests(&packet, &mut shell, 1024, Instant::now());
        assert!(batch.requests_left);
        let batch = session.run_requests(&[], &mut shell, 1024, Instant::now());
        assert!(!batch.requests_left);
        assert!(session.buf.is_empty());
    }

    fn shell_with_dir(entries: usize, name_len: usize) -> Shell {
        let mut shell = test_shell();
        let dir = shell.vfs.mkdir_p("/srv/d", 0o755, 0, 0).expect("dir");
        for i in 0..entries {
            let name = format!("{i:0>name_len$}");
            if shell.vfs.mkdir(dir, &name, 0o755, 0, 0) == dir {
                break;
            }
        }
        shell
    }

    fn open_dir(session: &mut SftpSession, shell: &mut Shell) -> bool {
        let packet = make_pkt(SSH_FXP_OPENDIR, |p| {
            put_u32(p, 1);
            put_str(p, "/srv/d");
        });
        let (reply, _) = session.feed(&packet, shell, 1);
        reply[4] == SSH_FXP_HANDLE
    }

    fn close(session: &mut SftpSession, shell: &mut Shell, handle: u32) {
        let packet = make_pkt(SSH_FXP_CLOSE, |p| {
            put_u32(p, 1);
            put_bytes(p, &handle.to_be_bytes());
        });
        session.feed(&packet, shell, 1);
    }

    #[test]
    fn open_directory_listings_share_a_memory_limit() {
        let mut shell = shell_with_dir(40, 50 * 1024);
        let mut session = SftpSession::new();
        let opened = (0..MAX_SFTP_HANDLES)
            .take_while(|_| open_dir(&mut session, &mut shell))
            .count();

        let copied: usize = session
            .handles
            .values()
            .map(|handle| match handle {
                SftpHandle::Dir { entries, .. } => {
                    entries.iter().map(|e| e.0.len() + e.1.len()).sum()
                }
                _ => 0,
            })
            .sum();
        assert!(opened > 0);
        assert!(copied <= MAX_OPEN_LISTING_BYTES, "{copied} bytes held");
    }

    #[test]
    fn closing_a_directory_listing_frees_its_share_of_the_limit() {
        let mut shell = shell_with_dir(40, 50 * 1024);
        let mut session = SftpSession::new();
        let opened = (0..MAX_SFTP_HANDLES)
            .take_while(|_| open_dir(&mut session, &mut shell))
            .count();
        assert!(opened < MAX_SFTP_HANDLES, "the limit was never reached");

        close(&mut session, &mut shell, 1);
        assert!(open_dir(&mut session, &mut shell));
        assert!(!open_dir(&mut session, &mut shell));
    }

    #[test]
    fn a_full_directory_can_be_listed_several_times_at_once() {
        for (name_len, listings) in [(20, 16), (255, 4)] {
            let mut shell = shell_with_dir(2_000, name_len);
            assert!(shell.vfs.is_full(shell.vfs.root()));
            let mut session = SftpSession::new();
            for listing in 1..=listings {
                assert!(open_dir(&mut session, &mut shell), "listing {listing}");
            }
        }
    }

    #[test]
    fn every_request_with_a_path_past_path_max_fails() {
        let mut shell = test_shell();
        let mut reply_to = |kind: u8, paths: &[&str]| {
            let packet = make_pkt(kind, |p| {
                put_u32(p, 1);
                for path in paths {
                    put_str(p, path);
                }
                put_u32(p, SSH_FXF_WRITE);
                put_u32(p, 0);
            });
            SftpSession::new().feed(&packet, &mut shell, 1024).0
        };
        let refusal = |code: u32, text: &str| {
            let mut out = Vec::new();
            put_status(&mut out, 1, code, text);
            out
        };
        let longest = format!("/{}", "n".repeat(MAX_PATH_BYTES - 1));
        let too_long = format!("{longest}n");

        for kind in [
            SSH_FXP_OPEN,
            SSH_FXP_LSTAT,
            SSH_FXP_SETSTAT,
            SSH_FXP_OPENDIR,
            SSH_FXP_REMOVE,
            SSH_FXP_MKDIR,
            SSH_FXP_RMDIR,
            SSH_FXP_REALPATH,
            SSH_FXP_STAT,
            SSH_FXP_READLINK,
        ] {
            let failure = refusal(SSH_FX_BAD_MESSAGE, "Bad message");
            assert_eq!(reply_to(kind, &[&too_long]), failure, "request {kind}");
            assert_ne!(reply_to(kind, &[&longest]), failure, "request {kind}");
        }
        for kind in [SSH_FXP_RENAME, SSH_FXP_SYMLINK] {
            let failure = refusal(SSH_FX_BAD_MESSAGE, "Bad message");
            for paths in [[&too_long, "/tmp/b"], ["/etc/hostname", &too_long]] {
                assert_eq!(reply_to(kind, &paths), failure, "request {kind}");
            }
            assert_ne!(reply_to(kind, &["/tmp/a", &longest]), failure);
        }
    }
}
