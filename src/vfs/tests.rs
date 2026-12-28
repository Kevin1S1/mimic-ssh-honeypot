use super::*;

fn fixture() -> Vfs {
    let mut fs = Vfs::new();
    let root = fs.root();
    let tmp = fs.mkdir(root, "tmp", 0o1777, 0, 0);
    fs.add_file(tmp, "a", &b"hello"[..], 0o644, 0, 0);
    let d = fs.mkdir(tmp, "d", 0o755, 0, 0);
    fs.add_file(d, "inner", &b"x"[..], 0o644, 0, 0);
    fs
}

#[test]
fn resolves_absolute_and_relative_paths() {
    let fs = fixture();
    let root = fs.root();
    let tmp = fs.resolve(root, "/tmp").unwrap();

    assert_eq!(fs.resolve(tmp, "d/inner"), fs.resolve(root, "/tmp/d/inner"));

    assert_eq!(
        fs.resolve(root, "/tmp/./d/"),
        Some(fs.child(tmp, "d").unwrap())
    );

    assert!(fs.resolve(root, "/tmp/a/nope").is_none());
}

#[test]
fn split_path_separates_dir_and_final() {
    assert_eq!(Vfs::split_path("/etc/passwd"), ("/etc", "passwd"));
    assert_eq!(Vfs::split_path("/top"), ("/", "top"));
    assert_eq!(Vfs::split_path("bare"), (".", "bare"));
}

#[test]
fn resolve_follows_symlink() {
    let mut fs = fixture();
    let root = fs.root();

    fs.add_symlink(root, "link", "/tmp/d");
    let via_link = fs.resolve(root, "/link/inner").unwrap();
    let direct = fs.resolve(root, "/tmp/d/inner").unwrap();
    assert_eq!(via_link, direct);
}

#[test]
fn symlink_loop_terminates() {
    let mut fs = fixture();
    let root = fs.root();

    fs.add_symlink(root, "a", "/b");
    fs.add_symlink(root, "b", "/a");
    assert_eq!(fs.resolve(root, "/a"), None);
}

#[test]
fn a_lookup_follows_at_most_forty_symlinks_in_total() {
    let mut fs = Vfs::new();
    let root = fs.root();
    fs.add_symlink(root, "here", ".");
    assert_eq!(fs.resolve(root, &"here/".repeat(40)), Some(root));
    assert_eq!(fs.resolve(root, &"here/".repeat(41)), None);
}

#[test]
fn links_inside_link_targets_count_toward_the_same_limit() {
    let mut fs = Vfs::new();
    let root = fs.root();
    fs.add_symlink(root, "l0", ".");
    for level in 1..=7 {
        let target = vec![format!("l{}", level - 1); 9].join("/");
        fs.add_symlink(root, &format!("l{level}"), &target);
    }
    assert_eq!(fs.resolve(root, "l1"), Some(root));
    assert_eq!(fs.resolve(root, "l7"), None);
}

#[test]
fn forty_chained_symlinks_resolve_and_one_more_does_not() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let end = fs.add_file(root, "l0", &b"x"[..], 0o644, 0, 0);
    for n in 1..=41 {
        fs.add_symlink(root, &format!("l{n}"), &format!("l{}", n - 1));
    }
    assert_eq!(fs.resolve(root, "l40"), Some(end));
    assert_eq!(fs.resolve(root, "l41"), None);
}

#[test]
fn ordinary_symlinks_still_resolve() {
    let mut fs = fixture();
    let root = fs.root();
    let tmp = fs.child(root, "tmp").unwrap();
    let d = fs.child(tmp, "d").unwrap();
    fs.add_symlink(tmp, "relative", "d/inner");
    fs.add_symlink(d, "up", "../a");
    assert_eq!(fs.resolve(root, "/tmp/relative"), fs.child(d, "inner"));
    assert_eq!(fs.resolve(tmp, "d/up"), fs.child(tmp, "a"));

    let debian = crate::shell::Shell::new("root", "debian").vfs;
    let ls = debian.resolve(debian.root(), "/usr/bin/ls");
    assert!(ls.is_some());
    assert_eq!(debian.resolve(debian.root(), "/bin/ls"), ls);
}

#[test]
fn a_target_longer_than_a_path_may_be_is_not_followed() {
    let mut fs = Vfs::new();
    let root = fs.root();
    fs.add_symlink(root, "longest", &"/".repeat(4095));
    fs.add_symlink(root, "longer", &"/".repeat(4096));
    assert_eq!(fs.resolve(root, "longest"), Some(root));
    assert_eq!(fs.resolve(root, "longer"), None);
}

#[test]
fn a_lookup_out_of_time_follows_no_symlink() {
    let mut fs = fixture();
    let root = fs.root();
    fs.add_symlink(root, "link", "/tmp/d");
    fs.set_work_deadline(Some(Instant::now()));
    assert_eq!(fs.resolve(root, "/link/inner"), None);
    assert!(fs.resolve(root, "/tmp/d/inner").is_some());
}

#[test]
fn dotdot_clamps_at_root() {
    let fs = fixture();
    let root = fs.root();

    assert_eq!(fs.resolve(root, "/../../.."), Some(root));
    assert_eq!(fs.resolve(root, "/tmp/../.."), Some(root));
}

#[test]
fn mkdir_p_creates_and_reuses_chain() {
    let mut fs = fixture();
    let made = fs.mkdir_p("/var/log/app", 0o755, 0, 0);
    assert_eq!(fs.resolve(fs.root(), "/var/log/app"), made);

    let again = fs.mkdir_p("/var/log/app", 0o755, 0, 0);
    assert_eq!(again, made);
}

#[test]
fn mkdir_p_reports_failure_instead_of_an_ancestor() {
    let mut fs = Vfs::new();
    let root = fs.root();
    while fs.nodes.len() < MAX_VFS_NODES {
        fs.mkdir(root, &format!("d{}", fs.nodes.len()), 0o755, 0, 0);
    }

    assert_eq!(fs.mkdir_p("/srv/deep/tree", 0o755, 0, 0), None);
    assert!(fs.resolve(root, "/srv").is_none());
}

#[test]
fn node_cap_bounds_allocation() {
    let mut fs = Vfs::new();
    let root = fs.root();

    for i in 0..(MAX_VFS_NODES + 50) {
        fs.add_file(root, &format!("f{i}"), &b""[..], 0o644, 0, 0);
    }
    assert!(fs.nodes.len() <= MAX_VFS_NODES);
}

#[test]
fn depth_cap_bounds_tree_depth() {
    let mut fs = Vfs::new();
    let mut current = fs.root();
    for _ in 0..MAX_VFS_DEPTH + 10 {
        current = fs.mkdir(current, "a", 0o755, 0, 0);
    }
    assert_eq!(fs.depth_of(current), MAX_VFS_DEPTH);
    assert!(fs.is_full(current));
    assert!(fs
        .mkdir_p(&"/b".repeat(MAX_VFS_DEPTH + 1), 0o755, 0, 0)
        .is_none());
}

#[test]
fn rename_refuses_to_stack_chains_past_the_depth_cap() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let half = MAX_VFS_DEPTH / 2 + 1;
    let top = fs.mkdir_p(&"/x".repeat(half), 0o755, 0, 0).unwrap();
    fs.mkdir_p(&"/y".repeat(half), 0o755, 0, 0).unwrap();
    let y = fs.child(root, "y").unwrap();

    assert!(!fs.rename(y, top, "y"));
    assert_eq!(fs.child(root, "y"), Some(y));
    let x = fs.child(root, "x").unwrap();
    assert!(fs.rename(x, y, "x"), "a move that fits is still allowed");
}

#[test]
fn byte_cap_bounds_total_content() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let big = vec![0u8; MAX_VFS_BYTES / 2 + 1];

    let a = fs.add_file(root, "a", big.clone(), 0o644, 0, 0);
    assert!(fs.child(root, "a").is_some());

    assert_eq!(fs.add_file(root, "b", big.clone(), 0o644, 0, 0), root);
    assert!(fs.child(root, "b").is_none());

    fs.add_file(root, "c", &b"ok"[..], 0o644, 0, 0);
    assert!(fs.child(root, "c").is_some());

    assert_eq!(fs.add_file(root, "a", Vec::new(), 0o644, 0, 0), a);
    fs.add_file(root, "b", big, 0o644, 0, 0);
    assert!(fs.child(root, "b").is_some());
}

#[test]
fn symlink_targets_count_toward_the_byte_cap() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let target = "t".repeat(MAX_SYMLINK_TARGET_BYTES);
    let nearly_full = vec![0u8; MAX_VFS_BYTES - 4 * target.len()];
    assert_ne!(fs.add_file(root, "big", nearly_full, 0o644, 0, 0), root);

    for i in 0..3 {
        assert_ne!(fs.add_symlink(root, &format!("l{i}"), &target), root);
    }
    assert_eq!(
        fs.add_symlink(root, "l3", &target),
        root,
        "a fourth target, plus the names, exceeds the cap"
    );
    assert!(fs.child(root, "l3").is_none());

    let filler = vec![0u8; target.len()];
    assert_eq!(
        fs.add_file(root, "f", filler, 0o644, 0, 0),
        root,
        "file contents share the budget the targets used up"
    );
}

#[test]
fn copied_symlink_targets_count_toward_the_byte_cap() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let target = "t".repeat(MAX_SYMLINK_TARGET_BYTES);
    let nearly_full = vec![0u8; MAX_VFS_BYTES - 4 * target.len()];
    fs.add_file(root, "big", nearly_full, 0o644, 0, 0);
    let link = fs.add_symlink(root, "l", &target);

    for copy in ["c0", "c1"] {
        assert_ne!(fs.deep_copy(link, root, copy), root);
    }
    assert_eq!(fs.deep_copy(link, root, "c2"), root);
    assert!(fs.child(root, "c2").is_none());
}

#[test]
fn a_symlink_target_past_path_max_is_refused() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let longest = "t".repeat(MAX_SYMLINK_TARGET_BYTES);
    assert_ne!(fs.add_symlink(root, "longest", &longest), root);
    assert_eq!(fs.add_symlink(root, "longer", &format!("{longest}t")), root);
    assert!(fs.child(root, "longer").is_none());
}

#[test]
fn node_names_count_toward_the_byte_cap() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let stem = "n".repeat(MAX_VFS_BYTES / 4);

    for i in 0..3 {
        assert_ne!(fs.mkdir(root, &format!("{stem}{i}"), 0o755, 0, 0), root);
    }
    let fourth = format!("{stem}3");
    assert_eq!(fs.mkdir(root, &fourth, 0o755, 0, 0), root);
    assert!(fs.child(root, &fourth).is_none());
    assert_eq!(fs.touch(root, &fourth, 0, 0), root);
}

#[test]
fn a_rename_past_the_byte_cap_is_refused() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let stem = "n".repeat(MAX_VFS_BYTES / 4);
    let ids: Vec<_> = (0..4)
        .map(|i| fs.mkdir(root, &format!("d{i}"), 0o755, 0, 0))
        .collect();

    for (i, &id) in ids[..3].iter().enumerate() {
        assert!(fs.rename(id, root, &format!("{stem}{i}")));
    }
    let fourth = format!("{stem}3");
    assert!(!fs.rename(ids[3], root, &fourth));
    assert_eq!(fs.child(root, "d3"), Some(ids[3]), "it keeps its old name");

    assert!(fs.rename(ids[0], root, "short"));
    assert!(fs.rename(ids[3], root, &fourth), "the old name is released");
}

#[test]
fn renames_and_unlinks_keep_the_byte_count_exact() {
    let mut fs = Vfs::new();
    let root = fs.root();
    let held = |fs: &Vfs| -> usize {
        let bytes = |node: &Node| node.name.len() + node.file_bytes().map_or(0, |b| b.len());
        fs.nodes.iter().map(bytes).sum()
    };
    let a = fs.add_file(root, "a", &b"data"[..], 0o644, 0, 0);
    fs.add_file(root, "replaced", &b"old"[..], 0o644, 0, 0);

    for name in ["longer-name", "b", "b", "replaced", "a"] {
        assert!(fs.rename(a, root, name));
        assert_eq!(fs.content_bytes, held(&fs), "renamed to {name}");
    }
    // An unlinked node stays in the arena, so its bytes stay counted.
    fs.unlink(root, "a");
    assert_eq!(fs.content_bytes, held(&fs));
}

#[test]
fn unlink_detaches_child() {
    let mut fs = fixture();
    let tmp = fs.resolve(fs.root(), "/tmp").unwrap();
    assert!(fs.child(tmp, "a").is_some());
    assert!(fs.unlink(tmp, "a").is_some());
    assert!(fs.child(tmp, "a").is_none());
}

#[test]
fn rename_moves_node() {
    let mut fs = fixture();
    let tmp = fs.resolve(fs.root(), "/tmp").unwrap();
    let a = fs.child(tmp, "a").unwrap();
    let d = fs.child(tmp, "d").unwrap();
    assert!(fs.rename(a, d, "b"));
    assert!(fs.child(tmp, "a").is_none());
    assert_eq!(fs.resolve(fs.root(), "/tmp/d/b"), Some(a));
    assert_eq!(fs.path_of(a), "/tmp/d/b");
}

#[test]
fn rename_refuses_move_into_own_subtree() {
    let mut fs = fixture();
    let tmp = fs.resolve(fs.root(), "/tmp").unwrap();
    let d = fs.child(tmp, "d").unwrap();

    assert!(!fs.rename(tmp, d, "tmp"), "cyclic move must be refused");

    assert!(!fs.rename(tmp, tmp, "tmp"));

    assert_eq!(fs.child(fs.root(), "tmp"), Some(tmp));
    assert_eq!(fs.path_of(d), "/tmp/d");

    let a = fs.child(tmp, "a").unwrap();
    assert!(fs.rename(a, d, "a"));
    assert_eq!(fs.path_of(a), "/tmp/d/a");
}

#[test]
fn path_of_terminates_for_every_node() {
    let fs = fixture();
    for id in 0..fs.nodes.len() {
        let path = fs.path_of(id);
        assert!(path.starts_with('/'));
    }
}

#[test]
fn deep_copy_duplicates_subtree() {
    let mut fs = fixture();
    let tmp = fs.resolve(fs.root(), "/tmp").unwrap();
    let d = fs.child(tmp, "d").unwrap();
    let copy = fs.deep_copy(d, tmp, "d2");
    assert_ne!(copy, d);
    let orig_inner = fs.resolve(fs.root(), "/tmp/d/inner").unwrap();
    let copy_inner = fs.resolve(fs.root(), "/tmp/d2/inner").unwrap();
    assert_ne!(orig_inner, copy_inner);
    if let NodeKind::File { contents } = &fs.node(copy_inner).kind {
        assert_eq!(contents, b"x");
    } else {
        panic!("expected file");
    }
}

#[test]
fn chmod_preserves_file_type() {
    let mut fs = fixture();
    let a = fs.resolve(fs.root(), "/tmp/a").unwrap();
    fs.chmod(a, 0o600);
    let mode = fs.node(a).meta.mode;
    assert_eq!(mode & 0o7777, 0o600);
    assert_eq!(mode & nodes::S_IFMT, S_IFREG);
}

#[test]
fn touch_creates_then_updates() {
    let mut fs = fixture();
    let tmp = fs.resolve(fs.root(), "/tmp").unwrap();
    let id = fs.touch(tmp, "fresh", 0, 0);
    assert_eq!(fs.child(tmp, "fresh"), Some(id));

    assert_eq!(fs.touch(tmp, "fresh", 0, 0), id);
}
