/// The largest program image the guest should have, in words: the zkVM proves a table with
/// one row for every word of the image in every shard of every block, padded to a power of
/// two, so the first word over this limit doubles that table.
const GUEST_IMAGE_WORDS: usize = 1 << 20;

/// The ELF that `zkm_build` builds from the program at `program_dir` with `args`.
#[allow(dead_code)]
fn guest_elf(program_dir: &str, args: &zkm_build::BuildArgs) -> std::path::PathBuf {
    let metadata = cargo_metadata::MetadataCommand::new()
        .manifest_path(std::path::Path::new(program_dir).join("Cargo.toml"))
        .exec()
        .expect("cargo metadata of the guest");
    let paths = zkm_build::generate_elf_paths(&metadata, Some(args)).expect("the guest's ELF");
    let [(_, elf)] = paths.as_slice() else { panic!("the guest has one binary: {paths:?}") };
    elf.clone().into_std_path_buf()
}

/// Prints how much of [`GUEST_IMAGE_WORDS`] the program image of the guest at `elf` takes,
/// and a warning when it has more words than that. A larger guest is slower to prove, not
/// wrong, so the build goes on.
///
/// The image is counted by the zkVM's loader itself, so it holds every word of every loaded
/// segment up to its size in memory, the zero words that are not in the file included. A
/// build that skips the guest (clippy) and leaves no ELF is not checked.
fn check_guest_image(elf: &std::path::Path) {
    let Ok(bytes) = std::fs::read(elf) else {
        println!("cargo:warning=no guest ELF at {}: program image not checked", elf.display());
        return;
    };
    let program = zkm_core_executor::Program::from(&bytes).expect("the guest ELF loads");
    let words = program.image.len();
    let instructions = program.instructions.len();
    let used = 100.0 * words as f64 / GUEST_IMAGE_WORDS as f64;
    println!(
        "cargo:warning=guest program image: {words} words ({instructions} instructions), \
         {used:.1}% of the limit of {GUEST_IMAGE_WORDS}"
    );
    if words > GUEST_IMAGE_WORDS {
        println!(
            "cargo:warning=the guest's program image has {words} words, over the limit of \
             {GUEST_IMAGE_WORDS}: the zkVM's table over the image doubles in every shard"
        );
    }
}

/// Fails the build unless the lock file of the guest's workspace at `workspace_dir` holds
/// exactly one `zkm-zkvm` and one `zkm-lib`.
///
/// The guest's manifest patches both crates to one revision of Ziren. A dependency that
/// reaches Ziren through a source the patch does not cover would put a second copy of the
/// crate into the guest, from another revision: a second allocator and entry point, or
/// precompile wrappers that do not match the syscalls of the first.
fn check_guest_lock(workspace_dir: &str) {
    let path = std::path::Path::new(workspace_dir).join("Cargo.lock");
    let lock = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the guest's lock file {}: {e}", path.display()));
    for name in ["zkm-zkvm", "zkm-lib"] {
        let entry = format!("name = \"{name}\"");
        let copies = lock.lines().filter(|line| *line == entry).count();
        assert!(
            copies == 1,
            "{} holds {copies} packages named {name}: the guest must have exactly one",
            path.display()
        );
    }
}
