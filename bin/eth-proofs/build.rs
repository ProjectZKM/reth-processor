use zkm_build::{build_program_with_args, BuildArgs};

/// Codegen options for the MIPS guest: the delay-slot filler also searches forward and into
/// successor blocks, the inliner takes larger callees, and the scheduler before register
/// allocation weighs register pressure against latency (`list-hybrid`). The threshold keeps
/// the program under 2^20 instructions, the height of the program table proved in every
/// shard, and its image under the 2^20 words that `check_guest_image` warns about.
const GUEST_CODEGEN: [&str; 4] = [
    "llvm-args=-disable-mips-df-forward-search=false",
    "llvm-args=-disable-mips-df-succbb-search=false",
    "llvm-args=-inline-threshold=700",
    "llvm-args=-pre-RA-sched=list-hybrid",
];

include!("../guest_image.rs");

fn main() {
    println!("cargo:rerun-if-env-changed=ETH_PROOFS_BUILD_ELF");
    check_guest_lock("../../crates");
    if let Ok(path) = std::env::var("ETH_PROOFS_BUILD_ELF") {
        let path = std::fs::canonicalize(path).expect("ETH_PROOFS_BUILD_ELF must exist");
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-env=ZKM_ELF_reth={}", path.display());
        check_guest_image(&path);
    } else {
        let args = BuildArgs {
            locked: true,
            rustflags: GUEST_CODEGEN.map(String::from).to_vec(),
            ..Default::default()
        };
        build_program_with_args("../../crates/guest", args.clone());
        check_guest_image(&guest_elf("../../crates/guest", &args));
    }
}
