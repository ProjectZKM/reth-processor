use zkm_build::{build_program_with_args, BuildArgs};

/// Codegen options for the MIPS guest, the same as the eth-proofs build.
const GUEST_CODEGEN: [&str; 4] = [
    "llvm-args=-disable-mips-df-forward-search=false",
    "llvm-args=-disable-mips-df-succbb-search=false",
    "llvm-args=-inline-threshold=700",
    "llvm-args=-pre-RA-sched=list-hybrid",
];

include!("../guest_image.rs");

fn main() {
    let args = BuildArgs {
        locked: true,
        rustflags: GUEST_CODEGEN.map(String::from).to_vec(),
        ..Default::default()
    };
    check_guest_lock("../../crates");
    build_program_with_args("../../crates/guest", args.clone());
    check_guest_image(&guest_elf("../../crates/guest", &args));
}
