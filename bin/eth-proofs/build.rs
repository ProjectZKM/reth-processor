use zkm_build::{build_program_with_args, BuildArgs};

/// Codegen options for the MIPS guest: the delay-slot filler also searches forward and into
/// successor blocks, and the inliner takes larger callees. The threshold keeps the program
/// under 2^20 instructions, the height of the program table proved in every shard.
const GUEST_CODEGEN: [&str; 3] = [
    "llvm-args=-disable-mips-df-forward-search=false",
    "llvm-args=-disable-mips-df-succbb-search=false",
    "llvm-args=-inline-threshold=600",
];

fn main() {
    println!("cargo:rerun-if-env-changed=ETH_PROOFS_BUILD_ELF");
    if let Ok(path) = std::env::var("ETH_PROOFS_BUILD_ELF") {
        let path = std::fs::canonicalize(path).expect("ETH_PROOFS_BUILD_ELF must exist");
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-env=ZKM_ELF_reth={}", path.display());
    } else {
        build_program_with_args(
            "../guest",
            BuildArgs {
                locked: true,
                rustflags: GUEST_CODEGEN.map(String::from).to_vec(),
                ..Default::default()
            },
        );
    }
}
