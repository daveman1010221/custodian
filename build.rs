// The protocol's Rust, generated from its schema: the one definition every client in every language is generated from.
fn main() {
    println!("cargo:rerun-if-changed=proto/custodian.proto");
    prost_build::compile_protos(&["proto/custodian.proto"], &["proto"]).expect("the schema compiles (protoc on PATH)");
}
