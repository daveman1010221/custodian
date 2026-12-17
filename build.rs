// The protocol's Rust, generated from its schema: the one definition every client in every language is generated from.
fn main() {
    capnpc::CompilerCommand::new()
        .src_prefix("schema")
        .file("schema/custodian.capnp")
        .run()
        .expect("the schema compiles (capnp must be on PATH)");
}
