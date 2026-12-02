// sqlx::migrate! embeds the migrations at compile time but doesn't tell Cargo
// to watch them, so a new migration could be left out of a local build.
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
