fn bad_rng() {
    // ruleid: rust-no-insecure-rng
    let _ = SmallRng::seed_from_u64(42);
    // ruleid: rust-no-insecure-rng
    let _ = StdRng::seed_from_u64(0);
}

fn good_rng() {
    // ok: rust-no-insecure-rng
    let _ = OsRng;
}
