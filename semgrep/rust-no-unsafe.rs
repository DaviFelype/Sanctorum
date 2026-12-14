fn bad_unsafe() {
    // ruleid: rust-no-unsafe
    unsafe {
        let _ = 1;
    }
}

fn good_safe() {
    // ok: rust-no-unsafe
    let _ = 1;
}
