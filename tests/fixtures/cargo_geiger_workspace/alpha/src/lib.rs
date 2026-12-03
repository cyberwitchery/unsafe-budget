pub fn first(v: &[u8]) -> u8 {
    unsafe { *v.as_ptr() }
}

/// # Safety
/// `v` holds at least two bytes.
pub unsafe fn second(v: &[u8]) -> u8 {
    *v.as_ptr().add(1)
}

pub fn format(n: u64) -> String {
    itoa::Buffer::new().format(n).to_owned()
}
