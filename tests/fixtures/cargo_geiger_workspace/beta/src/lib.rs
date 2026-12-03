pub fn both(v: &[u8]) -> u8 {
    let a = alpha::first(v);
    let b = unsafe { alpha::second(v) };
    a.wrapping_add(b)
}

pub fn len(n: u64) -> usize {
    itoa::Buffer::new().format(n).len()
}
