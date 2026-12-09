// Circuit helpers that are not WIP-100 components.

/// Constrains `x * x` to a fresh witness, so that an otherwise unused public input appears in an
/// opcode: noirc drops unused public inputs, which ProveKit cannot build a witness for.
pub fn pin(x: Field) {
    // Safety: the hint is only constrained to be `x * x`; nothing else reads it.
    let squared = unsafe { square(x) };
    assert(squared == x * x);
}

unconstrained fn square(x: Field) -> Field {
    x * x
}

mod tests {
    use super::pin;

    #[test]
    fn test_pin_accepts_any_value() {
        pin(0);
        pin(1234567890);
        pin(-1);
    }
}
