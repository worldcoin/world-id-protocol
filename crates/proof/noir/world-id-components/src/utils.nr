// Circuit helpers that are not WIP-100 components.

/// Constrains `x * x` to a fresh witness, so that an otherwise unused public input appears in an
/// opcode. ProveKit builds witnesses only for inputs that opcodes reference, and noirc folds away
/// constrained no-ops such as `assert(x * x == x * x)` or `std::hint::black_box(x)`.
pub fn pin(x: Field) {
    // The unconstrained hint gives a fresh witness, so the assertion survives optimization.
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
