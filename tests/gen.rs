// Exactness contract for the shared benchmark generator.

#[cfg(test)]
mod tests {
    use stack_market::gen::linear_module;

    #[test]
    fn generator_yields_exact_instruction_count() {
        for n in [13usize, 64, 1001, 65_536] {
            let a = linear_module(n);
            assert_eq!(a.instr_count(), n, "n = {n}");
        }
    }
}
