## Summary

<!-- What changed and why? -->

## Verification

- [ ] `make check-fmt`
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `make check-examples`
- [ ] `make fuzz` (if changing fuzz targets or their inputs)
- [ ] `make kani` (if touching code that Kani checks)

## Contributor License Agreement

- [ ] I have read and agree to the [Contributor License Agreement](https://github.com/jg-byte/dhcp4/blob/main/docs/CLA.md)
