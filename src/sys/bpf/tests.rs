// SPDX-License-Identifier: GPL-3.0-only

#[test]
fn filter_length_must_fit_the_kernel_header_before_installation() {
    use crate::raw::ARP_FILTER;

    let oversized = vec![ARP_FILTER[0]; usize::from(u16::MAX) + 1];
    let result = super::with_filter_program(&oversized, |_| {
        panic!("a truncated instruction count reached the installer")
    });
    assert!(result.is_err());
}
