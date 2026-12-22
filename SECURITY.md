# Security policy

Report a vulnerability privately through a
[private advisory](https://github.com/buildc-org/plugin-vm-common/security/advisories/new)
or to security@buildc.org. Do not open a public issue for it.

The crate publishes no releases. Each backend pins it by revision, and only the revision that the latest release of each backend pins receives fixes.

The [threat model](https://buildc-org.github.io/buildc/threat-model/) of
`buildc` covers this repository too. It names each trust boundary, the control
at each one, and the risks the project accepts.
