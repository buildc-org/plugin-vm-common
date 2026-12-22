# plugin-vm-common

plugin-vm-common is the interface that every backend of buildc's `vm` plugin receives. A backend program depends on this crate alone. The crate reads the `vm` plugin's options from buildc's first line and re-exports the plugin protocol from [buildc-plugin](https://github.com/buildc-org/common/tree/main/buildc-plugin).

The `vm` plugin's manifest lives in the [buildc library](https://github.com/buildc-org/library/tree/main/plugins/vm).

## Using it

A backend pins the crate by commit:

    plugin-vm-common = { git = "https://github.com/buildc-org/plugin-vm-common", rev = "<sha>" }

No version is published. A change here is a commit and a pin bump in each backend.

## Working on it

    ./lint.sh          formatting, the dependency policy, clippy and the tests
    ./lint.sh --fix    format
