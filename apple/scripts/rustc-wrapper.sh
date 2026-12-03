#!/bin/sh
set -eu

compiles_for_target=false
for argument in "$@"; do
    case "$argument" in
        --target | --target=*)
            compiles_for_target=true
            ;;
    esac
done

# rustc applies MACOSX_DEPLOYMENT_TARGET to host proc macros too, and dyld on
# macOS 27 refuses the proc macros that the Xcode 27 linker builds for macOS 13.
if [ "$compiles_for_target" = false ]; then
    unset MACOSX_DEPLOYMENT_TARGET
fi

if [ -n "${BONDRY_INNER_RUSTC_WRAPPER:-}" ]; then
    exec "$BONDRY_INNER_RUSTC_WRAPPER" "$@"
fi
exec "$@"
