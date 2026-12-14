# Run project commands through Pixi, for example:
#   pixi run just check-tools

set dotenv-load := false

default_profile := "profiles/basic-gatt-v1.json"
rebuild_profile := "profiles/rebuild-gatt-v1.json"

# Show the currently available project commands.
default:
    @just --list

# Require the developer or CI to choose machine-local install paths before setup/build/package.
require-local-config:
    python tools/config.py require-local

# Install all pinned upstream sources, SDK, and platform-specific host build tools.
# This is an explicit network and disk operation; it never modifies the existing NCS workspace.
setup: require-local-config setup-upstream setup-host-tools

# Install everything required to build and package firmware without USB driver/udev changes.
setup-firmware-build:
    just setup
    just setup-firmware-tools

# Install everything required to build, package, and invoke the managed flash tooling.
# System driver/udev installation remains a separate explicit provisioning action.
setup-firmware: setup-firmware-build

# Reproduce firmware and its deterministic DFU package without flashing or system USB setup.
firmware-reproduce:
    just setup-firmware-build
    just firmware-build
    just firmware-package

# Show pinned upstream revisions and installation state without downloading anything.
upstream-status:
    python -m tools.setup_upstream status

# Install the pinned Zephyr west workspace.
setup-upstream-sources: require-local-config
    python -m tools.setup_upstream sources

# Explicitly refresh modules to revisions pinned by the existing Zephyr manifest.
update-upstream-sources: require-local-config
    python -m tools.setup_upstream sources --update

# Install SDK 1.0.1 host tools and only the ARM GNU toolchain after sources exist.
setup-zephyr-sdk: require-local-config setup-upstream-sources
    python -m tools.setup_upstream sdk

# Verify exact Git revisions and the installed ARM SDK without changing anything.
verify-upstream:
    python -m tools.setup_upstream verify

# Install all pinned upstream sources and the matching Zephyr SDK, then verify them.
setup-upstream: setup-zephyr-sdk
    python -m tools.setup_upstream verify

# Show platform-specific host-tool state without downloading anything.
host-tools-status:
    python -m tools.setup_host_tools status

# Install pinned Windows host tools or verify Pixi host tools on macOS/Linux.
setup-host-tools: require-local-config
    python -m tools.setup_host_tools setup

# Strictly verify platform-specific host tools without changing anything.
verify-host-tools:
    python -m tools.setup_host_tools verify

# Show the pinned nRF Util and nrf5sdk-tools state without downloading anything.
firmware-tools-status:
    python -m tools.setup_firmware_tools status

# Explicitly install pinned Nordic firmware packaging tools into the managed host-tools root.
setup-firmware-tools: require-local-config
    python -m tools.setup_firmware_tools setup

# Verify the managed Nordic firmware packaging tools without changing anything.
verify-firmware-tools:
    python -m tools.setup_firmware_tools verify

# Verify the manually installed official SEGGER PKG and its JLinkExe; never install or flash.
[macos]
verify-jlink:
    python -m tools.setup_jlink

# Show managed platform driver/udev provisioning state without changing anything.
platform-provisioning-status:
    python -m tools.setup_platform_prerequisites status

# Explicitly install pinned platform driver/udev packages; may request UAC/sudo.
setup-platform-provisioning: require-local-config
    python -m tools.setup_platform_prerequisites setup

# Verify managed platform driver/udev provenance without testing a connected device.
verify-platform-provisioning:
    python -m tools.setup_platform_prerequisites verify

# Compatibility aliases for the earlier prerequisite recipe names.
platform-prereqs-status: platform-provisioning-status
setup-platform-prereqs: setup-platform-provisioning
verify-platform-prereqs: verify-platform-provisioning

# Print resolved project paths, selectors, and their configuration sources.
toolchain-paths:
    python tools/config.py paths

# Print managed tool versions and validate configured external paths.
check-tools:
    python tools/config.py check-tools

# Build the PCA10059 Tester directly from the locked Zephyr source.
firmware-build: require-local-config
    python -m tools.build_firmware --target pca10059

# Build the nRF52840 DK Tester for direct J-Link/SWD programming.
firmware-build-dk: require-local-config
    python -m tools.build_firmware --target nrf52840dk

# Build a two-pass attested DK image from caller inputs. Export checks multifunction RF admission.
# Output is isolated in images/<image_id>; this never flashes the result.
firmware-build-dk-image declaration profile: require-local-config
    python -m tools.build_firmware --target nrf52840dk --image-declaration "{{declaration}}" --rf-profile "{{profile}}"

# Publish expected build identity only; never substitutes for physical attestation.
firmware-export-contract manifest declaration profile output: require-local-config
    python -m tools.export_fixture_contract --manifest "{{manifest}}" --image-declaration "{{declaration}}" --rf-profile "{{profile}}" --output "{{output}}"

# Revalidate the selected artifact and tracked contract without changing either.
firmware-check-contract manifest declaration profile contract: require-local-config
    python -m tools.export_fixture_contract --manifest "{{manifest}}" --image-declaration "{{declaration}}" --rf-profile "{{profile}}" --output "{{contract}}" --check

# Package the validated Tester HEX for the stock PCA10059 USB bootloader.
firmware-package: require-local-config
    python -m tools.package_firmware

# Flash the PCA10059 package after explicit bootloader-port and SHA identity checks.
firmware-flash port package_sha256: require-local-config
    python -m tools.flash_firmware --port "{{port}}" --confirm-sha256 "{{package_sha256}}"

# Flash the nRF52840 DK HEX directly through the configured J-Link serial identity.
firmware-flash-dk manifest package_sha256: require-local-config
    python -m tools.flash_dk_firmware --manifest "{{manifest}}" --confirm-sha256 "{{package_sha256}}"

# Explicitly flash a DK and require post-flash installed-image attestation.
firmware-provision-dk manifest hex_sha256 contract attestation: require-local-config
    python -m tools.provision_dk_firmware --manifest "{{manifest}}" --confirm-sha256 "{{hex_sha256}}" --contract "{{contract}}" --attestation "{{attestation}}"

# Export the source-only direct fixture dependency used by offline consumers.
fixture-runtime-export output:
    python -m tools.export_fixture_runtime --output {{ quote(output) }}

# Check the pinned dependency against the exact current Python and JSON sources.
fixture-runtime-check output:
    python -m tools.export_fixture_runtime --check --output {{ quote(output) }}

# Validate a Profile contract and print its identity, semantic signature, and source checksum.
profile-check profile=default_profile:
    python -m tools.profile_check --profile "{{profile}}"

# Check a multifunction declaration and its profile without a firmware toolchain or hardware.
fixture-check declaration profile:
    python -m tools.profile_check --image-declaration {{ quote(declaration) }} --profile {{ quote(profile) }}

# Capture installed image identity through BTP without flashing, reset, or RF setup.
host-attestation output port="":
    python -m host.nrftest.cli attestation --output {{ quote(output) }} {{ if port == "" { "" } else { "--port " + quote(port) } }}

# Read the attested observer snapshot over direct BTP. Never change advertising policy.
host-notification-observation port="":
    python -m host.nrftest.cli notification-observation {{ if port == "" { "" } else { "--port " + quote(port) } }}

# Run the formal cross-platform Host API doctor and verify the resident Profile.
host-doctor port="" profile=default_profile:
    python -m host.nrftest.cli doctor --profile {{ quote(profile) }} {{ if port == "" { "" } else { "--port " + quote(port) } }}

# Remove matching dynamic Profile services without provisioning.
host-clean-profile port="" profile=default_profile:
    python -m host.nrftest.cli clean-profile --profile {{ quote(profile) }} {{ if port == "" { "" } else { "--port " + quote(port) } }}

# Reset target through an explicitly configured external J-Link and verify USB re-enumeration.
target-reset port="" disappearance_timeout="10" reappearance_timeout="30": require-local-config
    python -m tools.target_reset --port "{{port}}" --disappearance-timeout "{{disappearance_timeout}}" --reappearance-timeout "{{reappearance_timeout}}"

# Format active Python sources. Archived implementations are intentionally excluded.
fmt:
    ruff format host tools tests

# Run static checks against active Python sources.
lint:
    ruff check host tools tests
    ruff format --check host tools tests

# Run non-hardware unit tests.
test:
    pytest -q tests/unit
