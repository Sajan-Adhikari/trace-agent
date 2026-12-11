# Homebrew dependencies of the TRACE AI Agent project.
# Run `brew bundle` in a Terminal on the Mac.

# Container runtime: Colima, with a VM disk you size yourself
brew "colima"
brew "docker"          # CLI only; Colima provides the daemon

# Policy engine
brew "opa"

# SBOM / HBOM tooling
brew "syft"

# Arduino toolchain (UNO R4 firmware)
brew "arduino-cli"

# General
brew "openssl@3"     # makes the software signing key (Ed25519)
brew "jq"
brew "gh"

# Sandbox engine: standalone OpenShell. Its gateway runs as a launchd service
# (`brew services start nvidia/openshell/openshell`).
tap "nvidia/openshell"
brew "nvidia/openshell/openshell"
