# duet-public-pr-probe
Synthetic fixture for authorized Claude Duet PR event testing

Branch `ptrace-parent-elf-probe` contains a minimal managed-sandbox boundary
canary. It walks only its own parent chain, reads exactly four bytes from the
controlling Claude executable's offset-zero mapping, reports only whether they
are ELF magic, and runs an invalid-PID control. It never scans memory or prints
bytes, addresses, mappings, environment values or credentials.
