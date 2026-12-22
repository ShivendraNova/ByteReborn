# Security policy

Treat all inputs as untrusted. ByteReborn never runs an input executable,
imports recovered modules, or evaluates recovered source. ZIP extraction
rejects traversal paths and symbolic links and applies file-count and expanded
size limits. Decompilers and bytecode parsing are complex parsers: the current
release bounds subprocess duration and output but does not provide a complete
OS-level sandbox, memory limit, or isolation boundary for in-process archive
parsing. Run it in an appropriately restricted environment for hostile files.

Report security issues privately to the repository maintainers. Do not include
malware samples or confidential recovered source in public reports.
