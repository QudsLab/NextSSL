# Patches

None. upstream/michael_mic.c is byte-identical to the file named in ORIGIN.md. The kernel API it
calls is provided by compat/kernel/ (NextSSL code), and the only exported symbol (`michael_tag`,
defined in ../shim.c) is renamed with a `-D` define in ../build.rs (prefix `nextssl__michael_mic__`).
