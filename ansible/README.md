# bgprouter.router

Ansible collection for bgprouter: `config` (lines or a whole configuration, with check mode,
diff and confirmed changes), `command` and `facts`, over SSH or the HTTPS API. It needs
nothing but ansible-core on the control node, and nothing on the router.

The manual is [docs/automation.md](../docs/automation.md); `ansible-doc bgprouter.router.config`
shows each module's options.
