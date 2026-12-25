# CLI macros

A macro is a list of configuration lines under a name. Applying it enters the lines as if they
were typed, with keywords replaced by values: the way to give many ports the same configuration.
The commands are those of IOS. The macros IOS ships with (`cisco-desktop` and so on) are not there.

```
macro name desk
 # macro keywords $VLAN $WHO
 switchport mode access
 switchport access vlan $VLAN
 description desk $WHO
 no shutdown
 @
```

In `configure terminal`, everything after `macro name desk` is kept as text until a line that is
only `@`. Nothing is run or checked against the grammar there. Then:

```
router(config)# interface eth3
router(config-if)# macro apply desk $VLAN 20 $WHO reception
router(config-if)# do show running-config interface eth3
interface eth3
 description desk reception
 macro description desk
 switchport mode access
 switchport access vlan 20
```

## Commands

| Command | |
|---|---|
| `macro name NAME` | Create a macro, or replace the one with this name. Ends with `@`; `end` and Ctrl-Z end it and the session |
| `no macro name NAME` | Remove it. What it configured stays |
| `macro apply NAME [KEYWORD VALUE]...` | On an interface: enter its lines here |
| `macro trace NAME [KEYWORD VALUE]...` | The same, and print each line before it is entered |
| `macro global apply NAME ...`, `macro global trace NAME ...` | The same, from global configuration mode |
| `macro description TEXT` | On an interface: which macros were applied. Applying one adds its name (`desk \| guest`) |
| `macro global description TEXT` | The same for `macro global apply` |
| `show parser macro` | All macros with their lines |
| `show parser macro brief`, `show parser macro name NAME` | The names; one macro |
| `show parser macro description [interface IF]` | Where macros were applied |

## Rules

- A keyword is any word; `$NAME` is the custom. It is replaced wherever it stands on its own:
  `$VLAN` does not touch `$VLAN2`, but `Vlan$VLAN` becomes `Vlan20`. Case matters. A value is one word.
- Lines that begin with `#` are comments. `# macro keywords $A $B` names the keywords that must be
  given: without a value for each, nothing is entered. A keyword that the macro does not use is
  refused too, because it is usually a typing error.
- The lines are applied to the router together, as one change. A line that is refused is
  reported and the others count, as when they are pasted.
- A macro may enter other modes (`interface Loopback7`, `exit`). Afterwards the session is back where
  the macro was applied. `exit` cannot leave that place, and `end` and `do` are refused.
- A macro may apply another one, up to 8 deep.
- **No passwords or keys.** Macros are shown to everybody who may use `show`, so a line with a
  secret is refused. Write a keyword instead: `neighbor $PEER password $KEY`.
- `macro apply` is an action, not a setting: a configuration file that is loaded at the start cannot
  have it. `copy FILE running-config` and `POST /api/config/merge` can.
- Changing a macro changes nothing where it was applied before. Apply it again.

## Who may do what

Each line is judged when the macro is applied, for the user who applies it: the
[parser view](roles.md) or privilege level, and AAA command authorization, decide on it as if
the user had typed it. A macro is no way around them. A view needs `macro` lines of its own:

```
parser view PORTS
 commands exec include configure terminal
 commands exec include all show parser macro
 commands configure include interface
 commands interface include all macro
 commands interface include all switchport
```

Whoever may write macros (`commands configure include macro name`) decides what others enter when
they apply them, so give that to trusted users only. The text of a macro is not sent to an AAA
server for authorization; its lines are, when it is applied.

## In configuration text

`show running-config` prints the lines indented and `@` as the last one, which can be pasted back.
A file with the lines not indented, as IOS saves them, is read too. An HA pair copies macros
with the section `automation` of [`config sync`](ha.md#configuration-synchronisation); the
descriptions stay each router's own. In JSON:

```json
"macros": [{"name": "desk", "lines": ["switchport mode access", "no shutdown"]}],
"macro_description": "site",
"interfaces": [{"name": "eth3", "macro_description": "desk"}]
```

## How it works

`climacro.go` has all of it. The daemon only stores macros. The editor (`cfgSession`) expands them and
passes each line through `handle`, the function for typed lines; the lines, not the
`macro apply`, are recorded for the replay after a conflict or a refusal. `macroBlock` finds
the end of a macro in text, for the reader of configuration text and for merged lines.
