# card_mapper

Smart card file system mapper and documentation generator for LibreMiddleware.

Scans smart cards via PC/SC, generates Markdown documentation with ASCII tree diagrams, Mermaid diagrams, and TLV data element tables.

## Build

```bash
cd LibreMiddleware
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target card_mapper
```

The binary is at `build/tools/card_mapper/card_mapper`.

### Running Tests

```bash
cmake --build build --target card_mapper_tests
cd build/tools/card_mapper && ctest --output-on-failure
```

## Workflows

### I have a new card and want to document it

1. Insert the card into a reader.

2. Run discovery with scaffolding:

   ```bash
   ./card_mapper --discover --scaffold mynewcard --verbose --output-dir docs/cards/
   ```

3. Review generated files:
   - `docs/cards/applets/unknown-applet.md` -- applet documentation with file tree and data elements
   - `docs/cards/profiles/<profile>.md` -- profile linking to applet docs
   - `lib/mynewcard/src/mynewcard_protocol.h` -- draft protocol header with generic names

4. Rename generic tag names (`kTag_060A`) in the protocol header based on card specifications.

5. Refine the generated Markdown: add human-readable field names, notes about card generations, authentication details.

### I want to regenerate docs for an existing plugin

1. Insert the corresponding card into a reader.

2. Run in plugin mode:

   ```bash
   ./card_mapper --plugin eid --output docs/cards/applets/eid-serbian-applet.md --verbose
   ```

   Supported plugins: `eid`, `cardedge`, `health`, `eu-vrc`, `emrtd`.

3. Compare the output with the existing documentation:

   ```bash
   diff docs/cards/applets/eid-serbian-applet.md /tmp/eid-regenerated.md
   ```

4. Update the documentation if the tool reveals new fields or corrections.

### I want to verify a contributor's card map

1. Check out the contributor's branch.

2. Insert the same type of card used by the contributor.

3. Run the tool for their plugin:

   ```bash
   ./card_mapper --plugin <name> --verbose
   ```

4. Compare the tool's output with the submitted applet doc. Field names and tag counts should match. Example values will differ (personal data).

5. Verify the protocol header constants match the tool's discovered FIDs and tags.

## What `--discover` reports about PINs and keys

Discovery has two phases on the same reader, one after the other:

1. **State.** A short card session in which the `pkcs15` plugin, and no
   other plugin, lists the card's PINs and keys: the answer an application
   gets when that plugin serves the card. The session is closed before the
   next phase starts.
2. **Files.** The raw connection that detects applets and walks the file
   system with SELECT and read commands.

The two are shown apart and are not merged.

**Directory rows.** The PKCS#15 directory files (PrKDF, PuKDF, AODF) record
what was written when the card was personalised. Their rows are printed as
the tool reads them and say nothing about what the card holds now:

- A private key row shows the key's identifier, the type the PrKDF record
  claims, and the size when the record carries one, marked
  `per directory record`, as in `id=46, EC per directory record` or
  `id=47, RSA 2048-bit per directory record`. The record of an EC key
  carries no size, and none is printed.
- A PIN row is typed `AODF record` and shows the reference, whether the PIN
  is local, and `AODF pinFlags initialized`. Its Tag column is `-`: a PIN
  reference is not a data element's tag. `AODF pinFlags initialized` is the
  flag from the directory record, printed under that name because it is not
  the PIN's state: a PIN can carry the flag and still be in transport mode.

**The table "PIN and key state from the card".** The state is the card's,
and every application has a document of its own, so the table is printed in
the document of every application whose PKCS#15 directory was mapped: on a
card that lists its PKCS#15 application twice, in both. The overview of such
a document points at the table, and only a document that carries the table
does. The table has one row per PIN and per key the plugin published in the
state phase, named as the plugin names them:

| Row | Shown | Source |
|-----|-------|--------|
| PIN | `ref` | The PIN's reference and, for a local PIN, its scope: `(DF 0DF5)` or `(application)` |
| PIN | State | `Unknown`, `Transport`, `Operational`, `NeedsChange` or `Blocked` |
| PIN | Counters | `retries left/max`, `uses left/max`, `unblocks left`, and the PIN that unblocks it |
| PIN | Offers | Whether a change, an unblock and an activation out of transport mode are offered for the PIN |
| Key | `id` | The key's identifier on the card, the one its PrKDF record carries |
| Key | Type, size and curve | The public key the card holds for the key, e.g. `EC 384-bit, curve secp384r1` or `RSA 2048-bit` |
| Key | Protection | The PIN that protects the key, or `no PIN`, or `protection unknown` |
| Key | Activation | `activation pending` when the card holds the key deactivated, and whether the holder can activate it |

Rules the table follows:

- A counter the card did not give is printed as `-`, as in `retries -/3`.
  It is never printed as `0` unless the card said zero. A state the card did
  not give is `Unknown`, a key size `size unknown`.
- The tool does not match the table's rows to the directory rows. The
  reader relates them by the PIN reference and the key identifier; a PIN or
  key that appears in one and not in the other is simply absent there.
- The plugin answers a list it could not read with an empty one. When it
  returns no PIN but some key, or no key but some PIN, the table carries a
  row `state: not read` for the empty list: it is not shown as a card
  without PINs or without keys.
- When the state phase cannot run (another client holds the card,
  the card asks for a secret before it can be read, the `pkcs15` plugin does
  not serve the card, or its read fails and yields no PIN and no key), there
  is no table: the applet overview says the state was not read and why, and
  the file walk still runs.
- When the state was read and the file walk maps no PKCS#15 directory, the
  table goes into the document of the first application found. The summary
  on standard error says whether a document carries the table.

The plugin is loaded from the build tree's plugin directory; the summary on
standard error names it. Build the whole tree (or at least the
`pkcs15-plugin` target, which `card_mapper` depends on) so that the plugin
is as new as the tool.

## No secrets

`card_mapper` takes no PIN, PUK, MRZ or card access number: not as an option,
not from the environment, not from a prompt. It presents no secret to the
card and sends no command that changes it.

Commands sent, by phase:

- **State phase:** only what the `pkcs15` plugin sends to list PINs and
  keys: SELECT, READ BINARY and GET DATA. No other plugin is asked about the
  card, so none of their probes reach it.
- **File walk:** SELECT, READ BINARY and GET DATA, and a card reset between
  the applet walks and the final sweep.

On some cards the state phase sends one more:

- **VERIFY without a value.** On card families the plugin knows to answer
  it without using a try, and only when the card's counter object did not
  give a PIN's remaining tries, the plugin asks with a VERIFY command that
  carries no PIN value. It is the ISO 7816-4 way of asking: the card answers
  with the count and no try is used. An application that lists the card's
  PINs through the plugin sends the same command. On every other card no
  counter query is sent and the counters are printed as `-`.

Data that needs authentication is not read. Protected files appear as
`[AUTH REQUIRED]`; an eMRTD's data groups, which need PACE or BAC, are not
read at all (`--plugin emrtd` prints the applet's static description).

With `--verbose` the document carries the APDU trace of both phases, each
under its own heading: every command the state phase sent, then every
command of the file walk, with the content of every file read. The trace is
the record of what was sent to the card. Review it before sharing: it can
hold certificates and personal data.

## Options

Run `card_mapper --help` for full usage information.
