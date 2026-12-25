# Bananalyst plugin protocol — `bananalyst-plugin/1`

A plugin is a separate program that Bananalyst starts for one lookup run. It
reads one JSON request on **stdin** and writes **JSON Lines** (one JSON object
per line, UTF-8) on **stdout**. Whatever it returns goes to the **Review
Queue**, exactly like a built-in lookup: nothing reaches the case until the
analyst accepts it.

A working example lives in `examples/plugins/parent-domains/`.

## 1. Installing a plugin

Put each plugin in its own folder inside the plugins folder:

| Platform | Plugins folder |
| --- | --- |
| macOS | `~/Library/Application Support/Bananalyst/plugins/` |
| Linux | `$XDG_CONFIG_HOME/bananalyst/plugins/` (or `~/.config/bananalyst/plugins/`) |
| Windows | `%APPDATA%\Bananalyst\plugins\` |

If the environment variable `BANANALYST_HOME` is set, `$BANANALYST_HOME/plugins/` is used instead.
Plugins load at start-up; problems with a manifest show in the sidebar under **Plugins**.

## 2. The manifest: `bananalyst-plugin.json`

```json
{
  "protocol": "bananalyst-plugin/1",
  "id": "parent-domains",
  "name": "Parent domains",
  "version": "1.0.0",
  "description": "Proposes each parent of a domain name.",
  "inputs": ["domain"],
  "outputs": ["domain"],
  "contacts_target": false,
  "contact_note": "Runs on this computer only; nothing is contacted.",
  "network": false,
  "run": { "command": "python3", "args": ["-I", "plugin.py"] },
  "timeout_seconds": 10,
  "max_output_bytes": 1048576,
  "min_interval_ms": 0,
  "secrets": []
}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `protocol` | yes | Must be `bananalyst-plugin/1`. |
| `id` | yes | 1–64 characters: lowercase letters, digits, `-`, `_`; starts with a letter or digit. Shown in provenance as `plugin:<id>`. |
| `name`, `version` | yes | Shown to the analyst and recorded in provenance. |
| `description` | no | One sentence. |
| `inputs` | yes | Entity kinds the plugin accepts (see §6). |
| `outputs` | no | Entity kinds it may return (informational). |
| `contacts_target` | yes | `true` if running it sends any traffic to infrastructure the target may control or watch. **Quiet mode blocks every plugin that declares `true`.** Declare honestly: when in doubt, `true`. |
| `contact_note` | no | Plain words on who is contacted, shown next to the lookup. |
| `network` | no | Whether it uses the network at all. `false` promises that it never does, so it also runs in a case that has a proxy. |
| `proxy` | no | `true` if it sends **everything** through the `proxy` given in the request (§4), DNS included. **A case that uses Tor or another proxy blocks every plugin that declares neither this nor `"network": false`.** |
| `run.command` | yes | A program name looked up on `PATH` (e.g. `python3`), or `./relative/path` to a program **inside the plugin folder**. Other paths are refused. |
| `run.args` | no | Arguments, as an **array**. At most 64, each at most 4096 bytes. |
| `timeout_seconds` | no | 1–600, default 60. The process is killed when it runs over. |
| `max_output_bytes` | no | 1 to 67 108 864 (64 MiB), default 16 MiB. The process is killed when stdout passes it. |
| `min_interval_ms` | no | Minimum time between two runs of this plugin (rate limit). |
| `secrets` | no | Names of API keys the plugin needs. Values are read from the macOS Keychain (or the platform credential store) and sent **in the request**, never in arguments or the environment. |
| `suggested_grade` | no | A suggested source reliability / information credibility grade for what the plugin returns, such as `"B2"`. It is shown to the analyst as *unconfirmed*; the stored grade stays F6 until the analyst sets one. |

The SHA-256 of the manifest file is recorded in the provenance of every item the plugin produces.

## 3. How the host runs a plugin

* The program and `run.args` are passed straight to the operating system as an argument array. The host never builds a shell command line and never puts input values in arguments.
* Working directory: the plugin folder.
* Environment: **cleared**, then only `PATH`, `LANG=C.UTF-8` and `BANANALYST_PLUGIN_PROTOCOL=bananalyst-plugin/1` (plus `SystemRoot` on Windows).
* stdin: exactly one request line, then closed.
* stdout: read up to `max_output_bytes`; more stops the plugin with an error.
* stderr: the first 64 KiB is kept for error messages; the rest is discarded.
* Wall-clock limit: `timeout_seconds`, after which the process is killed.
* The host runs one process per selected input today, in parallel on a thread pool. Plugins must accept `inputs` with one **or more** items.
* All plugin output is treated as untrusted: values are length-limited, kinds are checked, evidence hashes are recomputed.

## 4. Request (host → plugin, one line on stdin)

```json
{"type":"run","protocol":"bananalyst-plugin/1","run_id":"6c0f…","plugin_id":"parent-domains",
 "inputs":[{"index":0,"kind":"domain","value":"mail.pay.harborlane.example"}],
 "secrets":{"example_api_key":"…"},
 "limits":{"timeout_seconds":10,"max_output_bytes":1048576}}
```

A plugin that declares `"proxy": true` also gets `"proxy":"socks5h://127.0.0.1:9050"` when the case has a proxy (`http://`, `https://`, `socks5://` or `socks5h://`, with a user name and password if it needs them). Without that field there is no proxy. With `socks5h://` the plugin must leave host names to the proxy and never look them up itself. If it cannot reach the proxy it must fail, not connect directly.

## 5. Messages (plugin → host, one JSON object per line on stdout)

### `evidence` — raw data the results rest on

```json
{"type":"evidence","ref":"e0","title":"API response for mail.pay.harborlane.example",
 "media_type":"application/json","url":"https://api.example/…","retrieved_at":"2026-11-06T14:02:00Z",
 "http_status":200,"headers":[["content-type","application/json"]],
 "data_base64":"eyJ…","sha256":"60043f…"}
```

`data_base64` is the exact bytes received (standard Base64). `sha256` is optional; if given, the host checks it and rejects the run on a mismatch. The host stores the bytes as evidence with their SHA-256. `ref` is a name the plugin chooses so results can cite it.

### `entity` — a proposed entity

```json
{"type":"entity","kind":"domain","value":"pay.harborlane.example","label":"pay.harborlane.example",
 "properties":{"source.note":"…"},
 "links":[{"kind":"subdomain_of","direction":"incoming","to":{"input":0},"properties":{}}],
 "evidence":["e0"],"quote":"mail.pay.harborlane.example is under pay.harborlane.example"}
```

* `links[].to` is either `{"input": <index>}` (one of the request inputs) or `{"kind": "...", "value": "..."}` (an entity found by kind and value, e.g. one proposed earlier in the same output).
* `direction`: `outgoing` = from this entity to `to`; `incoming` = from `to` to this entity. Default `outgoing`.
* `kind` of a link is a free snake_case name (`subdomain_of`, `resolves_to`, `registrar_of`, `sent_funds`…).
* `quote` is the fragment of the evidence the result was read from (≤ 240 characters kept). Supply it: it is shown to the analyst and kept in provenance.

### `properties` — new properties for an existing entity

```json
{"type":"properties","target":{"input":0},"properties":{"ct.certificates":"85"},"evidence":["e0"]}
```

### `log` — a note for the analyst

```json
{"type":"log","level":"info","message":"2 parents found"}
```

### `done` — the last line

```json
{"type":"done","status":"ok"}
{"type":"done","status":"error","message":"API key rejected"}
```

An `error` status fails the run. A missing `done` keeps the results but warns that output may be incomplete. Unknown message types fail the run.

## 6. Entity kinds

`person`, `organisation`, `company_number`, `lei`, `tax_id`, `location`, `real_estate`, `email`, `phone_number`, `online_account`, `facebook_account`, `instagram_account`, `tiktok_account`, `youtube_account`, `google_account`, `x_account`, `wechat_account`, `username`, `domain`, `url`, `ip_address`, `network`, `service`, `certificate`, `iban`, `bank_account`, `swift_bic`, `bank_code`, `payment_card`, `payment_account`, `bitcoin_address`, `ethereum_address`, `tether_address`, `solana_address`, `tron_address`, `monero_address`, `crypto_address` (any other chain), `exchange_account`, `smart_contract`, `transaction`, `security`, `hash`, `cve`, `document`, `reference_number`, `event`, `vessel`, `aircraft`, `vehicle`, `other`.

Values are normalised by the host (domains, emails and hashes lower-cased; CVE IDs upper-cased; IBANs without spaces; IP addresses in canonical form; Ethereum and Bech32 addresses lower-cased).

The host also gives an item its most specific type: a `crypto_address` whose format and checksum identify its chain becomes a `bitcoin_address`, `ethereum_address`, `tron_address`, `monero_address` or `solana_address`, and a plugin that accepts `crypto_address` is offered addresses on every chain; and a `url` or `online_account` that is a profile page on Facebook, Instagram, TikTok, YouTube or X becomes that platform's account. Older plugins that send the general types keep working, and their results match items of the specific types.

## 7. What the host records

For every accepted item: `plugin:<id>`, plugin version, manifest SHA-256, run id, inputs, whether it contacted the target, the analyst who ran it, the time, the evidence ids and the SHA-256 of the raw data. The run itself (started, finished or failed, blocked by Quiet mode) is written to the hash-chained audit log.

## 8. Versioning

A future incompatible change gets a new `protocol` string (`bananalyst-plugin/2`). Hosts will keep running `/1` plugins. New optional fields may be added to messages within `/1`; plugins and hosts must ignore fields they do not know.

## Command-line tools (`bananalyst-tool/1`)

Most OSINT tools do not speak this protocol. Since Phase 2 they can be used
as they are, through a **tool manifest**: `bananalyst-tool.json` in a
sub-folder of the plugins folder (the Plugins screen writes one for you with
"Add your own tool"). Bananalyst runs the program on one input and parses
what it prints.

```json
{
  "protocol": "bananalyst-tool/1",
  "id": "subfinder",
  "name": "subfinder",
  "version": "1",
  "description": "Finds subdomains of a domain from passive sources.",
  "docs": "https://github.com/projectdiscovery/subfinder",
  "install_hint": "brew install subfinder",
  "binary": "subfinder",
  "inputs": ["domain"],
  "outputs": ["domain"],
  "contacts_target": false,
  "contact_note": "Passive: asks third-party sources, not the domain's own servers.",
  "enabled_by_default": true,
  "args": ["-d", "{input}", "-silent", "-oJ"],
  "output": {"format": "builtin", "parser": "subfinder"},
  "timeout_seconds": 600,
  "max_output_bytes": 33554432,
  "test": {"input": "example.com", "args": ["-d", "example.com", "-silent", "-oJ", "-timeout", "10"]}
}
```

* `binary` is a program name, looked up on `PATH` and in `/opt/homebrew/bin`,
  `/usr/local/bin`, `~/.local/bin` (pipx), `~/go/bin` and `~/.cargo/bin`. On
  Windows leave the ending out: `sherlock` finds `sherlock.exe`, `.cmd` or
  `.bat`, also in the folders of Python. A custom path per tool can be set in
  the Plugins screen.
* `args` is an array. `{input}` is replaced by the item's value and
  `{input_file}` by the path of the item's file (captured documents are
  written to a private temporary file). There is no shell: quotes, `;`, `|`
  and `$()` have no special meaning. Inputs starting with `-` are refused.
* `output.format` is one of:
  * `builtin` with `parser` = `sherlock`, `maigret`, `holehe`,
    `theharvester`, `subfinder`, `amass`, `httpx`, `dnstwist`, `exiftool`,
    `whois`, `dig` or `nmap`;
  * `json` or `json_lines`, with optional `field` (a key, at any depth) and
    `kind` (an entity kind; without it each value's type is detected and only
    certain values are kept);
  * `csv`, with optional `column` (header name) and `kind`;
  * `lines`, with `kind` (one value per line).
* `test.input` is a harmless sample for the Test button; `test.args`
  replaces `args` for the test run when needed.
* `offline` and `proxy` say what the tool may do in a case that uses Tor or
  another proxy (see below). Without them it is blocked there.
* Nothing is installed unless the analyst presses Install (see below). `install_hint` is shown with a Copy button.

Each run gets its own empty working folder (deleted afterwards), a cleared
environment (only `PATH`, `HOME`, `LANG`, `TMPDIR`, `PYTHONUTF8` and
`NO_COLOR`; on Windows `TEMP` and `TMP` too, and `USERPROFILE`, `APPDATA`,
`LOCALAPPDATA`, `SystemRoot`, `PATHEXT` and `PROCESSOR_ARCHITECTURE` in place of
`HOME`), the timeout and the output limit. Output lines stream into the Run log
panel.
The full output is kept as evidence; results are plugin-provenance items
(`Method::Plugin`, with the manifest's SHA-256), unreviewed, linked to the
input. Username searches give **possible accounts** with their profile URL,
marked unconfirmed. Saved output files can be imported later with
Import > From tool output, using the same parser.


### Cases that use Tor or another proxy (`offline`, `proxy`)

A tool makes its own connections, so Bananalyst cannot see whether they go
through the case's proxy. In a case that has one, a tool only runs when its
manifest says one of these:

```json
"offline": true
"proxy": {"args": ["--proxy", "{proxy}"], "env": true}
```

`offline` promises that the program never uses the network. `proxy.args` are
put in front of the tool's other arguments, with `{proxy}` replaced by the
address, and `proxy.env` also sets `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`
(some tools use their option for one part of their work and these variables for
another). Before you add this to a manifest, watch the tool's connections (for
example with `strace -f -e trace=connect`) and check that all of them go to the
proxy, DNS queries and update checks included. A proxy address with a user name
and password is never given to a tool, because every program on the computer can
read another one's arguments; use a local proxy without a password.

Of the tools shipped with Bananalyst, Sherlock, Maigret and yt-dlp can use the
proxy and ExifTool needs no network. The others are blocked in such a case.

### Installing (`install`) and identity checks (`verify`)

A tool manifest may say how Bananalyst installs it when the analyst presses
Install, and how to check that the program found is really this tool:

```json
"install": {"method": "python", "package": "sherlock-project"},
"verify": {"args": ["-version"], "expect": ["projectdiscovery", "Current Version"]}
```

`method` is `python` (`package` is any pip requirement, installed into the
tool's own virtual environment with all its dependencies), `brew` (`formula`),
`go` (`module`, e.g. `github.com/owner/tool/cmd/tool@latest`), `git` (`url`
of a GitHub repository) or `system` (part of macOS). Programs installed this
way live in the app folder's `tools/<id>/` and are used before copies on
PATH; they are also linked into `~/.local/bin` (not on Windows, where `brew`
and `system` tools have to be installed by hand). A program that fails
`verify` (none of the `expect` strings appear in its output) is skipped.

### Different arguments per input type (`args_by_kind`)

```json
"inputs": ["username", "email", "phone_number"],
"args": ["user", "{input}"],
"args_by_kind": {
  "email": ["email", "{input}", "--no-color"],
  "phone_number": ["phone", "{input}", "--no-color"],
  "username": ["user", "{input}", "--no-color"]
},
"output": {"format": "text", "ignore": ["https://osint.ngo/"]}
```

`args` is used for any input type not listed. The `text` output format takes every
certain indicator from free text (minus `ignore`); a link containing the searched value
becomes a possible account. Tools installed from GitHub are inspected (their `--help`,
the help of each sub-command, the README and the labels their source prints) to fill
these in, and "Inspect and update" does the same for a saved tool.

### Output fields (`fields` in `text` output)

```json
"output": {"format": "text", "fields": {
  "hostnames": "domain", "organization": "organisation", "ports": "service",
  "vulnerabilities": "cve", "city": "property", "country": "property"
}}
```

Each key is a label the tool prints as `Label:  value` (lower case, no colon). An item
type code makes items of that type linked to the searched item (lists split on `;`, `,`
and spaces, except organisations, people and places); `property` keeps the value on the
searched item. A field of type `service` reads the `22/tcp product (version)` lines under
it as open ports, and their `|-- Label: value` lines as the port's properties.

### API keys (`key`)

```json
"key": {"label": "Shodan API key", "setup_args": ["init", "{key}"], "url": "https://account.shodan.io"}
```

Give one of `env` (an environment variable set on every run, e.g. `"VT_API_KEY"`),
`args` (added to every run, e.g. `["--api-key", "{key}"]`) or `setup_args` (run once when
the analyst saves the key; the tool keeps it in its own settings). The key itself is kept
in the macOS Keychain under `tool:<id>`, never in the manifest, the case or the evidence,
and is shown as `••••` wherever a command or its output is logged.
