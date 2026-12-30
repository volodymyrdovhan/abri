# ADR: Escape Each Report Format For Its Own Context

## Date

2026-11-02

## Status

Accepted

## Context

Abri renders one scan three ways: the terminal, an HTML page and JSON. Everything it inspects is
untrusted, and the same hostile string (an escape sequence, a bidirectional mark, a tag character,
`</script>`) is dangerous in a different way in each: it can rewrite a terminal, run in a browser
or spoof text for a person reading a diff or a script's output. A single escaping function cannot
suit all three, and stripping the characters would hide evidence of an attack.

## Decision

- **Terminal and HTML text** use the visible escapes of `report.Escape`: every control, invisible
  and bidirectional character, and every invalid UTF-8 byte, becomes readable text, and a backslash
  is doubled so an escape cannot be forged. The HTML view model passes every inspected string
  through `Escape` first, and `html/template` then escapes it again for the context it lands in.
- **HTML is one file, with no script and no external resource.** The Content-Security-Policy in a
  meta tag is `default-src 'none'` with the stylesheet allowed by its SHA-256. The template source
  is assembled once from the embedded template and stylesheet, so the policy hash is computed from
  the stylesheet that ships and cannot drift. Links go only to same-document fragments and to the
  documentation URLs the rule pack cites (checked as `https` when the pack loads). `text/template`
  and the `html/template` types that skip escaping (`HTML`, `HTMLAttr`, `URL`, `JS`, `JSStr`, `CSS`,
  `Srcset`) are refused in `internal/report` by `depguard` and `forbidigo`, and `make lint-guards`
  plants both.
- **JSON keeps each value as the file held it.** After `encoding/json` has encoded the document,
  every remaining hidden character (the delete character, the C1 controls, the invisible and
  bidirectional characters, the tag characters) is rewritten as a numeric `\u` escape, a surrogate
  pair beyond the basic plane. This is safe because such a character can only occur inside a string.
  A script that decodes a string gets the original characters and must escape them for its own
  output; the raw bytes of the file hold none.
- The levels of explanation in HTML are a native radio group switched by CSS, and all three print.
  No script is needed for any behaviour of the page.

## Consequences

- A hostile name is visible as text in the terminal and the HTML, and invisible nowhere in the raw
  bytes of any output. A byte-level test over every fixture checks each format.
- A consumer of the JSON must treat decoded strings as untrusted, as before; the escapes only keep
  the raw file inert.
- A new HTML feature that needs script, a font or an image has to change the policy and this
  decision. The cost is a plainer page.
- Changing the stylesheet needs no manual hash update: the policy hash is computed from it, and a
  test fails if the two ever disagree.
