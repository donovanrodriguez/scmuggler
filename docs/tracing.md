# Request tracing

This page describes the `-vv`, `-vvv`, `-vvvv`, and `--trace-file` flags, what
a trace line holds at each level, what no level writes, and what to check
before you share a trace. A single `-v` is no trace: it makes `diff` print
its `?` and `=` lines, `import` print its full plan, progress, and report, and
`convert` list the parts it did not convert.

When a command fails against an API, a trace of its HTTP requests shows what
was asked and what came back. Every command takes `-v`, and the trace starts
with the second `v`: `-vv`, `-vvv`, and `-vvvv` are its three levels. The
trace goes to stderr, one JSON object per line, each behind `trace: ` so that it can be told from the progress lines:

```bash
scmuggler export --tenant lab --out ./snapshot -vv
scmuggler export --tenant lab --out ./snapshot -vvv 2> trace.txt
grep -o 'trace: {.*' trace.txt
```

A progress line such as `exporting Shared/tags ... 12` is written in two
steps, and a trace line can land between them, so on stderr a trace line
does not always start its line. `grep -o` as above finds it anyway, and a
trace file avoids the mix.

| Flag | What a line holds |
|---|---|
| `-vv` | A sequence number, the milliseconds since the start and the milliseconds the request took, the method, the URL with its query, the status or the network error, and `retry`, which is true for a request that repeats the one before it after a failure. For a status of 400 or above also `error_text`, the answer's text |
| `-vvv` | The same, and the names of the request headers, the response headers `content-type`, `content-length`, and `retry-after`, whether the answer had an `etag`, and the shape of the request and response bodies: key names, JSON types, and array lengths with the shape of the first member, such as `{data: [15: {id: string, name: string}], total: number}` |
| `-vvvv` | The same, with the bodies in full where `-vvv` has their shape |

A line of `-vv` and the same request with `-vvv`:

```
trace: {"seq":7,"ms":2140,"took_ms":183,"method":"GET","url":"https://api.strata.paloaltonetworks.com/config/objects/v1/tags?folder=Shared&limit=200&offset=0","status":200,"retry":false}
trace: {"seq":7,"ms":2140,"took_ms":183,"method":"GET","url":"https://api.strata.paloaltonetworks.com/config/objects/v1/tags?folder=Shared&limit=200&offset=0","status":200,"retry":false,"request_headers":["Authorization"],"response_headers":{"content-type":"application/json"},"etag":false,"response_shape":"{data: [2: {color: string, folder: string, id: string, name: string}], limit: number, offset: number, total: number}"}
```

A full export sends thousands of requests, so the trace can go to a file with
`--trace-file`, which needs `-vv`. The file is created or emptied before the
first request, with mode 600. A symbolic link at that path is refused, and
on Linux, macOS, and the BSDs the file is opened in a way that never follows
a link, so a link that appears between the check and the open is refused
too. A path that is no regular file, a file with more than one hard link,
and a file of another user (whose mode scmuggler cannot set) are refused
before anything in them is emptied:

```bash
scmuggler export --tenant lab --out ./snapshot -vvv --trace-file ./trace.jsonl
scmuggler import --tenant lab --from ./snapshot -vvvv --trace-file ./trace.jsonl
```

A line in the file has no `trace: ` in front. A trace that cannot be written
ends with one warning, and the command goes on.

What no level writes:

- a token, or the value of an `Authorization` header. Only the names of the
  request headers are written, with the values of `Content-Type` and of the
  region header.
- anything of the token request but its method, host and path, and status.
- a credential the request carried. When a server echoes the access token
  or the Basic credential of the token request in its answer, the trace
  writes `<hidden>` in its place, in `error_text` at every level and in the
  body of `-vvvv`, also when the answer spells it escaped in JSON (`\/`, a
  `\u` escape) or percent-encoded. When the answer still holds a credential
  after up to three rounds of decoding (percent escapes, HTML character
  references such as `&gt;`, `&sol;`, and `&#x2F;`, also with any number
  of leading zeros, and JSON `\u` and `\/` escapes),
  compared in any letter case, the whole text is replaced by
  `<server answer hidden: it echoed a credential>`. The error messages of
  scmuggler do the same with every token of the run, the client secret,
  and the Basic credential.

`convert` and a `diff` of two directories send no request, so the trace
writes nothing there. A `-v` still lists more: `convert -v` is
`convert --verbose`, and `diff -v` prints the `?` and `=` lines.

## Sharing a trace

A trace of `-vv` or `-vvv` is made to be handed to someone else. It holds no
config value, but it does hold names:

- URLs carry folder and snippet names in their query, and the server's ids
  in their path.
- The body shapes of `-vvv` hold key names. In a few places of the API a key
  is a name the tenant chose.
- `error_text` is the text of an error answer, cut to 2,000 characters. Every
  run of eight or more digits, every UUID, and every email address in it is
  replaced by `<digits>`, `<uuid>`, or `<email>`, because servers put tenant
  ids into error texts. A name in such a text stays. An error answer that is
  JSON first loses everything `-vvvv` hides (below), at every level, because
  a server can echo the object it refused.

Read the file once before you send it. To share a failure, run the failing
command again with `-vvv --trace-file <FILE>` and send that file.

A trace of `-vvvv` holds tenant config, and scmuggler prints one warning that
says so. These values are replaced by `<hidden>`:

- Every value at a place scmuggler knows as a secret, the places a
  snapshot holds a stored secret or `<secret not exported>` at, and every
  text in the stored form of a secret wherever a server echoes it. The request URL says which
  collection a body belongs to. For a URL scmuggler does not know, the
  secret places of every collection are hidden.
- The value under every key whose name contains `secret`, `password`,
  `passphrase`, `token`, `key`, `psk`, `community`, `credential`, `serial`,
  `pin`, or `authorization`, in any letter case, at any depth.
- Every URL that holds a user name or password (`https://user:pw@host/`,
  also without a scheme, as in `//user:pw@host` and `user:pw@host/path`)
  or a query, fragment, or path parameter named like a credential (the
  rule of [Tenant-level config](tenant-level.md), the same URLs a snapshot
  hides). A text without a scheme and without a leading `//` counts only
  when the part before its `@` holds a `:`, so an email address or an
  account name such as `jdoe@corp.example` stays as it is.
- Every value under a `device` key that is not `null`, empty, or `false`,
  whatever its shape (a text, a list, an object), because it holds the
  serial number of a firewall, and the name of a firewall in the folders
  listing.

Control characters and text direction characters in a body are written as
`\u{..}`, as everywhere else in scmuggler's output. A secret under a key
name that is not in the list, in a place scmuggler does not know as a
secret, is still written out. Use `-vvvv` for your own debugging, and review
the output line by line before it leaves your machine.
