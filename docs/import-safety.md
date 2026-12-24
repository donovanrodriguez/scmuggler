# Import safety

This page describes what an import plan never contains, when a plan fails
as a whole, how an apply runs and ends, and what an apply does not protect
against.

The plan is computed from a comparison of the live tenant with the snapshot,
and `--apply` sends exactly the plan it printed.

The plan never contains these, and prints one line that starts with `?` for
each:

- anything `diff` would mark as not compared, so missing data never becomes a
  delete or a create
- a folder that only the tenant has, which is never emptied or deleted, and
  a folder that only the snapshot has when the plan cannot create it
- an object without a name
- a snippet marker in a rulebase. It is never written or moved; it follows
  the attachment of its snippet
- a difference in a predefined or read-only snippet, or in any snippet when
  the import did not read the snippet definitions, which gets one line per
  snippet and collection
- a difference that shows only in the copy a folder lists of a snippet's
  object, while the snippet itself shows none for that object
- the objects of a snippet that one side has attached to a folder and the
  tenant will not have attached after the plan, or the reverse, which get
  one line per folder and snippet
- the delete of a folder, a snippet, or a label, and a change to a default
  folder
- a move in a rulebase the API has no move request for (NAT, policy-based
  forwarding, DoS protection, SD-WAN, network packet broker). The order is
  reached there by deleting rules and creating them again, which the plan
  shows as a delete and a create per rule and counts in a `note:` line
- a rule that the snapshot holds without its content, which is the field
  named under [`export`](commands.md#export) (`action` for a security rule; a snapshot from
  before snippet rules were exported holds the markers this way). Writing it
  would replace the tenant's rule with an empty one

- for a snapshot made with `convert`, an object that the tenant already
  lists in the target folder under the same name from a folder above or a
  snippet. One line per folder and collection counts the ones with the same
  content, another the ones with other content, which `--override-inherited`
  creates (each then overrides the tenant's object in its folder), and a
  third the ones whose name the tenant holds there in the other collection
  of a pair that shares names, which are never created
- a converted object that names one of the last two kinds, which would use
  the tenant's object, and what names such an object in turn, each with its
  own line

An object that several folders inherit is planned once, in the folder that
defines it.

The plan fails as a whole, and prints nothing on stdout, when a delete would
leave another object in the tenant referring to the deleted one, or when an
update, delete, or move has no usable id. The error lists every such case.
The reference check follows the members of address groups and service groups,
the addresses, services, zones, and profiles that the rules of every rulebase
name (the decryption profile of a decryption rule, the DoS protection
profile of a DoS protection rule, the authentication profile or sequence an
authentication rule enforces, and the URL categories and applications a web
security rule allows or blocks, for example), the interfaces that zones,
routers, tunnels, subinterfaces, DHCP and DNS proxy settings, and service
routes name, and `tag` on any object. A delete of an interface that a zone
or a router still names therefore fails the plan. The
objects and rules of a snippet count for the folder the snippet is attached
to and for every folder below it, so a delete of an object that one of them
names is refused too. A value that starts with `$` counts as a reference to
the variable of that name.

When the plan deletes an object and part of the tenant could not be checked
for references (a folder the API refuses, a snippet the API did not list, or
a rule of a folder or of a snippet that came back without its content), the
plan says so in a `?` line and keeps the delete. Read those lines before you confirm.

An apply works like this:

- The plan is printed before the question and before the first write
  request, in the form the dry run prints: the short form, or with `-v` the
  full form with the body of every create. Both name every operation. If the
  plan cannot be written to stdout, nothing is sent.
- Each operation is sent once. A write is never repeated after a server error
  or a network error. The one repeat is after HTTP 401, with a fresh token.
- One line per operation (`N/M  <operation> ...`) is printed before its
  request and ends with `done` after it, so the output of a run that is
  interrupted ends with the operation whose outcome is unknown. With `-v`
  these are a `sending <operation> (N of M)` line and an `applied
  <operation>` line.
- The closing report has a table of the operations that were applied, by
  folder and collection (created, updated, moved, deleted), also when the
  run stopped part way. It counts operations: an object that is created in
  two steps counts as one create and one update.
- The first failure stops the run. The report names the failed operation as
  `FAILED` (not applied), `UNKNOWN` (a server error or a lost connection, so
  check the tenant), or `UNREAD` (applied, but the answer could not be read),
  then gives the counts and one `not sent:` line per remaining operation.
- Nothing is rolled back. Run the import again and it plans what is left.
- `--apply-plan` sends a plan that a dry run saved with `--plan-out`, as it
  was printed then and without reading the tenant again. It is refused for
  another tenant and after 24 hours. See
  [Saved plans](commands.md#saved-plans).
- An object that a plan creates in two steps (a router that names another
  router of the same plan) lacks some entries between its create and the
  update that adds them. When a run stops there, the report names the
  object and what it lacks.
- scmuggler never pushes config. The changes are candidate config until you
  review and push them in SCM.
- AI Security changes are the exception: that API has no candidate config,
  so a topic or profile is changed as soon as its operation is applied. The
  plan says so in a `note:` line when it holds such an operation.
- Whether a change to a folder definition, a snippet definition, or a label
  is candidate config was never verified. Such a change may already be in
  effect when it is applied, and it is not known whether it needs a push.
  The plan, the confirmation question, and the closing report say so.

An import of a snapshot that `convert` wrote only creates, as described under
[`convert`](commands.md#convert): no delete, no update, and no move of a rule the tenant already
has. The objects the tenant holds and the converted snapshot lacks get one
`?` line per folder and collection, and an object it holds under a converted
name with other content gets one `?` line of its own.

What an apply does not protect against:

- The tenant is read once, before the plan is printed. A change someone else
  makes while the question waits is not seen, and an update overwrites it.
- A `y` typed before the question appears is taken as the answer.
- A run that is killed prints no report.
