---
orphan: true
---

# Comment preservation in XML signatures: coverage by reference and canonicalization

This document explains exactly which bytes a SignXML signature covers, so that an archive or
display layer can render an XML document together with its comments **without presenting
unauthenticated material as signed**. Every statement below was verified against the
implementation in this repository (SignXML 5.x) and against running sign/verify probes; the
relevant code locations are cited throughout.

## TL;DR for archive display

1. **For ordinary same-document references — an empty `Reference/@URI=""` or a fragment
   `Reference/@URI="#id"` — XML comments are never part of the digest, regardless of the
   canonicalization method named in the signature, including every `#WithComments` variant.**
   SignXML removes comments from the referenced node-set *before* any transform runs, on both
   signing and verification.
2. Therefore, any comment inside a referenced element **may be added, rewritten, or deleted
   after signing without invalidating the signature** — as long as no non-comment byte is
   changed in the process. In particular, a comment's **tail text is ordinary element text and
   is authenticated**; deleting a comment carelessly can delete that text and then the
   signature *does* fail.
3. **Comments are only authenticated in two narrow places:**
   - data fetched through an external reference resolved by `uri_resolver`, when the reference
     transform is a `#WithComments` canonicalization method; and
   - comments placed **inside `SignedInfo`**, when the signature's own
     `CanonicalizationMethod` is a `#WithComments` method (because the signature value is
     computed over canonicalized `SignedInfo`).
4. Comments outside the referenced subtree, and comments elsewhere inside the `Signature`
   element (e.g. next to `SignatureValue` or `KeyInfo`), are not covered by any digest or by
   the signature value.
5. A display system should render comments in a visually distinct, explicitly untrusted style,
   and should derive any "signed content" view exclusively from
   `XMLVerifier.verify(...).signed_xml` / `signed_data`, which never contains comments for
   same-document references.

## Background: the two layers of coverage

An XML signature protects data at two distinct layers. Both must be understood to reason about
comments.

### Layer 1 — each `Reference` digest

For every `Reference`, the signer dereferences the URI to obtain a node-set, applies the listed
`Transform`s (the enveloped-signature transform and a canonicalization transform), and hashes
the resulting octet stream into `DigestValue`. The verifier repeats the pipeline and compares
the hash (`signxml/verifier.py:722` `_verify_reference`).

The reference URI determines the *node-set* that enters this pipeline; the transforms (notably
the canonicalization method) determine how that node-set is serialized.

### Layer 2 — the signature value over `SignedInfo`

The `SignatureValue` is computed over the canonicalized `SignedInfo` element, which contains
the reference `DigestValue`s together with the algorithm identifiers
(`signxml/signer.py:297`). This binds the digests and the algorithm choices to the signing key,
but it does not by itself authenticate the referenced document content beyond the digests.

## How SignXML resolves a reference

Reference resolution lives in `XMLSignatureProcessor._resolve_reference`
(`signxml/processor.py:164`):

| `Reference/@URI` form | Resolved node-set | SignXML support |
| --- | --- | --- |
| missing (`None`) | — | Rejected: `References without URIs are not supported` |
| `""` (empty string) | the **entire document root** | Supported |
| `"#id"` (fragment) | the unique element carrying `Id`/`ID`/`id`/`xml:id="id"` | Supported; ambiguous matches are rejected |
| `"#xpointer(...)"` | — | Rejected: `XPointer references are not supported` |
| any other URI (external) | result of the caller-supplied `uri_resolver` | Verification only; signing has no resolver hook |

The id lookup tries the attributes in `XMLSignatureProcessor.id_attributes`
(`signxml/processor.py:106`, default `("Id", "ID", "id", "xml:id")`) and raises if the
fragment cannot be resolved or matches more than one node.

The three coverage classes asked about — empty reference, fragment id, and canonicalized text —
map onto this table as follows:

- **Empty reference (`URI=""`)**: the node-set is the whole document, so every element and text
  node is in scope (subject to the enveloped transform removing the signature itself), but
  comments are still stripped before transforms (see below).
- **Fragment id reference (`URI="#id"`)**: the node-set is one subtree. Everything outside that
  subtree — including comments — is simply not part of the reference and cannot affect its
  digest.
- **"Canonicalized whole text"**: there is no separate reference type for this; after
  dereferencing, the node-set is serialized by a canonicalization method to produce the bytes
  that are hashed. The canonicalization method decides namespace handling, attribute ordering,
  and — nominally — whether comments survive serialization.

## Canonicalization methods and comments

`CanonicalizationMethod` (`signxml/algorithms.py:149`) exposes six algorithms:

| Enum member | Algorithm identifier | Comments in c14n output? |
| --- | --- | --- |
| `CANONICAL_XML_1_0` | `…/REC-xml-c14n-20010315` | No |
| `CANONICAL_XML_1_0_WITH_COMMENTS` | `…/REC-xml-c14n-20010315#WithComments` | Yes |
| `CANONICAL_XML_1_1` | `…/2006/12/xml-c14n11` | No |
| `CANONICAL_XML_1_1_WITH_COMMENTS` | `…/2006/12/xml-c14n11#WithComments` | Yes |
| `EXCLUSIVE_XML_CANONICALIZATION_1_0` | `…/2001/10/xml-exc-c14n#` | No |
| `EXCLUSIVE_XML_CANONICALIZATION_1_0_WITH_COMMENTS` | `…/2001/10/xml-exc-c14n#WithComments` | Yes |

The signer defaults to `CANONICAL_XML_1_1` (`signxml/signer.py:109`); the verifier falls back to
the same default when a reference's `Transforms` omits an explicit c14n transform
(`SignatureConfiguration.default_reference_c14n_method`, `signxml/verifier.py:101`).

`_c14n` (`signxml/processor.py:131`) maps an identifier ending in `#WithComments` to lxml's
`with_comments=True`, and an identifier in the exclusive namespace to `exclusive=True`. On paper,
then, choosing a `#WithComments` method should put comments into the hashed bytes. **For
same-document references that never happens in SignXML**, because comments are removed before
canonicalization.

## The decisive rule: same-document references omit comments before transforms

XMLDSig section 4.4.3.3 requires that same-document dereferencing produce a node-set with
comments omitted. SignXML implements this explicitly on both sides.

### Signing side

In `XMLSigner._build_sig` (`signxml/signer.py:524`):

```python
if (reference.URI == "" or reference.URI.startswith("#")) and list(payload.iter(Comment)):
    payload = deepcopy(payload)
    strip_tags(payload, Comment)
payload_c14n = self._c14n(payload, algorithm=reference.c14n_method, ...)
```

A deep copy is taken so the caller's original tree is untouched, then every comment is stripped
from the copy before canonicalization. The choice of `c14n_algorithm` — including any
`#WithComments` value — is irrelevant to the result because there are no comment nodes left to
serialize.

### Verification side

In `XMLVerifier._verify_reference` (`signxml/verifier.py:739`), with the spec cited inline:

```python
if reference.get("URI") == "" or reference.get("URI").startswith("#"):
    # XMLDSig 4.4.3.3: same-document references omit comments before applying transforms.
    etree.strip_tags(payload, etree.Comment)
```

The strip runs before `_apply_transforms`, so the verifier's recomputed digest is computed over
comment-free bytes even if the signature advertises a `#WithComments` transform. This is why
signatures produced by other libraries (the test fixtures `test/empty-uri-comments.xml` and
`test/short-id-comments.xml`, generated with xmlsec and explicitly using
`xml-exc-c14n#WithComments`) verify in SignXML while their comments remain unsigned.

### What `strip_tags` actually removes — and what it preserves

`lxml.etree.strip_tags` removes the matched element/comment nodes but **merges each removed
node's tail text back into its former position**. A comment in lxml is a node with an optional
`.tail`: the text that follows the comment up to the next markup. That tail is ordinary
character data, not part of the comment.

Given

```xml
<data Id="p">before<!--comment-->after</data>
```

the signed, canonicalized bytes are:

```
<data Id="p">beforeafter</data>
```

Observed consequences (each confirmed by running sign/verify probes against this repository):

| Mutation of the signed document | Effect on verification |
| --- | --- |
| Rewrite `<!--comment-->` to any other text | **Passes** — the comment node was never in the digest |
| Remove the comment but keep the surrounding text (`beforeafter` intact) | **Passes** — same canonicalized bytes |
| Remove the comment with an editor that also drops its tail (`before` only) | **Fails** with `InvalidDigest` — authenticated text was lost |
| Remove a comment that has no tail (e.g. a trailing `<!--end-->`) | **Passes** — no authenticated character data was attached |
| Change any element text, attribute, or element structure | **Fails** with `InvalidDigest` |
| Nested comment `<child>x<!--c-->y</child>` | Digested as `<child>xy</child>`; same tail rule applies |

The archive implication is subtle but important: a comment can be displayed, hidden, or
reworded freely, but a comment must not be treated as a license to remove the text around it.
When normalizing a document for display or re-archiving, use comment-stripping semantics
(`strip_tags`, which preserves tails) rather than node deletion semantics (`parent.remove`,
which drops the tail), or re-verify afterwards.

## Coverage matrix by reference type and canonicalization

The matrix below summarizes what is authenticated. "Element/attribute/text" means the node-set
reached through the URI minus the enveloped signature; "comment tail" is the character data
following a comment; "comment node" is the `<!-- … -->` markup itself.

| Reference | Node-set in scope | C14n method | Element / attr / text | Comment tail text | Comment node |
| --- | --- | --- | --- | --- | --- |
| `URI=""` | whole document | any, incl. `#WithComments` | Signed | Signed | **Not signed** |
| `URI="#id"` | one subtree | any, incl. `#WithComments` | Signed | Signed | **Not signed** |
| external URI via `uri_resolver` | resolver output | non-`WithComments` | Signed | Signed | **Not signed** |
| external URI via `uri_resolver` | resolver output | `#WithComments` | Signed | Signed | **Signed** |
| `#xpointer(...)` | — | — | Rejected at parse time | — | — |
| missing URI | — | — | Rejected at parse time | — | — |

Rows that never change across the six c14n methods do so because of the explicit pre-transform
comment stripping; the external row differs because only same-document references are stripped
(`signxml/verifier.py:739` and `signxml/signer.py:524` both key off `URI == ""` or
`URI.startswith("#")`).

### External references are the one place comments can be signed

When a reference URI is neither empty nor fragment-based, SignXML calls the configured
`uri_resolver` and does **not** strip comments from the returned data
(`signxml/verifier.py:736`). An end-to-end probe (HMAC-signed `SignedInfo`, resolver returning an
external XML document) showed:

- with `CANONICAL_XML_1_1`, the digested bytes were
  `<ext …>hello<child>v</child></ext>` and rewriting the external comment still verified;
- with `CANONICAL_XML_1_1_WITH_COMMENTS`, the digested bytes contained
  `<!--a comment that could carry injected text-->` and rewriting that comment raised
  `InvalidDigest`.

Archivists handling documents with external references must therefore read the reference's
`Transform/@Algorithm` before deciding whether a comment in the resolved data is authenticated.

### Processing instructions are not comments

Unlike comments, processing instructions (`<?target data?>`) are retained by all six
canonicalization methods and are therefore authenticated whenever they fall inside a referenced
node-set. A probe with c14n 1.1 (no comments) digested
`<data>text<?mypi target?>tail</data>` verbatim. Do not lump PIs together with comments when
classifying untrusted markup.

## The enveloped-signature transform and the empty node-set

For enveloped signatures the first reference transform is the enveloped-signature transform
(`http://www.w3.org/2000/09/xmldsig#enveloped-signature`, added in
`signxml/signer.py:475`). On verification, `_apply_transforms` removes the containing
`ds:Signature` element from the node-set before canonicalization (`signxml/verifier.py:305`),
and `_remove_sig` preserves the signature node's tail text (`signxml/util/__init__.py:304`).

Two edge cases worth knowing when displaying enveloped documents:

- If a reference resolves to the signature element itself, the enveloped transform yields an
  **empty node-set** and the digest is taken over an empty octet stream
  (`payload = None` → `return b""`, `signxml/verifier.py:307` and `:326`). Such a reference
  authenticates nothing about document content.
- A comment sitting *inside* the `ds:Signature` element is removed together with the signature
  subtree by the enveloped transform and, in any case, was already stripped by the
  same-document rule. It is never authenticated by the reference digest.

## Comments inside the signature structure itself

The signature value covers canonicalized `SignedInfo` only; the rest of the `Signature`
element is not canonicalized for signing. Probe results with HMAC signatures:

| Location of an inserted comment | Signature `CanonicalizationMethod` | Verification after inserting/rewriting the comment |
| --- | --- | --- |
| inside `SignedInfo` | non-`WithComments` (e.g. c14n 1.1) | **Passes** — comments omitted when `SignedInfo` is canonicalized |
| inside `SignedInfo` | `#WithComments` | **Fails** with `InvalidSignature` — the comment changes canonicalized `SignedInfo` |
| directly under `ds:Signature`, outside `SignedInfo` | either | **Passes** — outside the signed octet stream |

Practical note: SignXML never emits comments into `SignedInfo` itself, so under normal use the
signature value does not authenticate comments. A signature that uses a `#WithComments`
`CanonicalizationMethod` would authenticate comments added to `SignedInfo` by some other
toolchain; verifiers re-canonicalize with the declared algorithm and will detect tampering in
that case.

## Recommendations for archive and display software

1. **Trust only the verification output.** Treat anything not reachable through
   `VerifyResult.signed_xml` / `signed_data` as unauthenticated. For same-document references
   these values are rebuilt from the canonicalized, comment-free bytes
   (`signxml/verifier.py:753`), and the round-trip through parsing also prevents split text
   nodes from reintroducing comment positions.
2. **Render comments as annotations, not content.** Use a distinct visual treatment (muted
   color, border, an "unsigned comment" label) and never include comments inside a quotation or
   transcript presented as the signed record.
3. **Never infer trust from the `#WithComments` identifier alone.** For same-document
   references SignXML strips comments first, so the identifier describes an algorithm that
   receives no comment nodes. Only external references actually exercise comment-preserving
   canonicalization.
4. **Preserve tails when removing comments.** If the archive pipeline strips comments (for
   example to produce a canonical "signed view"), use `etree.strip_tags(tree, etree.Comment)`
   semantics so adjacent text is merged and retained; then re-verify. Deleting comment nodes
   without reattaching their tails will turn a valid signature invalid.
5. **Check reference URIs and transforms when classifying a document.** Enumerate
   `SignedInfo/Reference` elements: a non-empty, non-fragment URI means an external reference,
   and a `#WithComments` transform on it means its comments *are* authenticated. Reject or
   quarantine documents containing `#xpointer` references or reference-less signatures, which
   SignXML does not accept.
6. **Treat processing instructions and the signature structure separately.** PIs inside a
   referenced subtree are authenticated; comments inside `SignedInfo` are authenticated only
   under a `#WithComments` signature canonicalization method; comments elsewhere in
   `ds:Signature` are never authenticated.
7. **Retain the original bytes alongside any normalized view.** Keeping the unmodified
   submission guarantees that any future re-verification, including with a different
   implementation that follows a different comment policy, operates on exactly what was
   received.

## Code reference index

| Behavior | Location |
| --- | --- |
| Reference URI resolution and supported forms | `signxml/processor.py:164` (`_resolve_reference`) |
| Pre-transform comment stripping on signing | `signxml/signer.py:524` |
| Pre-transform comment stripping on verification | `signxml/verifier.py:739` |
| Canonicalization dispatch (exclusive / with-comments flags) | `signxml/processor.py:131` (`_c14n`) |
| Supported canonicalization identifiers | `signxml/algorithms.py:149` (`CanonicalizationMethod`) |
| Transform pipeline, enveloped transform, empty node-set | `signxml/verifier.py:272` (`_apply_transforms`) |
| Signature subtree removal with tail preservation | `signxml/util/__init__.py:304` (`_remove_sig`) |
| Comment-free, round-tripped verification result | `signxml/verifier.py:753` |
| Interop fixtures signed with `#WithComments` over comment-bearing data | `test/empty-uri-comments.xml`, `test/short-id-comments.xml` |
| Regression tests for comment behavior | `test/test.py` `test_same_document_comments`, `test_signing_same_document_comments`, `test_reference_transform_isolation`, `test_transform_order_and_xml_parsing` |
