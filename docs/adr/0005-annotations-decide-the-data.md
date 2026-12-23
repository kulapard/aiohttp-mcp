---
status: accepted
---

# Annotations decide the data, the served version only its packaging

What a function receives and what a client gets follow from the function's annotations, through its **contract** (GLOSSARY.md), and are the same at every served version. The version decides only how the result is packaged: whether `outputSchema` and `structuredContent` are sent, which fields the MCP objects around the data have, and what replaces a content block the version does not have.

A function therefore returns the public classes, the same ones at every version. `MCPServer` converts what it returned to the classes of the served version (`protocol/versions/`), which have the fields of that version's schema and no others, so a field the version does not define is removed (#257). The contents of `inputSchema`, `outputSchema`, `structuredContent` and `_meta` belong to the application and stay as they are.

The versions differ in what they let a server publish. 2025-03-26 has neither field, 2025-06-18 and 2025-11-25 allow only a schema with `type: "object"` at the root and an object in `structuredContent`, and 2026-07-28 allows any (`outputSchema` and `structuredContent` in `schema.ts` of each version). Until 1.0.0rc5 the library checked a result against its schema only where it could publish that schema (#92, #101). So `-> Public | None` returning a subclass of `Public` sent the subclass's own fields to every client before 2026-07-28 and only `Public`'s to the others, and a value that did not match its annotation was a tool error at one version and text at another (#251).

Now a function with an output schema has its result validated and serialized by that schema at every version, and data is one text block with its JSON. pydantic builds the schemas, validates, converts and serializes. The library tells it only what it cannot know: which return types are content blocks or, in a prompt, messages, which go out as they are.

## Considered Options

- **Keep legacy results as they were** (#92, #101: "Legacy versions do not change", one text block per item of a list). Rejected: the served version then decides which fields leave the server. One block per item came from FastMCP; the specification does not ask for it.
- **Wrap non-object results as `{"result": ...}` to publish a schema at 2025-06-18 and 2025-11-25**, as FastMCP does. Rejected in #92 and still: the same tool would describe two different values.
- **One set of classes with the differences of each version on top**, by inheritance. Rejected in #257: a version's classes are then read across several files, and a change to one version reaches the later ones. Each version has a full set, which a test compares with the official `schema.json`.
- **Send fields a version does not define**, since a client may ignore them. Rejected in #257: what reaches a client is then no version of the protocol, and nothing says that a client ignores them.
- **Find content blocks in a JSON Schema that marks them** (a `GenerateJsonSchema` subclass), instead of reading the annotation and then pydantic's core schema. Rejected after the review of PR #253: a list, a tuple and a set are all arrays there, and a type's own JSON Schema replaces the mark. `list[tuple[Public, TextContent]]` was taken for content, lost its schema and sent undeclared fields.

## Consequences

- A client at a legacy version gets different text from some tools: `["a","b"]` in one block instead of two blocks, `null` instead of `None`, `"hi"` with quotes from `-> str | None`. A value that does not match the output schema of its annotation is a tool error everywhere.
- A tool without a schema follows the same text rule, but no value is an error and no field is left out. That includes a return type that names a model next to content blocks (`-> Public | TextContent`): checking such a value would need a contract for each item of a list, which its rarity does not justify (#239).
- A field no version defines does not reach a client: the public classes refuse one they do not declare, and one a subclass declares is removed. `_meta` is the place for it. The server logs what it removed at DEBUG, by path.
- The return type also tells a prompt's messages from data (#252). Looking at the value instead let a subclass of `GetPromptResult` returned from `-> BaseModel` send its undeclared fields.
