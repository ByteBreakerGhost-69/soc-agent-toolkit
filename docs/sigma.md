# Sigma compatibility

```bash
soc-agent rules check ./my-rules
```

Every rule falls into one of three groups, also available with `--json`:

- **supported**
- **without a matching log source:** the rule loads, but the parser has no field mapping for its product or category,
  so it will probably never match
- **rejected:** it needs something the engine does not have; the reason is given

| Feature | Support |
| --- | --- |
| Field, list and keyword selections, `null`, wildcards with escapes | Yes |
| `and`, `or`, `not`, parentheses, `1 of`, `all of`, `them` | Yes |
| `contains`, `startswith`, `endswith`, `all`, `cased`, `exists`, `fieldref`, `windash` | Yes |
| `re` with `i`, `m`, `s`; `cidr`; `lt`, `lte`, `gt`, `gte` | Yes, with Python's regular expressions |
| `base64`, `base64offset`, `wide`, `utf16le`, `utf16be`, `utf16` | Yes |
| `expand` and placeholders | Rejected |
| `count()`, `near` and other aggregations, `timeframe` | Rejected |
| Correlation rules, `action: global` collections, filter rules | Rejected |
| Products | `windows`, `linux`, `aws` |

An event of unknown platform is checked against all rules. Field names of other schemas are mapped for common process,
network, logon and DNS fields only.

The engine has not been tested with the SigmaHQ collection. Expect rules that load but miss events because a field has
another name in your logs. Test important rules with `soc-agent rules test`.
