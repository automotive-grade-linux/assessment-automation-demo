# Identifier registry

Accepted identifier mappings for components whose Yocto-emitted identifiers
cannot reach an advisory database.

## Layout

One file per component, path derived from the purl, mirroring the facts
repository convention used by the wider platform so that these files transplant
without rework:

```
identifier-registry/pkg/yocto/core/libxcrypt.yaml
```

## Format

```yaml
schema: aaa.identifier-registry/1
component: libxcrypt
yocto_purl: pkg:yocto/core/libxcrypt@4.4.36
accepted:
  - identifier: pkg:github/besser82/libxcrypt@v4.4.36
    evidence: [src_uri_host, version_tag_shape, license_match]
    approved_by: <reviewer>
    approved_in: <pull request url>
rejected:
  - identifier: pkg:npm/libxcrypt
    reason: unrelated package with a colliding name
```

## Why this shape

An identifier mapping is a fact about a package, not about a product. It is
established once and every product benefits, which is why it lives outside any
single run and is versioned by pull request rather than regenerated. Version
qualifiers are kept in the file so that a mapping can be narrowed later if an
upstream rename makes it wrong for newer versions.
