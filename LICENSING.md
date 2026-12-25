# Zakanto Licensing

Zakanto has two licensing regimes. The **git tag** is the version boundary:
`v0.2.1` and lower are Apache-2.0; `v0.3.0` and higher are GPLv3 + Commercial.

| Version | Scope | License |
|---|---|---|
| `v0.2.1` and lower | Entire repository (including legacy Rust edition) | **Apache-2.0** — final, does not change |
| `v0.3.0` and higher | Entire repository (`zakanto-native/`, language consumers/wrappers, and compatibility shims) | **GPLv3** + **Commercial License** (dual) |

## How to stay on Apache-2.0

Pin to a `v0.2.1` or earlier tag. The `LICENSE` file at that tag is the
Apache-2.0 text — that version's grant is perpetual for that release.

```bash
git checkout v0.2.1
# LICENSE at this tag is Apache-2.0 — see LICENSE
```

## How to use v0.3.0+

The `v0.3.0` (and higher) tree is dual-licensed:

- **GPLv3** — see `LICENSE` (and `zakanto-native/LICENSE` if kept in sync).
- **Commercial License** — see `COMMERCIAL-LICENSE.md` (proprietary /
  closed-source embedding, private builds, enterprise support).

## Where the license files are

| File | What it is | Covers |
|---|---|---|
| `LICENSE` | Full FSF GPLv3 text | Entire `v0.3.0+` repository |
| `COMMERCIAL-LICENSE.md` | Commercial license terms | Entire `v0.3.0+` repository |
| `LICENSE` at the `v0.2.1` tag | Apache-2.0 text | Entire `v0.2.1` and lower repository |

## The `KZLC` wire format

The 103-byte `KZLC` wire format is documented in `README.md` §1. Any
implementation that produces or consumes it must preserve the magic, version,
and field layout and must retain the project's attribution notice. The wire
format itself is not encumbered beyond the license that applies to the
implementation.

## Version-pinning summary

| You want… | Pin to… | License you get |
|---|---|---|
| Apache-2.0 | `v0.2.1` or lower | Apache-2.0 (perpetual for that release) |
| GPLv3 (open-source) | `v0.3.0` or higher | GPLv3 — release your source under GPLv3 |
| Proprietary / closed-source | `v0.3.0` or higher | Commercial License — see `COMMERCIAL-LICENSE.md` |

See `README.md` §2 for the full policy roadmap.
