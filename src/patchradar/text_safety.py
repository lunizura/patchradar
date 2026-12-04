from __future__ import annotations

"""Sanitization for untrusted strings that reach a terminal or a report.

Symbol names, import names, section names, string xrefs and file names all
come from the binary under analysis, which may be hostile.  A crafted export
name containing ESC/OSC sequences can clear the analyst's terminal, forge
output, or plant a clickable hyperlink (OSC 8) when a diff is printed;
embedded newlines can break out of Markdown code fences and inject
headings/links into a PR comment.  Everything rendered for display goes
through :func:`sanitize_display_text` first.
"""

# C0 controls (except tab, which terminals render harmlessly), DEL, C1
# controls, line/paragraph separators, bidi overrides/isolates, BOM, and
# lone surrogates (from surrogateescape-decoded file names, which would
# otherwise crash UTF-8 output) are replaced with a plain space.
_DISPLAY_TABLE: dict[int, str] = {cp: " " for cp in range(0x20) if cp != 0x09}
_DISPLAY_TABLE.update({cp: " " for cp in range(0x7F, 0xA0)})
_DISPLAY_TABLE.update(
    {
        cp: " "
        for cp in (
            0x2028,  # line separator
            0x2029,  # paragraph separator
            0x202A,  # bidi embedding/override controls
            0x202B,
            0x202C,
            0x202D,
            0x202E,
            0x2066,  # bidi isolates
            0x2067,
            0x2068,
            0x2069,
            0xFEFF,  # BOM / zero-width no-break space
        )
    }
)
_DISPLAY_TABLE.update({cp: " " for cp in range(0xD800, 0xE000)})

# Symbol names additionally lose tabs: a name is a single token.
_SYMBOL_TABLE: dict[int, str] = dict(_DISPLAY_TABLE)
_SYMBOL_TABLE[0x09] = " "


def sanitize_display_text(text: object) -> str:
    """Return *text* with terminal/markdown-hostile characters neutralized."""
    return str(text).translate(_DISPLAY_TABLE)


def sanitize_symbol_name(text: object) -> str:
    """Sanitize a symbol/import/section name read from an untrusted binary."""
    return str(text).translate(_SYMBOL_TABLE).strip()
