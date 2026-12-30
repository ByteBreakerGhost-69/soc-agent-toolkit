"""The mascot: a noir analyst in a dark suit, drawn as terminal pixel art."""

from __future__ import annotations

from rich.style import Style
from rich.text import Text

# Mid-tones on purpose: they stay visible on black and on white terminals.
_PALETTE = {
    "h": "#4a5163",  # hair
    "H": "#79839b",  # hair highlight
    "s": "#e3d3c4",  # face
    "d": "#b9a493",  # shade
    "w": "#ffffff",  # eye white
    "e": "#1b1e27",  # pupil, brow
    "c": "#eef1f6",  # shirt
    "j": "#5d6679",  # suit
    "J": "#7f8aa3",  # lapel
}
_PIXELS = [".....hhhHhhh......", "...hhhHhhhhhhh....", "..hhhhhhhHhhhhh...", ".hhHhhhhhhhhhhhh..", ".hhhhhhhhhhhHhhh..", ".hhhhshhsshhshhh..", ".hhhssssssssssh...", ".hhdseeessseees...", "..ddsswesssswes...", "...dssssssdsss....", "...ddsssssssss....", "....ddsssdddd.....", ".....ddsssss......", "...jJcdddddcJj....", ".jjjJcccdcccJjjj..", "jjjjjJccccccJjjjj."]


def render() -> Text:
    """Two pixels per character cell, using half blocks."""
    art = Text(no_wrap=True)
    for top, bottom in zip(_PIXELS[::2], _PIXELS[1::2], strict=True):
        for upper, lower in zip(top, bottom, strict=True):
            above, below = _PALETTE.get(upper), _PALETTE.get(lower)
            if above and below:
                art.append("▀", Style(color=above, bgcolor=below))
            elif above or below:
                art.append("▀" if above else "▄", Style(color=above or below))
            else:
                art.append(" ")
        art.append("\n")
    art.rstrip()
    return art
