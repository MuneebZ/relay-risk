# Design

How the two pages look and behave, and why. Values live in [`style.css`](src/relay/ui/style.css). Change both together.

The reader is a security analyst with a queue and a limited maintenance window. Each view answers one question before it offers detail.

| View | Question it answers first |
| --- | --- |
| Findings | What matters most, and does the plan cover it? |
| One finding | How far does the evidence reach, and what would act on it? |
| Plan | What drops out if the budget shrinks? |
| Inbox | Which records relate to something we assessed? |

## Rules

1. **Say what is known, and stop there.** Nothing is drawn, joined or worded beyond the report. A gap in the evidence is a gap on the page.
2. **Orange means act or look here.** It marks a control, a link and the planned budget. It never decorates.
3. **No frames.** A hairline separates. Nothing sits in a card.
4. **One left edge.** Headings, text, circles and tables start on the same line.
5. **The page works alone.** One file, native SVG and CSS, embedded fonts, no library and no request.

## The path

The path is an ordered list first. Lines are drawn over it from the measured position of each circle, so every shaft, arrowhead and control mark shares one set of pixels.

- **Height carries the evidence.** The path runs level while the assessment supports it. At the first link that it doesn't support, the path drops below a rule and stays there. The open question sits in the space beneath the last supported step.
- **Three lines, three meanings.** Solid is supported. Dashed is possible or only stated. An unknown link has no line, only a question mark in the gap.
- **A filled circle** is the deployment that was assessed. A dashed circle is a step beyond the evidence.
- **The slanted bar** is a proposed control. The line continues past it, because a proposal changes nothing yet. A control with no recorded place says so.
- **Every line stops 7 pixels short of a circle**, ends on a whole dash and carries an open arrowhead at its own weight. Links on the page use the same arrow.
- **Labels have their own columns.** The drop has half a column to itself, so it can't cross text. With less than 138 pixels a step, or too little room for the question, the path runs down the page with the same grammar. There the drop is a step to the right.

Pressing a link shows its evidence. Across the page, the evidence opens under the figure and a bright stretch of the rule marks the link it describes. Down the page, it opens at the link, which stays under the reader's finger.

## Type and colour

| Token | Value | Use |
| --- | --- | --- |
| `--paper` | `#09090a` | Page |
| `--ink` | `#f8f7f4` | Headings, supported facts, the selected link |
| `--prose` | `#d7d7db` | Reading text |
| `--muted` | `#b4b4ba` | Labels and unchanged values |
| `--thread` | `#c9cacf` | Lines in a figure |
| `--orange` | `#ff681e` | Controls, links, the planned budget |
| `--rule`, `--edge` | `#303034`, `#77777f` | Hairlines, and the rule where evidence stops |
| `--silver` | Light grey gradient | One slanted sliver at the start of a major rule |

Geist for headings and names, Plus Jakarta Sans for reading and JetBrains Mono for labels, identifiers and measurements. All three are subset and embedded under the Open Font License.

## Motion

Motion explains a change or doesn't happen. Selecting a link sweeps it once from source to target in 240 ms. The bright stretch slides to it in 200 ms. A control drops into place in 160 ms. A new choice replaces the last one at once, nothing moves on load, and a reduced-motion setting turns all of it off.

## Before you change it

`tools/check_browser.py` reads the drawn figure back in pixels. It fails if a line crosses a label, an arrowhead leaves its line, a mark leaves its link or anything is drawn through an unknown. Run it, then look at the page at 1440, 1024, 768, 390 and 320 pixels, by keyboard, on paper and with long names.
