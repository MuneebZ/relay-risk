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
2. **Orange means act or look here.** It marks a control, a link, the planned budget and the value that changes between two plans. It never decorates.
3. **No frames.** A hairline separates. Nothing sits in a card.
4. **One left edge.** Headings, text, circles and tables start on the same line.
5. **The page works alone.** One file, native SVG and CSS, embedded fonts, no library and no request.

## The path

The path is an ordered list first. Yarn is then hung between the circles from their measured positions, so every strand and control mark shares one set of pixels.

- **Height carries the evidence.** The path runs level while the assessment supports it. At the first link that it doesn't support, the path drops below a rule and stays there. The strand only ever goes down on the way, because a peak would look like another step. The open question sits in the space beneath the last supported step.
- **The yarn hangs between two circles.** A settled strand sits `4 × sag × t × (1 − t)` off the straight line, with a sag of up to 9 pixels across the page and 3 pixels to the side down it. The strand that drops below the rule is a freer curve. It has round ends and meets the circle at each end.
- **Words and numbers give the direction.** The steps are numbered, the verb sits on the link and the caption says to read them in order. There are no arrowheads.
- **Solid is supported. Dashed is possible or only stated.** An unknown link has no yarn, only a question mark in the gap. The rule opens around it.
- **A filled circle** is the deployment that was assessed. A dashed circle is a step beyond the evidence.
- **The slanted bar** is a proposed control. The yarn continues past it, because a proposal changes nothing yet. A control with no recorded place says so.
- **A dashed strand starts and ends on a whole dash.** Arrows on the page belong to navigation only.
- **Only explanations slacken.** The budget chart is a scale, so its lines stay straight and exact.
- **Labels have their own columns.** The drop has half a column to itself, so it can't cross text. A status such as "(possible)" stays on the same line as its verb. With less than 138 pixels a step, or too little room for the question, the path runs down the page with the same grammar. There the drop is a step to the right.

Pressing a link shows its evidence. Across the page, the evidence opens under the figure and a bright stretch of the rule marks the link it describes. Down the page, it opens at the link, which stays under the reader's finger.

## Type and colour

| Token | Value | Use |
| --- | --- | --- |
| `--paper` | `#09090a` | Page |
| `--ink` | `#f8f7f4` | Headings, supported facts, the selected link |
| `--prose` | `#d7d7db` | Reading text |
| `--muted` | `#b4b4ba` | Labels and unchanged values |
| `--thread` | `#c9cacf` | Yarn, and lines in a chart |
| `--orange` | `#ff681e` | Controls, links, the planned budget, a changed value |
| `--rule`, `--edge` | `#303034`, `#77777f` | Hairlines, and the rule where evidence stops |
| `--silver` | Light grey gradient | One slanted sliver at the start of a major rule |

Geist for headings and names, Plus Jakarta Sans for reading and JetBrains Mono for labels, identifiers and measurements. All three are subset and embedded under the Open Font License.

## Motion

Motion explains a change or doesn't happen. Each strand starts up to 8 pixels slacker near the foot of the window and is pulled into place as the reader scrolls up to it. Position alone decides, so it stops when the reader does and scrolling back reverses it. Selecting a link sweeps it once from source to target in 240 ms. The bright stretch slides to it in 200 ms. A control drops into place in 160 ms. A new choice replaces the last one at once, nothing moves on load, and a reduced-motion setting shows the settled yarn from the start.

## Before you change it

`tools/check_browser.py` reads the drawn figure back in pixels. It fails if a line crosses a label, a strand leaves its circle or its curve, a mark leaves its link or anything is drawn through an unknown. Run it, then look at the page at 1440, 1024, 768, 390 and 320 pixels, by keyboard, on paper and with long names.
