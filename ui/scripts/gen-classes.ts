// Writes the design system's component classes as askama macros, for the templates to call as
// `ds::<macro>(…)`. scripts/build-ui.sh runs it; CI fails when the committed output differs.
import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"

import {
  alertDescriptionVariants,
  alertTitleVariants,
  alertVariants,
} from "@zeabur-oss/design-system/variants/alert"
import { badgeVariants } from "@zeabur-oss/design-system/variants/badge"
import { buttonVariants, buttonVariantStyles } from "@zeabur-oss/design-system/variants/button"
import {
  cardVariants,
  cardBodyVariants,
  cardFooterVariants,
  cardRowVariants,
  cardRowLabelVariants,
  cardRowDescriptionVariants,
  cardRowControlVariants,
} from "@zeabur-oss/design-system/variants/card"
import {
  dialogBackdropVariants,
  dialogBodyVariants,
  dialogContentVariants,
  dialogDescriptionVariants,
  dialogFooterVariants,
  dialogHeaderVariants,
  dialogTitleVariants,
} from "@zeabur-oss/design-system/variants/dialog"
import { emptyLineVariants } from "@zeabur-oss/design-system/variants/empty"
import {
  fieldDescriptionVariants,
  fieldLabelVariants,
  fieldVariants,
} from "@zeabur-oss/design-system/variants/field"
import { inputVariants } from "@zeabur-oss/design-system/variants/input"
import {
  listRowVariants,
  listRowMainVariants,
  listRowLeadingVariants,
  listRowTextVariants,
  listRowTitleVariants,
  listRowDescriptionVariants,
  listRowActionsVariants,
} from "@zeabur-oss/design-system/variants/list-row"
import {
  sectionVariants,
  sectionHeadingVariants,
  sectionTitleVariants,
  sectionActionVariants,
} from "@zeabur-oss/design-system/variants/section"
import { separatorVariants } from "@zeabur-oss/design-system/variants/separator"
import { toneDot } from "@zeabur-oss/design-system/variants/tone"
import { cn } from "cn"

/** `classes` for a pseudo-element: each class behind `variant:` (`backdrop:bg-overlay`). */
const on = (variant: string, classes: string): string =>
  classes
    .split(" ")
    .map((name) => `${variant}:${name}`)
    .join(" ")

const classes = {
  icon_button: buttonVariants({ variant: "ghost", icon: true }),
  input: inputVariants(),
  mono_input: inputVariants({ mono: true }),
  warn_dot: cn("size-2 shrink-0 rounded-full", toneDot.warn),
  card: cardVariants(),
  card_body: cardBodyVariants(),
  card_footer: cardFooterVariants(),
  card_row: cardRowVariants(),
  card_row_label: cardRowLabelVariants(),
  card_row_description: cardRowDescriptionVariants(),
  card_row_control: cardRowControlVariants(),
  empty_line: emptyLineVariants(),
  list_row: listRowVariants(),
  // A row that stands on the page's own edge instead of inside a card.
  plain_row: cn(listRowVariants(), "px-0 sm:px-0"),
  list_row_main: listRowMainVariants(),
  list_row_leading: listRowLeadingVariants(),
  list_row_text: listRowTextVariants(),
  list_row_title: listRowTitleVariants(),
  list_row_description: listRowDescriptionVariants(),
  list_row_actions: listRowActionsVariants(),
  section: sectionVariants(),
  section_heading: sectionHeadingVariants(),
  section_title: sectionTitleVariants(),
  section_action: sectionActionVariants(),
  alert: alertVariants(),
  alert_title: alertTitleVariants(),
  alert_description: alertDescriptionVariants(),
  badge: badgeVariants(),
  field: fieldVariants(),
  field_label: fieldLabelVariants(),
  field_description: fieldDescriptionVariants(),
  separator: separatorVariants(),
  // Centre a native dialog in the visible viewport, above the on-screen keyboard (account.ts).
  dialog: cn(
    dialogContentVariants(),
    on("backdrop", dialogBackdropVariants()),
    "inset-x-0 m-auto translate-x-0 translate-y-0",
    "top-[var(--view-top,0px)] bottom-[calc(100%-var(--view-top,0px)-var(--view-height,100%))]",
    "[--max-height-dialog:calc(var(--view-height,100dvh)-2rem)]",
  ),
  dialog_header: dialogHeaderVariants(),
  dialog_title: dialogTitleVariants(),
  dialog_description: dialogDescriptionVariants(),
  dialog_body: dialogBodyVariants(),
  dialog_footer: dialogFooterVariants(),
}

function button(): string {
  const variants = Object.keys(buttonVariantStyles) as (keyof typeof buttonVariantStyles)[]
  return [
    "{%- macro button(variant) -%}",
    ...variants.map(
      (variant, i) =>
        `{%- ${i === 0 ? "if" : "else if"} variant == "${variant}" -%}\n${cn(buttonVariants({ variant }))}`,
    ),
    "{%- endif -%}",
    "{%- endmacro -%}",
  ].join("\n")
}

// The design system's Mark: the logo's ink follows the text colour; the two bars keep their colours.
const markFills: Record<string, string> = {
  "#19181B": "",
  "#6300FF": "fill-logo-violet",
  "#EE430E": "fill-mark-orangered",
}

function mark(): string {
  const svg = readFileSync(
    fileURLToPath(import.meta.resolve("@zeabur-oss/design-system/vendor/zeabur/logo.svg")),
    "utf8",
  )
  const paths = [...svg.matchAll(/<path d="([^"]+)" fill="([^"]+)"\/>/g)].map(([, d, fill]) => {
    const cls = markFills[fill ?? ""]
    if (cls === undefined) throw new Error(`logo.svg: unknown fill ${fill}`)
    return cls ? `<path d="${d}" class="${cls}"/>` : `<path d="${d}"/>`
  })
  if (paths.length !== 3) throw new Error(`logo.svg: expected 3 paths, found ${paths.length}`)
  return [
    "{#- Inline because the `brand-mark` utility's data: URL mask is blocked by the CSP (img-src 'self').",
    "    The mark is a Zeabur Inc. trademark. -#}",
    '{%- macro mark(cls = "") -%}',
    `<svg viewBox="0 0 32 32" fill="currentColor" aria-hidden="true" focusable="false" data-slot="mark" class="aspect-square shrink-0 text-main {{ cls }}">${paths.join("")}</svg>`,
    "{%- endmacro -%}",
  ].join("\n")
}

const out = new URL("../../crates/zeabur-identity-ui/templates/ds.html", import.meta.url)
const body = [
  "{#- Generated by ui/scripts/gen-classes.ts from @zeabur-oss/design-system. Do not edit. -#}",
  button(),
  ...Object.entries(classes).map(
    ([name, value]) => `{%- macro ${name}() -%}\n${cn(value)}\n{%- endmacro -%}`,
  ),
  mark(),
].join("\n\n")
await Bun.write(out, `${body}\n`)
