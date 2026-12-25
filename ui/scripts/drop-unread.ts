// Drops the custom properties that nothing reads from the built styles, in place. The design system
// defines every token of its theme on :root, whether or not a page uses it.
//   bun scripts/drop-unread.ts <css>
import { readFileSync, writeFileSync } from "node:fs"
import { transform } from "lightningcss"

const file = process.argv[2] ?? "dist/app.css"
const scripts = [...new Bun.Glob("src/*.ts").scanSync()].map((path) => readFileSync(path, "utf8"))

/** The custom properties that `css` defines and neither `css` nor a script names elsewhere. */
function unread(css: string): string[] {
  const defined = new Set(css.match(/(?<=[{;])--[\w-]+(?=:)/g))
  const rest = [css.replace(/(?<=[{;])--[\w-]+(?=:)/g, ""), ...scripts].join("\n")
  const read = new Set(rest.match(/--[\w-]+/g))
  return [...defined].filter((name) => !read.has(name))
}

let css = readFileSync(file, "utf8")
// A dropped property may have been the only reader of another one.
for (let unusedSymbols; (unusedSymbols = unread(css)).length > 0;) {
  const { code } = transform({
    filename: file,
    code: Buffer.from(css),
    minify: true,
    unusedSymbols,
  })
  const next = code.toString()
  if (next.length >= css.length) throw new Error(`cannot drop ${unusedSymbols.join(", ")}`)
  css = next
}
writeFileSync(file, css)
