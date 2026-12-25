// Markdown to DOM nodes. The parser only supplies tokens and every string ends up in a text node,
// so nothing in a transcript is ever interpreted as HTML. Images become links: the page loads
// nothing that a transcript names.
import { lexer } from "./vendor/marked.esm.js";

/// `el("a.b", {href}, child, "text")`
export function el(spec, props = {}, ...children) {
  const [tag, ...classes] = spec.split(".");
  const node = document.createElement(tag);
  if (classes.length) node.className = classes.join(" ");
  Object.assign(node, props);
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined));
  return node;
}

/// A link if the address is a web page, otherwise only the text.
export function link(href, ...children) {
  let url;
  try { url = new URL(href); } catch { /* relative: there is nothing it could refer to */ }
  if (!["https:", "http:"].includes(url?.protocol)) return el("span", {}, children);
  return el("a", { href: url.href, target: "_blank", rel: "noopener noreferrer nofollow" }, children);
}

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };
function unescape(text) {
  return text.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|(\w+));/gi, (all, dec, hex, name) => {
    if (name) return ENTITIES[name] ?? all;
    const code = dec ? Number(dec) : parseInt(hex, 16);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : all;
  });
}

const nodes = (tokens) => (tokens ?? []).map(node);
const inline = (t) => (t.tokens ? nodes(t.tokens) : [unescape(t.text ?? t.raw)]);

function node(t) {
  switch (t.type) {
    case "space": case "def": return null;
    // The page has its own h1 and h2.
    case "heading": return el(`h${Math.min(6, t.depth + 2)}`, {}, inline(t));
    case "paragraph": return el("p", {}, inline(t));
    case "text": return el("span", {}, inline(t));
    case "escape": return t.text;
    case "strong": case "em": case "del": return el(t.type, {}, inline(t));
    case "codespan": return el("code", {}, t.text);
    case "br": case "hr": return el(t.type);
    case "code": return code(t.text, t.lang);
    case "blockquote": return el("blockquote", {}, nodes(t.tokens));
    case "link": return link(t.href, inline(t));
    case "image": return link(t.href, `[image: ${t.text || t.href}]`);
    case "checkbox": return el("input", { type: "checkbox", disabled: true, checked: t.checked });
    case "list": {
      const items = t.items.map((i) => el(i.task ? "li.task" : "li", {}, nodes(i.tokens)));
      return el(t.ordered ? "ol" : "ul", t.ordered ? { start: t.start || 1 } : {}, items);
    }
    case "table": {
      const row = (tag, cells) => el("tr", {}, cells.map((c) => el(c.align ? `${tag}.${c.align}` : tag, {}, inline(c))));
      return el("div.scroll", {}, el("table", {}, el("thead", {}, row("th", t.header)), el("tbody", {}, t.rows.map((r) => row("td", r)))));
    }
    default: return t.raw; // HTML, shown as its source
  }
}

export function markdown(text) {
  return el("div.md", {}, nodes(lexer(text)));
}

/// A block of preformatted text. Diffs are coloured.
export function code(text, lang = "") {
  const body = text.replace(/\n$/, "");
  if (!/^(diff|patch)$/.test(lang) && !/^(diff --git |@@ -\d)/m.test(body)) return el("pre", {}, body);
  let inHunk = !/^@@ /m.test(body);
  return el("pre", {}, body.split("\n").flatMap((line, i) => {
    if (line.startsWith("diff --git ")) inHunk = false;
    if (line.startsWith("@@ ")) inHunk = true;
    const kind = line.startsWith("@@ ") ? "hunk"
      : line.startsWith("diff --git ") ? "file"
      : inHunk && line.startsWith("+") ? "add"
      : inHunk && line.startsWith("-") ? "del" : null;
    return [i ? "\n" : null, kind ? el(`span.${kind}`, {}, line) : line];
  }));
}
