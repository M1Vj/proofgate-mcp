export interface ParsedHtmlTag {
  name: string;
  attrs: Record<string, string[]>;
  selfClosing: boolean;
}

export interface ParsedForm {
  id?: string;
  action?: string;
  method?: string;
  controls: Array<{
    tag: string;
    name: string;
    type: string;
    required: boolean;
  }>;
}

export function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos|#39);/g, (full, entity: string) => {
    const lower = entity.toLowerCase();
    if (lower === "amp") return "&";
    if (lower === "lt") return "<";
    if (lower === "gt") return ">";
    if (lower === "quot") return '"';
    if (lower === "apos" || lower === "#39") return "'";
    if (lower.startsWith("#x")) {
      const code = Number.parseInt(lower.slice(2), 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
    }
    if (lower.startsWith("#")) {
      const code = Number.parseInt(lower.slice(1), 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
    }
    return full;
  });
}

function parseAttributes(rawAttrs: string): Record<string, string[]> {
  const attrs: Record<string, string[]> = {};
  let i = 0;
  const len = rawAttrs.length;

  while (i < len) {
    while (i < len && /\s/.test(rawAttrs[i]!)) i++;
    if (i >= len || rawAttrs[i] === "/") break;

    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(rawAttrs[i]!)) i++;
    const attrName = rawAttrs.slice(nameStart, i).toLowerCase();
    if (!attrName) {
      i++;
      continue;
    }

    while (i < len && /\s/.test(rawAttrs[i]!)) i++;

    let attrValue = "";
    if (i < len && rawAttrs[i] === "=") {
      i++;
      while (i < len && /\s/.test(rawAttrs[i]!)) i++;
      if (i < len && (rawAttrs[i] === '"' || rawAttrs[i] === "'")) {
        const quote = rawAttrs[i]!;
        i++;
        const valStart = i;
        while (i < len && rawAttrs[i] !== quote) i++;
        attrValue = decodeHtmlEntities(rawAttrs.slice(valStart, i));
        if (i < len && rawAttrs[i] === quote) i++;
      } else {
        const valStart = i;
        while (i < len && !/[\s>]/.test(rawAttrs[i]!)) i++;
        attrValue = decodeHtmlEntities(rawAttrs.slice(valStart, i));
      }
    }

    const existing = attrs[attrName];
    if (existing) {
      existing.push(attrValue);
    } else {
      attrs[attrName] = [attrValue];
    }
  }

  return attrs;
}

interface RawToken {
  kind: "start" | "end";
  name: string;
  attrs: Record<string, string[]>;
  selfClosing: boolean;
}

function tokenizeHtml(html: string): RawToken[] {
  const tokens: RawToken[] = [];
  let i = 0;
  const len = html.length;

  while (i < len) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;

    // Skip HTML comments
    if (html.startsWith("<!--", lt)) {
      const endComment = html.indexOf("-->", lt + 4);
      i = endComment === -1 ? len : endComment + 3;
      continue;
    }

    // Skip declarations / CDATA / processing instructions
    if (html[lt + 1] === "!" || html[lt + 1] === "?") {
      const gt = html.indexOf(">", lt + 2);
      i = gt === -1 ? len : gt + 1;
      continue;
    }

    // Find tag closing '>' respecting quoted attribute values
    let pos = lt + 1;
    let quote: string | null = null;
    while (pos < len) {
      const ch = html[pos]!;
      if (quote !== null) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === ">") {
        break;
      }
      pos++;
    }
    if (pos >= len) break;

    const inside = html.slice(lt + 1, pos).trim();
    i = pos + 1;

    if (!inside) continue;

    if (inside.startsWith("/")) {
      const name = inside.slice(1).trim().split(/\s+/)[0]?.toLowerCase() ?? "";
      if (name) {
        tokens.push({ kind: "end", name, attrs: {}, selfClosing: false });
      }
      continue;
    }

    const selfClosing = inside.endsWith("/");
    const cleanInside = selfClosing ? inside.slice(0, -1).trim() : inside;
    const match = /^([a-zA-Z][a-zA-Z0-9:-]*)(?:\s+([\s\S]*))?$/.exec(cleanInside);
    if (!match || !match[1]) continue;

    const name = match[1].toLowerCase();
    const attrs = match[2] ? parseAttributes(match[2]) : {};
    tokens.push({ kind: "start", name, attrs, selfClosing });

    // Skip raw text content inside <script> or <style>
    if (!selfClosing && (name === "script" || name === "style")) {
      const closeRe = new RegExp(`</${name}\\s*>`, "i");
      const rest = html.slice(i);
      const closeMatch = closeRe.exec(rest);
      if (closeMatch) {
        i += closeMatch.index + closeMatch[0].length;
      } else {
        i = len;
      }
    }
  }

  return tokens;
}

const HEAD_CONTENT_TAGS = new Set([
  "base",
  "basefont",
  "bgsound",
  "link",
  "meta",
  "noframes",
  "noscript",
  "script",
  "style",
  "template",
  "title",
]);

export interface HeadParseResult {
  headCount: number;
  headClosed: boolean;
  metaTags: ParsedHtmlTag[];
  linkTags: ParsedHtmlTag[];
}

export function parseHtmlHead(html: string): HeadParseResult {
  const tokens = tokenizeHtml(html);
  let inHead = false;
  let headCount = 0;
  let headClosed = false;
  let templateDepth = 0;
  const metaTags: ParsedHtmlTag[] = [];
  const linkTags: ParsedHtmlTag[] = [];

  for (const token of tokens) {
    if (token.kind === "start") {
      if (templateDepth > 0) {
        if (token.name === "template" && !token.selfClosing) templateDepth++;
        continue;
      }
      if (token.name === "head") {
        headCount++;
        inHead = true;
        continue;
      }
      if (!inHead) continue;
      if (token.name === "template" && !token.selfClosing) {
        templateDepth = 1;
        continue;
      }
      if (!HEAD_CONTENT_TAGS.has(token.name)) {
        inHead = false;
        continue;
      }
      if (token.name === "meta") {
        metaTags.push({ name: "meta", attrs: token.attrs, selfClosing: token.selfClosing });
      } else if (token.name === "link") {
        linkTags.push({ name: "link", attrs: token.attrs, selfClosing: token.selfClosing });
      }
    } else {
      if (templateDepth > 0) {
        if (token.name === "template") templateDepth--;
        continue;
      }
      if (token.name === "head" && inHead) {
        inHead = false;
        headClosed = true;
      }
    }
  }

  return { headCount, headClosed, metaTags, linkTags };
}

export function parseAllMetaAndLinkTags(html: string): {
  metaTags: ParsedHtmlTag[];
  linkTags: ParsedHtmlTag[];
} {
  const tokens = tokenizeHtml(html);
  const metaTags: ParsedHtmlTag[] = [];
  const linkTags: ParsedHtmlTag[] = [];
  let templateDepth = 0;

  for (const token of tokens) {
    if (token.kind === "start") {
      if (templateDepth > 0) {
        if (token.name === "template" && !token.selfClosing) templateDepth++;
        continue;
      }
      if (token.name === "template" && !token.selfClosing) {
        templateDepth = 1;
        continue;
      }
      if (token.name === "meta") {
        metaTags.push({ name: "meta", attrs: token.attrs, selfClosing: token.selfClosing });
      } else if (token.name === "link") {
        linkTags.push({ name: "link", attrs: token.attrs, selfClosing: token.selfClosing });
      }
    } else if (templateDepth > 0 && token.name === "template") {
      templateDepth--;
    }
  }

  return { metaTags, linkTags };
}

export function parseHtmlForms(html: string): ParsedForm[] {
  const tokens = tokenizeHtml(html);
  const forms: ParsedForm[] = [];
  let activeForm: ParsedForm | null = null;
  let formDepth = 0;

  for (const token of tokens) {
    if (token.kind === "start") {
      if (token.name === "form") {
        if (activeForm) {
          formDepth++;
        } else {
          activeForm = {
            id: token.attrs["id"]?.[0],
            action: token.attrs["action"]?.[0],
            method: token.attrs["method"]?.[0],
            controls: [],
          };
          forms.push(activeForm);
          formDepth = 1;
        }
        continue;
      }
      if (!activeForm) continue;
      if (
        token.name === "input" ||
        token.name === "textarea" ||
        token.name === "select" ||
        token.name === "button"
      ) {
        const name = token.attrs["name"]?.[0];
        if (name) {
          const type =
            token.name === "input"
              ? (token.attrs["type"]?.[0] || "text").toLowerCase()
              : token.name === "button"
                ? (token.attrs["type"]?.[0] || "submit").toLowerCase()
                : token.name;
          activeForm.controls.push({
            tag: token.name,
            name,
            type,
            required: "required" in token.attrs,
          });
        }
      }
    } else if (token.name === "form" && activeForm) {
      formDepth--;
      if (formDepth === 0) {
        activeForm = null;
      }
    }
  }

  return forms;
}
