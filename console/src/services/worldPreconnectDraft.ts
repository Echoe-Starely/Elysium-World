type PreconnectDraft = { enabled: boolean; change: (enabled: boolean) => string };
type PreconnectKey = "elysium-socks5-preconnect" | "elysium-anytls-preconnect";

// Locate the top-level boolean in valid JSON without reserializing other keys.
function jsonBooleanOffset(text: string, key: PreconnectKey) {
  let depth = 0;
  let offset: number | undefined;
  const value = /\s*:\s*(true|false)(?=\s*[,}])/y;
  for (const token of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]]/g)) {
    const raw = token[0];
    if (raw === "{" || raw === "[") depth++;
    else if (raw === "}" || raw === "]") depth--;
    else if (depth === 1 && JSON.parse(raw) === key) {
      value.lastIndex = token.index + raw.length;
      const match = value.exec(text);
      if (!match) continue;
      if (offset !== undefined) return undefined;
      offset = value.lastIndex - match[1].length;
    }
  }
  return offset;
}

export function worldPreconnectDraft(text: string, key: PreconnectKey = "elysium-socks5-preconnect"): PreconnectDraft | undefined {
  const content = text.trimStart();
  if (content.startsWith("{")) {
    try {
      const document = JSON.parse(content) as Record<string, unknown>;
      if (Object.hasOwn(document, key)) {
        const enabled = document[key];
        if (typeof enabled !== "boolean") return undefined;
        const start = jsonBooleanOffset(text, key);
        if (start === undefined) return undefined;
        return {
          enabled,
          change: next => text.slice(0, start) + String(next) + text.slice(start + String(enabled).length),
        };
      }
      const start = text.indexOf("{") + 1;
      const rest = text.slice(start);
      const spacing = rest.match(/^\s*/)?.[0] ?? "";
      const separator = Object.keys(document).length ? "," : "";
      return { enabled: false, change: enabled => `${text.slice(0, start)}${spacing}"${key}": ${enabled}${separator}${rest}` };
    } catch {
      // YAML flow mappings can also start with a brace. Edit those in the source editor.
      return undefined;
    }
  }

  // Edit conventional YAML block mappings in place so comments and the rest of
  // the source survive. Unusual YAML syntax can still be edited in the textarea.
  const prefix = text.match(/^(?:\uFEFF)?(?:(?:[ \t]*(?:#[^\r\n]*)?|%[^\r\n]*|---[ \t]*(?:#[^\r\n]*)?)\r?\n)*/)?.[0] ?? "";
  const body = text.slice(prefix.length);
  const root = body.match(/^( *)(?:[\w-]+|'[^'\r\n]+'|"[^"\r\n]+") *:/);
  if (!root) return undefined;

  const indent = root[1];
  const field = new RegExp(`^${indent}(?:${key}|'${key}'|"${key}")[ \t]*:[ \t]*([^\r\n]*)`, "gm");
  const matches = [...body.matchAll(field)];
  if (matches.length > 1) return undefined;
  const existing = matches[0];
  if (existing) {
    const value = existing[1].match(/^(true|false)(?:[ \t]+#[^\r\n]*)?[ \t]*$/);
    if (!value) return undefined;
    const start = prefix.length + existing.index + existing[0].length - existing[1].length;
    return {
      enabled: value[1] === "true",
      change: enabled => text.slice(0, start) + String(enabled) + text.slice(start + value[1].length),
    };
  }
  if (body.includes(key)) return undefined;

  const newline = text.match(/\r?\n/)?.[0] ?? "\n";
  return {
    enabled: false,
    change: enabled => `${prefix}${indent}${key}: ${enabled}${newline}${body}`,
  };
}
