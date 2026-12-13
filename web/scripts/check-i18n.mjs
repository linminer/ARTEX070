import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// English source text is the key. Check every shipped dictionary, including
// dynamic entries, while retaining the existing literal-call coverage check.
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const localeDir = join(root, "src/i18n/locales");
const dictionaries = readdirSync(localeDir)
  .filter((name) => name.endsWith(".json"))
  .sort()
  .map((name) => {
    const text = readFileSync(join(localeDir, name), "utf8");
    return [name, JSON.parse(text), text];
  });

const files = [];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p);
    else if (/\.(ts|tsx)$/.test(name)) files.push(p);
  }
}
walk(join(root, "src"));

const calls = new Map();
const literalCall = /(?:^|[^\w$.])t\(\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')/gm;
for (const file of files) {
  const src = readFileSync(file, "utf8");
  for (const m of src.matchAll(literalCall)) {
    const key = m[1] !== undefined ? JSON.parse(`"${m[1]}"`) : m[2].replace(/\\(['\\])/g, "$1");
    if (!calls.has(key)) calls.set(key, file.slice(root.length + 1));
  }
}

function placeholders(s) {
  return [...s.matchAll(/\{(\w+)\}/g)]
    .map((m) => m[1])
    .sort()
    .join(",");
}

// JSON.parse silently keeps only the LAST of two members with the same key, so a
// copy-paste that repeats a key hides one translation behind another and every
// check above (parity, placeholders) sees only the survivor. Scan the raw text
// for a key that appears twice in the same object. Returns [{ path, key }] for
// each repeat (the 2nd+ occurrence); path is the dotted location, "" at the root.
function duplicateKeys(text) {
  const dups = [];
  const stack = []; // frames: { isObject, keys: Set<string>, path: string }
  let i = 0;
  const n = text.length;
  let expectKey = false; // true when positioned where an object member's key may start
  let lastKey = null; // most recent key read in the current object (for child paths)

  // Read a JSON string starting at text[i] === '"'; return the exact inter-quote
  // text (escapes kept verbatim, so key identity is byte-for-byte) and advance i.
  const readString = () => {
    let s = "";
    i++; // skip opening quote
    while (i < n) {
      const c = text[i++];
      if (c === "\\") s += c + (text[i++] ?? "");
      else if (c === '"') break;
      else s += c;
    }
    return s;
  };

  while (i < n) {
    const c = text[i];
    if (c === '"') {
      const str = readString();
      const top = stack[stack.length - 1];
      if (top?.isObject && expectKey) {
        lastKey = str;
        if (top.keys.has(str)) dups.push({ path: top.path, key: str });
        else top.keys.add(str);
        expectKey = false; // the ':' and value that follow are not keys
      }
      continue;
    }
    switch (c) {
      case "{": {
        const parent = stack[stack.length - 1];
        const base = parent?.path ?? "";
        const path = lastKey == null ? base : base ? `${base}.${lastKey}` : lastKey;
        stack.push({ isObject: true, keys: new Set(), path });
        expectKey = true;
        lastKey = null;
        break;
      }
      case "[":
        stack.push({ isObject: false });
        break;
      case "}":
      case "]":
        stack.pop();
        expectKey = false;
        break;
      case ",":
        expectKey = Boolean(stack[stack.length - 1]?.isObject);
        break;
      // ':' and whitespace need no handling: after ':' comes a value, not a key.
    }
    i++;
  }
  return dups;
}

const allKeys = new Set(dictionaries.flatMap(([, dict]) => Object.keys(dict)));
const errors = [];
if (!dictionaries.length) errors.push("No locale dictionaries found");
for (const [name, dict, text] of dictionaries) {
  for (const { path, key } of duplicateKeys(text)) {
    const where = path ? `${path} → ${JSON.stringify(key)}` : JSON.stringify(key);
    errors.push(`${name}: duplicate key ${where} (JSON.parse keeps only the last; remove or rename one)`);
  }
  for (const key of new Set([...allKeys, ...calls.keys()])) {
    if (!Object.hasOwn(dict, key)) {
      errors.push(`${name}: missing ${JSON.stringify(key)} (${calls.get(key) ?? "dictionary parity"})`);
      continue;
    }
    const value = dict[key];
    if (typeof value !== "string" || !value.trim()) {
      errors.push(`${name}: empty or non-string value for ${JSON.stringify(key)}`);
    } else if (placeholders(value) !== placeholders(key)) {
      errors.push(`${name}: placeholder mismatch for ${JSON.stringify(key)}`);
    }
  }
  console.log(`i18n: ${calls.size} literal keys checked against ${Object.keys(dict).length} ${name} entries`);
}
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
