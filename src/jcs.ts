// RFC 8785 JSON Canonicalization Scheme.
//
// Keys are sorted by UTF-16 code units (JavaScript's default string order),
// numbers use the ECMAScript shortest round-trip form, and strings use
// JSON.stringify escaping, which matches RFC 8785 section 3.2.2.2.
// Non-finite numbers, BigInt, undefined, functions and symbols are refused
// rather than silently dropped.

export class CanonicalizationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanonicalizationError";
  }
}

export function canonicalize(value: unknown): string {
  return write(value, "$");
}

function write(value: unknown, path: string): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "string":
      return JSON.stringify(value);
    case "number":
      if (!Number.isFinite(value)) throw new CanonicalizationError(`${path}: non-finite number`);
      return Object.is(value, -0) ? "0" : JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        return `[${Array.from(value, (v, i) => write(v, `${path}[${i}]`)).join(",")}]`;
      }
      const proto = Object.getPrototypeOf(value) as unknown;
      if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalizationError(`${path}: only plain objects can be canonicalized`);
      }
      const entries = Object.keys(value as Record<string, unknown>)
        .sort()
        .map((k) => {
          const v = (value as Record<string, unknown>)[k];
          return `${JSON.stringify(k)}:${write(v, `${path}.${k}`)}`;
        });
      return `{${entries.join(",")}}`;
    }
    default:
      throw new CanonicalizationError(`${path}: unsupported type ${typeof value}`);
  }
}
