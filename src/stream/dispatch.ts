import { fingerprint, id, integer, values } from "../program/events.js";
import { hash, type FrameRead, type Issue, type PendingFrame } from "./framing.js";

export const DISPATCH_BUDGET = {
  bytes: 24 * 1024 * 1024,
  diagnostics: 200,
} as const;

export interface SourceReceipt {
  source: string;
  complete: boolean;
  bytes: number;
  frames: number;
  issueCount: number;
  capped: boolean;
  pending: PendingFrame | null;
  proofs: { source: string; ordinal: number; from: number; to: number; payloadHash: string }[];
}

interface Body {
  budgetBytes: number;
  diagnosticsCap: number;
  totalBytes: number;
  totalFrames: number;
  totalIssues: number;
  diagnostics: Issue[];
  receipts: SourceReceipt[];
}

export interface Dispatch extends Body {
  type: "source-dispatch/1";
  digest: string;
}

export function dispatchDigest(body: Body) {
  return hash(Buffer.from(JSON.stringify(body), "utf-8"));
}

function receiptSource(packet: FrameRead): string {
  return packet.source;
}

/** A source is certifiable only when it yielded evidence and has no open material. */
export function isComplete(packet: FrameRead): boolean {
  return packet.frames.length > 0 && !packet.capped && packet.pending === null
    && packet.totalIssues === 0;
}

function receiptFor(packet: FrameRead): SourceReceipt {
  return {
    source: id(packet.source),
    complete: isComplete(packet),
    bytes: packet.bytes,
    frames: packet.frames.length,
    issueCount: packet.totalIssues,
    capped: packet.capped,
    pending: packet.pending,
    proofs: packet.frames.map(({ source, ordinal, from, to, payloadHash }) =>
      ({ source, ordinal, from, to, payloadHash })),
  };
}

/**
 * Issue one receipt per independent source. A source that ended cleanly and
 * carries no diagnostics is certifiable on its own; a stream with a dangling
 * tail or damaged material reports the exact unfinished range and stays open.
 * One partial source never blocks the others.
 */
export function publishDispatch(packets: FrameRead[], budgetBytes = DISPATCH_BUDGET.bytes,
  diagnosticsCap = DISPATCH_BUDGET.diagnostics): Dispatch {
  integer(budgetBytes, 1, DISPATCH_BUDGET.bytes, "dispatch byte budget");
  integer(diagnosticsCap, 1, DISPATCH_BUDGET.diagnostics, "diagnostic cap");
  if (!packets.length || packets.length > 32) {
    throw new RangeError("dispatch needs one through 32 source streams");
  }
  const tags = new Set<string>();
  const receipts: SourceReceipt[] = [];
  let totalBytes = 0;
  let totalFrames = 0;
  let totalIssues = 0;
  const diagnostics: Issue[] = [];
  for (const packet of packets) {
    const tag = receiptSource(packet);
    id(tag);
    if (tags.has(tag)) {
      throw new RangeError("source tag appears twice in a dispatch");
    }
    tags.add(tag);
    totalBytes += packet.bytes;
    totalFrames += packet.frames.length;
    totalIssues += packet.totalIssues;
    for (const issue of packet.issues) {
      if (diagnostics.length < diagnosticsCap) {
        diagnostics.push(issue);
      }
    }
  }
  if (totalBytes > budgetBytes) {
    throw new RangeError("dispatch input budget exceeded");
  }
  for (const packet of packets) {
    receipts.push(receiptFor(packet));
  }
  receipts.sort((a, b) => a.source.localeCompare(b.source, "en"));
  diagnostics.sort((a, b) => a.source.localeCompare(b.source, "en") || a.offset - b.offset
    || (a.reference ?? 0) - (b.reference ?? 0) || a.kind.localeCompare(b.kind, "en"));
  const body: Body = {
    budgetBytes, diagnosticsCap, totalBytes, totalFrames, totalIssues,
    diagnostics: diagnostics.slice(0, diagnosticsCap), receipts,
  };
  return { type: "source-dispatch/1", ...body, digest: dispatchDigest(body) };
}

function proof(raw: unknown) {
  const row = values(raw, ["source", "ordinal", "from", "to", "payloadHash"]);
  const from = integer(row.from, 0, DISPATCH_BUDGET.bytes - 1, "first byte");
  return { source: id(row.source), ordinal: integer(row.ordinal, 1, 65_535, "ordinal"),
    from, to: integer(row.to, from + 1, DISPATCH_BUDGET.bytes, "last byte"),
    payloadHash: fingerprint(row.payloadHash) };
}

function pending(raw: unknown): PendingFrame {
  const row = values(raw, ["ordinal", "from", "to", "declared", "received", "stage"]);
  const from = integer(row.from, 0, DISPATCH_BUDGET.bytes - 1, "pending start");
  const stage = row.stage;
  if (stage !== "length" && stage !== "payload" && stage !== "terminator") {
    throw new RangeError("invalid pending stage");
  }
  return { ordinal: integer(row.ordinal, 1, 65_535, "pending ordinal"),
    from, to: integer(row.to, from, DISPATCH_BUDGET.bytes, "pending end"),
    declared: integer(row.declared, 0, 65_536, "declared length"),
    received: integer(row.received, 0, 65_536, "received length"), stage };
}

function receipt(raw: unknown): SourceReceipt {
  const row = values(raw, ["source", "complete", "bytes", "frames", "issueCount", "capped", "pending", "proofs"]);
  if (typeof row.complete !== "boolean" || typeof row.capped !== "boolean") {
    throw new RangeError("receipt flags must be booleans");
  }
  if (!Array.isArray(row.proofs) || row.proofs.length > 8192) {
    throw new RangeError("invalid receipt proof list");
  }
  const item: SourceReceipt = {
    source: id(row.source),
    complete: row.complete,
    bytes: integer(row.bytes, 0, DISPATCH_BUDGET.bytes, "receipt bytes"),
    frames: integer(row.frames, 0, 8192, "receipt frames"),
    issueCount: integer(row.issueCount, 0, 1_000_000, "receipt issue count"),
    capped: row.capped,
    pending: row.pending === null ? null : pending(row.pending),
    proofs: row.proofs.map(proof),
  };
  if (item.complete && (!item.frames || item.issueCount || item.capped || item.pending)) {
    throw new RangeError("complete receipt cannot carry open material");
  }
  if (item.proofs.length !== item.frames) {
    throw new RangeError("receipt frame count does not match its proofs");
  }
  return item;
}

export function readDispatch(raw: unknown): Dispatch {
  const row = values(raw, ["type", "budgetBytes", "diagnosticsCap", "totalBytes", "totalFrames",
    "totalIssues", "diagnostics", "receipts", "digest"]);
  if (row.type !== "source-dispatch/1" || !Array.isArray(row.receipts) || !row.receipts.length
      || row.receipts.length > 32 || !Array.isArray(row.diagnostics)) {
    throw new RangeError("dispatch schema or size invalid");
  }
  const receipts = row.receipts.map(receipt);
  const diagnostics = row.diagnostics.map((entry: unknown) => {
    const note = values(entry, ["source", "offset", "kind", ...(Object.hasOwn((entry ?? {}) as object, "reference")
      ? ["reference"] : [])]);
    const kinds = ["unframed", "header", "size", "body", "terminator", "truncated", "budget"] as const;
    if (typeof note.kind !== "string" || !kinds.includes(note.kind as (typeof kinds)[number])) {
      throw new RangeError("invalid diagnostic kind");
    }
    const issue: Issue = { source: id(note.source),
      offset: integer(note.offset, 0, DISPATCH_BUDGET.bytes, "issue offset"),
      kind: note.kind as Issue["kind"] };
    if (Object.hasOwn(note, "reference")) {
      issue.reference = integer((note as Record<string, unknown>).reference, 1, 65_535, "issue reference");
    }
    return issue;
  });
  const body: Body = {
    budgetBytes: integer(row.budgetBytes, 1, DISPATCH_BUDGET.bytes, "budget bytes"),
    diagnosticsCap: integer(row.diagnosticsCap, 1, DISPATCH_BUDGET.diagnostics, "diagnostics cap"),
    totalBytes: integer(row.totalBytes, 0, DISPATCH_BUDGET.bytes, "total bytes"),
    totalFrames: integer(row.totalFrames, 0, 262_144, "total frames"),
    totalIssues: integer(row.totalIssues, 0, 32_000_000, "total issues"),
    diagnostics, receipts,
  };
  if (dispatchDigest(body) !== fingerprint(row.digest)) {
    throw new RangeError("dispatch fingerprint does not verify");
  }
  return { type: row.type, ...body, digest: fingerprint(row.digest) };
}

export interface DispatchCheck {
  source: string;
  receiptComplete: boolean;
  streamComplete: boolean;
  proofs: { ordinal: number; state: "confirmed" | "changed" | "missing" }[];
  pendingMatches: boolean | null;
  issueCountMatches: boolean;
  bytesMatch: boolean;
}

/** Re-check every receipt independently against freshly consumed sources. */
export function verifyDispatch(packets: FrameRead[], raw: unknown) {
  const saved = readDispatch(raw);
  const current = new Map(packets.map(packet => [receiptSource(packet), packet]));
  const checks: DispatchCheck[] = [];
  for (const receipt of saved.receipts) {
    const packet = current.get(receipt.source);
    if (!packet) {
      checks.push({ source: receipt.source, receiptComplete: receipt.complete, streamComplete: false,
        proofs: receipt.proofs.map(item => ({ ordinal: item.ordinal, state: "missing" })),
        pendingMatches: null, issueCountMatches: false, bytesMatch: false });
      continue;
    }
    const live = new Map(packet.frames.map(frame => [frame.ordinal, frame]));
    const proofs = receipt.proofs.map((item): DispatchCheck["proofs"][number] => {
      const frame = live.get(item.ordinal);
      const state: DispatchCheck["proofs"][number]["state"] = !frame ? "missing"
        : frame.from !== item.from || frame.to !== item.to
          || frame.payloadHash !== item.payloadHash ? "changed" : "confirmed";
      return { ordinal: item.ordinal, state };
    });
    const streamComplete = isComplete(packet);
    checks.push({
      source: receipt.source,
      receiptComplete: receipt.complete,
      streamComplete,
      proofs,
      pendingMatches: receipt.pending === null && packet.pending === null ? null
        : JSON.stringify(receipt.pending) === JSON.stringify(packet.pending),
      issueCountMatches: receipt.issueCount === packet.totalIssues,
      bytesMatch: receipt.bytes === packet.bytes,
    });
  }
  const sameSourceSet = checks.length === saved.receipts.length && packets.length === saved.receipts.length;
  const intact = checks.every(check => check.bytesMatch && check.issueCountMatches
    && check.receiptComplete === check.streamComplete
    && (check.pendingMatches === null || check.pendingMatches)
    && check.proofs.every(item => item.state === "confirmed"));
  return {
    verified: sameSourceSet && intact,
    digest: saved.digest, checks,
    diagnostics: { retained: saved.diagnostics.length, omitted: saved.totalIssues - saved.diagnostics.length },
  };
}
