import { createHash } from "node:crypto";

export const FRAME_BUDGET = {
  payload: 65_536,
  bytes: 16 * 1024 * 1024,
  records: 8192,
  issues: 1024,
} as const;

const MARK = 30;
const NEWLINE = 10;
const pipe = 124;

export function hash(bytes: Uint8Array) {
  return createHash("sha256").update(bytes).digest("hex");
}

export interface Frame {
  source: string;
  ordinal: number;
  from: number;
  to: number;
  value: unknown;
  payloadHash: string;
}
export interface Issue {
  source: string;
  offset: number;
  kind: "unframed" | "header" | "size" | "body" | "terminator" | "truncated" | "budget";
  reference?: number;
}
export interface PendingFrame {
  ordinal: number;
  from: number;
  to: number;
  declared: number;
  received: number;
  stage: Exclude<Stage, "between">;
}
export interface FrameRead {
  source: string;
  frames: Frame[];
  issues: Issue[];
  totalIssues: number;
  bytes: number;
  capped: boolean;
  pending: PendingFrame | null;
}

type Stage = "between" | "length" | "payload" | "terminator";

export function encodeFrame(record: unknown) {
  const json = JSON.stringify(record);
  if (typeof json !== "string") {
    throw new RangeError("record needs a JSON payload");
  }
  const body = Buffer.from(json, "utf-8");
  if (body.length === 0 || body.length > FRAME_BUDGET.payload) {
    throw new RangeError("frame body outside budget");
  }
  return Buffer.concat([Buffer.from([MARK]), Buffer.from(body.length + "|"), body, Buffer.from([NEWLINE])]);
}

export class FrameStream {
  private stage: Stage = "between";
  private offset = 0;
  private start = 0;
  private noise = false;
  private limit = false;
  private settled = false;
  private ordinal = 0;
  private haveDigits = 0;
  private length = 0;
  private written = 0;
  private payload: Buffer | null = null;
  private frames: Frame[] = [];
  private issues: Issue[] = [];
  private totalIssues = 0;

  constructor(private readonly source: string, private readonly ceiling: number = FRAME_BUDGET.bytes) {
    if (!/^[a-z][a-z0-9-]{0,47}$/.test(source)) {
      throw new RangeError("invalid source identifier");
    }
    if (!Number.isSafeInteger(ceiling) || ceiling < 1 || ceiling > FRAME_BUDGET.bytes * 2) {
      throw new RangeError("invalid stream ceiling");
    }
  }

  private note(kind: Issue["kind"], offset: number, reference?: number) {
    this.totalIssues++;
    if (this.issues.length < FRAME_BUDGET.issues) {
      this.issues.push({ source: this.source, offset, kind, ...(reference === undefined ? {} : { reference }) });
    }
  }

  private marker(at: number) {
    this.ordinal++;
    if (this.ordinal > FRAME_BUDGET.records) {
      this.note("budget", at);
      this.limit = true;
      return;
    }
    this.stage = "length";
    this.start = at;
    this.haveDigits = 0;
    this.length = 0;
    this.written = 0;
    this.payload = null;
    this.noise = false;
  }

  private reject(kind: Issue["kind"], byte: number, position: number) {
    this.note(kind, this.start, this.ordinal);
    this.stage = "between";
    this.payload = null;
    this.noise = true;
    if (byte === MARK) {
      this.marker(position);
    }
  }

  private takeHeader(byte: number, at: number) {
    if (byte === pipe && this.haveDigits > 0 && this.length > 0) {
      this.payload = Buffer.alloc(this.length);
      this.stage = "payload";
    } else if (byte >= 48 && byte <= 57 && this.haveDigits < 6 && (this.haveDigits !== 0 || byte !== 48)) {
      this.length = this.length * 10 + byte - 48;
      this.haveDigits++;
      if (this.length > FRAME_BUDGET.payload) {
        this.reject("size", byte, at);
      }
    } else {
      this.reject("header", byte, at);
    }
  }

  private emit(at: number) {
    const body = this.payload!;
    try {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
      const value: unknown = JSON.parse(text);
      this.frames.push({ source: this.source, ordinal: this.ordinal, from: this.start, to: at + 1, value, payloadHash: hash(body) });
    } catch (error) {
      if (!(error instanceof TypeError || error instanceof SyntaxError)) {
        throw error;
      }
      this.note("body", this.start, this.ordinal);
    }
    this.stage = "between";
    this.noise = false;
    this.payload = null;
  }

  feed(chunk: Uint8Array) {
    if (this.settled) {
      throw new Error("stream already closed");
    }
    const remaining = this.ceiling - this.offset;
    const size = Math.min(chunk.byteLength, Math.max(0, remaining));
    if (!this.limit) {
      for (let i = 0; i < size && !this.limit;) {
        const at = this.offset + i;
        if (this.stage === "payload") {
          const body = this.payload!;
          const used = Math.min(body.length - this.written, size - i);
          const slice = chunk.subarray(i, i + used);
          const invalid = slice.indexOf(MARK);
          if (invalid !== -1) {
            this.reject("truncated", MARK, at + invalid);
            i += invalid + 1;
            continue;
          }
          body.set(slice, this.written);
          this.written += used;
          if (this.written === body.length) {
            this.stage = "terminator";
          }
          i += used;
          continue;
        }
        const byte = chunk[i++];
        if (this.stage === "length") {
          this.takeHeader(byte, at);
        } else if (this.stage === "terminator") {
          if (byte === NEWLINE) {
            this.emit(at);
          } else {
            this.reject("terminator", byte, at);
          }
        } else if (byte === MARK) {
          this.marker(at);
        } else if (!this.noise) {
          this.note("unframed", at);
          this.noise = true;
        }
      }
    }
    this.offset += size;
    if (chunk.byteLength > size && !this.limit) {
      this.note("budget", this.offset);
      this.limit = true;
    }
  }

  finish(): FrameRead {
    if (this.settled) {
      throw new Error("stream already closed");
    }
    this.settled = true;
    let pending: PendingFrame | null = null;
    if (this.stage !== "between") {
      if (!this.limit) {
        this.note("truncated", this.start, this.ordinal);
      }
      pending = {
        ordinal: this.ordinal,
        from: this.start,
        to: this.offset,
        declared: this.stage === "length" ? 0 : this.length,
        received: this.stage === "length" ? 0 : this.written,
        stage: this.stage,
      };
    }
    this.payload = null;
    return { source: this.source, frames: this.frames, issues: this.issues, totalIssues: this.totalIssues,
      bytes: this.offset, capped: this.limit, pending };
  }
}

export function consume(name: string, source: Iterable<Uint8Array>) {
  const reader = new FrameStream(name);
  for (const chunk of source) {
    reader.feed(chunk);
  }
  return reader.finish();
}
