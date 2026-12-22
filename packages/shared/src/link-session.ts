/**
 * One side of a link session: numbers what it sends, remembers it until the
 * other side acknowledges it, and drops what it has already seen. After a
 * short drop both sides tell each other how much arrived and resend the rest,
 * so nothing is lost or done twice. Used the same way by the gateway and the
 * agent; it knows nothing about sockets.
 */

export type Outgoing = { seq: number; ack: number; msg: unknown };

export type LinkPeerLimits = {
  /** The most unacknowledged messages kept for resending. */
  maxFrames: number;
  /** ...and their total size. Past either, the session can't be resumed. */
  maxBytes: number;
};

export const DEFAULT_PEER_LIMITS: LinkPeerLimits = { maxFrames: 5_000, maxBytes: 32 * 1024 * 1024 };

export class LinkPeer<Out> {
  private nextSeq = 1;
  /** The highest message number received, in order. */
  private got = 0;
  /** What the other side acknowledged last. */
  private acked = 0;
  private readonly outbox: { seq: number; msg: Out; bytes: number }[] = [];
  private bytes = 0;
  /** Too much piled up while the link was down: resuming would lose messages. */
  overflowed = false;

  constructor(private readonly limits: LinkPeerLimits = DEFAULT_PEER_LIMITS) {}

  get received() {
    return this.got;
  }

  /** Messages sent and not yet acknowledged. */
  get unacked() {
    return this.outbox.length;
  }

  /** Number a message and keep it until acknowledged. Returns the frame to send now (if connected). */
  send(msg: Out): Outgoing & { msg: Out } {
    const seq = this.nextSeq++;
    const bytes = JSON.stringify(msg).length;
    this.outbox.push({ seq, msg, bytes });
    this.bytes += bytes;
    if (this.outbox.length > this.limits.maxFrames || this.bytes > this.limits.maxBytes) this.overflowed = true;
    return { seq, ack: this.got, msg };
  }

  /**
   * A numbered message arrived. Returns true if it is the next one (handle it), false for a
   * repeat (ignore it). A gap means the other side is broken: it throws, and the link is closed.
   */
  receive(seq: number, ack: number): boolean {
    this.acknowledge(ack);
    if (seq <= this.got) return false;
    if (seq !== this.got + 1) throw new Error(`message ${seq} arrived after ${this.got}: messages were lost`);
    this.got = seq;
    return true;
  }

  /** The other side has everything up to n. */
  acknowledge(n: number) {
    if (n <= this.acked) return;
    if (n >= this.nextSeq) throw new Error(`acknowledged ${n}, but only ${this.nextSeq - 1} were sent`);
    this.acked = n;
    while (this.outbox.length && this.outbox[0]!.seq <= n) this.bytes -= this.outbox.shift()!.bytes;
  }

  /**
   * After a reconnect: the other side says it received up to `theyGot`. Returns the frames to
   * send again, or null if that can't be right or the outbox overflowed (start a new session).
   */
  resume(theyGot: number): (Outgoing & { msg: Out })[] | null {
    if (this.overflowed || theyGot >= this.nextSeq || theyGot < this.acked) return null;
    this.acknowledge(theyGot);
    return this.outbox.map((o) => ({ seq: o.seq, ack: this.got, msg: o.msg }));
  }
}
