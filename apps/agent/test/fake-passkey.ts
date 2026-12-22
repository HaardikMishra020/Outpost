/**
 * A software passkey for tests: makes the same registration and assertions a
 * browser and authenticator would, so the agent's checks run for real.
 */
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { normalPairCode, passkeyProofText, type PasskeyAssertion, type PasskeyRegistration } from "@outpost/shared";

type Options = { origin?: string; rpId?: string; flags?: number; counter?: number; type?: string; crossOrigin?: boolean; challenge?: string };

export class FakePasskey {
  readonly id = randomBytes(16).toString("base64url");
  readonly publicKey: KeyObject;
  private readonly privateKey: KeyObject;
  counter = 0;

  constructor(
    readonly alg: -7 | -8 | -257 = -7,
    readonly origin = "http://localhost:3000",
  ) {
    const kp =
      alg === -7
        ? generateKeyPairSync("ec", { namedCurve: "P-256" })
        : alg === -8
          ? generateKeyPairSync("ed25519")
          : generateKeyPairSync("rsa", { modulusLength: 2048 });
    this.publicKey = kp.publicKey;
    this.privateKey = kp.privateKey;
  }

  get spki() {
    return (this.publicKey.export({ type: "spki", format: "der" }) as Buffer).toString("base64");
  }

  /** What the browser sends to add this passkey, proven with the server's one-time code. */
  registration(user: string, name: string, code: string): PasskeyRegistration {
    const proof = createHmac("sha256", normalPairCode(code)).update(passkeyProofText(user, this.id, this.spki, this.alg)).digest("base64url");
    return { id: this.id, publicKey: this.spki, alg: this.alg, name, proof };
  }

  /** Sign a challenge (base64url) as navigator.credentials.get() would. */
  sign(challenge: string, o: Options = {}): PasskeyAssertion {
    const origin = o.origin ?? this.origin;
    const clientData = Buffer.from(
      JSON.stringify({ type: o.type ?? "webauthn.get", challenge: o.challenge ?? challenge, origin, crossOrigin: o.crossOrigin ?? false }),
    );
    const count = Buffer.alloc(4);
    count.writeUInt32BE(o.counter ?? (this.counter ? ++this.counter : 0));
    const auth = Buffer.concat([
      createHash("sha256").update(o.rpId ?? new URL(origin).hostname).digest(),
      Buffer.from([o.flags ?? 0x05]),
      count,
    ]);
    const data = Buffer.concat([auth, createHash("sha256").update(clientData).digest()]);
    const signature =
      this.alg === -7
        ? sign("sha256", data, { key: this.privateKey, dsaEncoding: "der" })
        : this.alg === -8
          ? sign(null, data, this.privateKey)
          : sign("sha256", data, this.privateKey);
    return {
      id: this.id,
      clientDataJSON: clientData.toString("base64url"),
      authenticatorData: auth.toString("base64url"),
      signature: signature.toString("base64url"),
    };
  }
}
